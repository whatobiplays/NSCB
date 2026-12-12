use crate::device::windows_attachment_tracker::GenerationWatch;
use crate::device::{
    DeviceAdapterError, DeviceDiscoveryContext,
    DeviceNativeSettlementFailure as NativeSettlementFailure, DeviceNativeSettlementFailures,
};
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_DEVCAP_UNIQUEID, CM_DEVNODE_STATUS_FLAGS, CM_Get_DevNode_PropertyW, CM_Get_DevNode_Status,
    CM_Get_Device_ID_Size, CM_Get_Device_IDW, CM_Get_Parent, CM_LOCATE_DEVNODE_NORMAL,
    CM_Locate_DevNodeW, CM_PROB, CR_BUFFER_SMALL, CR_NO_SUCH_DEVNODE, CR_NO_SUCH_VALUE, CR_SUCCESS,
    DIGCF_ALLCLASSES, DN_DEVICE_DISCONNECTED, HDEVINFO, SP_DEVICE_INTERFACE_DATA, SP_DEVINFO_DATA,
    SetupDiDestroyDeviceInfoList, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    SetupDiOpenDeviceInfoW, SetupDiOpenDeviceInterfaceW,
};
use windows::Win32::Devices::PortableDevices::{
    IPortableDevice, IPortableDeviceCapabilities, IPortableDeviceContent,
    IPortableDeviceKeyCollection, IPortableDeviceManager, IPortableDeviceProperties,
    IPortableDeviceValues, PortableDevice, PortableDeviceKeyCollection, PortableDeviceManager,
    PortableDeviceValues, WPD_CLIENT_DESIRED_ACCESS, WPD_CLIENT_SHARE_MODE,
    WPD_FUNCTIONAL_CATEGORY_STORAGE, WPD_STORAGE_ACCESS_CAPABILITY, WPD_STORAGE_CAPACITY,
    WPD_STORAGE_FILE_SYSTEM_TYPE, WPD_STORAGE_FREE_SPACE_IN_BYTES, WPD_STORAGE_TYPE,
};
use windows::Win32::Devices::Properties::{
    DEVPKEY_Device_Capabilities, DEVPKEY_Device_CompatibleIds, DEVPKEY_Device_HardwareIds,
    DEVPROP_TYPE_INT32, DEVPROP_TYPE_STRING_LIST, DEVPROPTYPE,
};
use windows::Win32::Foundation::{
    DEVPROPKEY, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, GENERIC_READ,
};
use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows::Win32::System::Com::StructuredStorage::{PROPVARIANT, PropVariantClear};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoGetMalloc, CoInitializeEx,
    CoTaskMemFree, CoUninitialize, IGlobalInterfaceTable, IMalloc, MEMCTX_TASK,
};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::System::Variant::{VT_ERROR, VT_LPWSTR, VT_UI4, VT_UI8};
use windows::core::{GUID, HRESULT, IUnknown, Interface, PCWSTR, PWSTR};

const VENDOR_ID: &str = "VID_057E";
const PRODUCT_ID: &str = "PID_201D";
const MTP_COMPATIBLE_ID: &str = "USB\\MS_COMP_MTP";
const MAX_PNP_DEVICES: usize = 256;
const MAX_DEVICE_ANCESTORS: usize = 32;
const MAX_DEVICE_INSTANCE_ID_CHARS: usize = 1024;
const MAX_WPD_IDENTIFIER_CHARS: usize = 1024;
const MAX_STORAGE_FUNCTIONAL_OBJECTS: usize = 16;
const MAX_STORAGE_FILE_SYSTEM_TYPE_CHARS: usize = 128;
const MAX_DEVICE_PROPERTY_BYTES: usize = 64 * 1024;
const CLIENT_SHARE_MODE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;
const CLSID_STANDARD_GLOBAL_INTERFACE_TABLE: GUID =
    GUID::from_u128(0x00000323_0000_0000_c000_000000000046);

#[cfg(test)]
thread_local! {
    static PROPVARIANT_CLEAR_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) struct RawCandidate {
    pub(super) pnp_id: String,
    pub(super) attachment_key: String,
    pub(super) serial: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct StorageInspection {
    pub(super) storage_objects: usize,
}

#[derive(Debug, Eq, PartialEq)]
struct StorageMetadata {
    storage_type: u32,
    capacity: u64,
    free_space: Option<u64>,
    access_capability: Option<u32>,
    file_system_type: Option<String>,
}

pub(super) struct InspectionOutcome<T> {
    pub(super) result: Result<T, DeviceAdapterError>,
    pub(super) failures: Vec<NativeSettlementFailure>,
    pub(super) native_settled: bool,
    pub(super) quarantined_worker: Option<std::thread::JoinHandle<()>>,
}

impl<T> InspectionOutcome<T> {
    fn settled(result: Result<T, DeviceAdapterError>) -> Self {
        Self {
            result,
            failures: Vec::new(),
            native_settled: true,
            quarantined_worker: None,
        }
    }

    fn failed(failure: NativeSettlementFailure) -> Self {
        let mut outcome = Self::settled(Err(DeviceAdapterError::DiscoveryFailed));
        record_native_settlement_attempt(&mut outcome, failure, Err(()));
        outcome
    }
}

impl<T> InspectionOutcome<T> {
    pub(super) fn failure_set(&self) -> DeviceNativeSettlementFailures {
        self.failures.iter().fold(
            DeviceNativeSettlementFailures::empty(),
            |failures, failure| failures.with(*failure),
        )
    }
}

fn record_native_settlement_attempt<T>(
    outcome: &mut InspectionOutcome<T>,
    failure: NativeSettlementFailure,
    result: Result<(), ()>,
) -> bool {
    if result.is_ok() {
        return true;
    }
    outcome.failures.push(failure);
    if failure != NativeSettlementFailure::CancellationDispatch {
        outcome.native_settled = false;
    }
    outcome.result = Err(DeviceAdapterError::DiscoveryFailed);
    false
}

fn release_native_ownership_if_settled<T>(settled: bool, ownership: T) -> Result<(), T> {
    if settled {
        drop(ownership);
        Ok(())
    } else {
        Err(ownership)
    }
}

fn finalize_inspection_outcome<T>(
    outcome: &mut InspectionOutcome<T>,
    cancelled: bool,
    generation_valid: bool,
) {
    if !outcome.failures.is_empty() {
        outcome.result = Err(DeviceAdapterError::DiscoveryFailed);
    } else if cancelled || !generation_valid {
        outcome.result = Err(DeviceAdapterError::Cancelled);
    }
}

pub(super) fn enumerate() -> Result<Vec<RawCandidate>, DeviceAdapterError> {
    run_on_com_worker(enumerate_on_worker)
}

pub(super) fn inspect_selected(
    pnp_id: String,
    context: &DeviceDiscoveryContext<'_>,
    generation: GenerationWatch,
) -> InspectionOutcome<StorageInspection> {
    if context.is_cancelled() || !generation.is_valid() {
        return InspectionOutcome::settled(Err(DeviceAdapterError::Cancelled));
    }
    let cancellation = context.cloned_cancellation_handle();
    let deadline = context.deadline();
    let (settled_sender, settled_receiver) = mpsc::sync_channel(1);
    let worker = match std::thread::Builder::new()
        .name("nscb-wpd-inspection".to_owned())
        .spawn(move || {
            let context = DeviceDiscoveryContext::new(&cancellation, deadline);
            inspection_worker(pnp_id, &context, generation, settled_sender);
        }) {
        Ok(worker) => worker,
        Err(_) => {
            return InspectionOutcome::settled(Err(DeviceAdapterError::DiscoveryFailed));
        }
    };
    let mut outcome = match settled_receiver.recv() {
        Ok(outcome) => outcome,
        Err(_) => {
            let _ = worker.join();
            return InspectionOutcome::failed(NativeSettlementFailure::WorkerSettlement);
        }
    };
    if outcome.native_settled {
        let joined = worker.join().map(|_| ()).map_err(|_| ());
        record_native_settlement_attempt(
            &mut outcome,
            NativeSettlementFailure::WorkerSettlement,
            joined,
        );
    } else {
        outcome.quarantined_worker = Some(worker);
    }
    outcome
}

fn run_on_com_worker<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, DeviceAdapterError> + Send + 'static,
) -> Result<T, DeviceAdapterError> {
    std::thread::Builder::new()
        .name("nscb-wpd-discovery".to_owned())
        .spawn(move || with_com_apartment(operation))
        .map_err(|_| DeviceAdapterError::DiscoveryFailed)?
        .join()
        .map_err(|_| DeviceAdapterError::DiscoveryFailed)?
}

fn with_com_apartment<T>(
    operation: impl FnOnce() -> Result<T, DeviceAdapterError>,
) -> Result<T, DeviceAdapterError> {
    // This thread owns all COM objects created by the operation and balances
    // every successful CoInitializeEx, including early returns and unwinding.
    let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if result.0 < 0 {
        return Err(DeviceAdapterError::DriverUnavailable);
    }
    let _apartment = ComApartment;
    operation()
}

fn inspection_worker(
    pnp_id: String,
    context: &DeviceDiscoveryContext<'_>,
    generation: GenerationWatch,
    settled_sender: SyncSender<InspectionOutcome<StorageInspection>>,
) {
    let initialized = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if initialized.0 < 0 {
        let _ = settled_sender.send(InspectionOutcome::settled(Err(
            DeviceAdapterError::DriverUnavailable,
        )));
        return;
    }
    let apartment = ComApartment;
    let outcome = inspect_on_worker(&pnp_id, context, &generation);
    match release_native_ownership_if_settled(outcome.native_settled, apartment) {
        Ok(()) => {
            let _ = settled_sender.send(outcome);
        }
        Err(_apartment) => {
            let _ = settled_sender.send(outcome);
            // Keep the COM apartment alive along with any intentionally retained
            // WPD references until process teardown; reacquisition is quarantined.
            loop {
                std::thread::park();
            }
        }
    }
}

struct ComApartment;

impl Drop for ComApartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

fn enumerate_on_worker() -> Result<Vec<RawCandidate>, DeviceAdapterError> {
    let manager: IPortableDeviceManager =
        unsafe { CoCreateInstance(&PortableDeviceManager, None, CLSCTX_INPROC_SERVER) }
            .map_err(|_| DeviceAdapterError::DriverUnavailable)?;
    let task_allocator = unsafe { CoGetMalloc(MEMCTX_TASK.0 as u32) }
        .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    unsafe { manager.RefreshDeviceList() }.map_err(|_| DeviceAdapterError::DiscoveryFailed)?;

    let mut count = 0u32;
    unsafe { manager.GetDevices(std::ptr::null_mut(), &mut count) }
        .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    let count = usize::try_from(count).map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    if count > MAX_PNP_DEVICES {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }

    let mut identifiers = DeviceIdPointers(vec![PWSTR::null(); count]);
    let mut fetched = u32::try_from(count).map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    if count > 0 {
        unsafe { manager.GetDevices(identifiers.0.as_mut_ptr(), &mut fetched) }
            .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    }
    let fetched = usize::try_from(fetched).map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    if fetched > count {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }

    let mut candidates = Vec::new();
    for identifier in identifiers.0.iter().take(fetched) {
        let pnp_id = read_task_allocated_wide_string(&task_allocator, *identifier)
            .ok_or(DeviceAdapterError::DiscoveryFailed)?;
        let devinst = resolve_wpd_identifier(&pnp_id)?;
        let Some(profile) = resolve_supported_profile(devinst)? else {
            continue;
        };
        candidates.push(RawCandidate {
            attachment_key: profile.attachment_key.clone(),
            serial: profile.serial,
            pnp_id,
        });
    }
    Ok(candidates)
}

fn matches_profile_vendor_product(pnp_id: &str) -> bool {
    let upper = pnp_id.to_ascii_uppercase();
    let prefix = format!("USB\\{VENDOR_ID}&{PRODUCT_ID}");
    if upper == prefix || upper.starts_with(&format!("{prefix}\\")) {
        return true;
    }
    upper
        .strip_prefix(&prefix)
        .is_some_and(|suffix| suffix.starts_with("&REV_"))
}

#[derive(Default)]
struct ProfileEvidence {
    vendor_product: bool,
    mtp_compatible: bool,
}

#[derive(Clone, Copy)]
struct ProfileNodeContext {
    mapped_function: bool,
    physical_usb_parent: bool,
}

impl ProfileEvidence {
    fn observe(
        &mut self,
        hardware_ids: &[String],
        compatible_ids: &[String],
        node: ProfileNodeContext,
    ) {
        if node.physical_usb_parent {
            self.vendor_product |= hardware_ids
                .iter()
                .any(|value| matches_profile_vendor_product(value));
        }
        if node.mapped_function {
            self.mtp_compatible |= compatible_ids
                .iter()
                .any(|value| value.eq_ignore_ascii_case(MTP_COMPATIBLE_ID));
        }
    }

    fn supported(&self) -> bool {
        self.vendor_product && self.mtp_compatible
    }
}

fn physical_serial_from_instance_id(pnp_id: &str) -> Option<String> {
    // USB device instance IDs use the final component for the physical serial
    // when the device supplies one. Windows-generated location components
    // contain separators and are rejected, so system uniqueness alone never
    // establishes reconnect-stable identity.
    let component = pnp_id.rsplit('\\').next()?;
    if component.is_empty()
        || component.len() > 128
        || component.contains('&')
        || component.contains('#')
        || component.chars().any(char::is_control)
        || component.trim() != component
        || component.eq_ignore_ascii_case("0")
        || component.eq_ignore_ascii_case("0000000000000000")
    {
        return None;
    }
    Some(component.to_owned())
}

struct SetupDeviceInfoSet(HDEVINFO);

impl Drop for SetupDeviceInfoSet {
    fn drop(&mut self) {
        let _ = unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

fn resolve_wpd_identifier(identifier: &str) -> Result<u32, DeviceAdapterError> {
    let info_set = SetupDeviceInfoSet(
        unsafe { SetupDiGetClassDevsW(None, PCWSTR::null(), None, DIGCF_ALLCLASSES) }
            .map_err(|_| DeviceAdapterError::PrerequisiteUnavailable)?,
    );
    let identifier = identifier
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();

    let mut interface = SP_DEVICE_INTERFACE_DATA {
        cbSize: u32::try_from(std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>())
            .map_err(|_| DeviceAdapterError::DiscoveryFailed)?,
        ..SP_DEVICE_INTERFACE_DATA::default()
    };
    if unsafe {
        SetupDiOpenDeviceInterfaceW(
            info_set.0,
            PCWSTR(identifier.as_ptr()),
            0,
            Some(&mut interface),
        )
    }
    .is_ok()
    {
        let mut required = 0u32;
        let mut device = SP_DEVINFO_DATA {
            cbSize: u32::try_from(std::mem::size_of::<SP_DEVINFO_DATA>())
                .map_err(|_| DeviceAdapterError::DiscoveryFailed)?,
            ..SP_DEVINFO_DATA::default()
        };
        let detail = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                info_set.0,
                &interface,
                None,
                0,
                Some(&mut required),
                Some(&mut device),
            )
        };
        let insufficient_buffer = HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0);
        if detail
            .as_ref()
            .is_err_and(|error| error.code() != insufficient_buffer)
            || required == 0
            || device.DevInst == 0
        {
            return Err(DeviceAdapterError::PrerequisiteUnavailable);
        }
        return Ok(device.DevInst);
    }

    // WPD identifiers can also be device-instance identifiers. Pass the
    // original value unchanged to the documented SetupAPI resolver.
    let mut device = SP_DEVINFO_DATA {
        cbSize: u32::try_from(std::mem::size_of::<SP_DEVINFO_DATA>())
            .map_err(|_| DeviceAdapterError::DiscoveryFailed)?,
        ..SP_DEVINFO_DATA::default()
    };
    unsafe {
        SetupDiOpenDeviceInfoW(
            info_set.0,
            PCWSTR(identifier.as_ptr()),
            None,
            0,
            Some(&mut device),
        )
    }
    .map_err(|_| DeviceAdapterError::PrerequisiteUnavailable)?;
    if device.DevInst == 0 {
        return Err(DeviceAdapterError::PrerequisiteUnavailable);
    }
    Ok(device.DevInst)
}

#[derive(Debug, Eq, PartialEq)]
struct SupportedProfile {
    attachment_key: String,
    serial: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParentLookup {
    Parent(u32),
    NoSuchDevnode,
    Failure,
}

trait DeviceTreeAccess {
    fn root_devnode(&self) -> Result<u32, DeviceAdapterError>;
    fn verify_present(&self, devinst: u32) -> Result<(), DeviceAdapterError>;
    fn instance_id(&self, devinst: u32) -> Result<String, DeviceAdapterError>;
    fn hardware_ids(&self, devinst: u32) -> Result<Option<Vec<String>>, DeviceAdapterError>;
    fn compatible_ids(&self, devinst: u32) -> Result<Option<Vec<String>>, DeviceAdapterError>;
    fn capabilities(&self, devinst: u32) -> Result<Option<u32>, DeviceAdapterError>;
    fn parent(&self, devinst: u32) -> ParentLookup;
}

struct ConfigurationManagerDeviceTree;

impl DeviceTreeAccess for ConfigurationManagerDeviceTree {
    fn root_devnode(&self) -> Result<u32, DeviceAdapterError> {
        let mut root = 0u32;
        let status =
            unsafe { CM_Locate_DevNodeW(&mut root, PCWSTR::null(), CM_LOCATE_DEVNODE_NORMAL) };
        if status == CR_SUCCESS && root != 0 {
            Ok(root)
        } else {
            Err(DeviceAdapterError::DiscoveryFailed)
        }
    }

    fn verify_present(&self, devinst: u32) -> Result<(), DeviceAdapterError> {
        let mut status = CM_DEVNODE_STATUS_FLAGS::default();
        let mut problem = CM_PROB::default();
        if devinst == 0
            || unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, devinst, 0) } != CR_SUCCESS
            || status.contains(DN_DEVICE_DISCONNECTED)
        {
            Err(DeviceAdapterError::DiscoveryFailed)
        } else {
            Ok(())
        }
    }

    fn instance_id(&self, devinst: u32) -> Result<String, DeviceAdapterError> {
        device_instance_id(devinst)
    }

    fn hardware_ids(&self, devinst: u32) -> Result<Option<Vec<String>>, DeviceAdapterError> {
        read_device_string_list(devinst, &DEVPKEY_Device_HardwareIds)
    }

    fn compatible_ids(&self, devinst: u32) -> Result<Option<Vec<String>>, DeviceAdapterError> {
        read_device_string_list(devinst, &DEVPKEY_Device_CompatibleIds)
    }

    fn capabilities(&self, devinst: u32) -> Result<Option<u32>, DeviceAdapterError> {
        read_device_capabilities(devinst)
    }

    fn parent(&self, devinst: u32) -> ParentLookup {
        let mut parent = 0u32;
        match unsafe { CM_Get_Parent(&mut parent, devinst, 0) } {
            CR_SUCCESS if parent != 0 => ParentLookup::Parent(parent),
            CR_NO_SUCH_DEVNODE => ParentLookup::NoSuchDevnode,
            _ => ParentLookup::Failure,
        }
    }
}

fn resolve_supported_profile(start: u32) -> Result<Option<SupportedProfile>, DeviceAdapterError> {
    resolve_supported_profile_with(&ConfigurationManagerDeviceTree, start)
}

fn resolve_supported_profile_with(
    tree: &impl DeviceTreeAccess,
    start: u32,
) -> Result<Option<SupportedProfile>, DeviceAdapterError> {
    let root_devnode = tree.root_devnode()?;
    if root_devnode == 0 {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }
    let mut current = start;
    let mut visited = std::collections::HashSet::new();
    let mut evidence = ProfileEvidence::default();
    let mut usb_parent = None;
    let mut reached_root = false;
    for depth in 0..MAX_DEVICE_ANCESTORS {
        if !visited.insert(current) {
            return Err(DeviceAdapterError::DiscoveryFailed);
        }
        tree.verify_present(current)?;
        let instance_id = tree.instance_id(current)?;
        let hardware_ids = tree.hardware_ids(current)?.unwrap_or_default();
        let mapped_function = current == start;
        let compatible_ids = if mapped_function {
            tree.compatible_ids(current)?.unwrap_or_default()
        } else {
            Vec::new()
        };
        let physical_usb_parent = is_physical_usb_instance_id(&instance_id);
        evidence.observe(
            &hardware_ids,
            &compatible_ids,
            ProfileNodeContext {
                mapped_function,
                physical_usb_parent,
            },
        );
        let has_supported_vendor_product = hardware_ids
            .iter()
            .any(|value| matches_profile_vendor_product(value));
        if has_supported_vendor_product && physical_usb_parent {
            if usb_parent.as_ref().is_some_and(
                |(existing, _, _): &(u32, String, Option<String>)| *existing != current,
            ) {
                return Err(DeviceAdapterError::DiscoveryFailed);
            }
            let capabilities = tree.capabilities(current)?;
            let serial = physical_serial_from_usb_instance_id(&instance_id, capabilities);
            usb_parent = Some((current, instance_id, serial));
        }

        match tree.parent(current) {
            ParentLookup::Parent(parent) if depth + 1 < MAX_DEVICE_ANCESTORS => current = parent,
            ParentLookup::Parent(_) => return Err(DeviceAdapterError::DiscoveryFailed),
            ParentLookup::NoSuchDevnode => {
                // Presence alone cannot distinguish a root from an incomplete
                // or stale ancestry chain. Require the independently resolved
                // Configuration Manager root devnode.
                if current != root_devnode {
                    return Err(DeviceAdapterError::DiscoveryFailed);
                }
                reached_root = true;
                break;
            }
            ParentLookup::Failure => return Err(DeviceAdapterError::DiscoveryFailed),
        }
    }

    if !reached_root {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }
    if !evidence.supported() {
        return Ok(None);
    }
    let Some((_, attachment_key, serial)) = usb_parent else {
        return Err(DeviceAdapterError::PrerequisiteUnavailable);
    };
    Ok(Some(SupportedProfile {
        attachment_key,
        serial,
    }))
}

fn read_device_capabilities(devinst: u32) -> Result<Option<u32>, DeviceAdapterError> {
    let mut property_type = DEVPROPTYPE::default();
    let mut required = 0u32;
    let status = unsafe {
        CM_Get_DevNode_PropertyW(
            devinst,
            &DEVPKEY_Device_Capabilities,
            &mut property_type,
            None,
            &mut required,
            0,
        )
    };
    if status == CR_NO_SUCH_VALUE {
        return Ok(None);
    }
    if status != CR_BUFFER_SMALL
        || property_type != DEVPROP_TYPE_INT32
        || required != std::mem::size_of::<u32>() as u32
    {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }

    let mut capabilities = 0u32;
    let mut actual = required;
    property_type = DEVPROPTYPE::default();
    let status = unsafe {
        CM_Get_DevNode_PropertyW(
            devinst,
            &DEVPKEY_Device_Capabilities,
            &mut property_type,
            Some((&mut capabilities as *mut u32).cast()),
            &mut actual,
            0,
        )
    };
    if status != CR_SUCCESS || property_type != DEVPROP_TYPE_INT32 || actual != required {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }
    Ok(Some(capabilities))
}

fn physical_serial_from_usb_instance_id(
    instance_id: &str,
    capabilities: Option<u32>,
) -> Option<String> {
    // The bus UniqueID capability is necessary, but does not by itself make
    // an instance ID a physical serial. Require the supported USB parent ID
    // and reject the location-shaped suffixes handled by the serial parser.
    if !capabilities.is_some_and(|value| value & CM_DEVCAP_UNIQUEID.0 != 0)
        || !is_physical_usb_instance_id(instance_id)
    {
        return None;
    }
    physical_serial_from_instance_id(instance_id)
}

fn is_physical_usb_instance_id(instance_id: &str) -> bool {
    let upper = instance_id.to_ascii_uppercase();
    let prefix = format!("USB\\{VENDOR_ID}&{PRODUCT_ID}\\");
    upper.starts_with(&prefix) && upper.len() > prefix.len()
}

fn device_instance_id(devinst: u32) -> Result<String, DeviceAdapterError> {
    let mut required = 0u32;
    if unsafe { CM_Get_Device_ID_Size(&mut required, devinst, 0) } != CR_SUCCESS {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }
    let required = usize::try_from(required).map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    if required == 0 || required > MAX_DEVICE_INSTANCE_ID_CHARS {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }
    let capacity = required
        .checked_add(1)
        .ok_or(DeviceAdapterError::DiscoveryFailed)?;
    let mut buffer = vec![0u16; capacity];
    if unsafe { CM_Get_Device_IDW(devinst, &mut buffer, 0) } != CR_SUCCESS
        || buffer[required] != 0
        || buffer[..required].contains(&0)
    {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }
    String::from_utf16(&buffer[..required]).map_err(|_| DeviceAdapterError::DiscoveryFailed)
}

fn read_device_string_list(
    devinst: u32,
    key: &DEVPROPKEY,
) -> Result<Option<Vec<String>>, DeviceAdapterError> {
    let mut property_type = DEVPROPTYPE::default();
    let mut required = 0u32;
    let status = unsafe {
        CM_Get_DevNode_PropertyW(devinst, key, &mut property_type, None, &mut required, 0)
    };
    if status == CR_NO_SUCH_VALUE {
        return Ok(None);
    }
    if status != CR_BUFFER_SMALL
        || property_type != DEVPROP_TYPE_STRING_LIST
        || required == 0
        || !required.is_multiple_of(std::mem::size_of::<u16>() as u32)
        || usize::try_from(required).map_err(|_| DeviceAdapterError::DiscoveryFailed)?
            > MAX_DEVICE_PROPERTY_BYTES
    {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }

    let words_len = usize::try_from(required).map_err(|_| DeviceAdapterError::DiscoveryFailed)?
        / std::mem::size_of::<u16>();
    let mut words = vec![0u16; words_len];
    let mut actual = required;
    property_type = DEVPROPTYPE::default();
    let status = unsafe {
        CM_Get_DevNode_PropertyW(
            devinst,
            key,
            &mut property_type,
            Some(words.as_mut_ptr().cast()),
            &mut actual,
            0,
        )
    };
    if status != CR_SUCCESS
        || property_type != DEVPROP_TYPE_STRING_LIST
        || actual > required
        || !actual.is_multiple_of(std::mem::size_of::<u16>() as u32)
    {
        return Err(DeviceAdapterError::DiscoveryFailed);
    }

    parse_device_string_list(property_type, &words, actual)
        .map(Some)
        .ok_or(DeviceAdapterError::DiscoveryFailed)
}

fn parse_device_string_list(
    property_type: DEVPROPTYPE,
    words: &[u16],
    actual_bytes: u32,
) -> Option<Vec<String>> {
    let actual_bytes = usize::try_from(actual_bytes).ok()?;
    let allocated_bytes = words.len().checked_mul(std::mem::size_of::<u16>())?;
    if property_type != DEVPROP_TYPE_STRING_LIST
        || actual_bytes == 0
        || actual_bytes % std::mem::size_of::<u16>() != 0
        || actual_bytes > allocated_bytes
        || actual_bytes > MAX_DEVICE_PROPERTY_BYTES
    {
        return None;
    }
    let values = &words[..actual_bytes / std::mem::size_of::<u16>()];
    if values.len() < 2 || values[values.len() - 2..] != [0, 0] {
        return None;
    }
    let content = &values[..values.len() - 1];
    if content.len() == 1 && content[0] == 0 {
        return Some(Vec::new());
    }
    if content.last() != Some(&0) {
        return None;
    }

    let mut strings = Vec::new();
    let mut start = 0usize;
    for (index, value) in content.iter().enumerate() {
        if *value != 0 {
            continue;
        }
        if index == start {
            return None;
        }
        strings.push(String::from_utf16(&content[start..index]).ok()?);
        start = index + 1;
    }
    if start != content.len() {
        return None;
    }
    Some(strings)
}

struct DeviceIdPointers(Vec<PWSTR>);

impl Drop for DeviceIdPointers {
    fn drop(&mut self) {
        for identifier in &mut self.0 {
            if !identifier.0.is_null() {
                unsafe { CoTaskMemFree(Some(identifier.0.cast::<c_void>())) };
                *identifier = PWSTR::null();
            }
        }
    }
}

fn inspect_on_worker(
    pnp_id: &str,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
) -> InspectionOutcome<StorageInspection> {
    if let Err(error) = check_context(context, generation) {
        return InspectionOutcome::settled(Err(error));
    }
    let client_info: IPortableDeviceValues =
        match unsafe { CoCreateInstance(&PortableDeviceValues, None, CLSCTX_INPROC_SERVER) } {
            Ok(values) => values,
            Err(_) => {
                return InspectionOutcome::settled(Err(DeviceAdapterError::DriverUnavailable));
            }
        };
    if unsafe { client_info.SetUnsignedIntegerValue(&WPD_CLIENT_DESIRED_ACCESS, GENERIC_READ.0) }
        .is_err()
        || unsafe { client_info.SetUnsignedIntegerValue(&WPD_CLIENT_SHARE_MODE, CLIENT_SHARE_MODE) }
            .is_err()
    {
        return InspectionOutcome::settled(Err(DeviceAdapterError::ProbeUnavailable));
    }

    let device: IPortableDevice =
        match unsafe { CoCreateInstance(&PortableDevice, None, CLSCTX_INPROC_SERVER) } {
            Ok(device) => device,
            Err(_) => {
                return InspectionOutcome::settled(Err(DeviceAdapterError::DriverUnavailable));
            }
        };
    let pnp_id_wide = pnp_id
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut opened = false;
    let mut outcome = with_cancellation_dispatcher(
        &device,
        context,
        generation,
        |admission, device_target, git, registrations| {
            check_context(context, generation)?;
            // Start the cancellation dispatcher before Open so it can attempt the
            // IPortableDevice cancellation path if the provider blocks during Open.
            admission.call_with_target(context, generation, device_target, || {
                unsafe { device.Open(PCWSTR(pnp_id_wide.as_ptr()), &client_info) }
                    .map_err(|_| DeviceAdapterError::ProbeUnavailable)
            })?;
            opened = true;
            check_context(context, generation)?;
            inspect_storage(
                &device,
                context,
                generation,
                admission,
                device_target,
                git,
                registrations,
            )
        },
    );
    let close = if opened {
        unsafe { device.Close() }.map_err(|_| ())
    } else {
        Ok(())
    };
    record_native_settlement_attempt(&mut outcome, NativeSettlementFailure::WpdClose, close);
    finalize_inspection_outcome(&mut outcome, context.is_cancelled(), generation.is_valid());
    if let Err(native_objects) =
        release_native_ownership_if_settled(outcome.native_settled, (device, client_info))
    {
        // The WPD session may still be live. Retain its COM references and the
        // worker apartment; the matching device lease remains quarantined.
        std::mem::forget(native_objects);
        return outcome;
    }
    if !outcome.failures.is_empty() {
        outcome.result = Err(DeviceAdapterError::DiscoveryFailed);
    } else if !generation.is_valid() || context.is_cancelled() {
        outcome.result = Err(DeviceAdapterError::Cancelled);
    }
    outcome
}

fn check_context(
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
) -> Result<(), DeviceAdapterError> {
    if cancellation_requested(context, generation) {
        Err(DeviceAdapterError::Cancelled)
    } else {
        Ok(())
    }
}

fn cancellation_requested(
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
) -> bool {
    context.is_cancelled() || !generation.is_valid()
}

#[derive(Default)]
struct NativeAdmissionState {
    invalidated: bool,
    final_evidence_admitted: bool,
    active_operations: usize,
    active_targets: Vec<NativeCancellationTarget>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NativeCancellationInterface {
    Device,
    Capabilities,
    Content,
    Properties,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NativeCancellationTarget {
    interface: NativeCancellationInterface,
    cookie: u32,
}

/// Serializes admission against cancellation and attachment-generation changes.
/// The lock is held only while updating admission state, never across native I/O.
#[derive(Clone, Default)]
struct NativeOperationAdmission {
    state: Arc<Mutex<NativeAdmissionState>>,
}

impl NativeOperationAdmission {
    #[cfg(test)]
    fn admit(
        &self,
        context: &DeviceDiscoveryContext<'_>,
        generation: &GenerationWatch,
    ) -> Result<NativeOperationPermit, DeviceAdapterError> {
        self.admit_with_target(context, generation, None)
    }

    fn admit_with_target(
        &self,
        context: &DeviceDiscoveryContext<'_>,
        generation: &GenerationWatch,
        target: Option<NativeCancellationTarget>,
    ) -> Result<NativeOperationPermit, DeviceAdapterError> {
        let mut state = self.lock_state();
        if state.invalidated
            || state.final_evidence_admitted
            || context.is_cancelled()
            || !generation.claim_current_at_admission()
        {
            state.invalidated = true;
            return Err(DeviceAdapterError::Cancelled);
        }
        state.active_operations = state.active_operations.saturating_add(1);
        if let Some(target) = target {
            state.active_targets.push(target);
        }
        Ok(NativeOperationPermit {
            admission: self.clone(),
            target,
        })
    }

    fn call_with_target<T>(
        &self,
        context: &DeviceDiscoveryContext<'_>,
        generation: &GenerationWatch,
        target: NativeCancellationTarget,
        operation: impl FnOnce() -> Result<T, DeviceAdapterError>,
    ) -> Result<T, DeviceAdapterError> {
        let _permit = self.admit_with_target(context, generation, Some(target))?;
        operation()
    }

    fn admit_final_evidence(
        &self,
        context: &DeviceDiscoveryContext<'_>,
        generation: &GenerationWatch,
    ) -> Result<(), DeviceAdapterError> {
        let mut state = self.lock_state();
        if state.invalidated || context.is_cancelled() || !generation.claim_current_at_admission() {
            state.invalidated = true;
            return Err(DeviceAdapterError::Cancelled);
        }
        state.final_evidence_admitted = true;
        Ok(())
    }

    fn observe_invalidation(
        &self,
        context: &DeviceDiscoveryContext<'_>,
        generation: &GenerationWatch,
    ) -> bool {
        let mut state = self.lock_state();
        if context.is_cancelled() || !generation.is_valid() {
            state.invalidated = true;
        }
        state.invalidated
    }

    fn active_operations(&self) -> usize {
        self.lock_state().active_operations
    }

    fn active_targets(&self) -> Vec<NativeCancellationTarget> {
        self.lock_state().active_targets.clone()
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, NativeAdmissionState> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                self.state.clear_poison();
                let mut state = poisoned.into_inner();
                state.invalidated = true;
                state
            }
        }
    }
}

struct NativeOperationPermit {
    admission: NativeOperationAdmission,
    target: Option<NativeCancellationTarget>,
}

impl Drop for NativeOperationPermit {
    fn drop(&mut self) {
        let mut state = self.admission.lock_state();
        state.active_operations = state.active_operations.saturating_sub(1);
        if let Some(target) = self.target
            && let Some(position) = state
                .active_targets
                .iter()
                .position(|active| *active == target)
        {
            state.active_targets.remove(position);
        }
    }
}

fn with_cancellation_dispatcher<T>(
    device: &IPortableDevice,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    operation: impl FnOnce(
        &NativeOperationAdmission,
        NativeCancellationTarget,
        &IGlobalInterfaceTable,
        &mut Vec<GlobalInterfaceCookie>,
    ) -> Result<T, DeviceAdapterError>,
) -> InspectionOutcome<T> {
    let git: IGlobalInterfaceTable = match unsafe {
        CoCreateInstance(
            &CLSID_STANDARD_GLOBAL_INTERFACE_TABLE,
            None,
            CLSCTX_INPROC_SERVER,
        )
    } {
        Ok(git) => git,
        Err(_) => {
            return InspectionOutcome::settled(Err(DeviceAdapterError::ProbeUnavailable));
        }
    };
    let cookie = match unsafe { git.RegisterInterfaceInGlobal(device, &IPortableDevice::IID) } {
        Ok(cookie) => cookie,
        Err(_) => {
            return InspectionOutcome::settled(Err(DeviceAdapterError::ProbeUnavailable));
        }
    };
    let mut cookie_registration = GlobalInterfaceCookie {
        git: git.clone(),
        cookie: Some(cookie),
    };
    let device_target = NativeCancellationTarget {
        interface: NativeCancellationInterface::Device,
        cookie,
    };
    let mut cancellation_registrations = Vec::new();

    let (stop_tx, stop_rx) = mpsc::sync_channel(1);
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let stop = StopSignal(Some(stop_tx));
    let dispatcher_context = *context;
    let dispatcher_generation = generation.clone();
    let admission = Arc::new(NativeOperationAdmission::default());
    let dispatcher_admission = Arc::clone(&admission);
    let scoped = catch_unwind(AssertUnwindSafe(|| {
        std::thread::scope(|scope| {
            let dispatcher = scope.spawn(move || {
                cancellation_dispatcher(
                    dispatcher_context,
                    dispatcher_generation,
                    dispatcher_admission,
                    stop_rx,
                    ready_tx,
                )
            });
            let ready = ready_rx
                .recv()
                .unwrap_or(Err(DeviceAdapterError::ProbeUnavailable));
            if let Err(error) = ready {
                drop(stop);
                let joined = dispatcher.join();
                let mut outcome = InspectionOutcome::settled(Err(error));
                record_native_settlement_attempt(
                    &mut outcome,
                    NativeSettlementFailure::DispatcherSettlement,
                    joined.map(|_| ()).map_err(|_| ()),
                );
                return outcome;
            }

            let mut outcome = match catch_unwind(AssertUnwindSafe(|| {
                operation(
                    &admission,
                    device_target,
                    &git,
                    &mut cancellation_registrations,
                )
            })) {
                Ok(result) => InspectionOutcome::settled(result),
                Err(_) => InspectionOutcome::failed(NativeSettlementFailure::WorkerSettlement),
            };
            drop(stop);
            match dispatcher.join() {
                Err(_) => {
                    record_native_settlement_attempt(
                        &mut outcome,
                        NativeSettlementFailure::DispatcherSettlement,
                        Err(()),
                    );
                }
                Ok(Err(DispatchFailure::Cancellation)) => {
                    record_native_settlement_attempt(
                        &mut outcome,
                        NativeSettlementFailure::CancellationDispatch,
                        Err(()),
                    );
                }
                Ok(Err(DispatchFailure::Setup)) => {
                    record_native_settlement_attempt(
                        &mut outcome,
                        NativeSettlementFailure::DispatcherSettlement,
                        Err(()),
                    );
                }
                Ok(Ok(())) => {
                    record_native_settlement_attempt(
                        &mut outcome,
                        NativeSettlementFailure::DispatcherSettlement,
                        Ok(()),
                    );
                }
            }
            finalize_inspection_outcome(
                &mut outcome,
                context.is_cancelled(),
                generation.is_valid(),
            );
            outcome
        })
    }));
    let mut outcome = match scoped {
        Ok(outcome) => outcome,
        Err(_) => InspectionOutcome::failed(NativeSettlementFailure::DispatcherSettlement),
    };
    for mut registration in cancellation_registrations {
        let revoke_result = registration.revoke();
        record_native_settlement_attempt(
            &mut outcome,
            NativeSettlementFailure::ComInterfaceRevocation,
            revoke_result,
        );
        if revoke_result.is_err() {
            // Keep each failed GIT reference and cookie registered. It may
            // still back a cancellation call that has not settled.
            std::mem::forget(registration);
        }
    }
    let revoke_result = cookie_registration.revoke();
    record_native_settlement_attempt(
        &mut outcome,
        NativeSettlementFailure::ComInterfaceRevocation,
        revoke_result,
    );
    if revoke_result.is_err() {
        // Keep the GIT reference and cookie ownership alive. Drop cannot report
        // a revoke error and must never silently release this ownership.
        std::mem::forget(cookie_registration);
    }
    finalize_inspection_outcome(&mut outcome, context.is_cancelled(), generation.is_valid());
    outcome
}

struct GlobalInterfaceCookie {
    git: IGlobalInterfaceTable,
    cookie: Option<u32>,
}

impl GlobalInterfaceCookie {
    fn revoke(&mut self) -> Result<(), ()> {
        let Some(cookie) = self.cookie else {
            return Ok(());
        };
        unsafe { self.git.RevokeInterfaceFromGlobal(cookie) }.map_err(|_| ())?;
        self.cookie = None;
        Ok(())
    }
}

struct StopSignal(Option<SyncSender<()>>);

impl Drop for StopSignal {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DispatchFailure {
    Setup,
    Cancellation,
}

fn cancellation_dispatcher(
    context: DeviceDiscoveryContext<'_>,
    generation: GenerationWatch,
    admission: Arc<NativeOperationAdmission>,
    stop: Receiver<()>,
    ready: SyncSender<Result<(), DeviceAdapterError>>,
) -> Result<(), DispatchFailure> {
    let initialized = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if initialized.0 < 0 {
        let error = DeviceAdapterError::ProbeUnavailable;
        let _ = ready.send(Err(error));
        return Err(DispatchFailure::Setup);
    }
    let _apartment = ComApartment;
    let git: IGlobalInterfaceTable = match unsafe {
        CoCreateInstance(
            &CLSID_STANDARD_GLOBAL_INTERFACE_TABLE,
            None,
            CLSCTX_INPROC_SERVER,
        )
    } {
        Ok(git) => git,
        Err(_) => {
            let _ = ready.send(Err(DeviceAdapterError::ProbeUnavailable));
            return Err(DispatchFailure::Setup);
        }
    };
    if ready.send(Ok(())).is_err() {
        drop(git);
        return Err(DispatchFailure::Setup);
    }
    let cancel_admission = Arc::clone(&admission);
    let cancellation_git = git.clone();
    let result =
        run_cancellation_dispatch_loop(admission, &context, &generation, stop, move || {
            let targets = cancel_admission.active_targets();
            let mut cancel_result = Ok(());
            for target in targets {
                if cancel_native_interface(&cancellation_git, target).is_err() {
                    cancel_result = Err(());
                }
            }
            cancel_result
        });
    drop(git);
    result
}

fn register_cancellation_target<T: Interface>(
    git: &IGlobalInterfaceTable,
    interface: &T,
    kind: NativeCancellationInterface,
    registrations: &mut Vec<GlobalInterfaceCookie>,
) -> Result<NativeCancellationTarget, DeviceAdapterError> {
    let unknown: IUnknown = interface
        .cast()
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let cookie = unsafe { git.RegisterInterfaceInGlobal(&unknown, &T::IID) }
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    registrations.push(GlobalInterfaceCookie {
        git: git.clone(),
        cookie: Some(cookie),
    });
    Ok(NativeCancellationTarget {
        interface: kind,
        cookie,
    })
}

fn cancel_native_interface(
    git: &IGlobalInterfaceTable,
    target: NativeCancellationTarget,
) -> Result<(), ()> {
    let mut raw_interface = std::ptr::null_mut();
    let iid = match target.interface {
        NativeCancellationInterface::Device => &IPortableDevice::IID,
        NativeCancellationInterface::Capabilities => &IPortableDeviceCapabilities::IID,
        NativeCancellationInterface::Content => &IPortableDeviceContent::IID,
        NativeCancellationInterface::Properties => &IPortableDeviceProperties::IID,
    };
    unsafe { git.GetInterfaceFromGlobal(target.cookie, iid, &mut raw_interface) }
        .map_err(|_| ())?;
    if raw_interface.is_null() {
        return Err(());
    }
    // Each branch owns the marshaled interface returned by the GIT and
    // releases it after calling the Cancel method for that native operation.
    match target.interface {
        NativeCancellationInterface::Device => {
            unsafe { IPortableDevice::from_raw(raw_interface).Cancel() }.map_err(|_| ())
        }
        NativeCancellationInterface::Capabilities => {
            unsafe { IPortableDeviceCapabilities::from_raw(raw_interface).Cancel() }.map_err(|_| ())
        }
        NativeCancellationInterface::Content => {
            unsafe { IPortableDeviceContent::from_raw(raw_interface).Cancel() }.map_err(|_| ())
        }
        NativeCancellationInterface::Properties => {
            unsafe { IPortableDeviceProperties::from_raw(raw_interface).Cancel() }.map_err(|_| ())
        }
    }
}

fn run_cancellation_dispatch_loop(
    admission: Arc<NativeOperationAdmission>,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    stop: Receiver<()>,
    mut cancel: impl FnMut() -> Result<(), ()>,
) -> Result<(), DispatchFailure> {
    let mut cancellation_failed = false;
    loop {
        let invalidated = admission.observe_invalidation(context, generation);
        if invalidated
            && admission.active_operations() > 0
            && !admission.active_targets().is_empty()
            && cancel().is_err()
        {
            cancellation_failed = true;
        }
        match stop.recv_timeout(Duration::from_millis(20)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                return if cancellation_failed {
                    Err(DispatchFailure::Cancellation)
                } else {
                    Ok(())
                };
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

fn inspect_storage(
    device: &IPortableDevice,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    admission: &NativeOperationAdmission,
    device_target: NativeCancellationTarget,
    git: &IGlobalInterfaceTable,
    registrations: &mut Vec<GlobalInterfaceCookie>,
) -> Result<StorageInspection, DeviceAdapterError> {
    check_context(context, generation)?;
    let content: IPortableDeviceContent =
        admission.call_with_target(context, generation, device_target, || {
            unsafe { device.Content() }.map_err(|_| DeviceAdapterError::ProbeUnavailable)
        })?;
    let content_target = register_cancellation_target(
        git,
        &content,
        NativeCancellationInterface::Content,
        registrations,
    )?;
    let capabilities: IPortableDeviceCapabilities =
        admission.call_with_target(context, generation, device_target, || {
            unsafe { device.Capabilities() }.map_err(|_| DeviceAdapterError::ProbeUnavailable)
        })?;
    let capabilities_target = register_cancellation_target(
        git,
        &capabilities,
        NativeCancellationInterface::Capabilities,
        registrations,
    )?;
    let object_ids = storage_functional_object_ids(
        &capabilities,
        context,
        generation,
        admission,
        capabilities_target,
    )?;
    if object_ids.is_empty() {
        // Preserve the accepted typed boundary. An empty collection proves no
        // positive storage metadata and does not manufacture inventory evidence.
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    let properties: IPortableDeviceProperties =
        admission.call_with_target(context, generation, content_target, || {
            unsafe { content.Properties() }.map_err(|_| DeviceAdapterError::ProbeUnavailable)
        })?;
    let properties_target = register_cancellation_target(
        git,
        &properties,
        NativeCancellationInterface::Properties,
        registrations,
    )?;
    let keys = storage_property_keys()?;

    for object_id in &object_ids {
        check_context(context, generation)?;
        let object_id_wide = object_id
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let values = admission.call_with_target(context, generation, properties_target, || {
            unsafe { properties.GetValues(PCWSTR(object_id_wide.as_ptr()), &keys) }
                .map_err(|_| DeviceAdapterError::ProbeUnavailable)
        })?;
        read_storage_metadata(&values, context, generation, admission, properties_target)?;
    }

    let evidence = storage_evidence_disposition(object_ids.len())?;
    admission.admit_final_evidence(context, generation)?;
    Ok(evidence)
}

fn storage_evidence_disposition(
    storage_objects: usize,
) -> Result<StorageInspection, DeviceAdapterError> {
    if storage_objects == 0 {
        Err(DeviceAdapterError::ProbeUnavailable)
    } else {
        Ok(StorageInspection { storage_objects })
    }
}

fn storage_functional_object_ids(
    capabilities: &IPortableDeviceCapabilities,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    admission: &NativeOperationAdmission,
    cancellation_target: NativeCancellationTarget,
) -> Result<Vec<String>, DeviceAdapterError> {
    check_context(context, generation)?;
    let collection =
        admission.call_with_target(context, generation, cancellation_target, || {
            unsafe { capabilities.GetFunctionalObjects(&WPD_FUNCTIONAL_CATEGORY_STORAGE) }
                .map_err(|_| DeviceAdapterError::ProbeUnavailable)
        })?;
    storage_functional_object_ids_from_collection(
        &collection,
        context,
        generation,
        admission,
        cancellation_target,
    )
}

fn storage_functional_object_ids_from_collection(
    collection: &windows::Win32::Devices::PortableDevices::IPortableDevicePropVariantCollection,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    admission: &NativeOperationAdmission,
    cancellation_target: NativeCancellationTarget,
) -> Result<Vec<String>, DeviceAdapterError> {
    let mut count = 0u32;
    let count_out = std::ptr::addr_of_mut!(count).cast_const();
    admission.call_with_target(context, generation, cancellation_target, || {
        unsafe { collection.GetCount(count_out) }.map_err(|_| DeviceAdapterError::ProbeUnavailable)
    })?;
    let count = usize::try_from(count).map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    if count > MAX_STORAGE_FUNCTIONAL_OBJECTS {
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    let task_allocator = unsafe { CoGetMalloc(MEMCTX_TASK.0 as u32) }
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;

    let mut identifiers = Vec::with_capacity(count);
    let mut unique_identifiers = std::collections::HashSet::with_capacity(count);
    for index in 0..count {
        check_context(context, generation)?;
        let index = u32::try_from(index).map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        let mut value = PROPVARIANT::default();
        let value_out = std::ptr::addr_of_mut!(value).cast_const();
        if admission
            .call_with_target(context, generation, cancellation_target, || {
                unsafe { collection.GetAt(index, value_out) }
                    .map_err(|_| DeviceAdapterError::ProbeUnavailable)
            })
            .is_err()
        {
            let _ = clear_propvariant(&mut value);
            return Err(DeviceAdapterError::ProbeUnavailable);
        }
        let identifier = propvariant_wide_string(&value, &task_allocator);
        let cleared = clear_propvariant(&mut value);
        let identifier = identifier.ok_or(DeviceAdapterError::ProbeUnavailable)?;
        cleared.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        if !unique_identifiers.insert(identifier.to_ascii_uppercase()) {
            return Err(DeviceAdapterError::ProbeUnavailable);
        }
        identifiers.push(identifier);
    }
    Ok(identifiers)
}

fn clear_propvariant(value: &mut PROPVARIANT) -> windows::core::Result<()> {
    let result = unsafe { PropVariantClear(value) };
    #[cfg(test)]
    if result.is_ok() {
        PROPVARIANT_CLEAR_COUNT.with(|count| count.set(count.get().saturating_add(1)));
    }
    result
}

fn propvariant_wide_string(value: &PROPVARIANT, task_allocator: &IMalloc) -> Option<String> {
    let variant = unsafe {
        &*std::ptr::addr_of!(value.Anonymous.Anonymous)
            .cast::<windows::Win32::System::Com::StructuredStorage::PROPVARIANT_0_0>()
    };
    if variant.vt != VT_LPWSTR {
        return None;
    }
    let identifier = unsafe { variant.Anonymous.pwszVal };
    if identifier.0.is_null() {
        return None;
    }
    read_task_allocated_wide_string(task_allocator, identifier)
}

// GetDevices strings and VT_LPWSTR values are task-allocator-owned. Bound the
// native copy by that allocation and a local character cap. Read into initialized
// storage rather than making a Rust slice over the provider allocation, then
// validate the terminator and UTF-16 before creating a String.
fn read_task_allocated_wide_string(task_allocator: &IMalloc, value: PWSTR) -> Option<String> {
    let units = read_task_allocated_utf16(task_allocator, value, MAX_WPD_IDENTIFIER_CHARS)?;
    parse_bounded_wide_identifier(&units)
}

fn read_task_allocated_utf16(
    task_allocator: &IMalloc,
    value: PWSTR,
    max_chars: usize,
) -> Option<Vec<u16>> {
    let pointer = value.0;
    if pointer.is_null() || !(pointer as usize).is_multiple_of(std::mem::align_of::<u16>()) {
        return None;
    }

    let allocation_bytes = unsafe { task_allocator.GetSize(Some(pointer.cast())) };
    if allocation_bytes == usize::MAX
        || allocation_bytes < std::mem::size_of::<u16>()
        || !allocation_bytes.is_multiple_of(std::mem::size_of::<u16>())
    {
        return None;
    }

    let allocation_units = allocation_bytes / std::mem::size_of::<u16>();
    let units_to_read = allocation_units.min(max_chars.checked_add(1)?);
    let bytes_to_read = units_to_read.checked_mul(std::mem::size_of::<u16>())?;
    let mut units = vec![0u16; units_to_read];
    let mut bytes_read = 0usize;
    unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            pointer.cast(),
            units.as_mut_ptr().cast(),
            bytes_to_read,
            Some(&mut bytes_read),
        )
    }
    .ok()?;
    if bytes_read != bytes_to_read {
        return None;
    }

    Some(units)
}

fn parse_bounded_wide_identifier(units: &[u16]) -> Option<String> {
    let terminator = units.iter().position(|unit| *unit == 0)?;
    if terminator == 0 || terminator > MAX_WPD_IDENTIFIER_CHARS {
        return None;
    }
    let identifier = String::from_utf16(&units[..terminator]).ok()?;
    if identifier.trim() != identifier || identifier.chars().any(char::is_control) {
        return None;
    }
    Some(identifier)
}

fn storage_property_keys() -> Result<IPortableDeviceKeyCollection, DeviceAdapterError> {
    let keys: IPortableDeviceKeyCollection =
        unsafe { CoCreateInstance(&PortableDeviceKeyCollection, None, CLSCTX_INPROC_SERVER) }
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    for key in [
        WPD_STORAGE_TYPE,
        WPD_STORAGE_FILE_SYSTEM_TYPE,
        WPD_STORAGE_CAPACITY,
        WPD_STORAGE_FREE_SPACE_IN_BYTES,
        WPD_STORAGE_ACCESS_CAPABILITY,
    ] {
        unsafe { keys.Add(&key) }.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    }
    Ok(keys)
}

fn read_storage_metadata(
    values: &IPortableDeviceValues,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    admission: &NativeOperationAdmission,
    cancellation_target: NativeCancellationTarget,
) -> Result<StorageMetadata, DeviceAdapterError> {
    let storage_type = read_unsigned_integer_property(
        values,
        &WPD_STORAGE_TYPE,
        context,
        generation,
        admission,
        cancellation_target,
    )?
    .ok_or(DeviceAdapterError::ProbeUnavailable)?;
    let capacity = read_unsigned_large_integer_property(
        values,
        &WPD_STORAGE_CAPACITY,
        context,
        generation,
        admission,
        cancellation_target,
    )?
    .ok_or(DeviceAdapterError::ProbeUnavailable)?;
    let free_space = read_unsigned_large_integer_property(
        values,
        &WPD_STORAGE_FREE_SPACE_IN_BYTES,
        context,
        generation,
        admission,
        cancellation_target,
    )?;
    let access_capability = read_unsigned_integer_property(
        values,
        &WPD_STORAGE_ACCESS_CAPABILITY,
        context,
        generation,
        admission,
        cancellation_target,
    )?;
    let file_system_type = read_file_system_type_property(
        values,
        context,
        generation,
        admission,
        cancellation_target,
    )?;

    let metadata = StorageMetadata {
        storage_type,
        capacity,
        free_space,
        access_capability,
        file_system_type,
    };
    validate_storage_metadata(&metadata)?;
    Ok(metadata)
}

fn read_property_variant(
    values: &IPortableDeviceValues,
    key: &windows::Win32::Foundation::PROPERTYKEY,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    admission: &NativeOperationAdmission,
    cancellation_target: NativeCancellationTarget,
) -> Result<Option<PropVariantGuard>, DeviceAdapterError> {
    admission.call_with_target(context, generation, cancellation_target, || {
        match unsafe { values.GetValue(key) } {
            Ok(value) => {
                let value = PropVariantGuard(value);
                let variant = propvariant_parts(&value.0);
                let unsupported = variant.vt == VT_ERROR
                    && unsafe { variant.Anonymous.scode }
                        == HRESULT::from_win32(ERROR_NOT_SUPPORTED.0).0;
                if unsupported {
                    // WPD reports an unavailable optional property in VT_ERROR. Clear the
                    // returned PROPVARIANT before treating this documented code as absence.
                    drop(value);
                    Ok(None)
                } else {
                    Ok(Some(value))
                }
            }
            Err(error) if error.code() == HRESULT::from_win32(ERROR_NOT_FOUND.0) => Ok(None),
            Err(_) => Err(DeviceAdapterError::ProbeUnavailable),
        }
    })
}

fn read_unsigned_integer_property(
    values: &IPortableDeviceValues,
    key: &windows::Win32::Foundation::PROPERTYKEY,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    admission: &NativeOperationAdmission,
    cancellation_target: NativeCancellationTarget,
) -> Result<Option<u32>, DeviceAdapterError> {
    let Some(value) = read_property_variant(
        values,
        key,
        context,
        generation,
        admission,
        cancellation_target,
    )?
    else {
        return Ok(None);
    };
    let variant = propvariant_parts(&value.0);
    if variant.vt != VT_UI4 {
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    Ok(Some(unsafe { variant.Anonymous.ulVal }))
}

fn read_unsigned_large_integer_property(
    values: &IPortableDeviceValues,
    key: &windows::Win32::Foundation::PROPERTYKEY,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    admission: &NativeOperationAdmission,
    cancellation_target: NativeCancellationTarget,
) -> Result<Option<u64>, DeviceAdapterError> {
    let Some(value) = read_property_variant(
        values,
        key,
        context,
        generation,
        admission,
        cancellation_target,
    )?
    else {
        return Ok(None);
    };
    let variant = propvariant_parts(&value.0);
    if variant.vt != VT_UI8 {
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    Ok(Some(unsafe { variant.Anonymous.uhVal }))
}

fn read_file_system_type_property(
    values: &IPortableDeviceValues,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    admission: &NativeOperationAdmission,
    cancellation_target: NativeCancellationTarget,
) -> Result<Option<String>, DeviceAdapterError> {
    let Some(value) = read_property_variant(
        values,
        &WPD_STORAGE_FILE_SYSTEM_TYPE,
        context,
        generation,
        admission,
        cancellation_target,
    )?
    else {
        return Ok(None);
    };
    let variant = propvariant_parts(&value.0);
    if variant.vt != VT_LPWSTR {
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    let pointer = unsafe { variant.Anonymous.pwszVal };
    let allocator = unsafe { CoGetMalloc(MEMCTX_TASK.0 as u32) }
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let units = read_task_allocated_utf16(&allocator, pointer, MAX_STORAGE_FILE_SYSTEM_TYPE_CHARS)
        .ok_or(DeviceAdapterError::ProbeUnavailable)?;
    let terminator = units
        .iter()
        .position(|unit| *unit == 0)
        .filter(|terminator| *terminator > 0 && *terminator <= MAX_STORAGE_FILE_SYSTEM_TYPE_CHARS)
        .ok_or(DeviceAdapterError::ProbeUnavailable)?;
    let text = String::from_utf16(&units[..terminator])
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    if text.trim() != text || text.chars().any(char::is_control) {
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    Ok(Some(text))
}

fn propvariant_parts(
    value: &PROPVARIANT,
) -> &windows::Win32::System::Com::StructuredStorage::PROPVARIANT_0_0 {
    unsafe {
        &*std::ptr::addr_of!(value.Anonymous.Anonymous)
            .cast::<windows::Win32::System::Com::StructuredStorage::PROPVARIANT_0_0>()
    }
}

fn validate_storage_metadata(metadata: &StorageMetadata) -> Result<(), DeviceAdapterError> {
    let valid_storage_type = matches!(metadata.storage_type, 1..=4);
    let valid_access = metadata
        .access_capability
        .is_none_or(|access| matches!(access, 0..=2));
    let read_only_type = matches!(metadata.storage_type, 1 | 2);
    let read_only_consistent =
        !read_only_type || metadata.access_capability.is_none_or(|access| access == 1);
    if !valid_storage_type
        || metadata.capacity == 0
        || metadata
            .free_space
            .is_some_and(|free_space| free_space > metadata.capacity)
        || !valid_access
        || !read_only_consistent
    {
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    Ok(())
}

struct PropVariantGuard(PROPVARIANT);

impl Drop for PropVariantGuard {
    fn drop(&mut self) {
        let _ = clear_propvariant(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DeviceTreeAccess, DispatchFailure, InspectionOutcome, MAX_DEVICE_ANCESTORS, MEMCTX_TASK,
        NativeCancellationInterface, NativeCancellationTarget, NativeOperationAdmission,
        NativeSettlementFailure, PROPVARIANT_CLEAR_COUNT, ParentLookup, PortableDeviceValues,
        ProfileEvidence, ProfileNodeContext, StorageInspection, WPD_STORAGE_ACCESS_CAPABILITY,
        WPD_STORAGE_CAPACITY, WPD_STORAGE_FILE_SYSTEM_TYPE, WPD_STORAGE_FREE_SPACE_IN_BYTES,
        WPD_STORAGE_TYPE, cancellation_requested, finalize_inspection_outcome,
        matches_profile_vendor_product, parse_device_string_list, physical_serial_from_instance_id,
        physical_serial_from_usb_instance_id, read_storage_metadata,
        read_task_allocated_wide_string, record_native_settlement_attempt,
        release_native_ownership_if_settled, resolve_supported_profile_with,
        run_cancellation_dispatch_loop, storage_evidence_disposition,
        storage_functional_object_ids_from_collection,
    };
    use crate::device::windows_attachment_tracker::{
        AttachmentKey, AttachmentTracker, GenerationClock,
    };
    use crate::device::{DeviceAdapterError, DeviceDiscoveryContext};
    use crate::inspection::CancellationHandle;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use windows::Win32::Devices::PortableDevices::{
        IPortableDevicePropVariantCollection, IPortableDevicePropVariantCollection_Impl,
    };
    use windows::Win32::Devices::Properties::DEVPROP_TYPE_STRING_LIST;
    use windows::Win32::System::Com::StructuredStorage::{PROPVARIANT, PROPVARIANT_0_0};
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx};
    use windows::Win32::System::Variant::VT_LPWSTR;

    fn test_cancellation_target(
        interface: NativeCancellationInterface,
    ) -> NativeCancellationTarget {
        NativeCancellationTarget {
            interface,
            cookie: 0,
        }
    }
    use windows::core::{Error, PCWSTR, PWSTR};
    use windows_core::ComObjectInner;

    struct DropProbe(Arc<AtomicBool>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[derive(Clone)]
    struct FakeDevnode {
        present: bool,
        instance_id: String,
        hardware_ids: Option<Vec<String>>,
        compatible_ids: Option<Vec<String>>,
        capabilities: Option<u32>,
        parent: ParentLookup,
    }

    #[derive(Default)]
    struct FakeDeviceTree(HashMap<u32, FakeDevnode>, u32);

    impl DeviceTreeAccess for FakeDeviceTree {
        fn root_devnode(&self) -> Result<u32, DeviceAdapterError> {
            if self.1 == 0 {
                Err(DeviceAdapterError::DiscoveryFailed)
            } else {
                Ok(self.1)
            }
        }

        fn verify_present(&self, devinst: u32) -> Result<(), DeviceAdapterError> {
            if self.0.get(&devinst).is_some_and(|node| node.present) {
                Ok(())
            } else {
                Err(DeviceAdapterError::DiscoveryFailed)
            }
        }

        fn instance_id(&self, devinst: u32) -> Result<String, DeviceAdapterError> {
            self.0
                .get(&devinst)
                .map(|node| node.instance_id.clone())
                .ok_or(DeviceAdapterError::DiscoveryFailed)
        }

        fn hardware_ids(&self, devinst: u32) -> Result<Option<Vec<String>>, DeviceAdapterError> {
            self.0
                .get(&devinst)
                .map(|node| node.hardware_ids.clone())
                .ok_or(DeviceAdapterError::DiscoveryFailed)
        }

        fn compatible_ids(&self, devinst: u32) -> Result<Option<Vec<String>>, DeviceAdapterError> {
            self.0
                .get(&devinst)
                .map(|node| node.compatible_ids.clone())
                .ok_or(DeviceAdapterError::DiscoveryFailed)
        }

        fn capabilities(&self, devinst: u32) -> Result<Option<u32>, DeviceAdapterError> {
            self.0
                .get(&devinst)
                .map(|node| node.capabilities)
                .ok_or(DeviceAdapterError::DiscoveryFailed)
        }

        fn parent(&self, devinst: u32) -> ParentLookup {
            self.0
                .get(&devinst)
                .map_or(ParentLookup::Failure, |node| node.parent)
        }
    }

    fn supported_fake_tree() -> FakeDeviceTree {
        let mut tree = FakeDeviceTree::default();
        tree.1 = 99;
        tree.0.insert(
            1,
            FakeDevnode {
                present: true,
                instance_id: "USB\\VID_057E&PID_201D&MI_00\\function".to_owned(),
                hardware_ids: Some(vec!["USB\\VID_057E&PID_201D&MI_00".to_owned()]),
                compatible_ids: Some(vec!["USB\\MS_COMP_MTP".to_owned()]),
                capabilities: None,
                parent: ParentLookup::Parent(2),
            },
        );
        tree.0.insert(
            2,
            FakeDevnode {
                present: true,
                instance_id: "USB\\VID_057E&PID_201D\\SERIAL-01".to_owned(),
                hardware_ids: Some(vec!["USB\\VID_057E&PID_201D&REV_0100".to_owned()]),
                compatible_ids: None,
                capabilities: Some(super::CM_DEVCAP_UNIQUEID.0),
                parent: ParentLookup::Parent(99),
            },
        );
        tree.0.insert(
            99,
            FakeDevnode {
                present: true,
                instance_id: "HTREE\\ROOT\\0".to_owned(),
                hardware_ids: None,
                compatible_ids: None,
                capabilities: None,
                parent: ParentLookup::NoSuchDevnode,
            },
        );
        tree
    }

    #[windows::core::implement(IPortableDevicePropVariantCollection)]
    struct PopulatedStorageObjectCollection(Vec<String>);

    impl IPortableDevicePropVariantCollection_Impl for PopulatedStorageObjectCollection_Impl {
        fn GetCount(&self, count: *const u32) -> windows::core::Result<()> {
            if count.is_null() {
                return Err(Error::from_hresult(windows::core::HRESULT(
                    0x80004003u32 as i32,
                )));
            }
            unsafe { count.cast_mut().write(self.0.len() as u32) };
            Ok(())
        }

        fn GetAt(&self, index: u32, value: *const PROPVARIANT) -> windows::core::Result<()> {
            let Some(text) = self.0.get(index as usize) else {
                return Err(Error::from_hresult(windows::core::HRESULT(
                    0x80070057u32 as i32,
                )));
            };
            if value.is_null() {
                return Err(Error::from_hresult(windows::core::HRESULT(
                    0x80004003u32 as i32,
                )));
            }
            let units = text
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect::<Vec<_>>();
            let allocation = unsafe {
                windows::Win32::System::Com::CoTaskMemAlloc(
                    units.len() * std::mem::size_of::<u16>(),
                )
            };
            if allocation.is_null() {
                return Err(Error::from_hresult(windows::core::HRESULT(
                    0x8007000eu32 as i32,
                )));
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    units.as_ptr(),
                    allocation.cast::<u16>(),
                    units.len(),
                );
                let mut variant = PROPVARIANT::default();
                let inner = &mut *std::ptr::addr_of_mut!(variant.Anonymous.Anonymous)
                    .cast::<PROPVARIANT_0_0>();
                inner.vt = VT_LPWSTR;
                inner.Anonymous.pwszVal = PWSTR(allocation.cast());
                value.cast_mut().write(variant);
            }
            Ok(())
        }

        fn Add(&self, _value: *const PROPVARIANT) -> windows::core::Result<()> {
            Err(Error::from_hresult(windows::core::HRESULT(
                0x80004001u32 as i32,
            )))
        }

        fn GetType(&self) -> windows::core::Result<u16> {
            Ok(VT_LPWSTR.0)
        }

        fn ChangeType(&self, _vt: u16) -> windows::core::Result<()> {
            Err(Error::from_hresult(windows::core::HRESULT(
                0x80004001u32 as i32,
            )))
        }

        fn Clear(&self) -> windows::core::Result<()> {
            Err(Error::from_hresult(windows::core::HRESULT(
                0x80004001u32 as i32,
            )))
        }

        fn RemoveAt(&self, _index: u32) -> windows::core::Result<()> {
            Err(Error::from_hresult(windows::core::HRESULT(
                0x80004001u32 as i32,
            )))
        }
    }

    #[test]
    fn populated_propvariant_collection_uses_mutable_outputs_and_clears_each_value() {
        let initialized =
            unsafe { CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED) };
        assert!(initialized.0 >= 0);
        let _apartment = super::ComApartment;
        let values = PopulatedStorageObjectCollection(vec!["StorageOne".to_owned()]);
        let collection: IPortableDevicePropVariantCollection = values
            .into_object()
            .cast()
            .expect("fake COM collection should expose WPD interface");
        let mut tracker = AttachmentTracker::new(GenerationClock::process());
        let attachment = AttachmentKey::new("populated-storage-functional-object");
        let reconciliation = tracker.begin_reconciliation().unwrap();
        let generation = tracker
            .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
            .unwrap()[&attachment];
        let generation = tracker.register_watch(&attachment, generation).unwrap();
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(5));
        PROPVARIANT_CLEAR_COUNT.with(|count| count.set(0));

        let identifiers = storage_functional_object_ids_from_collection(
            &collection,
            &context,
            &generation,
            &NativeOperationAdmission::default(),
            test_cancellation_target(NativeCancellationInterface::Capabilities),
        )
        .unwrap();

        assert_eq!(identifiers, ["StorageOne"]);
        PROPVARIANT_CLEAR_COUNT.with(|count| assert_eq!(count.get(), 1));
    }

    #[test]
    fn storage_collection_rejects_duplicate_invalid_and_overbound_ids() {
        let initialized =
            unsafe { CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED) };
        assert!(initialized.0 >= 0);
        let _apartment = super::ComApartment;
        let generation = valid_generation_watch("invalid-storage-functional-objects");
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(5));

        for (identifiers, cleared_count) in [(vec!["Duplicate", "Duplicate"], 2), (vec![" "], 1)] {
            let values = PopulatedStorageObjectCollection(
                identifiers.into_iter().map(str::to_owned).collect(),
            );
            let collection: IPortableDevicePropVariantCollection = values
                .into_object()
                .cast()
                .expect("fake COM collection should expose WPD interface");
            PROPVARIANT_CLEAR_COUNT.with(|count| count.set(0));

            assert_eq!(
                storage_functional_object_ids_from_collection(
                    &collection,
                    &context,
                    &generation,
                    &NativeOperationAdmission::default(),
                    test_cancellation_target(NativeCancellationInterface::Capabilities),
                ),
                Err(DeviceAdapterError::ProbeUnavailable)
            );
            PROPVARIANT_CLEAR_COUNT.with(|count| assert_eq!(count.get(), cleared_count));
        }

        let too_many = PopulatedStorageObjectCollection(
            (0..=super::MAX_STORAGE_FUNCTIONAL_OBJECTS)
                .map(|index| format!("Storage{index}"))
                .collect(),
        );
        let collection: IPortableDevicePropVariantCollection = too_many
            .into_object()
            .cast()
            .expect("fake COM collection should expose WPD interface");
        PROPVARIANT_CLEAR_COUNT.with(|count| count.set(0));
        assert_eq!(
            storage_functional_object_ids_from_collection(
                &collection,
                &context,
                &generation,
                &NativeOperationAdmission::default(),
                test_cancellation_target(NativeCancellationInterface::Capabilities),
            ),
            Err(DeviceAdapterError::ProbeUnavailable)
        );
        PROPVARIANT_CLEAR_COUNT.with(|count| assert_eq!(count.get(), 0));
    }

    #[test]
    fn storage_metadata_accepts_required_evidence_and_missing_optional_properties() {
        let initialized =
            unsafe { CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED) };
        assert!(initialized.0 >= 0);
        let _apartment = super::ComApartment;

        let required_only = create_storage_values(4, 128, None, None, None);
        let required = read_test_storage_metadata(&required_only).unwrap();
        assert_eq!(required.storage_type, 4);
        assert_eq!(required.capacity, 128);
        assert_eq!(required.free_space, None);
        assert_eq!(required.access_capability, None);
        assert_eq!(required.file_system_type, None);

        let complete = create_storage_values(4, 128, Some(64), Some(0), Some("FAT32"));
        let complete = read_test_storage_metadata(&complete).unwrap();
        assert_eq!(complete.free_space, Some(64));
        assert_eq!(complete.access_capability, Some(0));
        assert_eq!(complete.file_system_type.as_deref(), Some("FAT32"));

        let unsupported_optional = create_storage_values_with(|values| unsafe {
            values
                .SetUnsignedIntegerValue(&WPD_STORAGE_TYPE, 4)
                .unwrap();
            values
                .SetUnsignedLargeIntegerValue(&WPD_STORAGE_CAPACITY, 128)
                .unwrap();
            let unsupported = windows::core::HRESULT::from_win32(
                windows::Win32::Foundation::ERROR_NOT_SUPPORTED.0,
            );
            values
                .SetErrorValue(&WPD_STORAGE_FREE_SPACE_IN_BYTES, unsupported)
                .unwrap();
            values
                .SetErrorValue(&WPD_STORAGE_ACCESS_CAPABILITY, unsupported)
                .unwrap();
            values
                .SetErrorValue(&WPD_STORAGE_FILE_SYSTEM_TYPE, unsupported)
                .unwrap();
        });
        PROPVARIANT_CLEAR_COUNT.with(|count| count.set(0));
        let unsupported = read_test_storage_metadata(&unsupported_optional).unwrap();
        assert_eq!(unsupported.free_space, None);
        assert_eq!(unsupported.access_capability, None);
        assert_eq!(unsupported.file_system_type, None);
        PROPVARIANT_CLEAR_COUNT.with(|count| assert_eq!(count.get(), 5));
    }

    #[test]
    fn storage_metadata_rejects_missing_required_or_malformed_returned_properties() {
        let initialized =
            unsafe { CoInitializeEx(None, windows::Win32::System::Com::COINIT_MULTITHREADED) };
        assert!(initialized.0 >= 0);
        let _apartment = super::ComApartment;

        let missing_type = unsafe {
            CoCreateInstance::<_, windows::Win32::Devices::PortableDevices::IPortableDeviceValues>(
                &PortableDeviceValues,
                None,
                windows::Win32::System::Com::CLSCTX_INPROC_SERVER,
            )
            .unwrap()
        };
        unsafe {
            missing_type
                .SetUnsignedLargeIntegerValue(&WPD_STORAGE_CAPACITY, 128)
                .unwrap();
        }
        assert_eq!(
            read_test_storage_metadata(&missing_type),
            Err(DeviceAdapterError::ProbeUnavailable)
        );

        let unsupported_required = create_storage_values_with(|values| unsafe {
            values
                .SetErrorValue(
                    &WPD_STORAGE_TYPE,
                    windows::core::HRESULT::from_win32(
                        windows::Win32::Foundation::ERROR_NOT_SUPPORTED.0,
                    ),
                )
                .unwrap();
            values
                .SetUnsignedLargeIntegerValue(&WPD_STORAGE_CAPACITY, 128)
                .unwrap();
        });
        assert_eq!(
            read_test_storage_metadata(&unsupported_required),
            Err(DeviceAdapterError::ProbeUnavailable)
        );

        let missing_capacity = unsafe {
            CoCreateInstance::<_, windows::Win32::Devices::PortableDevices::IPortableDeviceValues>(
                &PortableDeviceValues,
                None,
                windows::Win32::System::Com::CLSCTX_INPROC_SERVER,
            )
            .unwrap()
        };
        unsafe {
            missing_capacity
                .SetUnsignedIntegerValue(&WPD_STORAGE_TYPE, 4)
                .unwrap()
        };
        assert_eq!(
            read_test_storage_metadata(&missing_capacity),
            Err(DeviceAdapterError::ProbeUnavailable)
        );

        for (storage_type, capacity, free, access) in [
            (0, 128, None, None),
            (99, 128, None, None),
            (4, 0, None, None),
            (4, 128, Some(129), None),
            (1, 128, None, Some(0)),
            (4, 128, None, Some(99)),
        ] {
            let values = create_storage_values(storage_type, capacity, free, access, None);
            assert_eq!(
                read_test_storage_metadata(&values),
                Err(DeviceAdapterError::ProbeUnavailable)
            );
        }

        let wrong_required_type = create_storage_values_with(|values| unsafe {
            values
                .SetStringValue(
                    &WPD_STORAGE_TYPE,
                    PCWSTR(
                        "4".encode_utf16()
                            .chain(std::iter::once(0))
                            .collect::<Vec<_>>()
                            .as_ptr(),
                    ),
                )
                .unwrap();
            values
                .SetUnsignedLargeIntegerValue(&WPD_STORAGE_CAPACITY, 128)
                .unwrap();
        });
        assert_eq!(
            read_test_storage_metadata(&wrong_required_type),
            Err(DeviceAdapterError::ProbeUnavailable)
        );

        let malformed_optional = create_storage_values_with(|values| unsafe {
            values
                .SetUnsignedIntegerValue(&WPD_STORAGE_TYPE, 4)
                .unwrap();
            values
                .SetUnsignedLargeIntegerValue(&WPD_STORAGE_CAPACITY, 128)
                .unwrap();
            values
                .SetUnsignedIntegerValue(&WPD_STORAGE_FREE_SPACE_IN_BYTES, 64)
                .unwrap();
        });
        assert_eq!(
            read_test_storage_metadata(&malformed_optional),
            Err(DeviceAdapterError::ProbeUnavailable)
        );

        let optional_error = create_storage_values_with(|values| unsafe {
            values
                .SetUnsignedIntegerValue(&WPD_STORAGE_TYPE, 4)
                .unwrap();
            values
                .SetUnsignedLargeIntegerValue(&WPD_STORAGE_CAPACITY, 128)
                .unwrap();
            values
                .SetErrorValue(
                    &WPD_STORAGE_FREE_SPACE_IN_BYTES,
                    windows::core::HRESULT(0x80004005u32 as i32),
                )
                .unwrap();
        });
        assert_eq!(
            read_test_storage_metadata(&optional_error),
            Err(DeviceAdapterError::ProbeUnavailable)
        );
    }

    #[test]
    fn profile_resolver_accepts_independent_function_and_physical_parent_evidence() {
        let tree = supported_fake_tree();

        let profile = resolve_supported_profile_with(&tree, 1).unwrap().unwrap();

        assert_eq!(profile.attachment_key, "USB\\VID_057E&PID_201D\\SERIAL-01");
        assert_eq!(profile.serial.as_deref(), Some("SERIAL-01"));
    }

    #[test]
    fn profile_resolver_requires_independently_resolved_root_devnode() {
        let mut premature_termination = supported_fake_tree();
        premature_termination.0.get_mut(&2).unwrap().parent = ParentLookup::NoSuchDevnode;
        assert_eq!(
            resolve_supported_profile_with(&premature_termination, 1),
            Err(DeviceAdapterError::DiscoveryFailed)
        );

        let mut wrong_root = supported_fake_tree();
        wrong_root.1 = 2;
        assert_eq!(
            resolve_supported_profile_with(&wrong_root, 1),
            Err(DeviceAdapterError::DiscoveryFailed)
        );

        let mut unresolved_root = supported_fake_tree();
        unresolved_root.1 = 0;
        assert_eq!(
            resolve_supported_profile_with(&unresolved_root, 1),
            Err(DeviceAdapterError::DiscoveryFailed)
        );
    }

    #[test]
    fn profile_resolver_rejects_stale_missing_unrelated_cyclic_ambiguous_and_exhausted_trees() {
        let mut stale = supported_fake_tree();
        stale.0.get_mut(&1).unwrap().present = false;
        assert_eq!(
            resolve_supported_profile_with(&stale, 1),
            Err(DeviceAdapterError::DiscoveryFailed)
        );

        let mut missing_ancestor = supported_fake_tree();
        missing_ancestor.0.get_mut(&1).unwrap().parent = ParentLookup::Parent(3);
        assert_eq!(
            resolve_supported_profile_with(&missing_ancestor, 1),
            Err(DeviceAdapterError::DiscoveryFailed)
        );

        let mut unrelated = FakeDeviceTree::default();
        unrelated.1 = 1;
        unrelated.0.insert(
            1,
            FakeDevnode {
                present: true,
                instance_id: "USB\\VID_0000&PID_0000\\device".to_owned(),
                hardware_ids: Some(vec!["USB\\VID_0000&PID_0000".to_owned()]),
                compatible_ids: None,
                capabilities: None,
                parent: ParentLookup::NoSuchDevnode,
            },
        );
        assert_eq!(resolve_supported_profile_with(&unrelated, 1), Ok(None));

        let mut cyclic = supported_fake_tree();
        cyclic.0.get_mut(&2).unwrap().parent = ParentLookup::Parent(1);
        assert_eq!(
            resolve_supported_profile_with(&cyclic, 1),
            Err(DeviceAdapterError::DiscoveryFailed)
        );

        let mut ambiguous = supported_fake_tree();
        ambiguous.0.get_mut(&2).unwrap().parent = ParentLookup::Parent(3);
        ambiguous.0.insert(
            3,
            FakeDevnode {
                present: true,
                instance_id: "USB\\VID_057E&PID_201D\\SERIAL-02".to_owned(),
                hardware_ids: Some(vec!["USB\\VID_057E&PID_201D&REV_0100".to_owned()]),
                compatible_ids: None,
                capabilities: None,
                parent: ParentLookup::NoSuchDevnode,
            },
        );
        assert_eq!(
            resolve_supported_profile_with(&ambiguous, 1),
            Err(DeviceAdapterError::DiscoveryFailed)
        );

        let mut exhausted = FakeDeviceTree::default();
        exhausted.1 = MAX_DEVICE_ANCESTORS as u32 + 1;
        for devinst in 1..=MAX_DEVICE_ANCESTORS as u32 {
            exhausted.0.insert(
                devinst,
                FakeDevnode {
                    present: true,
                    instance_id: format!("ROOT\\node-{devinst}"),
                    hardware_ids: None,
                    compatible_ids: None,
                    capabilities: None,
                    parent: ParentLookup::Parent(devinst + 1),
                },
            );
        }
        assert_eq!(
            resolve_supported_profile_with(&exhausted, 1),
            Err(DeviceAdapterError::DiscoveryFailed)
        );

        let mut failed_parent_lookup = supported_fake_tree();
        failed_parent_lookup.0.get_mut(&2).unwrap().parent = ParentLookup::Failure;
        assert_eq!(
            resolve_supported_profile_with(&failed_parent_lookup, 1),
            Err(DeviceAdapterError::DiscoveryFailed)
        );
    }

    #[test]
    fn profile_resolver_ignores_mtp_compatibility_on_nonmapped_ancestors() {
        let mut tree = supported_fake_tree();
        tree.0.get_mut(&1).unwrap().compatible_ids = None;
        tree.0.get_mut(&2).unwrap().compatible_ids = Some(vec!["USB\\MS_COMP_MTP".to_owned()]);

        assert_eq!(resolve_supported_profile_with(&tree, 1), Ok(None));
    }

    fn create_storage_values(
        storage_type: u32,
        capacity: u64,
        free_space: Option<u64>,
        access_capability: Option<u32>,
        file_system_type: Option<&str>,
    ) -> windows::Win32::Devices::PortableDevices::IPortableDeviceValues {
        create_storage_values_with(|values| unsafe {
            values
                .SetUnsignedIntegerValue(&WPD_STORAGE_TYPE, storage_type)
                .unwrap();
            values
                .SetUnsignedLargeIntegerValue(&WPD_STORAGE_CAPACITY, capacity)
                .unwrap();
            if let Some(free_space) = free_space {
                values
                    .SetUnsignedLargeIntegerValue(&WPD_STORAGE_FREE_SPACE_IN_BYTES, free_space)
                    .unwrap();
            }
            if let Some(access_capability) = access_capability {
                values
                    .SetUnsignedIntegerValue(&WPD_STORAGE_ACCESS_CAPABILITY, access_capability)
                    .unwrap();
            }
            if let Some(file_system_type) = file_system_type {
                let wide = file_system_type
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect::<Vec<_>>();
                values
                    .SetStringValue(&WPD_STORAGE_FILE_SYSTEM_TYPE, PCWSTR(wide.as_ptr()))
                    .unwrap();
            }
        })
    }

    fn create_storage_values_with(
        populate: impl FnOnce(&windows::Win32::Devices::PortableDevices::IPortableDeviceValues),
    ) -> windows::Win32::Devices::PortableDevices::IPortableDeviceValues {
        let values = unsafe {
            CoCreateInstance::<_, windows::Win32::Devices::PortableDevices::IPortableDeviceValues>(
                &PortableDeviceValues,
                None,
                windows::Win32::System::Com::CLSCTX_INPROC_SERVER,
            )
            .unwrap()
        };
        populate(&values);
        values
    }

    fn valid_generation_watch(
        name: &str,
    ) -> crate::device::windows_attachment_tracker::GenerationWatch {
        let mut tracker = AttachmentTracker::new(GenerationClock::process());
        let attachment = AttachmentKey::new(name);
        let reconciliation = tracker.begin_reconciliation().unwrap();
        let generation = tracker
            .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
            .unwrap()[&attachment];
        tracker.register_watch(&attachment, generation).unwrap()
    }

    fn read_test_storage_metadata(
        values: &windows::Win32::Devices::PortableDevices::IPortableDeviceValues,
    ) -> Result<super::StorageMetadata, DeviceAdapterError> {
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(5));
        let mut tracker = AttachmentTracker::new(GenerationClock::process());
        let attachment = AttachmentKey::new("storage-metadata-test");
        let reconciliation = tracker.begin_reconciliation().unwrap();
        let generation = tracker
            .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
            .unwrap()[&attachment];
        let generation = tracker.register_watch(&attachment, generation).unwrap();
        read_storage_metadata(
            values,
            &context,
            &generation,
            &NativeOperationAdmission::default(),
            test_cancellation_target(NativeCancellationInterface::Properties),
        )
    }

    #[test]
    fn outer_cancellation_does_not_hide_native_settlement_failures() {
        for failure in [
            NativeSettlementFailure::CancellationDispatch,
            NativeSettlementFailure::WorkerSettlement,
            NativeSettlementFailure::DispatcherSettlement,
            NativeSettlementFailure::WpdClose,
            NativeSettlementFailure::ComInterfaceRevocation,
        ] {
            let mut outcome =
                InspectionOutcome::settled(Ok(StorageInspection { storage_objects: 1 }));
            assert!(!record_native_settlement_attempt(
                &mut outcome,
                failure,
                Err(()),
            ));

            finalize_inspection_outcome(&mut outcome, true, false);

            assert_eq!(outcome.result, Err(DeviceAdapterError::DiscoveryFailed));
            assert_eq!(outcome.failures, vec![failure]);
        }
    }

    #[test]
    fn normally_settled_cancellation_remains_cancelled() {
        let mut outcome = InspectionOutcome::settled(Ok(StorageInspection { storage_objects: 1 }));

        finalize_inspection_outcome(&mut outcome, true, true);

        assert_eq!(outcome.result, Err(DeviceAdapterError::Cancelled));
        assert!(outcome.failures.is_empty());
        assert!(outcome.native_settled);
    }

    #[test]
    fn settlement_failures_retain_resources_and_quarantine_device_leases() {
        let mut tracker = AttachmentTracker::new(GenerationClock::process());
        let attachment = AttachmentKey::new("cancel-dispatch-failure");
        let reconciliation = tracker.begin_reconciliation().unwrap();
        let generation = tracker
            .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
            .unwrap()[&attachment];
        let mut cancellation_dispatch: InspectionOutcome<StorageInspection> =
            InspectionOutcome::settled(Err(DeviceAdapterError::Cancelled));
        assert!(!record_native_settlement_attempt(
            &mut cancellation_dispatch,
            NativeSettlementFailure::CancellationDispatch,
            Err(()),
        ));
        finalize_inspection_outcome(&mut cancellation_dispatch, true, false);
        assert!(cancellation_dispatch.native_settled);
        assert_eq!(
            cancellation_dispatch.result,
            Err(DeviceAdapterError::DiscoveryFailed)
        );
        let dropped = Arc::new(AtomicBool::new(false));
        let retained = release_native_ownership_if_settled(
            cancellation_dispatch.native_settled,
            DropProbe(Arc::clone(&dropped)),
        );
        assert!(retained.is_ok());
        assert!(dropped.load(Ordering::SeqCst));
        let key = "wpd-cancel-dispatch-failure";
        let mut lease = super::super::DeviceLease::try_acquire(key, generation).unwrap();
        lease.mark_native_activity();
        lease.apply_native_settlement(cancellation_dispatch.native_settled);
        drop(lease);
        assert!(super::super::DeviceLease::try_acquire(key, generation).is_ok());

        for failure in [
            NativeSettlementFailure::WorkerSettlement,
            NativeSettlementFailure::DispatcherSettlement,
            NativeSettlementFailure::WpdClose,
            NativeSettlementFailure::ComInterfaceRevocation,
        ] {
            let key = format!("wpd-{}", failure.code());
            let mut outcome: InspectionOutcome<StorageInspection> =
                InspectionOutcome::settled(Err(DeviceAdapterError::Cancelled));
            assert!(!record_native_settlement_attempt(
                &mut outcome,
                failure,
                Err(()),
            ));
            finalize_inspection_outcome(&mut outcome, true, false);
            assert!(!outcome.native_settled);

            let dropped = Arc::new(AtomicBool::new(false));
            let ownership = DropProbe(Arc::clone(&dropped));
            let retained = release_native_ownership_if_settled(outcome.native_settled, ownership);
            assert!(retained.is_err());
            assert!(!dropped.load(Ordering::SeqCst));
            drop(retained);
            assert!(dropped.load(Ordering::SeqCst));

            let mut lease = super::super::DeviceLease::try_acquire(&key, generation).unwrap();
            lease.mark_native_activity();
            lease.apply_native_settlement(outcome.native_settled);
            drop(lease);

            assert!(super::super::DeviceLease::try_acquire(&key, generation).is_err());
        }
    }

    #[test]
    fn generation_invalidation_requests_cancel_while_native_operation_is_blocked() {
        let mut tracker = AttachmentTracker::new(GenerationClock::process());
        let attachment = AttachmentKey::new("blocked-operation");
        let reconciliation = tracker.begin_reconciliation().unwrap();
        let generation = tracker
            .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
            .unwrap()[&attachment];
        let watch = tracker.register_watch(&attachment, generation).unwrap();
        let cancellation = CancellationHandle::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let monitor_cancellation = cancellation.clone();
        let monitor_watch = watch.clone();
        let (cancel_sender, cancel_receiver) = mpsc::channel();
        let monitor = std::thread::spawn(move || {
            let context = DeviceDiscoveryContext::new(&monitor_cancellation, deadline);
            while !cancellation_requested(&context, &monitor_watch) {
                std::thread::yield_now();
            }
            cancel_sender.send(()).unwrap();
        });

        let (release_sender, release_receiver) = mpsc::channel();
        let blocked_operation = std::thread::spawn(move || {
            release_receiver
                .recv_timeout(Duration::from_secs(2))
                .expect("test releases native operation after cancellation dispatch")
        });
        tracker.notification();
        cancel_receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("generation invalidation reaches cancellation dispatcher");
        release_sender.send(()).unwrap();
        blocked_operation.join().unwrap();
        monitor.join().unwrap();
    }

    #[test]
    fn admitted_native_calls_remain_cancel_covered_until_settlement() {
        for stage in ["Open", "storage capabilities", "storage properties"] {
            let mut tracker = AttachmentTracker::new(GenerationClock::process());
            let attachment = AttachmentKey::new(format!("gated-{stage}"));
            let reconciliation = tracker.begin_reconciliation().unwrap();
            let generation = tracker
                .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
                .unwrap()[&attachment];
            let watch = tracker.register_watch(&attachment, generation).unwrap();
            let admission = Arc::new(NativeOperationAdmission::default());
            let cancellation = CancellationHandle::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            let context = DeviceDiscoveryContext::new(&cancellation, deadline);

            // Hold a production admission permit while cancellation occurs,
            // before the fake native call enters. A single early Cancel is
            // allowed to miss this entry; the dispatcher must retry it.
            let target = NativeCancellationTarget {
                interface: match stage {
                    "Open" => NativeCancellationInterface::Device,
                    "storage capabilities" => NativeCancellationInterface::Capabilities,
                    "storage properties" => NativeCancellationInterface::Properties,
                    _ => unreachable!(),
                },
                cookie: 17,
            };
            let permit = admission
                .admit_with_target(&context, &watch, Some(target))
                .unwrap();
            let (stop_sender, stop_receiver) = mpsc::sync_channel(1);
            let (first_cancel_sender, first_cancel_receiver) = mpsc::sync_channel(1);
            let (release_sender, release_receiver) = mpsc::sync_channel(1);
            let calls = Arc::new(AtomicUsize::new(0));
            let dispatcher_gate = Arc::clone(&admission);
            let dispatcher_cancellation = cancellation.clone();
            let dispatcher_watch = watch.clone();
            let dispatcher_calls = Arc::clone(&calls);
            let dispatched_targets = Arc::new(Mutex::new(Vec::new()));
            let dispatcher_targets = Arc::clone(&dispatched_targets);
            let dispatcher = std::thread::spawn(move || {
                let context = DeviceDiscoveryContext::new(&dispatcher_cancellation, deadline);
                let cancel_gate = Arc::clone(&dispatcher_gate);
                run_cancellation_dispatch_loop(
                    dispatcher_gate,
                    &context,
                    &dispatcher_watch,
                    stop_receiver,
                    || {
                        dispatcher_targets
                            .lock()
                            .unwrap()
                            .extend(cancel_gate.active_targets());
                        let call = dispatcher_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        if call == 1 {
                            first_cancel_sender.send(()).unwrap();
                            if stage == "storage properties" {
                                return Err(());
                            }
                        } else {
                            let _ = release_sender.send(());
                        }
                        Ok(())
                    },
                )
            });

            if stage == "storage capabilities" {
                tracker.notification();
            } else {
                cancellation.cancel();
            }
            first_cancel_receiver
                .recv_timeout(Duration::from_secs(2))
                .expect("dispatcher attempts Cancel before fake native entry");

            let (entered_sender, entered_receiver) = mpsc::sync_channel(1);
            let operation = std::thread::spawn(move || {
                let _permit = permit;
                entered_sender.send(()).unwrap();
                release_receiver
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or_else(|_| panic!("repeated Cancel settles {stage}"));
            });
            entered_receiver
                .recv_timeout(Duration::from_secs(2))
                .expect("fake WPD operation entered after admission");
            operation.join().unwrap();
            stop_sender.send(()).unwrap();
            let dispatch = dispatcher.join().unwrap();
            assert_eq!(
                dispatch,
                if stage == "storage properties" {
                    Err(DispatchFailure::Cancellation)
                } else {
                    Ok(())
                }
            );
            if dispatch == Err(DispatchFailure::Cancellation) {
                let mut native =
                    InspectionOutcome::settled(Ok(StorageInspection { storage_objects: 1 }));
                assert!(!record_native_settlement_attempt(
                    &mut native,
                    NativeSettlementFailure::CancellationDispatch,
                    Err(()),
                ));
                finalize_inspection_outcome(&mut native, true, watch.is_valid());
                assert!(native.native_settled);
                assert_eq!(native.result, Err(DeviceAdapterError::DiscoveryFailed));
                assert_eq!(
                    native.failures,
                    [NativeSettlementFailure::CancellationDispatch]
                );
            }
            assert!(calls.load(Ordering::SeqCst) >= 2);
            let dispatched_targets = dispatched_targets.lock().unwrap();
            assert!(!dispatched_targets.is_empty());
            assert!(
                dispatched_targets
                    .iter()
                    .all(|dispatched| *dispatched == target)
            );
            assert!(admission.admit(&context, &watch).is_err());
            assert!(admission.admit_final_evidence(&context, &watch).is_err());
        }
    }

    #[test]
    fn vendor_product_parent_and_mapped_function_profile_are_independent() {
        let mut evidence = ProfileEvidence::default();
        evidence.observe(
            &["USB\\VID_057E&PID_201D&REV_0100".to_owned()],
            &[],
            ProfileNodeContext {
                mapped_function: false,
                physical_usb_parent: true,
            },
        );
        evidence.observe(
            &[],
            &["USB\\MS_COMP_MTP".to_owned()],
            ProfileNodeContext {
                mapped_function: true,
                physical_usb_parent: false,
            },
        );

        assert!(evidence.supported());
    }

    #[test]
    fn generic_ancestor_mtp_id_does_not_satisfy_mapped_function_profile() {
        let mut evidence = ProfileEvidence::default();
        evidence.observe(
            &["USB\\VID_057E&PID_201D&REV_0100".to_owned()],
            &[],
            ProfileNodeContext {
                mapped_function: false,
                physical_usb_parent: true,
            },
        );
        evidence.observe(
            &[],
            &["USB\\MS_COMP_MTP".to_owned()],
            ProfileNodeContext {
                mapped_function: false,
                physical_usb_parent: false,
            },
        );

        assert!(!evidence.supported());
    }

    #[test]
    fn empty_storage_functional_collection_preserves_typed_unavailable_disposition() {
        assert_eq!(
            storage_evidence_disposition(0),
            Err(DeviceAdapterError::ProbeUnavailable)
        );
    }

    #[test]
    fn property_string_list_parser_rejects_unbounded_or_malformed_utf16() {
        assert_eq!(
            parse_device_string_list(DEVPROP_TYPE_STRING_LIST, &[65, 0, 66, 0, 0], 10),
            Some(vec!["A".to_owned(), "B".to_owned()])
        );
        assert_eq!(
            parse_device_string_list(DEVPROP_TYPE_STRING_LIST, &[65, 0, 66, 0, 0], 9),
            None
        );
        assert_eq!(
            parse_device_string_list(DEVPROP_TYPE_STRING_LIST, &[65, 0, 0], 8),
            None
        );
        assert_eq!(
            parse_device_string_list(DEVPROP_TYPE_STRING_LIST, &[0xd800, 0, 0], 6),
            None
        );
        assert_eq!(
            parse_device_string_list(DEVPROP_TYPE_STRING_LIST, &[65, 0], 4),
            None
        );
    }

    #[test]
    fn storage_functional_object_identifier_rejects_overlong_task_string() {
        const MAX_CHARS: usize = 1024;
        let mut units = vec![b'X' as u16; MAX_CHARS + 1];
        units.push(0);
        let allocation_bytes = std::mem::size_of_val(units.as_slice());
        let allocation = unsafe { windows::Win32::System::Com::CoTaskMemAlloc(allocation_bytes) };
        assert!(!allocation.is_null());
        unsafe {
            std::ptr::copy_nonoverlapping(units.as_ptr(), allocation.cast::<u16>(), units.len());
        }

        let mut value = super::PROPVARIANT::default();
        let variant = unsafe {
            &mut *std::ptr::addr_of_mut!(value.Anonymous.Anonymous)
                .cast::<windows::Win32::System::Com::StructuredStorage::PROPVARIANT_0_0>()
        };
        variant.vt = windows::Win32::System::Variant::VT_LPWSTR;
        variant.Anonymous.pwszVal = windows::core::PWSTR(allocation.cast());

        let task_allocator =
            unsafe { windows::Win32::System::Com::CoGetMalloc(MEMCTX_TASK.0 as u32).unwrap() };
        let result = super::propvariant_wide_string(&value, &task_allocator);
        unsafe { super::PropVariantClear(&mut value).unwrap() };
        assert_eq!(result, None);
    }

    #[test]
    fn get_devices_identifier_rejects_overlong_task_string() {
        const MAX_CHARS: usize = 1024;
        let mut units = vec![b'P' as u16; MAX_CHARS + 1];
        units.push(0);
        let allocation_bytes = std::mem::size_of_val(units.as_slice());
        let allocation = unsafe { windows::Win32::System::Com::CoTaskMemAlloc(allocation_bytes) };
        assert!(!allocation.is_null());
        unsafe {
            std::ptr::copy_nonoverlapping(units.as_ptr(), allocation.cast::<u16>(), units.len());
        }

        let task_allocator =
            unsafe { windows::Win32::System::Com::CoGetMalloc(MEMCTX_TASK.0 as u32).unwrap() };
        let result = read_task_allocated_wide_string(
            &task_allocator,
            windows::core::PWSTR(allocation.cast()),
        );
        unsafe { windows::Win32::System::Com::CoTaskMemFree(Some(allocation)) };
        assert_eq!(result, None);
    }

    #[test]
    fn profile_requires_the_supported_usb_vendor_and_product() {
        assert!(matches_profile_vendor_product(
            "USB\\VID_057E&PID_201D\\SERIAL123"
        ));
        assert!(!matches_profile_vendor_product(
            "USB\\VID_057E&PID_201E\\SERIAL123"
        ));
        assert!(!matches_profile_vendor_product(
            "USB\\VID_057E&PID_201D&MI_00"
        ));
    }

    #[test]
    fn port_derived_instance_component_does_not_become_a_stable_selector() {
        assert_eq!(
            physical_serial_from_instance_id("USB\\VID_057E&PID_201D\\6&1A2B&0&2"),
            None
        );
        assert_eq!(
            physical_serial_from_instance_id("USB\\VID_057E&PID_201D\\DBI-SERIAL"),
            Some("DBI-SERIAL".to_owned())
        );
    }

    #[test]
    fn stable_selector_requires_bus_unique_id_and_serial_shaped_usb_instance_id() {
        const UNIQUE_ID: u32 = 0x10;
        assert_eq!(
            physical_serial_from_usb_instance_id("USB\\VID_057E&PID_201D\\DBI-SERIAL", Some(0),),
            None
        );
        assert_eq!(
            physical_serial_from_usb_instance_id(
                "USB\\VID_057E&PID_201D\\6&1A2B&0&2",
                Some(UNIQUE_ID),
            ),
            None
        );
        assert_eq!(
            physical_serial_from_usb_instance_id(
                "USB\\VID_057E&PID_201D\\DBI-SERIAL",
                Some(UNIQUE_ID),
            ),
            Some("DBI-SERIAL".to_owned())
        );
        assert_eq!(
            physical_serial_from_usb_instance_id("USB\\VID_057E&PID_201D\\DBI-SERIAL", None),
            None
        );
    }
}
