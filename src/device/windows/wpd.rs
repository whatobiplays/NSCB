use crate::device::windows_attachment_tracker::GenerationWatch;
use crate::device::{DeviceAdapterError, DeviceDiscoveryContext};
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::Duration;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_DEVCAP_UNIQUEID, CM_Get_DevNode_PropertyW, CM_Get_Device_ID_Size, CM_Get_Device_IDW,
    CM_Get_Parent, CR_BUFFER_SMALL, CR_NO_SUCH_DEVNODE, CR_NO_SUCH_VALUE, CR_SUCCESS,
    DIGCF_ALLCLASSES, HDEVINFO, SP_DEVICE_INTERFACE_DATA, SP_DEVINFO_DATA,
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
use windows::Win32::Foundation::{DEVPROPKEY, ERROR_INSUFFICIENT_BUFFER, GENERIC_READ};
use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows::Win32::System::Com::StructuredStorage::{PROPVARIANT, PropVariantClear};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoGetMalloc, CoInitializeEx,
    CoTaskMemFree, CoUninitialize, IGlobalInterfaceTable, IMalloc, MEMCTX_TASK,
};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::System::Variant::VT_LPWSTR;
use windows::core::{GUID, HRESULT, Interface, PCWSTR, PWSTR};

const VENDOR_ID: &str = "VID_057E";
const PRODUCT_ID: &str = "PID_201D";
const MTP_COMPATIBLE_ID: &str = "USB\\MS_COMP_MTP";
const MAX_PNP_DEVICES: usize = 256;
const MAX_DEVICE_ANCESTORS: usize = 32;
const MAX_DEVICE_INSTANCE_ID_CHARS: usize = 1024;
const MAX_WPD_IDENTIFIER_CHARS: usize = 1024;
const MAX_STORAGE_FUNCTIONAL_OBJECTS: usize = 16;
const MAX_DEVICE_PROPERTY_BYTES: usize = 64 * 1024;
const CLIENT_SHARE_MODE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;
const CLSID_STANDARD_GLOBAL_INTERFACE_TABLE: GUID =
    GUID::from_u128(0x00000323_0000_0000_c000_000000000046);

pub(super) struct RawCandidate {
    pub(super) pnp_id: String,
    pub(super) attachment_key: String,
    pub(super) serial: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct StorageInspection {
    pub(super) storage_objects: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NativeSettlementFailure {
    CancellationDispatch,
    WorkerSettlement,
    DispatcherSettlement,
    WpdClose,
    ComInterfaceRevocation,
}

impl NativeSettlementFailure {
    pub(super) const fn code(self) -> &'static str {
        match self {
            Self::CancellationDispatch => "cancellation_dispatch_failed",
            Self::WorkerSettlement => "worker_settlement_failed",
            Self::DispatcherSettlement => "dispatcher_settlement_failed",
            Self::WpdClose => "wpd_close_failed",
            Self::ComInterfaceRevocation => "com_interface_revocation_failed",
        }
    }
}

pub(super) struct InspectionOutcome<T> {
    pub(super) result: Result<T, DeviceAdapterError>,
    pub(super) failures: Vec<NativeSettlementFailure>,
    pub(super) native_settled: bool,
}

impl<T> InspectionOutcome<T> {
    fn settled(result: Result<T, DeviceAdapterError>) -> Self {
        Self {
            result,
            failures: Vec::new(),
            native_settled: true,
        }
    }

    fn failed(failure: NativeSettlementFailure) -> Self {
        let mut outcome = Self::settled(Err(DeviceAdapterError::DiscoveryFailed));
        record_native_settlement_attempt(&mut outcome, failure, Err(()));
        outcome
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
    outcome.native_settled = false;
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

struct SupportedProfile {
    attachment_key: String,
    serial: Option<String>,
}

fn resolve_supported_profile(start: u32) -> Result<Option<SupportedProfile>, DeviceAdapterError> {
    let mut current = start;
    let mut visited = std::collections::HashSet::new();
    let mut evidence = ProfileEvidence::default();
    let mut usb_parent = None;
    for depth in 0..MAX_DEVICE_ANCESTORS {
        if !visited.insert(current) {
            return Err(DeviceAdapterError::DiscoveryFailed);
        }
        let instance_id = device_instance_id(current)?;
        let hardware_ids =
            read_device_string_list(current, &DEVPKEY_Device_HardwareIds)?.unwrap_or_default();
        let mapped_function = current == start;
        let compatible_ids = if mapped_function {
            read_device_string_list(current, &DEVPKEY_Device_CompatibleIds)?.unwrap_or_default()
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
            let capabilities = read_device_capabilities(current)?;
            let serial = physical_serial_from_usb_instance_id(&instance_id, capabilities);
            usb_parent = Some((current, instance_id, serial));
        }

        let mut parent = 0u32;
        match unsafe { CM_Get_Parent(&mut parent, current, 0) } {
            CR_SUCCESS if depth + 1 < MAX_DEVICE_ANCESTORS => current = parent,
            CR_SUCCESS => return Err(DeviceAdapterError::DiscoveryFailed),
            CR_NO_SUCH_DEVNODE => break,
            _ => return Err(DeviceAdapterError::DiscoveryFailed),
        }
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
    let mut outcome = with_cancellation_dispatcher(&device, context, generation, || {
        check_context(context, generation)?;
        // Start the cancellation dispatcher before Open so it can attempt the
        // device-wide cancellation path if the provider blocks during Open.
        unsafe { device.Open(PCWSTR(pnp_id_wide.as_ptr()), &client_info) }
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        opened = true;
        check_context(context, generation)?;
        inspect_storage(&device, context, generation)
    });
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

fn with_cancellation_dispatcher<T>(
    device: &IPortableDevice,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
    operation: impl FnOnce() -> Result<T, DeviceAdapterError>,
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

    let (stop_tx, stop_rx) = mpsc::sync_channel(1);
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let stop = StopSignal(Some(stop_tx));
    let dispatcher_context = *context;
    let dispatcher_generation = generation.clone();
    let scoped = catch_unwind(AssertUnwindSafe(|| {
        std::thread::scope(|scope| {
            let dispatcher = scope.spawn(move || {
                cancellation_dispatcher(
                    cookie,
                    dispatcher_context,
                    dispatcher_generation,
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

            let mut outcome = match catch_unwind(AssertUnwindSafe(operation)) {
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
    let revoked = record_native_settlement_attempt(
        &mut outcome,
        NativeSettlementFailure::ComInterfaceRevocation,
        cookie_registration.revoke(),
    );
    if let Err(cookie_registration) =
        release_native_ownership_if_settled(revoked, cookie_registration)
    {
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
    cookie: u32,
    context: DeviceDiscoveryContext<'_>,
    generation: GenerationWatch,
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
    let setup = (|| {
        let git: IGlobalInterfaceTable = unsafe {
            CoCreateInstance(
                &CLSID_STANDARD_GLOBAL_INTERFACE_TABLE,
                None,
                CLSCTX_INPROC_SERVER,
            )
        }
        .map_err(|_| DispatchFailure::Setup)?;
        let mut raw_device = std::ptr::null_mut();
        unsafe { git.GetInterfaceFromGlobal(cookie, &IPortableDevice::IID, &mut raw_device) }
            .map_err(|_| DispatchFailure::Setup)?;
        if raw_device.is_null() {
            return Err(DispatchFailure::Setup);
        }
        // GetInterfaceFromGlobal returned an owned interface pointer in this
        // apartment; from_raw releases it when the dispatcher settles.
        let device = unsafe { IPortableDevice::from_raw(raw_device) };
        Ok((git, device))
    })();
    let (git, device) = match setup {
        Ok(interfaces) => interfaces,
        Err(error) => {
            let _ = ready.send(Err(DeviceAdapterError::ProbeUnavailable));
            return Err(error);
        }
    };
    if ready.send(Ok(())).is_err() {
        drop(device);
        drop(git);
        return Err(DispatchFailure::Setup);
    }
    let result = loop {
        if cancellation_requested(&context, &generation) {
            break unsafe { device.Cancel() }.map_err(|_| DispatchFailure::Cancellation);
        }
        match stop.recv_timeout(Duration::from_millis(20)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break Ok(()),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    drop(device);
    drop(git);
    result
}

fn inspect_storage(
    device: &IPortableDevice,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
) -> Result<StorageInspection, DeviceAdapterError> {
    check_context(context, generation)?;
    let content: IPortableDeviceContent =
        unsafe { device.Content() }.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let capabilities: IPortableDeviceCapabilities =
        unsafe { device.Capabilities() }.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let object_ids = storage_functional_object_ids(&capabilities, context, generation)?;
    if object_ids.is_empty() {
        // Preserve the accepted typed boundary. An empty collection proves no
        // positive storage metadata and does not manufacture inventory evidence.
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    let properties: IPortableDeviceProperties =
        unsafe { content.Properties() }.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let keys = storage_property_keys()?;

    let mut properties_observed = false;
    for object_id in &object_ids {
        check_context(context, generation)?;
        let object_id_wide = object_id
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let values = unsafe { properties.GetValues(PCWSTR(object_id_wide.as_ptr()), &keys) }
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        properties_observed |= observe_storage_properties(&values);
    }

    storage_evidence_disposition(object_ids.len(), properties_observed)
}

fn storage_evidence_disposition(
    storage_objects: usize,
    properties_observed: bool,
) -> Result<StorageInspection, DeviceAdapterError> {
    if storage_objects == 0 || !properties_observed {
        Err(DeviceAdapterError::ProbeUnavailable)
    } else {
        Ok(StorageInspection { storage_objects })
    }
}

fn storage_functional_object_ids(
    capabilities: &IPortableDeviceCapabilities,
    context: &DeviceDiscoveryContext<'_>,
    generation: &GenerationWatch,
) -> Result<Vec<String>, DeviceAdapterError> {
    check_context(context, generation)?;
    let collection = unsafe { capabilities.GetFunctionalObjects(&WPD_FUNCTIONAL_CATEGORY_STORAGE) }
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let count = 0u32;
    unsafe { collection.GetCount(&count) }.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let count = usize::try_from(count).map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    if count > MAX_STORAGE_FUNCTIONAL_OBJECTS {
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    let task_allocator = unsafe { CoGetMalloc(MEMCTX_TASK.0 as u32) }
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;

    let mut identifiers = Vec::with_capacity(count);
    for index in 0..count {
        check_context(context, generation)?;
        let index = u32::try_from(index).map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        let mut value = PROPVARIANT::default();
        if unsafe { collection.GetAt(index, &value) }.is_err() {
            let _ = unsafe { PropVariantClear(&mut value) };
            return Err(DeviceAdapterError::ProbeUnavailable);
        }
        let identifier = propvariant_wide_string(&value, &task_allocator);
        let cleared = unsafe { PropVariantClear(&mut value) };
        let identifier = identifier.ok_or(DeviceAdapterError::ProbeUnavailable)?;
        cleared.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        identifiers.push(identifier);
    }
    Ok(identifiers)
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
    let units_to_read = allocation_units.min(MAX_WPD_IDENTIFIER_CHARS.checked_add(1)?);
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

    parse_bounded_wide_identifier(&units)
}

fn parse_bounded_wide_identifier(units: &[u16]) -> Option<String> {
    let terminator = units.iter().position(|unit| *unit == 0)?;
    if terminator == 0 || terminator > MAX_WPD_IDENTIFIER_CHARS {
        return None;
    }
    String::from_utf16(&units[..terminator]).ok()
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

fn observe_storage_properties(values: &IPortableDeviceValues) -> bool {
    let mut observed = false;
    observed |= unsafe { values.GetUnsignedIntegerValue(&WPD_STORAGE_TYPE) }.is_ok();
    observed |= unsafe { values.GetUnsignedIntegerValue(&WPD_STORAGE_ACCESS_CAPABILITY) }.is_ok();
    observed |= unsafe { values.GetUnsignedLargeIntegerValue(&WPD_STORAGE_CAPACITY) }.is_ok();
    observed |=
        unsafe { values.GetUnsignedLargeIntegerValue(&WPD_STORAGE_FREE_SPACE_IN_BYTES) }.is_ok();
    if let Ok(file_system) = unsafe { values.GetStringValue(&WPD_STORAGE_FILE_SYSTEM_TYPE) } {
        observed = true;
        free_task_string(file_system);
    }
    observed
}

fn free_task_string(value: PWSTR) {
    if !value.0.is_null() {
        unsafe { CoTaskMemFree(Some(value.0.cast::<c_void>())) };
    }
}

#[cfg(test)]
mod tests {
    use super::{
        InspectionOutcome, MEMCTX_TASK, NativeSettlementFailure, ProfileEvidence,
        ProfileNodeContext, StorageInspection, cancellation_requested, finalize_inspection_outcome,
        matches_profile_vendor_product, parse_device_string_list, physical_serial_from_instance_id,
        physical_serial_from_usb_instance_id, read_task_allocated_wide_string,
        record_native_settlement_attempt, release_native_ownership_if_settled,
        storage_evidence_disposition,
    };
    use crate::device::windows_attachment_tracker::{
        AttachmentKey, AttachmentTracker, GenerationClock,
    };
    use crate::device::{DeviceAdapterError, DeviceDiscoveryContext};
    use crate::inspection::CancellationHandle;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows::Win32::Devices::Properties::DEVPROP_TYPE_STRING_LIST;

    struct DropProbe(Arc<AtomicBool>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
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
        for failure in [
            NativeSettlementFailure::CancellationDispatch,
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
            storage_evidence_disposition(0, false),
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
