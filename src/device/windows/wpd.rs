use crate::device::{DeviceAdapterError, DeviceDiscoveryContext};
use std::ffi::c_void;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::Duration;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_PropertyW, CM_LOCATE_DEVNODE_NORMAL, CM_Locate_DevNodeW, CR_BUFFER_SMALL,
    CR_SUCCESS,
};
use windows::Win32::Devices::PortableDevices::{
    IPortableDevice, IPortableDeviceContent, IPortableDeviceKeyCollection, IPortableDeviceManager,
    IPortableDeviceProperties, IPortableDeviceValues, PortableDevice, PortableDeviceKeyCollection,
    PortableDeviceManager, PortableDeviceValues, WPD_CLIENT_DESIRED_ACCESS, WPD_CLIENT_SHARE_MODE,
    WPD_DEVICE_OBJECT_ID, WPD_FUNCTIONAL_CATEGORY_STORAGE, WPD_FUNCTIONAL_OBJECT_CATEGORY,
    WPD_STORAGE_ACCESS_CAPABILITY, WPD_STORAGE_CAPACITY, WPD_STORAGE_FILE_SYSTEM_TYPE,
    WPD_STORAGE_FREE_SPACE_IN_BYTES, WPD_STORAGE_TYPE,
};
use windows::Win32::Devices::Properties::{DEVPROP_TYPE_STRING_LIST, DEVPROPTYPE};
use windows::Win32::Foundation::{DEVPROPKEY, GENERIC_READ};
use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    CoUninitialize, IGlobalInterfaceTable,
};
use windows::core::{GUID, Interface, PCWSTR, PWSTR};

const VENDOR_ID: &str = "VID_057E";
const PRODUCT_ID: &str = "PID_201D";
const MTP_COMPATIBLE_ID: &str = "USB\\MS_COMP_MTP";
const MAX_PNP_DEVICES: usize = 256;
const MAX_ENUMERATED_ROOT_OBJECTS: usize = 64;
const MAX_STORAGE_FUNCTIONAL_OBJECTS: usize = 16;
const MAX_DEVICE_PROPERTY_BYTES: usize = 64 * 1024;
const CLIENT_SHARE_MODE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;
const CLSID_STANDARD_GLOBAL_INTERFACE_TABLE: GUID =
    GUID::from_u128(0x00000323_0000_0000_c000_000000000046);

pub(super) struct RawCandidate {
    pub(super) pnp_id: String,
    pub(super) serial: Option<String>,
}

pub(super) struct StorageInspection {
    pub(super) storage_objects: usize,
}

pub(super) fn enumerate() -> Result<Vec<RawCandidate>, DeviceAdapterError> {
    run_on_com_worker(enumerate_on_worker)
}

pub(super) fn inspect_selected(
    pnp_id: String,
    context: &DeviceDiscoveryContext<'_>,
) -> Result<StorageInspection, DeviceAdapterError> {
    if context.is_cancelled() {
        return Err(DeviceAdapterError::Cancelled);
    }
    std::thread::scope(|scope| {
        let worker =
            scope.spawn(move || with_com_apartment(|| inspect_on_worker(&pnp_id, context)));
        worker
            .join()
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?
    })
    .and_then(|result| {
        if context.is_cancelled() {
            Err(DeviceAdapterError::Cancelled)
        } else {
            Ok(result)
        }
    })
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
        let pnp_id =
            unsafe { identifier.to_string() }.map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
        if !matches_profile_vendor_product(&pnp_id) {
            continue;
        }
        let Some(compatible_ids) = compatible_ids(&pnp_id) else {
            return Err(DeviceAdapterError::PrerequisiteUnavailable);
        };
        if !compatible_ids
            .iter()
            .any(|value| value.eq_ignore_ascii_case(MTP_COMPATIBLE_ID))
        {
            continue;
        }
        candidates.push(RawCandidate {
            serial: physical_serial_from_instance_id(&pnp_id),
            pnp_id,
        });
    }
    Ok(candidates)
}

fn matches_profile_vendor_product(pnp_id: &str) -> bool {
    let upper = pnp_id.to_ascii_uppercase();
    let prefix = format!("USB\\{VENDOR_ID}&{PRODUCT_ID}");
    upper.starts_with(&prefix)
        && upper
            .as_bytes()
            .get(prefix.len())
            .is_some_and(|next| *next == b'\\' || *next == b'&')
}

fn physical_serial_from_instance_id(pnp_id: &str) -> Option<String> {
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

fn compatible_ids(pnp_id: &str) -> Option<Vec<String>> {
    let instance_id = pnp_id
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut devinst = 0u32;
    let locate = unsafe {
        CM_Locate_DevNodeW(
            &mut devinst,
            PCWSTR(instance_id.as_ptr()),
            CM_LOCATE_DEVNODE_NORMAL,
        )
    };
    if locate != CR_SUCCESS {
        return None;
    }
    read_device_string_list(
        devinst,
        &windows::Win32::Devices::Properties::DEVPKEY_Device_CompatibleIds,
    )
}

fn read_device_string_list(devinst: u32, key: &DEVPROPKEY) -> Option<Vec<String>> {
    let mut property_type = DEVPROPTYPE::default();
    let mut required = 0u32;
    let status = unsafe {
        CM_Get_DevNode_PropertyW(devinst, key, &mut property_type, None, &mut required, 0)
    };
    if status != CR_BUFFER_SMALL
        || property_type != DEVPROP_TYPE_STRING_LIST
        || required == 0
        || usize::try_from(required).ok()? > MAX_DEVICE_PROPERTY_BYTES
    {
        return None;
    }

    let words_len = usize::try_from(required)
        .ok()?
        .div_ceil(std::mem::size_of::<u16>());
    let mut words = vec![0u16; words_len];
    let mut actual = u32::try_from(words.len().checked_mul(std::mem::size_of::<u16>())?).ok()?;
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
    if status != CR_SUCCESS || property_type != DEVPROP_TYPE_STRING_LIST {
        return None;
    }

    Some(
        words
            .split(|value| *value == 0)
            .filter(|value| !value.is_empty())
            .map(String::from_utf16_lossy)
            .collect(),
    )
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
) -> Result<StorageInspection, DeviceAdapterError> {
    check_context(context)?;
    let client_info: IPortableDeviceValues =
        unsafe { CoCreateInstance(&PortableDeviceValues, None, CLSCTX_INPROC_SERVER) }
            .map_err(|_| DeviceAdapterError::DriverUnavailable)?;
    unsafe { client_info.SetUnsignedIntegerValue(&WPD_CLIENT_DESIRED_ACCESS, GENERIC_READ.0) }
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    unsafe { client_info.SetUnsignedIntegerValue(&WPD_CLIENT_SHARE_MODE, CLIENT_SHARE_MODE) }
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;

    let device: IPortableDevice =
        unsafe { CoCreateInstance(&PortableDevice, None, CLSCTX_INPROC_SERVER) }
            .map_err(|_| DeviceAdapterError::DriverUnavailable)?;
    let pnp_id_wide = pnp_id
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut opened = false;
    let result = with_cancellation_dispatcher(&device, context, || {
        check_context(context)?;
        // Start the cancellation dispatcher before Open so it can attempt the
        // device-wide cancellation path if the provider blocks during Open.
        unsafe { device.Open(PCWSTR(pnp_id_wide.as_ptr()), &client_info) }
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        opened = true;
        check_context(context)?;
        inspect_storage(&device, context)
    });
    let close = if opened {
        unsafe { device.Close() }
    } else {
        Ok(())
    };
    drop(device);
    drop(client_info);
    close.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    if matches!(&result, Err(DeviceAdapterError::DiscoveryFailed)) {
        // A failed Cancel dispatch or cancellation-interface settlement must
        // not be disguised as successful cancellation just because the caller
        // also signaled cancellation.
        return Err(DeviceAdapterError::DiscoveryFailed);
    }
    if context.is_cancelled() {
        Err(DeviceAdapterError::Cancelled)
    } else {
        result
    }
}

fn check_context(context: &DeviceDiscoveryContext<'_>) -> Result<(), DeviceAdapterError> {
    if context.is_cancelled() {
        Err(DeviceAdapterError::Cancelled)
    } else {
        Ok(())
    }
}

fn with_cancellation_dispatcher<T>(
    device: &IPortableDevice,
    context: &DeviceDiscoveryContext<'_>,
    operation: impl FnOnce() -> Result<T, DeviceAdapterError>,
) -> Result<T, DeviceAdapterError> {
    let git: IGlobalInterfaceTable = unsafe {
        CoCreateInstance(
            &CLSID_STANDARD_GLOBAL_INTERFACE_TABLE,
            None,
            CLSCTX_INPROC_SERVER,
        )
    }
    .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let cookie = unsafe { git.RegisterInterfaceInGlobal(device, &IPortableDevice::IID) }
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let mut cookie_registration = GlobalInterfaceCookie {
        git: &git,
        cookie: Some(cookie),
    };

    let (stop_tx, stop_rx) = mpsc::sync_channel(1);
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let stop = StopSignal(Some(stop_tx));
    let cancel_context = *context;
    let operation_result = std::thread::scope(|scope| {
        let dispatcher =
            scope.spawn(move || cancellation_dispatcher(cookie, cancel_context, stop_rx, ready_tx));
        let ready = ready_rx
            .recv()
            .unwrap_or(Err(DeviceAdapterError::ProbeUnavailable));
        if let Err(error) = ready {
            drop(stop);
            let _ = dispatcher.join();
            return Err(error);
        }

        let operation_result = operation();
        drop(stop);
        let dispatcher_result = dispatcher
            .join()
            .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
        dispatcher_result.map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
        operation_result
    });
    cookie_registration.revoke()?;
    operation_result
}

struct GlobalInterfaceCookie<'a> {
    git: &'a IGlobalInterfaceTable,
    cookie: Option<u32>,
}

impl GlobalInterfaceCookie<'_> {
    fn revoke(&mut self) -> Result<(), DeviceAdapterError> {
        let Some(cookie) = self.cookie else {
            return Ok(());
        };
        unsafe { self.git.RevokeInterfaceFromGlobal(cookie) }
            .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
        self.cookie = None;
        Ok(())
    }
}

impl Drop for GlobalInterfaceCookie<'_> {
    fn drop(&mut self) {
        if let Some(cookie) = self.cookie.take() {
            let _ = unsafe { self.git.RevokeInterfaceFromGlobal(cookie) };
        }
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

fn cancellation_dispatcher(
    cookie: u32,
    context: DeviceDiscoveryContext<'_>,
    stop: Receiver<()>,
    ready: SyncSender<Result<(), DeviceAdapterError>>,
) -> Result<(), DeviceAdapterError> {
    let initialized = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if initialized.0 < 0 {
        let error = DeviceAdapterError::ProbeUnavailable;
        let _ = ready.send(Err(error));
        return Err(error);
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
        .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        let mut raw_device = std::ptr::null_mut();
        unsafe { git.GetInterfaceFromGlobal(cookie, &IPortableDevice::IID, &mut raw_device) }
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        if raw_device.is_null() {
            return Err(DeviceAdapterError::ProbeUnavailable);
        }
        // GetInterfaceFromGlobal returned an owned interface pointer in this
        // apartment; from_raw releases it when the dispatcher settles.
        let device = unsafe { IPortableDevice::from_raw(raw_device) };
        Ok((git, device))
    })();
    let (git, device) = match setup {
        Ok(interfaces) => interfaces,
        Err(error) => {
            let _ = ready.send(Err(error));
            return Err(error);
        }
    };
    if ready.send(Ok(())).is_err() {
        drop(device);
        drop(git);
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    let result = loop {
        if context.is_cancelled() {
            break unsafe { device.Cancel() }.map_err(|_| DeviceAdapterError::ProbeUnavailable);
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
) -> Result<StorageInspection, DeviceAdapterError> {
    check_context(context)?;
    let content: IPortableDeviceContent =
        unsafe { device.Content() }.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let enumerator =
        unsafe { content.EnumObjects(0, WPD_DEVICE_OBJECT_ID, None::<&IPortableDeviceValues>) }
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let properties: IPortableDeviceProperties =
        unsafe { content.Properties() }.map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    let keys = storage_property_keys()?;

    let mut objects_seen = 0usize;
    let mut storage_objects = 0usize;
    let mut properties_observed = false;
    loop {
        check_context(context)?;
        let mut identifier = PWSTR::null();
        let mut fetched = 0u32;
        let status =
            unsafe { enumerator.Next(std::slice::from_mut(&mut identifier), &mut fetched) };
        if status.0 < 0 {
            free_task_string(identifier);
            return Err(DeviceAdapterError::ProbeUnavailable);
        }
        if fetched == 0 {
            break;
        }
        objects_seen += 1;
        if objects_seen > MAX_ENUMERATED_ROOT_OBJECTS {
            free_task_string(identifier);
            return Err(DeviceAdapterError::ProbeUnavailable);
        }
        let identifier = TaskString(identifier);
        let object_id = unsafe { identifier.0.to_string() }
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        let object_id_wide = object_id
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        check_context(context)?;
        let values = unsafe { properties.GetValues(PCWSTR(object_id_wide.as_ptr()), &keys) }
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
        let category = unsafe { values.GetGuidValue(&WPD_FUNCTIONAL_OBJECT_CATEGORY) };
        if !category.is_ok_and(|value| value == WPD_FUNCTIONAL_CATEGORY_STORAGE) {
            continue;
        }
        storage_objects += 1;
        if storage_objects > MAX_STORAGE_FUNCTIONAL_OBJECTS {
            return Err(DeviceAdapterError::ProbeUnavailable);
        }
        properties_observed |= observe_storage_properties(&values);
    }

    if storage_objects == 0 || !properties_observed {
        return Err(DeviceAdapterError::ProbeUnavailable);
    }
    Ok(StorageInspection { storage_objects })
}

fn storage_property_keys() -> Result<IPortableDeviceKeyCollection, DeviceAdapterError> {
    let keys: IPortableDeviceKeyCollection =
        unsafe { CoCreateInstance(&PortableDeviceKeyCollection, None, CLSCTX_INPROC_SERVER) }
            .map_err(|_| DeviceAdapterError::ProbeUnavailable)?;
    for key in [
        WPD_FUNCTIONAL_OBJECT_CATEGORY,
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

struct TaskString(PWSTR);

impl Drop for TaskString {
    fn drop(&mut self) {
        free_task_string(self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::{matches_profile_vendor_product, physical_serial_from_instance_id};

    #[test]
    fn profile_requires_the_supported_usb_vendor_and_product() {
        assert!(matches_profile_vendor_product(
            "USB\\VID_057E&PID_201D\\SERIAL123"
        ));
        assert!(!matches_profile_vendor_product(
            "USB\\VID_057E&PID_201E\\SERIAL123"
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
}
