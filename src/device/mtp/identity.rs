//! Keeps physical selection, current attachment, and in-process ownership distinct.

use super::profile::{DeviceProfile, SUPPORTED_DBI_ALTERNATE_SETTING};
use std::collections::HashSet;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};

pub const MTP_INTERFACE_CLASS: u8 = 0x06;
pub const MTP_INTERFACE_SUBCLASS: u8 = 0x01;
pub const MTP_INTERFACE_PROTOCOL: u8 = 0x01;

/// Descriptor summary used while selecting a device before opening it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceFacts {
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

/// USB transfer type copied from an active configuration descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointTransferType {
    Bulk,
    Interrupt,
    Isochronous,
    Control,
}

/// Descriptor facts for one endpoint on a configured interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointFacts {
    pub address: u8,
    pub transfer_type: EndpointTransferType,
}

/// Descriptor facts for one interface alternate setting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfiguredInterfaceFacts {
    pub number: u8,
    pub alternate_setting: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub endpoints: Vec<EndpointFacts>,
}

/// The current USB attachment tuple observed from the host operating system.
#[derive(Clone, Eq, PartialEq)]
pub struct AttachmentIdentity {
    pub registry_entry_id: u64,
    pub location_id: u32,
    pub bus_id: String,
    pub device_address: u8,
    pub port_chain: Vec<u8>,
}

impl AttachmentIdentity {
    pub fn is_complete(&self) -> bool {
        self.registry_entry_id != 0
            && self.location_id != 0
            && !self.bus_id.is_empty()
            && self.device_address != 0
            && !self.port_chain.is_empty()
    }
}

impl fmt::Debug for AttachmentIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentIdentity")
            .field("registry_entry_id", &"<redacted>")
            .field("location_id", &"<redacted>")
            .field("bus_id", &"<redacted>")
            .field("device_address", &"<redacted>")
            .field("port_chain", &"<redacted>")
            .finish()
    }
}

/// Device descriptor and interface summaries used for explicit profile selection.
#[derive(Clone, Eq, PartialEq)]
pub struct DeviceFacts {
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial_number: Option<String>,
    pub attachment: Option<AttachmentIdentity>,
    pub interfaces: Vec<InterfaceFacts>,
}

impl fmt::Debug for DeviceFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceFacts")
            .field("vendor_id", &self.vendor_id)
            .field("product_id", &self.product_id)
            .field(
                "serial_number",
                &self.serial_number.as_ref().map(|_| "<redacted>"),
            )
            .field("attachment", &self.attachment)
            .field("interfaces", &self.interfaces)
            .finish()
    }
}

/// Reasons a profiled device or interface cannot be selected safely.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionError {
    NoMatchingDevice,
    MissingSerial,
    DuplicateSerial,
    AttachmentUnknown,
    MtpInterfaceMissing,
    MtpInterfaceAmbiguous,
    MtpAlternateSettingUnverifiable,
    EndpointMissing,
    EndpointAmbiguous,
    EndpointCountMismatch,
    EndpointNotBulk,
    EndpointNotInterrupt,
    TooManyCandidates,
}

/// Confirms the profiled MTP alternate setting and all three DBI endpoints.
///
/// The interrupt endpoint is validated during admission. The probe opens only
/// the two profiled bulk endpoints.
pub fn validate_mtp_configuration(
    interfaces: &[ConfiguredInterfaceFacts],
    profile: &DeviceProfile,
) -> Result<(), SelectionError> {
    let mtp_numbers: HashSet<u8> = interfaces
        .iter()
        .filter(|interface| {
            interface.class == MTP_INTERFACE_CLASS
                && interface.subclass == MTP_INTERFACE_SUBCLASS
                && interface.protocol == MTP_INTERFACE_PROTOCOL
        })
        .map(|interface| interface.number)
        .collect();
    if mtp_numbers.len() > 1 {
        return Err(SelectionError::MtpInterfaceAmbiguous);
    }
    if mtp_numbers.len() != 1 || !mtp_numbers.contains(&profile.interface.number) {
        return Err(SelectionError::MtpInterfaceMissing);
    }

    let interface_settings: Vec<&ConfiguredInterfaceFacts> = interfaces
        .iter()
        .filter(|interface| interface.number == profile.interface.number)
        .collect();
    let [interface] = interface_settings.as_slice() else {
        return Err(SelectionError::MtpAlternateSettingUnverifiable);
    };
    if profile.interface.alternate_setting != SUPPORTED_DBI_ALTERNATE_SETTING
        || interface.alternate_setting != SUPPORTED_DBI_ALTERNATE_SETTING
    {
        return Err(SelectionError::MtpAlternateSettingUnverifiable);
    }
    if interface.class != MTP_INTERFACE_CLASS
        || interface.subclass != MTP_INTERFACE_SUBCLASS
        || interface.protocol != MTP_INTERFACE_PROTOCOL
    {
        return Err(SelectionError::MtpInterfaceMissing);
    }

    if interface.endpoints.len() != 3 {
        return Err(SelectionError::EndpointCountMismatch);
    }

    validate_bulk_endpoint(interface, profile.interface.bulk_in_endpoint, true)?;
    validate_bulk_endpoint(interface, profile.interface.bulk_out_endpoint, false)?;
    validate_interrupt_endpoint(interface, profile.interface.interrupt_in_endpoint)
}

fn validate_interrupt_endpoint(
    interface: &ConfiguredInterfaceFacts,
    address: u8,
) -> Result<(), SelectionError> {
    let matches: Vec<&EndpointFacts> = interface
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.address == address)
        .collect();
    let [endpoint] = matches.as_slice() else {
        return Err(if matches.is_empty() {
            SelectionError::EndpointMissing
        } else {
            SelectionError::EndpointAmbiguous
        });
    };
    if endpoint.transfer_type != EndpointTransferType::Interrupt
        || endpoint.address & 0x80 == 0
        || endpoint.address & 0x0f == 0
    {
        return Err(SelectionError::EndpointNotInterrupt);
    }
    Ok(())
}

fn validate_bulk_endpoint(
    interface: &ConfiguredInterfaceFacts,
    address: u8,
    input: bool,
) -> Result<(), SelectionError> {
    let matches: Vec<&EndpointFacts> = interface
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.address == address)
        .collect();
    let [endpoint] = matches.as_slice() else {
        return Err(if matches.is_empty() {
            SelectionError::EndpointMissing
        } else {
            SelectionError::EndpointAmbiguous
        });
    };
    if endpoint.transfer_type != EndpointTransferType::Bulk
        || (endpoint.address & 0x80 != 0) != input
        || endpoint.address & 0x0f == 0
    {
        return Err(SelectionError::EndpointNotBulk);
    }
    Ok(())
}

/// Selects one exact serial match and rejects missing or ambiguous MTP interfaces.
pub fn select_device(
    devices: &[DeviceFacts],
    profile: &DeviceProfile,
) -> Result<usize, SelectionError> {
    let matching_ids: Vec<(usize, &DeviceFacts)> = devices
        .iter()
        .enumerate()
        .filter(|(_, device)| {
            device.vendor_id == profile.vendor_id && device.product_id == profile.product_id
        })
        .collect();
    if matching_ids.is_empty() {
        return Err(SelectionError::NoMatchingDevice);
    }
    if matching_ids.iter().any(|(_, device)| {
        device
            .serial_number
            .as_deref()
            .is_none_or(|serial| serial.is_empty())
    }) {
        return Err(SelectionError::MissingSerial);
    }

    let serial_matches: Vec<(usize, &DeviceFacts)> = matching_ids
        .into_iter()
        .filter(|(_, device)| device.serial_number.as_deref() == Some(&profile.serial_number))
        .collect();
    if serial_matches.is_empty() {
        return Err(SelectionError::NoMatchingDevice);
    }
    if serial_matches.len() > 1 {
        return Err(SelectionError::DuplicateSerial);
    }

    let (index, device) = serial_matches[0];
    if !device
        .attachment
        .as_ref()
        .is_some_and(AttachmentIdentity::is_complete)
    {
        return Err(SelectionError::AttachmentUnknown);
    }

    let mtp_interfaces: Vec<&InterfaceFacts> = device
        .interfaces
        .iter()
        .filter(|interface| {
            interface.class == MTP_INTERFACE_CLASS
                && interface.subclass == MTP_INTERFACE_SUBCLASS
                && interface.protocol == MTP_INTERFACE_PROTOCOL
        })
        .collect();
    match mtp_interfaces.as_slice() {
        [] => Err(SelectionError::MtpInterfaceMissing),
        [interface] if interface.number == profile.interface.number => Ok(index),
        [_] => Err(SelectionError::MtpInterfaceMissing),
        _ => Err(SelectionError::MtpInterfaceAmbiguous),
    }
}

#[derive(Clone, Eq)]
struct ProfileKey {
    vendor_id: u16,
    product_id: u16,
    serial_number: String,
}

impl PartialEq for ProfileKey {
    fn eq(&self, other: &Self) -> bool {
        self.vendor_id == other.vendor_id
            && self.product_id == other.product_id
            && self.serial_number == other.serial_number
    }
}

impl Hash for ProfileKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.vendor_id.hash(state);
        self.product_id.hash(state);
        self.serial_number.hash(state);
    }
}

impl From<&DeviceProfile> for ProfileKey {
    fn from(profile: &DeviceProfile) -> Self {
        Self {
            vendor_id: profile.vendor_id,
            product_id: profile.product_id,
            serial_number: profile.serial_number.clone(),
        }
    }
}

/// Errors returned while acquiring the process-local device lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseError {
    Contended,
    RegistryPoisoned,
}

/// Serializes calls that use the same profiled physical device in one process.
#[derive(Clone, Default)]
pub struct LeaseRegistry {
    held: Arc<Mutex<HashSet<ProfileKey>>>,
}

impl LeaseRegistry {
    /// Acquires the profile's lease until the returned guard is dropped.
    pub fn try_acquire(&self, profile: &DeviceProfile) -> Result<DeviceLease, LeaseError> {
        let key = ProfileKey::from(profile);
        let mut held = self.held.lock().map_err(|_| LeaseError::RegistryPoisoned)?;
        if !held.insert(key.clone()) {
            return Err(LeaseError::Contended);
        }
        drop(held);
        Ok(DeviceLease {
            held: Arc::clone(&self.held),
            key: Some(key),
        })
    }
}

/// A process-local lease that remains held until all associated USB handles are released.
pub struct DeviceLease {
    held: Arc<Mutex<HashSet<ProfileKey>>>,
    key: Option<ProfileKey>,
}

impl Drop for DeviceLease {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        if let Ok(mut held) = self.held.lock() {
            held.remove(&key);
        }
    }
}

/// Returns the process-wide lease registry used by native invocations.
pub fn process_lease_registry() -> &'static LeaseRegistry {
    static REGISTRY: OnceLock<LeaseRegistry> = OnceLock::new();
    REGISTRY.get_or_init(LeaseRegistry::default)
}

#[cfg(test)]
mod tests {
    use super::{
        AttachmentIdentity, ConfiguredInterfaceFacts, DeviceFacts, EndpointFacts,
        EndpointTransferType, InterfaceFacts, MTP_INTERFACE_CLASS, MTP_INTERFACE_PROTOCOL,
        MTP_INTERFACE_SUBCLASS, SelectionError, select_device, validate_mtp_configuration,
    };
    use crate::device::mtp::profile::dbi_profile;

    fn attachment(registry_entry_id: u64) -> AttachmentIdentity {
        AttachmentIdentity {
            registry_entry_id,
            location_id: 2,
            bus_id: "bus-a".to_owned(),
            device_address: 3,
            port_chain: vec![1, 2],
        }
    }

    fn facts(serial_number: Option<&str>, registry_entry_id: u64) -> DeviceFacts {
        DeviceFacts {
            vendor_id: 0x057e,
            product_id: 0x201d,
            serial_number: serial_number.map(str::to_owned),
            attachment: Some(attachment(registry_entry_id)),
            interfaces: vec![InterfaceFacts {
                number: 0,
                class: MTP_INTERFACE_CLASS,
                subclass: MTP_INTERFACE_SUBCLASS,
                protocol: MTP_INTERFACE_PROTOCOL,
            }],
        }
    }

    fn approved_interface() -> ConfiguredInterfaceFacts {
        ConfiguredInterfaceFacts {
            number: 0,
            alternate_setting: 0,
            class: MTP_INTERFACE_CLASS,
            subclass: MTP_INTERFACE_SUBCLASS,
            protocol: MTP_INTERFACE_PROTOCOL,
            endpoints: vec![
                EndpointFacts {
                    address: 0x81,
                    transfer_type: EndpointTransferType::Bulk,
                },
                EndpointFacts {
                    address: 0x01,
                    transfer_type: EndpointTransferType::Bulk,
                },
                EndpointFacts {
                    address: 0x82,
                    transfer_type: EndpointTransferType::Interrupt,
                },
            ],
        }
    }

    #[test]
    fn physical_selection_requires_one_serial_match_and_complete_attachment() {
        let profile = dbi_profile("device-a".to_owned());
        assert_eq!(
            select_device(&[facts(Some("device-a"), 1)], &profile),
            Ok(0)
        );
        assert_eq!(
            select_device(
                &[facts(Some("device-a"), 1), facts(Some("device-a"), 2)],
                &profile
            ),
            Err(SelectionError::DuplicateSerial)
        );
        assert_eq!(
            select_device(&[facts(None, 1)], &profile),
            Err(SelectionError::MissingSerial)
        );

        let mut incomplete = facts(Some("device-a"), 1);
        incomplete.attachment = None;
        assert_eq!(
            select_device(&[incomplete], &profile),
            Err(SelectionError::AttachmentUnknown)
        );
    }

    #[test]
    fn active_interface_validation_requires_the_profiled_bulk_endpoints() {
        let profile = dbi_profile("device-a".to_owned());
        assert!(validate_mtp_configuration(&[approved_interface()], &profile).is_ok());

        let mut wrong_alternate = approved_interface();
        wrong_alternate.alternate_setting = 1;
        assert!(validate_mtp_configuration(&[wrong_alternate], &profile).is_err());

        let mut wrong_endpoint = approved_interface();
        wrong_endpoint.endpoints[0].transfer_type = EndpointTransferType::Interrupt;
        assert!(validate_mtp_configuration(&[wrong_endpoint], &profile).is_err());
    }

    #[test]
    fn active_interface_validation_requires_the_exact_three_endpoint_dbi_shape() {
        let profile = dbi_profile("device-a".to_owned());
        assert!(validate_mtp_configuration(&[approved_interface()], &profile).is_ok());

        let mut missing_interrupt = approved_interface();
        missing_interrupt.endpoints.pop();
        assert!(validate_mtp_configuration(&[missing_interrupt], &profile).is_err());

        let mut wrong_interrupt_address = approved_interface();
        wrong_interrupt_address.endpoints[2].address = 0x83;
        assert!(validate_mtp_configuration(&[wrong_interrupt_address], &profile).is_err());

        let mut wrong_interrupt_type = approved_interface();
        wrong_interrupt_type.endpoints[2].transfer_type = EndpointTransferType::Bulk;
        assert!(validate_mtp_configuration(&[wrong_interrupt_type], &profile).is_err());

        let mut extra_endpoint = approved_interface();
        extra_endpoint.endpoints.push(EndpointFacts {
            address: 0x84,
            transfer_type: EndpointTransferType::Interrupt,
        });
        assert!(validate_mtp_configuration(&[extra_endpoint], &profile).is_err());
    }
}
