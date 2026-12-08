//! Fixed USB and storage profile for the qualified DBI responder.

use std::fmt;

pub const SUPPORTED_DBI_VENDOR_ID: u16 = 0x057e;
pub const SUPPORTED_DBI_PRODUCT_ID: u16 = 0x201d;
pub const SUPPORTED_DBI_INTERFACE_NUMBER: u8 = 0;
pub const SUPPORTED_DBI_ALTERNATE_SETTING: u8 = 0;

#[derive(Clone, Eq, PartialEq)]
pub struct DeviceProfile {
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial_number: String,
    pub interface: InterfaceProfile,
    pub sd_storage: StorageMapping,
}

impl DeviceProfile {
    /// Checks the supported DBI device, interface, and endpoint profile.
    pub fn validate_supported_dbi_device(&self) -> Result<(), ProfileError> {
        if self.vendor_id != SUPPORTED_DBI_VENDOR_ID
            || self.product_id != SUPPORTED_DBI_PRODUCT_ID
            || self.interface.number != SUPPORTED_DBI_INTERFACE_NUMBER
            || self.interface.alternate_setting != SUPPORTED_DBI_ALTERNATE_SETTING
        {
            return Err(ProfileError::NotOwnerApproved);
        }
        if self.serial_number.is_empty() {
            return Err(ProfileError::EmptySerial);
        }
        if self.sd_storage.description.is_empty() {
            return Err(ProfileError::EmptyStorageDescription);
        }
        if self.interface.bulk_in_endpoint & 0x80 == 0
            || self.interface.bulk_out_endpoint & 0x80 != 0
            || self.interface.bulk_in_endpoint & 0x0f == 0
            || self.interface.bulk_out_endpoint & 0x0f == 0
            || self.interface.interrupt_in_endpoint & 0x80 == 0
            || self.interface.interrupt_in_endpoint & 0x0f == 0
            || self.interface.interrupt_in_endpoint == self.interface.bulk_in_endpoint
            || self.interface.interrupt_in_endpoint == self.interface.bulk_out_endpoint
        {
            return Err(ProfileError::InvalidEndpoint);
        }
        Ok(())
    }
}

impl fmt::Debug for DeviceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceProfile")
            .field("vendor_id", &format_args!("0x{:04x}", self.vendor_id))
            .field("product_id", &format_args!("0x{:04x}", self.product_id))
            .field("serial_number", &"<redacted>")
            .field("interface", &self.interface)
            .field("sd_storage", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceProfile {
    pub number: u8,
    pub alternate_setting: u8,
    pub bulk_in_endpoint: u8,
    pub bulk_out_endpoint: u8,
    /// Descriptor address checked during admission and left unopened by the probe.
    pub interrupt_in_endpoint: u8,
}

#[derive(Clone, Eq, PartialEq)]
pub struct StorageMapping {
    pub description: String,
    pub volume_identifier: Option<String>,
}

impl fmt::Debug for StorageMapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageMapping")
            .field("description", &"<redacted>")
            .field(
                "volume_identifier",
                &self.volume_identifier.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileError {
    NotOwnerApproved,
    EmptySerial,
    EmptyStorageDescription,
    InvalidEndpoint,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid DBI device profile ({self:?})")
    }
}

impl std::error::Error for ProfileError {}

/// Builds the DBI profile around the serial found during passive discovery.
pub(crate) fn dbi_profile(serial_number: String) -> DeviceProfile {
    DeviceProfile {
        vendor_id: SUPPORTED_DBI_VENDOR_ID,
        product_id: SUPPORTED_DBI_PRODUCT_ID,
        serial_number,
        interface: InterfaceProfile {
            number: SUPPORTED_DBI_INTERFACE_NUMBER,
            alternate_setting: SUPPORTED_DBI_ALTERNATE_SETTING,
            bulk_in_endpoint: 0x81,
            bulk_out_endpoint: 0x01,
            interrupt_in_endpoint: 0x82,
        },
        sd_storage: StorageMapping {
            description: "1: SD Card".to_owned(),
            volume_identifier: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::dbi_profile;

    #[test]
    fn dbi_profile_matches_the_validated_interface_and_storage_label() {
        let profile = dbi_profile("test-only-serial".to_owned());

        assert!(profile.validate_supported_dbi_device().is_ok());
        assert_eq!(profile.interface.number, 0);
        assert_eq!(profile.interface.alternate_setting, 0);
        assert_eq!(profile.interface.bulk_in_endpoint, 0x81);
        assert_eq!(profile.interface.bulk_out_endpoint, 0x01);
        assert_eq!(profile.interface.interrupt_in_endpoint, 0x82);
        assert_eq!(profile.sd_storage.description, "1: SD Card");
        assert!(profile.sd_storage.volume_identifier.is_none());
        assert!(!format!("{profile:?}").contains("test-only-serial"));
    }
}
