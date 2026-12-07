//! Parses the private device profile used by the explicit hardware command.

use std::collections::HashMap;
use std::fmt;

pub const MAX_PROFILE_BYTES: usize = 4096;

#[derive(Clone, Eq, PartialEq)]
pub struct DeviceProfile {
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial_number: String,
    pub interface: InterfaceProfile,
    pub sd_storage: StorageMapping,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileError {
    TooLarge,
    InvalidLine,
    DuplicateKey,
    UnknownKey,
    MissingKey(&'static str),
    InvalidNumber,
    InvalidHex,
    InvalidUtf8,
    EmptySerial,
    EmptyStorageDescription,
    InvalidEndpoint,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid device profile ({self:?})")
    }
}

impl std::error::Error for ProfileError {}

/// Parses the instrument's bounded USB and MTP interface profile.
///
/// The returned profile contains the USB selector, profiled MTP interface and endpoints,
/// and DBI SD Card storage mapping used by the probe.
///
/// # Errors
///
/// Returns an error when the profile is oversized, malformed, incomplete, or contains
/// values outside the supported USB and MTP ranges.
pub fn parse_profile(input: &str) -> Result<DeviceProfile, ProfileError> {
    if input.len() > MAX_PROFILE_BYTES {
        return Err(ProfileError::TooLarge);
    }

    let mut values = HashMap::<String, String>::new();
    for line in input.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(ProfileError::InvalidLine)?;
        let key = key.trim();
        let value = value.trim();
        if !PROFILE_KEYS.contains(&key) {
            return Err(ProfileError::UnknownKey);
        }
        if values.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(ProfileError::DuplicateKey);
        }
    }

    let vendor_id = parse_hex_u16(required(&values, "vendor_id")?)?;
    let product_id = parse_hex_u16(required(&values, "product_id")?)?;
    let serial_number = decode_utf8_hex(required(&values, "serial_utf8_hex")?)?;
    let description = decode_utf8_hex(required(&values, "sd_card_description_utf8_hex")?)?;
    let volume_identifier =
        decode_utf8_hex(required(&values, "sd_card_volume_identifier_utf8_hex")?)?;

    if serial_number.is_empty() {
        return Err(ProfileError::EmptySerial);
    }
    if description.is_empty() {
        return Err(ProfileError::EmptyStorageDescription);
    }

    let profile = DeviceProfile {
        vendor_id,
        product_id,
        serial_number,
        interface: InterfaceProfile {
            number: parse_decimal_u8(required(&values, "interface_number")?)?,
            alternate_setting: parse_decimal_u8(required(&values, "alternate_setting")?)?,
            bulk_in_endpoint: parse_hex_u8(required(&values, "bulk_in_endpoint")?)?,
            bulk_out_endpoint: parse_hex_u8(required(&values, "bulk_out_endpoint")?)?,
        },
        sd_storage: StorageMapping {
            description,
            volume_identifier: (!volume_identifier.is_empty()).then_some(volume_identifier),
        },
    };

    if profile.vendor_id == 0 || profile.product_id == 0 {
        return Err(ProfileError::InvalidNumber);
    }
    if profile.interface.bulk_in_endpoint & 0x80 == 0
        || profile.interface.bulk_out_endpoint & 0x80 != 0
        || profile.interface.bulk_in_endpoint & 0x0f == 0
        || profile.interface.bulk_out_endpoint & 0x0f == 0
    {
        return Err(ProfileError::InvalidEndpoint);
    }

    Ok(profile)
}

const PROFILE_KEYS: &[&str] = &[
    "vendor_id",
    "product_id",
    "serial_utf8_hex",
    "interface_number",
    "alternate_setting",
    "bulk_in_endpoint",
    "bulk_out_endpoint",
    "sd_card_description_utf8_hex",
    "sd_card_volume_identifier_utf8_hex",
];

fn required<'a>(
    values: &'a HashMap<String, String>,
    key: &'static str,
) -> Result<&'a str, ProfileError> {
    values
        .get(key)
        .map(String::as_str)
        .ok_or(ProfileError::MissingKey(key))
}

fn parse_hex_u16(value: &str) -> Result<u16, ProfileError> {
    u16::from_str_radix(value.strip_prefix("0x").unwrap_or(value), 16)
        .map_err(|_| ProfileError::InvalidNumber)
}

fn parse_hex_u8(value: &str) -> Result<u8, ProfileError> {
    u8::from_str_radix(value.strip_prefix("0x").unwrap_or(value), 16)
        .map_err(|_| ProfileError::InvalidNumber)
}

fn parse_decimal_u8(value: &str) -> Result<u8, ProfileError> {
    value.parse().map_err(|_| ProfileError::InvalidNumber)
}

fn decode_utf8_hex(value: &str) -> Result<String, ProfileError> {
    if value.len() % 2 != 0 || value.len() > MAX_PROFILE_BYTES {
        return Err(ProfileError::InvalidHex);
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let pair = std::str::from_utf8(pair).map_err(|_| ProfileError::InvalidHex)?;
        bytes.push(u8::from_str_radix(pair, 16).map_err(|_| ProfileError::InvalidHex)?);
    }
    String::from_utf8(bytes).map_err(|_| ProfileError::InvalidUtf8)
}
