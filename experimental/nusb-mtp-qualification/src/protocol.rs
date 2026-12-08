use std::collections::HashSet;

/// Number of bytes in an MTP container header.
pub const CONTAINER_HEADER_LEN: usize = 12;
/// Largest data payload accepted in one MTP container.
pub const MAX_CONTAINER_DATA_BYTES: usize = 1024 * 1024;
/// Largest total amount of dataset bytes charged to one probe.
pub const MAX_AGGREGATE_DATA_BYTES: usize = 2 * 1024 * 1024;
/// Largest number of 32-bit parameters accepted in a command or response.
pub const MAX_PARAMETER_COUNT: usize = 5;
/// Largest number of entries accepted in a nested MTP array.
pub const MAX_ARRAY_ITEMS: usize = 256;
/// Largest number of storage identifiers accepted from the device.
pub const MAX_STORAGE_COUNT: usize = 16;
/// Reserved MTP transaction ID that cannot identify a valid request.
pub const TRANSACTION_ID_INVALID: u32 = u32::MAX;
/// MTP response code for successful command completion.
pub const RESPONSE_OK: u16 = 0x2001;

/// MTP operation code for `GetDeviceInfo`.
pub const OP_GET_DEVICE_INFO: u16 = 0x1001;
/// MTP operation code for `OpenSession`.
pub const OP_OPEN_SESSION: u16 = 0x1002;
/// MTP operation code for `CloseSession`.
pub const OP_CLOSE_SESSION: u16 = 0x1003;
/// MTP operation code for `GetStorageIDs`.
pub const OP_GET_STORAGE_IDS: u16 = 0x1004;
/// MTP operation code for `GetStorageInfo`.
pub const OP_GET_STORAGE_INFO: u16 = 0x1005;

/// Role of a container in an MTP transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum ContainerType {
    /// A host request that starts an operation.
    Command = 1,
    /// Dataset bytes returned for an operation.
    Data = 2,
    /// The device's operation-completion status and optional parameters.
    Response = 3,
}

impl TryFrom<u16> for ContainerType {
    type Error = ProtocolError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Command),
            2 => Ok(Self::Data),
            3 => Ok(Self::Response),
            _ => Err(ProtocolError::InvalidContainerType),
        }
    }
}

/// A validated MTP container whose payload borrows from the input buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Container<'a> {
    /// The command, data, or response role.
    pub container_type: ContainerType,
    /// Operation code for command or data containers, response code for responses.
    pub code: u16,
    /// Transaction this container belongs to.
    pub transaction_id: u32,
    /// Bytes after the fixed-size container header.
    pub payload: &'a [u8],
}

/// Fields decoded from an MTP response container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    /// Device response code, such as [`RESPONSE_OK`].
    pub code: u16,
    /// Response parameters in wire order.
    pub parameters: Vec<u32>,
}

/// Why an MTP container or dataset failed validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    /// The input ended before a required field or container was complete.
    Truncated,
    /// A declared length or field boundary is invalid.
    InvalidLength,
    /// A payload exceeds the one-container data limit.
    ContainerTooLarge,
    /// The container type is not one of the defined MTP types.
    InvalidContainerType,
    /// The reserved transaction ID was used.
    InvalidTransactionId,
    /// A command or response has too many parameters.
    TooManyParameters,
    /// A container has the wrong role for the current transaction phase.
    UnexpectedContainerType,
    /// The operation code does not match the request.
    OperationMismatch,
    /// The transaction ID does not match the outstanding request.
    TransactionMismatch,
    /// The device returned an operation failure code.
    DeviceRejected(u16),
    /// A successful response contains parameters the instrument does not accept.
    InvalidResponseParameters,
    /// A dataset contains invalid or duplicate fields.
    InvalidDataset,
    /// A nested dataset array exceeds its item limit.
    TooManyArrayItems,
    /// The storage list exceeds its item limit.
    TooManyStorageIds,
    /// Parsing would exceed the aggregate dataset budget.
    AggregateLimitExceeded,
}

/// Encodes one MTP command container with the supplied operation and transaction ID.
///
/// Parameters are written as little-endian 32-bit values. The protocol module enforces
/// its configured parameter and container-length limits before returning the bytes.
///
/// # Errors
///
/// Returns an error when the parameter count or encoded container exceeds the supported
/// protocol bounds.
pub fn encode_command(
    operation: u16,
    transaction_id: u32,
    parameters: &[u32],
) -> Result<Vec<u8>, ProtocolError> {
    if parameters.len() > MAX_PARAMETER_COUNT {
        return Err(ProtocolError::TooManyParameters);
    }

    let mut payload = Vec::with_capacity(parameters.len() * 4);
    for parameter in parameters {
        payload.extend_from_slice(&parameter.to_le_bytes());
    }

    encode_container(ContainerType::Command, operation, transaction_id, &payload)
}

/// Encodes a container header and payload using the MTP little-endian wire format.
///
/// # Errors
///
/// Returns an error for the reserved transaction ID, an oversized payload, or a length that
/// cannot be represented in the container header.
pub fn encode_container(
    container_type: ContainerType,
    code: u16,
    transaction_id: u32,
    payload: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if transaction_id == TRANSACTION_ID_INVALID {
        return Err(ProtocolError::InvalidTransactionId);
    }
    if payload.len() > MAX_CONTAINER_DATA_BYTES {
        return Err(ProtocolError::ContainerTooLarge);
    }

    let total_len = CONTAINER_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(ProtocolError::InvalidLength)?;
    let wire_len = u32::try_from(total_len).map_err(|_| ProtocolError::InvalidLength)?;
    let mut bytes = Vec::with_capacity(total_len);
    bytes.extend_from_slice(&wire_len.to_le_bytes());
    bytes.extend_from_slice(&(container_type as u16).to_le_bytes());
    bytes.extend_from_slice(&code.to_le_bytes());
    bytes.extend_from_slice(&transaction_id.to_le_bytes());
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

/// Validates and decodes one complete MTP container without copying its payload.
///
/// # Errors
///
/// Returns an error when the header, declared length, container type, or transaction ID is
/// invalid, or when the input does not contain exactly one complete container.
pub fn decode_container(bytes: &[u8]) -> Result<Container<'_>, ProtocolError> {
    let declared_len = decode_container_length(bytes)?;
    if declared_len != bytes.len() {
        return Err(ProtocolError::InvalidLength);
    }

    let container_type =
        ContainerType::try_from(u16::from_le_bytes(bytes[4..6].try_into().unwrap()))?;
    let transaction_id = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if transaction_id == TRANSACTION_ID_INVALID {
        return Err(ProtocolError::InvalidTransactionId);
    }

    Ok(Container {
        container_type,
        code: u16::from_le_bytes(bytes[6..8].try_into().unwrap()),
        transaction_id,
        payload: &bytes[CONTAINER_HEADER_LEN..],
    })
}

/// Validates a complete container header and returns the bounded wire length.
pub fn decode_container_length(header: &[u8]) -> Result<usize, ProtocolError> {
    if header.len() < CONTAINER_HEADER_LEN {
        return Err(ProtocolError::Truncated);
    }
    let declared_len = u32::from_le_bytes(header[0..4].try_into().unwrap());
    let declared_len = usize::try_from(declared_len).map_err(|_| ProtocolError::InvalidLength)?;
    if declared_len < CONTAINER_HEADER_LEN {
        return Err(ProtocolError::InvalidLength);
    }
    if declared_len - CONTAINER_HEADER_LEN > MAX_CONTAINER_DATA_BYTES {
        return Err(ProtocolError::ContainerTooLarge);
    }
    Ok(declared_len)
}

/// Checks that a container is the data phase for the expected operation and transaction.
///
/// Returns the payload slice when all three values match.
///
/// # Errors
///
/// Returns an error when the container role, operation code, or transaction ID differs.
pub fn validate_data_container<'a>(
    container: Container<'a>,
    operation: u16,
    transaction_id: u32,
) -> Result<&'a [u8], ProtocolError> {
    if container.container_type != ContainerType::Data {
        return Err(ProtocolError::UnexpectedContainerType);
    }
    if container.code != operation {
        return Err(ProtocolError::OperationMismatch);
    }
    if container.transaction_id != transaction_id {
        return Err(ProtocolError::TransactionMismatch);
    }
    Ok(container.payload)
}

/// Checks that a response matches the transaction and reports success without parameters.
///
/// # Errors
///
/// Returns an error for a mismatched transaction, a non-success response, or unsupported
/// response parameters.
pub fn validate_success_response(
    container: Container<'_>,
    transaction_id: u32,
) -> Result<(), ProtocolError> {
    let response = decode_response(container, transaction_id)?;
    if response.code != RESPONSE_OK {
        return Err(ProtocolError::DeviceRejected(response.code));
    }
    if !response.parameters.is_empty() {
        return Err(ProtocolError::InvalidResponseParameters);
    }
    Ok(())
}

/// Decodes a response container and checks its transaction ID and parameter count.
///
/// # Errors
///
/// Returns an error when the container role, transaction ID, or parameter encoding is invalid.
pub fn decode_response(
    container: Container<'_>,
    transaction_id: u32,
) -> Result<Response, ProtocolError> {
    if container.container_type != ContainerType::Response {
        return Err(ProtocolError::UnexpectedContainerType);
    }
    if container.transaction_id != transaction_id {
        return Err(ProtocolError::TransactionMismatch);
    }
    if container.payload.len() % 4 != 0 || container.payload.len() / 4 > MAX_PARAMETER_COUNT {
        return Err(ProtocolError::InvalidResponseParameters);
    }
    let parameters = container
        .payload
        .chunks_exact(4)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
        .collect();
    Ok(Response {
        code: container.code,
        parameters,
    })
}

/// Tracks dataset bytes parsed during one probe invocation.
#[derive(Default, Debug)]
pub struct ParseBudget {
    consumed: usize,
}

impl ParseBudget {
    /// Adds dataset bytes to the shared aggregate limit.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::AggregateLimitExceeded`] if the total would exceed the limit.
    pub fn charge(&mut self, bytes: usize) -> Result<(), ProtocolError> {
        self.consumed = self
            .consumed
            .checked_add(bytes)
            .ok_or(ProtocolError::AggregateLimitExceeded)?;
        if self.consumed > MAX_AGGREGATE_DATA_BYTES {
            return Err(ProtocolError::AggregateLimitExceeded);
        }
        Ok(())
    }

    /// Returns the number of bytes charged so far.
    pub fn consumed(&self) -> usize {
        self.consumed
    }
}

/// Operation codes extracted from a `GetDeviceInfo` dataset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceInfoSummary {
    /// Operation codes listed as supported by the device.
    pub supported_operations: Vec<u16>,
}

/// Parses a GetDeviceInfo dataset and returns its supported-operation codes.
///
/// The caller supplies a shared parse budget so multiple datasets can be checked against
/// the same aggregate allocation limit.
///
/// # Errors
///
/// Returns an error for truncated or malformed fields, excessive nested counts, or when
/// parsing would exceed the aggregate budget.
pub fn parse_device_info(
    payload: &[u8],
    budget: &mut ParseBudget,
) -> Result<DeviceInfoSummary, ProtocolError> {
    budget.charge(payload.len())?;
    let mut c = Cursor::new(payload);

    let _standard_version = c.u16()?;
    let _vendor_extension_id = c.u32()?;
    let _vendor_extension_version = c.u16()?;
    let _vendor_extension_description = c.mtp_string()?;
    let _functional_mode = c.u16()?;
    let supported_operations = c.u16_array(MAX_ARRAY_ITEMS)?;
    let _events = c.u16_array(MAX_ARRAY_ITEMS)?;
    let _properties = c.u16_array(MAX_ARRAY_ITEMS)?;
    let _capture_formats = c.u16_array(MAX_ARRAY_ITEMS)?;
    let _playback_formats = c.u16_array(MAX_ARRAY_ITEMS)?;
    let _manufacturer = c.mtp_string()?;
    let _model = c.mtp_string()?;
    let _device_version = c.mtp_string()?;
    let _serial_number = c.mtp_string()?;
    c.finish()?;

    Ok(DeviceInfoSummary {
        supported_operations,
    })
}

/// Parses the bounded storage-ID array and rejects duplicate identifiers.
///
/// Dataset bytes are charged to the caller's aggregate parse budget.
///
/// # Errors
///
/// Returns an error for a malformed array, duplicate ID, excessive count, or exhausted budget.
pub fn parse_storage_ids(
    payload: &[u8],
    budget: &mut ParseBudget,
) -> Result<Vec<u32>, ProtocolError> {
    budget.charge(payload.len())?;
    let mut c = Cursor::new(payload);
    let count = c.count(MAX_STORAGE_COUNT)?;
    let mut ids = Vec::with_capacity(count);
    let mut seen = HashSet::with_capacity(count);
    for _ in 0..count {
        let id = c.u32()?;
        if !seen.insert(id) {
            return Err(ProtocolError::InvalidDataset);
        }
        ids.push(id);
    }
    c.finish()?;
    Ok(ids)
}

/// Read-only capacity and identity fields from a `GetStorageInfo` dataset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageInfo {
    /// MTP storage type value.
    pub storage_type: u16,
    /// MTP filesystem type value.
    pub filesystem_type: u16,
    /// MTP access capability value.
    pub access_capability: u16,
    /// Reported maximum storage capacity in bytes.
    pub max_capacity: u64,
    /// Reported free storage space in bytes.
    pub free_space_bytes: u64,
    /// Reported number of free objects.
    pub free_space_objects: u32,
    /// Device-provided storage description used for profile mapping.
    pub description: String,
    /// Device-provided volume identifier used when the profile supplies one.
    pub volume_identifier: String,
}

/// Parses one `GetStorageInfo` dataset and charges its bytes to the shared budget.
///
/// # Errors
///
/// Returns an error when the dataset is truncated, malformed, or exceeds the aggregate budget.
pub fn parse_storage_info(
    payload: &[u8],
    budget: &mut ParseBudget,
) -> Result<StorageInfo, ProtocolError> {
    budget.charge(payload.len())?;
    let mut c = Cursor::new(payload);
    let result = StorageInfo {
        storage_type: c.u16()?,
        filesystem_type: c.u16()?,
        access_capability: c.u16()?,
        max_capacity: c.u64()?,
        free_space_bytes: c.u64()?,
        free_space_objects: c.u32()?,
        description: c.mtp_string()?,
        volume_identifier: c.mtp_string()?,
    };
    c.finish()?;
    Ok(result)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(ProtocolError::InvalidDataset)?;
        let result = self
            .bytes
            .get(self.offset..end)
            .ok_or(ProtocolError::Truncated)?;
        self.offset = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ProtocolError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn count(&mut self, max: usize) -> Result<usize, ProtocolError> {
        let count = usize::try_from(self.u32()?).map_err(|_| ProtocolError::InvalidDataset)?;
        if count > max {
            return Err(if max == MAX_STORAGE_COUNT {
                ProtocolError::TooManyStorageIds
            } else {
                ProtocolError::TooManyArrayItems
            });
        }
        Ok(count)
    }

    fn u16_array(&mut self, max: usize) -> Result<Vec<u16>, ProtocolError> {
        let count = self.count(max)?;
        let byte_count = count.checked_mul(2).ok_or(ProtocolError::InvalidDataset)?;
        let bytes = self.take(byte_count)?;
        Ok(bytes
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect())
    }

    fn mtp_string(&mut self) -> Result<String, ProtocolError> {
        let count = usize::from(self.u8()?);
        if count == 0 {
            return Ok(String::new());
        }
        let byte_count = count.checked_mul(2).ok_or(ProtocolError::InvalidDataset)?;
        let bytes = self.take(byte_count)?;
        let mut units = Vec::with_capacity(count);
        for pair in bytes.chunks_exact(2) {
            units.push(u16::from_le_bytes([pair[0], pair[1]]));
        }
        if units.pop() != Some(0) {
            return Err(ProtocolError::InvalidDataset);
        }
        String::from_utf16(&units).map_err(|_| ProtocolError::InvalidDataset)
    }

    fn finish(self) -> Result<(), ProtocolError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(ProtocolError::InvalidDataset)
        }
    }
}
