use std::collections::HashSet;

pub const CONTAINER_HEADER_LEN: usize = 12;
pub const MAX_CONTAINER_DATA_BYTES: usize = 1024 * 1024;
pub const MAX_AGGREGATE_DATA_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PARAMETER_COUNT: usize = 5;
pub const MAX_ARRAY_ITEMS: usize = 256;
pub const MAX_STORAGE_COUNT: usize = 16;
pub const TRANSACTION_ID_INVALID: u32 = u32::MAX;
pub const RESPONSE_OK: u16 = 0x2001;

pub const OP_GET_DEVICE_INFO: u16 = 0x1001;
pub const OP_OPEN_SESSION: u16 = 0x1002;
pub const OP_CLOSE_SESSION: u16 = 0x1003;
pub const OP_GET_STORAGE_IDS: u16 = 0x1004;
pub const OP_GET_STORAGE_INFO: u16 = 0x1005;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum ContainerType {
    Command = 1,
    Data = 2,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Container<'a> {
    pub container_type: ContainerType,
    pub code: u16,
    pub transaction_id: u32,
    pub payload: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub code: u16,
    pub parameters: Vec<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    Truncated,
    InvalidLength,
    ContainerTooLarge,
    InvalidContainerType,
    InvalidTransactionId,
    TooManyParameters,
    UnexpectedContainerType,
    OperationMismatch,
    TransactionMismatch,
    DeviceRejected(u16),
    InvalidResponseParameters,
    InvalidDataset,
    TooManyArrayItems,
    TooManyStorageIds,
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

#[derive(Default, Debug)]
pub struct ParseBudget {
    consumed: usize,
}

impl ParseBudget {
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

    pub fn consumed(&self) -> usize {
        self.consumed
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceInfoSummary {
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageInfo {
    pub storage_type: u16,
    pub filesystem_type: u16,
    pub access_capability: u16,
    pub max_capacity: u64,
    pub free_space_bytes: u64,
    pub free_space_objects: u32,
    pub description: String,
    pub volume_identifier: String,
}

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
