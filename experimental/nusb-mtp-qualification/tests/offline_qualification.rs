use nusb_mtp_qualification::protocol::{
    CONTAINER_HEADER_LEN, ContainerType, MAX_AGGREGATE_DATA_BYTES, MAX_CONTAINER_DATA_BYTES,
    OP_GET_DEVICE_INFO, ParseBudget, ProtocolError, RESPONSE_OK, TRANSACTION_ID_INVALID,
    decode_container, decode_container_length, encode_command, encode_container, parse_device_info,
    parse_storage_ids, parse_storage_info, validate_data_container, validate_success_response,
};

#[test]
fn command_container_has_exact_wire_fields() {
    let bytes = encode_command(0x1001, 0, &[]).expect("valid command");

    assert_eq!(bytes.len(), CONTAINER_HEADER_LEN);
    assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 12);
    assert_eq!(u16::from_le_bytes(bytes[4..6].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(bytes[6..8].try_into().unwrap()), 0x1001);
    assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), 0);

    let parsed = decode_container(&bytes).expect("well-formed container");
    assert_eq!(parsed.container_type, ContainerType::Command);
    assert_eq!(parsed.code, 0x1001);
    assert_eq!(parsed.transaction_id, 0);
    assert!(parsed.payload.is_empty());
}

#[test]
fn command_parameters_are_little_endian_and_bounded() {
    let bytes = encode_command(0x1002, 0, &[1]).expect("one parameter");
    assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 16);
    assert_eq!(&bytes[12..16], &[1, 0, 0, 0]);

    assert!(encode_command(0x1002, 0, &[0; 6]).is_err());
}

#[test]
fn decoder_rejects_short_mismatched_and_oversized_containers() {
    assert!(decode_container(&[0; 11]).is_err());

    let mut short_length = vec![0; 12];
    short_length[0..4].copy_from_slice(&13_u32.to_le_bytes());
    assert!(decode_container(&short_length).is_err());

    let mut oversized = vec![0; 12];
    oversized[0..4].copy_from_slice(&((1_u32 << 20) + 13).to_le_bytes());
    assert!(decode_container(&oversized).is_err());
}

#[test]
fn header_length_parser_enforces_the_same_container_ceiling() {
    let header = encode_container(ContainerType::Data, OP_GET_DEVICE_INFO, 0, &[]).unwrap();
    assert_eq!(decode_container_length(&header), Ok(CONTAINER_HEADER_LEN));
    assert_eq!(
        decode_container_length(&header[..11]),
        Err(ProtocolError::Truncated)
    );

    let mut oversized = [0; CONTAINER_HEADER_LEN];
    oversized[..4].copy_from_slice(
        &((MAX_CONTAINER_DATA_BYTES + CONTAINER_HEADER_LEN + 1) as u32).to_le_bytes(),
    );
    assert_eq!(
        decode_container_length(&oversized),
        Err(ProtocolError::ContainerTooLarge)
    );
}

#[test]
fn data_and_response_phases_are_validated_separately() {
    let data_bytes = encode_container(ContainerType::Data, OP_GET_DEVICE_INFO, 7, &[9, 8])
        .expect("data container");
    let data = decode_container(&data_bytes).unwrap();
    assert_eq!(
        validate_data_container(data, OP_GET_DEVICE_INFO, 7).unwrap(),
        &[9, 8]
    );
    assert_eq!(
        validate_data_container(data, OP_GET_DEVICE_INFO, 8),
        Err(ProtocolError::TransactionMismatch)
    );

    let response_bytes =
        encode_container(ContainerType::Response, RESPONSE_OK, 7, &[]).expect("response container");
    let response = decode_container(&response_bytes).unwrap();
    assert!(validate_success_response(response, 7).is_ok());
    assert_eq!(
        validate_success_response(response, 8),
        Err(ProtocolError::TransactionMismatch)
    );
    assert_eq!(
        validate_success_response(data, 7),
        Err(ProtocolError::UnexpectedContainerType)
    );
}

#[test]
fn invalid_and_reserved_container_fields_are_rejected() {
    let mut invalid_type = vec![0; CONTAINER_HEADER_LEN];
    invalid_type[0..4].copy_from_slice(&12_u32.to_le_bytes());
    invalid_type[4..6].copy_from_slice(&99_u16.to_le_bytes());
    assert_eq!(
        decode_container(&invalid_type),
        Err(ProtocolError::InvalidContainerType)
    );

    let mut invalid_transaction = vec![0; CONTAINER_HEADER_LEN];
    invalid_transaction[0..4].copy_from_slice(&12_u32.to_le_bytes());
    invalid_transaction[4..6].copy_from_slice(&1_u16.to_le_bytes());
    invalid_transaction[8..12].copy_from_slice(&TRANSACTION_ID_INVALID.to_le_bytes());
    assert_eq!(
        decode_container(&invalid_transaction),
        Err(ProtocolError::InvalidTransactionId)
    );

    let too_many_response_params =
        encode_container(ContainerType::Response, RESPONSE_OK, 1, &[0; 4]).unwrap();
    let response = decode_container(&too_many_response_params).unwrap();
    assert_eq!(
        validate_success_response(response, 1),
        Err(ProtocolError::InvalidResponseParameters)
    );
}

#[test]
fn container_data_limit_is_inclusive_and_checked_before_allocation() {
    let at_limit = vec![0x5a; MAX_CONTAINER_DATA_BYTES];
    assert!(encode_container(ContainerType::Data, OP_GET_DEVICE_INFO, 0, &at_limit).is_ok());
    let over_limit = vec![0x5a; MAX_CONTAINER_DATA_BYTES + 1];
    assert_eq!(
        encode_container(ContainerType::Data, OP_GET_DEVICE_INFO, 0, &over_limit),
        Err(ProtocolError::ContainerTooLarge)
    );
}

#[test]
fn device_info_parser_checks_nested_counts_and_trailing_bytes() {
    let payload = valid_device_info();
    let mut budget = ParseBudget::default();
    let parsed = parse_device_info(&payload, &mut budget).unwrap();
    assert_eq!(parsed.supported_operations, [0x1001, 0x1002]);
    assert_eq!(budget.consumed(), payload.len());

    let mut excessive_array = Vec::new();
    excessive_array.extend_from_slice(&1_u16.to_le_bytes());
    excessive_array.extend_from_slice(&0_u32.to_le_bytes());
    excessive_array.extend_from_slice(&1_u16.to_le_bytes());
    excessive_array.push(0);
    excessive_array.extend_from_slice(&0_u16.to_le_bytes());
    excessive_array.extend_from_slice(&257_u32.to_le_bytes());
    assert_eq!(
        parse_device_info(&excessive_array, &mut ParseBudget::default()),
        Err(ProtocolError::TooManyArrayItems)
    );

    let mut trailing = payload;
    trailing.push(0);
    assert_eq!(
        parse_device_info(&trailing, &mut ParseBudget::default()),
        Err(ProtocolError::InvalidDataset)
    );
}

#[test]
fn storage_id_count_duplicates_and_truncation_are_rejected() {
    let mut valid = 2_u32.to_le_bytes().to_vec();
    valid.extend_from_slice(&11_u32.to_le_bytes());
    valid.extend_from_slice(&22_u32.to_le_bytes());
    assert_eq!(
        parse_storage_ids(&valid, &mut ParseBudget::default()).unwrap(),
        [11, 22]
    );

    let mut duplicates = 2_u32.to_le_bytes().to_vec();
    duplicates.extend_from_slice(&11_u32.to_le_bytes());
    duplicates.extend_from_slice(&11_u32.to_le_bytes());
    assert_eq!(
        parse_storage_ids(&duplicates, &mut ParseBudget::default()),
        Err(ProtocolError::InvalidDataset)
    );

    assert_eq!(
        parse_storage_ids(&1_u32.to_le_bytes(), &mut ParseBudget::default()),
        Err(ProtocolError::Truncated)
    );
    assert_eq!(
        parse_storage_ids(&17_u32.to_le_bytes(), &mut ParseBudget::default()),
        Err(ProtocolError::TooManyStorageIds)
    );
}

#[test]
fn storage_info_parser_requires_complete_utf16_strings() {
    let payload = storage_info_payload("SD Card", "VOL-01");
    let parsed = parse_storage_info(&payload, &mut ParseBudget::default()).unwrap();
    assert_eq!(parsed.max_capacity, 128 * 1024 * 1024);
    assert_eq!(parsed.description, "SD Card");
    assert_eq!(parsed.volume_identifier, "VOL-01");

    let mut malformed = storage_info_payload("SD Card", "VOL-01");
    let last = malformed.len() - 1;
    malformed[last] = 1;
    assert_eq!(
        parse_storage_info(&malformed, &mut ParseBudget::default()),
        Err(ProtocolError::InvalidDataset)
    );
}

#[test]
fn aggregate_dataset_budget_has_an_exact_limit() {
    let mut budget = ParseBudget::default();
    budget.charge(MAX_AGGREGATE_DATA_BYTES).unwrap();
    assert_eq!(budget.consumed(), MAX_AGGREGATE_DATA_BYTES);
    assert_eq!(budget.charge(1), Err(ProtocolError::AggregateLimitExceeded));
}

#[test]
fn cli_help_exits_before_any_device_access_path() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nusb-mtp-qualification"))
        .arg("--help")
        .output()
        .expect("the instrument binary is built for integration tests");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("--help prints this text without USB enumeration"));
}

fn valid_device_info() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&100_u16.to_le_bytes());
    payload.extend_from_slice(&0_u32.to_le_bytes());
    payload.extend_from_slice(&100_u16.to_le_bytes());
    append_mtp_string(&mut payload, "");
    payload.extend_from_slice(&0_u16.to_le_bytes());
    append_u16_array(&mut payload, &[0x1001, 0x1002]);
    append_u16_array(&mut payload, &[]);
    append_u16_array(&mut payload, &[]);
    append_u16_array(&mut payload, &[]);
    append_u16_array(&mut payload, &[]);
    for _ in 0..4 {
        append_mtp_string(&mut payload, "");
    }
    payload
}

fn storage_info_payload(description: &str, volume: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&3_u16.to_le_bytes());
    payload.extend_from_slice(&2_u16.to_le_bytes());
    payload.extend_from_slice(&0_u16.to_le_bytes());
    payload.extend_from_slice(&(128_u64 * 1024 * 1024).to_le_bytes());
    payload.extend_from_slice(&(64_u64 * 1024 * 1024).to_le_bytes());
    payload.extend_from_slice(&100_u32.to_le_bytes());
    append_mtp_string(&mut payload, description);
    append_mtp_string(&mut payload, volume);
    payload
}

fn append_u16_array(payload: &mut Vec<u8>, items: &[u16]) {
    payload.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        payload.extend_from_slice(&item.to_le_bytes());
    }
}

fn append_mtp_string(payload: &mut Vec<u8>, value: &str) {
    if value.is_empty() {
        payload.push(0);
        return;
    }
    let units: Vec<u16> = value.encode_utf16().chain([0]).collect();
    payload.push(units.len() as u8);
    for unit in units {
        payload.extend_from_slice(&unit.to_le_bytes());
    }
}
