use nusb_mtp_qualification::identity::{
    AttachmentIdentity, ConfiguredInterfaceFacts, DeviceFacts, EndpointFacts, EndpointTransferType,
    InterfaceFacts, LeaseError, LeaseRegistry, SelectionError, select_device,
    validate_mtp_configuration,
};
use nusb_mtp_qualification::profile::{DeviceProfile, parse_profile};

const PROFILE_TEXT: &str = "\
vendor_id=0x057e
product_id=0x201d
serial_utf8_hex=53455249414c
interface_number=0
alternate_setting=0
bulk_in_endpoint=0x81
bulk_out_endpoint=0x02
sd_card_description_utf8_hex=53442043617264
sd_card_volume_identifier_utf8_hex=
";

fn profile() -> DeviceProfile {
    parse_profile(PROFILE_TEXT).expect("valid profile")
}

fn attachment(registry_entry_id: u64) -> AttachmentIdentity {
    AttachmentIdentity {
        registry_entry_id,
        location_id: 0x14200000,
        bus_id: "IOUSBHostDevice".to_owned(),
        device_address: registry_entry_id as u8,
        port_chain: vec![3, 1],
    }
}

fn candidate(serial: Option<&str>, registry_entry_id: u64) -> DeviceFacts {
    DeviceFacts {
        vendor_id: 0x057e,
        product_id: 0x201d,
        serial_number: serial.map(str::to_owned),
        attachment: Some(attachment(registry_entry_id)),
        interfaces: vec![InterfaceFacts {
            number: 0,
            class: 0x06,
            subclass: 0x01,
            protocol: 0x01,
        }],
    }
}

#[test]
fn profile_rejects_unapproved_switch_selectors_and_interface_settings() {
    for invalid in [
        PROFILE_TEXT.replace("vendor_id=0x057e", "vendor_id=0x057f"),
        PROFILE_TEXT.replace("product_id=0x201d", "product_id=0x201e"),
        PROFILE_TEXT.replace("interface_number=0", "interface_number=1"),
        PROFILE_TEXT.replace("alternate_setting=0", "alternate_setting=1"),
    ] {
        assert!(parse_profile(&invalid).is_err());
    }
}

#[test]
fn constructed_profile_cannot_bypass_the_approved_device_check() {
    let mut profile = profile();
    profile.vendor_id = 0x057f;
    assert!(profile.validate_owner_approved_device().is_err());
}

#[test]
fn profile_requires_a_nonempty_serial_and_storage_mapping() {
    assert!(parse_profile(include_str!("../profile.example.ini")).is_err());

    let missing_serial = PROFILE_TEXT.replace("serial_utf8_hex=53455249414c", "serial_utf8_hex=");
    assert!(parse_profile(&missing_serial).is_err());

    let missing_sd_mapping = PROFILE_TEXT.replace(
        "sd_card_description_utf8_hex=53442043617264",
        "sd_card_description_utf8_hex=",
    );
    assert!(parse_profile(&missing_sd_mapping).is_err());
}

#[test]
fn profile_parser_rejects_duplicate_and_unknown_keys() {
    let duplicate = format!("{PROFILE_TEXT}vendor_id=0x7fff\n");
    assert!(parse_profile(&duplicate).is_err());

    let unknown = format!("{PROFILE_TEXT}use_first_device=true\n");
    assert!(parse_profile(&unknown).is_err());
}

#[test]
fn profile_debug_output_redacts_the_serial() {
    let profile = profile();
    assert!(!format!("{profile:?}").contains("SERIAL"));
}

#[test]
fn selection_requires_one_exact_serial_and_attachment() {
    let devices = vec![candidate(Some("SERIAL"), 11), candidate(Some("OTHER"), 12)];
    assert_eq!(select_device(&devices, &profile()).unwrap(), 0);

    let missing_serial = vec![candidate(None, 11)];
    assert_eq!(
        select_device(&missing_serial, &profile()),
        Err(SelectionError::MissingSerial)
    );

    let duplicate_serial = vec![candidate(Some("SERIAL"), 11), candidate(Some("SERIAL"), 12)];
    assert_eq!(
        select_device(&duplicate_serial, &profile()),
        Err(SelectionError::DuplicateSerial)
    );
}

#[test]
fn selection_rejects_missing_or_ambiguous_mtp_interfaces() {
    let mut no_interface = candidate(Some("SERIAL"), 11);
    no_interface.interfaces.clear();
    assert_eq!(
        select_device(&[no_interface], &profile()),
        Err(SelectionError::MtpInterfaceMissing)
    );

    let mut duplicate_interface = candidate(Some("SERIAL"), 11);
    duplicate_interface
        .interfaces
        .push(duplicate_interface.interfaces[0].clone());
    assert_eq!(
        select_device(&[duplicate_interface], &profile()),
        Err(SelectionError::MtpInterfaceAmbiguous)
    );

    let mut missing_attachment = candidate(Some("SERIAL"), 11);
    missing_attachment.attachment = None;
    assert_eq!(
        select_device(&[missing_attachment], &profile()),
        Err(SelectionError::AttachmentUnknown)
    );
}

fn configured_mtp_interface() -> ConfiguredInterfaceFacts {
    ConfiguredInterfaceFacts {
        number: 0,
        alternate_setting: 0,
        class: 0x06,
        subclass: 0x01,
        protocol: 0x01,
        endpoints: vec![
            EndpointFacts {
                address: 0x81,
                transfer_type: EndpointTransferType::Bulk,
            },
            EndpointFacts {
                address: 0x02,
                transfer_type: EndpointTransferType::Bulk,
            },
        ],
    }
}

#[test]
fn active_configuration_must_match_profiled_interface_and_bulk_endpoints() {
    assert!(validate_mtp_configuration(&[configured_mtp_interface()], &profile()).is_ok());

    let mut wrong_alternate = configured_mtp_interface();
    wrong_alternate.alternate_setting = 1;
    assert!(validate_mtp_configuration(&[wrong_alternate], &profile()).is_err());

    let mut interrupt_in = configured_mtp_interface();
    interrupt_in.endpoints[0].transfer_type = EndpointTransferType::Interrupt;
    assert_eq!(
        validate_mtp_configuration(&[interrupt_in], &profile()),
        Err(SelectionError::EndpointNotBulk)
    );

    let mut missing_out = configured_mtp_interface();
    missing_out.endpoints.pop();
    assert_eq!(
        validate_mtp_configuration(&[missing_out], &profile()),
        Err(SelectionError::EndpointMissing)
    );

    let mut ambiguous_in = configured_mtp_interface();
    ambiguous_in
        .endpoints
        .push(ambiguous_in.endpoints[0].clone());
    assert_eq!(
        validate_mtp_configuration(&[ambiguous_in], &profile()),
        Err(SelectionError::EndpointAmbiguous)
    );
}

#[test]
fn active_configuration_rejects_unverifiable_alternate_setting() {
    let mut alternate_one = configured_mtp_interface();
    alternate_one.alternate_setting = 1;
    assert!(
        validate_mtp_configuration(&[configured_mtp_interface(), alternate_one], &profile())
            .is_err()
    );
}

#[test]
fn lease_remains_held_while_attachment_identity_changes() {
    let registry = LeaseRegistry::default();
    let profile = profile();
    let first_attachment = attachment(11);
    let first = registry.try_acquire(&profile).unwrap();
    let second_attachment = attachment(22);
    assert_ne!(first_attachment, second_attachment);

    let contender_registry = registry.clone();
    let contender_profile = profile.clone();
    let contender =
        std::thread::spawn(move || contender_registry.try_acquire(&contender_profile).err());
    assert_eq!(contender.join().unwrap(), Some(LeaseError::Contended));
    drop(first);
    assert!(registry.try_acquire(&profile).is_ok());
}
