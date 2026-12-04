use nscb::{
    CapabilityEvidence, CapabilityEvidenceKind, ConnectionIdentity, DeviceAdapterError,
    DeviceCapability, DeviceCapabilityState, DeviceDiscoveryErrorCode, DeviceDiscoveryHost,
    DeviceIdentityEvidence, DeviceObservation, DeviceProtocol, DeviceSelector, DeviceTransportKind,
    Engine, EvidenceProvenance, ResponderIdentity, ResponderInstanceIdentity, StableIdentityProof,
    TransportIdentity, UnavailableDeviceDiscoveryHost,
};
use std::sync::Mutex;

struct FakeHost {
    observations: Mutex<Vec<DeviceObservation>>,
}

impl DeviceDiscoveryHost for FakeHost {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        Ok(self.observations.lock().unwrap().clone())
    }
}

fn observation(
    selector: &str,
    connection: &str,
    transport: &str,
    protocol: DeviceProtocol,
    evidence: Vec<CapabilityEvidence>,
) -> DeviceObservation {
    let responder_instance = format!("fixture-instance-{connection}");
    observation_with_instance(
        selector,
        connection,
        transport,
        protocol,
        evidence,
        &responder_instance,
    )
}

fn observation_with_instance(
    selector: &str,
    connection: &str,
    transport: &str,
    protocol: DeviceProtocol,
    evidence: Vec<CapabilityEvidence>,
    responder_instance: &str,
) -> DeviceObservation {
    DeviceObservation::new(
        DeviceIdentityEvidence::stable(
            DeviceSelector::parse(selector).expect("valid synthetic selector"),
            StableIdentityProof::SyntheticFixture,
        ),
        ConnectionIdentity::new(connection),
        ResponderIdentity::new("DBI", Some("version-label-is-descriptive".to_owned())),
        TransportIdentity::new(DeviceTransportKind::LocalUsb, transport),
        protocol,
        evidence,
        ResponderInstanceIdentity::new(responder_instance),
    )
}

#[test]
fn selector_limit_is_measured_in_utf8_bytes() {
    let exactly_256_bytes = "é".repeat(128);
    let over_256_bytes = "é".repeat(129);

    assert!(DeviceSelector::parse(exactly_256_bytes).is_ok());
    assert!(DeviceSelector::parse(over_256_bytes).is_err());
}

fn positive_installation_probe() -> Vec<CapabilityEvidence> {
    vec![CapabilityEvidence::new(
        DeviceCapability::Installation,
        CapabilityEvidenceKind::ProbeAcknowledged,
        EvidenceProvenance::Synthetic,
    )]
}

#[test]
fn unavailable_adapter_is_distinct_from_available_empty_discovery() {
    let engine = Engine::new();

    let error = engine
        .discover_devices(&UnavailableDeviceDiscoveryHost)
        .expect_err("a missing production adapter is an error");
    assert_eq!(error.code(), DeviceDiscoveryErrorCode::AdapterUnavailable);

    let empty = FakeHost {
        observations: Mutex::new(Vec::new()),
    };
    assert!(
        engine
            .discover_devices(&empty)
            .expect("an available adapter may find no devices")
            .is_empty()
    );
}

#[test]
fn generic_protocol_and_version_evidence_do_not_qualify_a_capability() {
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            vec![CapabilityEvidence::new(
                DeviceCapability::Installation,
                CapabilityEvidenceKind::GenericProtocolAdvertisement,
                EvidenceProvenance::Synthetic,
            )],
        )]),
    };

    let inspection = Engine::new()
        .inspect_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .expect("a stable identity can be inspected");

    assert_eq!(
        inspection
            .capability(DeviceCapability::Installation)
            .expect("modeled capability")
            .state(),
        DeviceCapabilityState::Observed
    );
    assert_eq!(
        inspection
            .capability(DeviceCapability::StorageTransfer)
            .expect("modeled capability")
            .state(),
        DeviceCapabilityState::Unknown
    );
}

#[test]
fn engine_qualifies_only_positive_probe_evidence_and_marks_synthetic_provenance() {
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };

    let inspection = Engine::new()
        .inspect_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .expect("a stable identity can be inspected");
    let assessment = inspection
        .capability(DeviceCapability::Installation)
        .expect("installation assessment");

    assert_eq!(assessment.state(), DeviceCapabilityState::Qualified);
    assert_eq!(assessment.provenance(), Some(EvidenceProvenance::Synthetic));
}

#[test]
fn native_probe_does_not_qualify_without_engine_owned_requirements() {
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            vec![CapabilityEvidence::new(
                DeviceCapability::Installation,
                CapabilityEvidenceKind::ProbeAcknowledged,
                EvidenceProvenance::NativeAdapter,
            )],
        )]),
    };

    let inspection = Engine::new()
        .inspect_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .expect("a stable identity can be inspected");
    let assessment = inspection
        .capability(DeviceCapability::Installation)
        .expect("installation assessment");

    assert_eq!(assessment.state(), DeviceCapabilityState::Observed);
    assert_eq!(
        assessment.provenance(),
        Some(EvidenceProvenance::NativeAdapter)
    );
}

#[test]
fn duplicate_stable_selectors_are_ambiguous_in_discovery_summaries() {
    let host = FakeHost {
        observations: Mutex::new(vec![
            observation(
                "device-a",
                "connection-a1",
                "usb-a1",
                DeviceProtocol::Mtp,
                positive_installation_probe(),
            ),
            observation(
                "device-a",
                "connection-a2",
                "usb-a2",
                DeviceProtocol::Mtp,
                positive_installation_probe(),
            ),
        ]),
    };

    let devices = Engine::new().discover_devices(&host).unwrap();

    assert_eq!(devices.len(), 2);
    assert!(devices.iter().all(|device| device.selector().is_none()));
    assert!(
        devices
            .iter()
            .all(|device| { device.identity_state() == nscb::DeviceIdentityState::Ambiguous })
    );
}

#[test]
fn selector_rejects_reserved_option_like_values() {
    assert!(DeviceSelector::parse("--json").is_err());
    assert!(DeviceSelector::parse("--device").is_err());
    assert!(DeviceSelector::parse("-fixture-device").is_err());
}

#[test]
fn zero_sized_host_instances_cannot_substitute_during_binding_creation() {
    struct ZeroSizedHost;

    impl DeviceDiscoveryHost for ZeroSizedHost {
        fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
            Ok(vec![observation(
                "device-a",
                "zero-sized-connection",
                "zero-sized-transport",
                DeviceProtocol::Mtp,
                positive_installation_probe(),
            )])
        }
    }

    let engine = Engine::new();
    let selected_host = ZeroSizedHost;
    let _replacement_host = ZeroSizedHost;
    let selection = engine
        .select_device(&selected_host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();

    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();

    assert_eq!(binding.selector().as_str(), "device-a");
    engine.revalidate_device_plan(&binding).unwrap();
}

#[test]
fn contradictory_capability_evidence_fails_closed_as_unknown() {
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            vec![
                CapabilityEvidence::new(
                    DeviceCapability::Installation,
                    CapabilityEvidenceKind::ProbeAcknowledged,
                    EvidenceProvenance::Synthetic,
                ),
                CapabilityEvidence::new(
                    DeviceCapability::Installation,
                    CapabilityEvidenceKind::ExplicitlyUnsupported,
                    EvidenceProvenance::Synthetic,
                ),
            ],
        )]),
    };

    let inspection = Engine::new()
        .inspect_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .expect("contradictory evidence is represented as an inspection result");

    assert_eq!(
        inspection
            .capability(DeviceCapability::Installation)
            .unwrap()
            .state(),
        DeviceCapabilityState::Unknown
    );
}

#[test]
fn duplicate_stable_selectors_cannot_select_either_device() {
    let host = FakeHost {
        observations: Mutex::new(vec![
            observation(
                "device-a",
                "connection-a1",
                "usb-a1",
                DeviceProtocol::Mtp,
                positive_installation_probe(),
            ),
            observation(
                "device-a",
                "connection-a2",
                "usb-a2",
                DeviceProtocol::Mtp,
                positive_installation_probe(),
            ),
        ]),
    };

    let error = Engine::new()
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .expect_err("duplicate identity evidence must be ambiguous");

    assert_eq!(error.code(), DeviceDiscoveryErrorCode::AmbiguousIdentity);
}

#[test]
fn plan_binding_rejects_another_host_and_a_reconnected_device() {
    let engine = Engine::new();
    let original_host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a",
            "transport-a",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let replacement_host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "replacement-connection",
            "transport-a",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let selection = engine
        .select_device(&original_host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();

    *replacement_host.observations.lock().unwrap() = vec![observation(
        "device-a",
        "replacement-connection-2",
        "transport-a",
        DeviceProtocol::Mtp,
        positive_installation_probe(),
    )];
    assert_eq!(engine.revalidate_device_plan(&binding), Ok(()));

    *original_host.observations.lock().unwrap() = vec![observation(
        "device-a",
        "connection-b",
        "transport-a",
        DeviceProtocol::Mtp,
        positive_installation_probe(),
    )];
    let error = engine.revalidate_device_plan(&binding).unwrap_err();
    assert_eq!(error.code(), DeviceDiscoveryErrorCode::ConnectionChanged);
}

#[test]
fn same_label_responder_replacement_invalidates_binding() {
    let engine = Engine::new();
    let host = FakeHost {
        observations: Mutex::new(vec![observation_with_instance(
            "device-a",
            "connection-a",
            "transport-a",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
            "responder-instance-before",
        )]),
    };
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();

    *host.observations.lock().unwrap() = vec![observation_with_instance(
        "device-a",
        "connection-a",
        "transport-a",
        DeviceProtocol::Mtp,
        positive_installation_probe(),
        "responder-instance-after",
    )];

    let error = engine.revalidate_device_plan(&binding).unwrap_err();
    assert_eq!(error.code(), DeviceDiscoveryErrorCode::ResponderChanged);
}

#[test]
fn revalidation_fails_closed_when_current_snapshot_is_unavailable() {
    struct CurrentSnapshotHost(Mutex<Option<DeviceObservation>>);

    impl DeviceDiscoveryHost for CurrentSnapshotHost {
        fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
            self.0
                .lock()
                .unwrap()
                .clone()
                .map(|observation| vec![observation])
                .ok_or(DeviceAdapterError::DiscoveryFailed)
        }
    }

    let engine = Engine::new();
    let host = CurrentSnapshotHost(Mutex::new(Some(observation(
        "device-a",
        "connection-a",
        "transport-a",
        DeviceProtocol::Mtp,
        positive_installation_probe(),
    ))));
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();

    *host.0.lock().unwrap() = None;
    let error = engine.revalidate_device_plan(&binding).unwrap_err();
    assert_eq!(error.code(), DeviceDiscoveryErrorCode::DiscoveryFailed);
}

#[test]
fn plan_revalidation_never_substitutes_a_different_device() {
    let engine = Engine::new();
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();
    *host.observations.lock().unwrap() = vec![observation(
        "device-b",
        "connection-b1",
        "usb-b1",
        DeviceProtocol::Mtp,
        positive_installation_probe(),
    )];

    assert_eq!(
        engine.revalidate_device_plan(&binding).unwrap_err().code(),
        DeviceDiscoveryErrorCode::DeviceNotFound
    );
}

#[test]
fn capability_negotiation_is_a_typed_engine_operation() {
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };

    let negotiation = Engine::new()
        .negotiate_capabilities(&host, &DeviceSelector::parse("device-a").unwrap())
        .expect("Engine negotiates modeled capabilities from adapter evidence");

    assert_eq!(
        negotiation
            .capability(DeviceCapability::Installation)
            .unwrap()
            .state(),
        DeviceCapabilityState::Qualified
    );
}

#[test]
fn selector_without_positive_identity_evidence_is_rejected() {
    let host = FakeHost {
        observations: Mutex::new(vec![DeviceObservation::new(
            DeviceIdentityEvidence::connection_only(),
            ConnectionIdentity::new("connection-a1"),
            ResponderIdentity::new("DBI", None),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "usb-a1"),
            DeviceProtocol::Mtp,
            positive_installation_probe(),
            ResponderInstanceIdentity::new("fixture-instance"),
        )]),
    };

    assert_eq!(
        Engine::new()
            .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::DeviceNotFound
    );
}

#[test]
fn binding_rejects_transport_substitution() {
    let engine = Engine::new();
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();
    *host.observations.lock().unwrap() = vec![observation(
        "device-a",
        "connection-a1",
        "usb-a2",
        DeviceProtocol::Mtp,
        positive_installation_probe(),
    )];

    assert_eq!(
        engine.revalidate_device_plan(&binding).unwrap_err().code(),
        DeviceDiscoveryErrorCode::TransportChanged
    );
}

#[test]
fn binding_rejects_protocol_changes() {
    let engine = Engine::new();
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();
    *host.observations.lock().unwrap() = vec![observation(
        "device-a",
        "connection-a1",
        "usb-a1",
        DeviceProtocol::Unknown,
        positive_installation_probe(),
    )];

    assert_eq!(
        engine.revalidate_device_plan(&binding).unwrap_err().code(),
        DeviceDiscoveryErrorCode::ProtocolChanged
    );
}

#[test]
fn binding_rejects_responder_changes() {
    let engine = Engine::new();
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();
    *host.observations.lock().unwrap() = vec![DeviceObservation::new(
        DeviceIdentityEvidence::stable(
            DeviceSelector::parse("device-a").unwrap(),
            StableIdentityProof::SyntheticFixture,
        ),
        ConnectionIdentity::new("connection-a1"),
        ResponderIdentity::new("different responder", Some("new-label".to_owned())),
        TransportIdentity::new(DeviceTransportKind::LocalUsb, "usb-a1"),
        DeviceProtocol::Mtp,
        positive_installation_probe(),
        ResponderInstanceIdentity::new("fixture-instance"),
    )];

    assert_eq!(
        engine.revalidate_device_plan(&binding).unwrap_err().code(),
        DeviceDiscoveryErrorCode::ResponderChanged
    );
}

#[test]
fn binding_rejects_changed_identity_proof() {
    let engine = Engine::new();
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();
    *host.observations.lock().unwrap() = vec![DeviceObservation::new(
        DeviceIdentityEvidence::stable(
            DeviceSelector::parse("device-a").unwrap(),
            StableIdentityProof::AdapterVerified,
        ),
        ConnectionIdentity::new("connection-a1"),
        ResponderIdentity::new("DBI", Some("version-label-is-descriptive".to_owned())),
        TransportIdentity::new(DeviceTransportKind::LocalUsb, "usb-a1"),
        DeviceProtocol::Mtp,
        positive_installation_probe(),
        ResponderInstanceIdentity::new("fixture-instance"),
    )];

    assert_eq!(
        engine.revalidate_device_plan(&binding).unwrap_err().code(),
        DeviceDiscoveryErrorCode::DeviceChanged
    );
}

#[test]
fn binding_rejects_changed_evidence_even_when_required_capability_remains_qualified() {
    let engine = Engine::new();
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();
    let mut changed_evidence = positive_installation_probe();
    changed_evidence.push(CapabilityEvidence::new(
        DeviceCapability::StorageTransfer,
        CapabilityEvidenceKind::GenericProtocolAdvertisement,
        EvidenceProvenance::Synthetic,
    ));
    *host.observations.lock().unwrap() = vec![observation(
        "device-a",
        "connection-a1",
        "usb-a1",
        DeviceProtocol::Mtp,
        changed_evidence,
    )];

    assert_eq!(
        engine.revalidate_device_plan(&binding).unwrap_err().code(),
        DeviceDiscoveryErrorCode::EvidenceChanged
    );
}

#[test]
fn explicit_ambiguous_identity_is_not_selectable() {
    let host = FakeHost {
        observations: Mutex::new(vec![DeviceObservation::new(
            DeviceIdentityEvidence::ambiguous(),
            ConnectionIdentity::new("connection-a1"),
            ResponderIdentity::new("DBI", None),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "usb-a1"),
            DeviceProtocol::Mtp,
            positive_installation_probe(),
            ResponderInstanceIdentity::new("fixture-instance"),
        )]),
    };

    assert_eq!(
        Engine::new()
            .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::DeviceNotFound
    );
}

#[test]
fn discovery_order_is_deterministic_for_tied_selectors() {
    let make_observation = |responder: &str, transport: &str| {
        DeviceObservation::new(
            DeviceIdentityEvidence::stable(
                DeviceSelector::parse("device-a").unwrap(),
                StableIdentityProof::SyntheticFixture,
            ),
            ConnectionIdentity::new("same-connection"),
            ResponderIdentity::new(responder, None),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, transport),
            DeviceProtocol::Mtp,
            positive_installation_probe(),
            ResponderInstanceIdentity::new("fixture-instance"),
        )
    };
    let first = make_observation("responder-z", "transport-z");
    let second = make_observation("responder-a", "transport-a");
    let host_one = FakeHost {
        observations: Mutex::new(vec![first.clone(), second.clone()]),
    };
    let host_two = FakeHost {
        observations: Mutex::new(vec![second, first]),
    };

    let one = Engine::new().discover_devices(&host_one).unwrap();
    let two = Engine::new().discover_devices(&host_two).unwrap();

    assert_eq!(one, two);
    assert_eq!(one[0].responder().name(), "responder-a");
}

#[test]
fn binding_rejects_capability_withdrawal_and_stale_evidence() {
    let engine = Engine::new();
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();
    *host.observations.lock().unwrap() = vec![observation(
        "device-a",
        "connection-a1",
        "usb-a1",
        DeviceProtocol::Mtp,
        vec![CapabilityEvidence::new(
            DeviceCapability::Installation,
            CapabilityEvidenceKind::ExplicitlyUnsupported,
            EvidenceProvenance::Synthetic,
        )],
    )];

    assert_eq!(
        engine.revalidate_device_plan(&binding).unwrap_err().code(),
        DeviceDiscoveryErrorCode::CapabilityChanged
    );
}

#[test]
fn revalidation_after_disconnect_requires_fresh_selection() {
    let engine = Engine::new();
    let host = FakeHost {
        observations: Mutex::new(vec![observation(
            "device-a",
            "connection-a1",
            "usb-a1",
            DeviceProtocol::Mtp,
            positive_installation_probe(),
        )]),
    };
    let selection = engine
        .select_device(&host, &DeviceSelector::parse("device-a").unwrap())
        .unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();
    host.observations.lock().unwrap().clear();

    assert_eq!(
        engine.revalidate_device_plan(&binding).unwrap_err().code(),
        DeviceDiscoveryErrorCode::DeviceNotFound
    );
}

#[test]
fn missing_adapter_prerequisite_is_a_typed_provider_failure() {
    struct MissingPrerequisite;
    impl DeviceDiscoveryHost for MissingPrerequisite {
        fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
            Err(DeviceAdapterError::PrerequisiteUnavailable)
        }
    }

    let error = Engine::new()
        .discover_devices(&MissingPrerequisite)
        .expect_err("missing host prerequisites cannot look like an empty scan");

    assert_eq!(
        error.code(),
        DeviceDiscoveryErrorCode::PrerequisiteUnavailable
    );
}
