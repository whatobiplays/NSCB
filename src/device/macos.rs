//! macOS device discovery and explicitly selected DBI inspection.

use crate::device::mtp::identity::{
    AttachmentIdentity, MTP_INTERFACE_CLASS, MTP_INTERFACE_PROTOCOL, MTP_INTERFACE_SUBCLASS,
};
use crate::device::mtp::lifecycle::{
    ProbeEvidence, ProbeFailureKind, ProbeOperationOutcome, ProbeReport, SdCardMappingState,
    SessionState, Settlement, TransactionState, TransferStatus,
};
use crate::device::mtp::native::{NativeError, run_probe_selected};
use crate::device::mtp::profile::dbi_profile;
use crate::device::{
    CapabilityEvidence, ConnectionIdentity, DeviceAdapterError, DeviceDiscoveryContext,
    DeviceDiscoveryError, DeviceDiscoveryErrorCode, DeviceDiscoveryHost, DeviceIdentityEvidence,
    DeviceInspection, DeviceObservation, DeviceProtocol, DeviceSelector, DeviceTransportKind,
    ResponderIdentity, ResponderInstanceContinuity, StableIdentityProof, TransportIdentity,
};
use crate::engine::Engine;
use nusb::{DeviceInfo, MaybeFuture};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

const DBI_VENDOR_ID: u16 = 0x057e;
const DBI_PRODUCT_ID: u16 = 0x201d;
const MAX_PROFILE_MATCHES: usize = 64;
const SELECTOR_DOMAIN: &[u8] = b"NSCB device selector v1\0";
const CONNECTION_DOMAIN: &[u8] = b"NSCB macOS USB connection v1\0";
const TRANSPORT_INSTANCE: &str = "macos-usb-nusb-0.2.9";
const INTERFACE_CONTENTION_DIAGNOSTIC: &str =
    "interface_contention=another_local_mtp_client_may_own_interface; no_client_displaced";

/// Discovers local DBI devices and inspects only the explicitly selected device.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacosMtpAdapter;

impl MacosMtpAdapter {
    /// Creates the native adapter without opening or claiming a USB interface.
    pub const fn new() -> Self {
        Self
    }

    /// Runs the bounded read-only MTP inspection for one selected DBI device.
    ///
    /// The adapter resolves the selector from passive discovery, then checks
    /// the same USB attachment again before opening the device. It does not
    /// infer responder continuity from USB attachment identity.
    pub fn inspect_selected_with_context(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
    ) -> Result<DeviceInspection, DeviceDiscoveryError> {
        self.inspect_selected_with_diagnostics(engine, selector, context, false)
            .0
    }

    /// Inspects one selected device and returns optional sanitized diagnostics.
    ///
    /// Diagnostics contain fixed stage labels and safe failure categories. They
    /// never include the USB serial or opaque selectors. The inspection settles
    /// and releases native resources before returning these lines to the caller.
    pub fn inspect_selected_with_diagnostics(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
        include_diagnostics: bool,
    ) -> (Result<DeviceInspection, DeviceDiscoveryError>, Vec<String>) {
        let mut diagnostics = Vec::new();
        let result = self.inspect_inner(engine, selector, context, &mut diagnostics);
        if include_diagnostics {
            (result, diagnostics)
        } else {
            (result, Vec::new())
        }
    }

    fn inspect_inner(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
        diagnostics: &mut Vec<String>,
    ) -> Result<DeviceInspection, DeviceDiscoveryError> {
        let candidates = enumerate(Some(context)).map_err(map_adapter_error)?;
        if candidates
            .iter()
            .any(|candidate| candidate.serial.is_none())
        {
            diagnostics.push("selection=blocked; reason=matching_device_serial_missing".to_owned());
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::AmbiguousIdentity,
            ));
        }
        let snapshot = SnapshotHost {
            observations: candidates
                .iter()
                .map(|candidate| candidate.observation.clone())
                .collect(),
        };
        let selection = engine.select_device_with_context(&snapshot, selector, context)?;
        let selected_observation = selection.observation.clone();
        drop(selection);

        let selected = candidates
            .into_iter()
            .find(|candidate| candidate.selector.as_ref() == Some(selector))
            .ok_or_else(|| DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::DeviceNotFound))?;
        let serial = selected.serial.ok_or_else(|| {
            DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::PrerequisiteUnavailable)
        })?;
        let attachment = selected.attachment;
        let profile = dbi_profile(serial);

        diagnostics.push("selection=explicit_unique".to_owned());
        diagnostics.push("provider=nusb-0.2.9; profile=dbi-mtp".to_owned());
        let probe_result = run_probe_selected(&profile, &attachment, context);
        append_probe_diagnostics(&probe_result, diagnostics);
        diagnostics.push(
            "native_scope=returned; pending_transfer=none; usb_handles=scope_dropped; device_lease=scope_dropped_or_not_acquired"
                .to_owned(),
        );
        if let Err(error) = probe_result {
            if error == NativeError::InterfaceBusy {
                diagnostics.push(INTERFACE_CONTENTION_DIAGNOSTIC.to_owned());
            }
            return Err(map_native_error(error));
        }

        let final_snapshot = SnapshotHost {
            observations: vec![selected_observation],
        };
        engine.inspect_device_with_context(&final_snapshot, selector, context)
    }
}

impl DeviceDiscoveryHost for MacosMtpAdapter {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        enumerate(None).map(|candidates| {
            candidates
                .into_iter()
                .map(|candidate| candidate.observation)
                .collect()
        })
    }

    fn discover_with_context(
        &self,
        context: &DeviceDiscoveryContext<'_>,
    ) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        enumerate(Some(context)).map(|candidates| {
            candidates
                .into_iter()
                .map(|candidate| candidate.observation)
                .collect()
        })
    }
}

struct Candidate {
    serial: Option<String>,
    selector: Option<DeviceSelector>,
    attachment: AttachmentIdentity,
    observation: DeviceObservation,
}

struct SnapshotHost {
    observations: Vec<DeviceObservation>,
}

impl DeviceDiscoveryHost for SnapshotHost {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        Ok(self.observations.clone())
    }

    fn discover_with_context(
        &self,
        context: &DeviceDiscoveryContext<'_>,
    ) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        if context.is_cancelled() {
            Err(DeviceAdapterError::Cancelled)
        } else {
            Ok(self.observations.clone())
        }
    }
}

fn enumerate(
    context: Option<&DeviceDiscoveryContext<'_>>,
) -> Result<Vec<Candidate>, DeviceAdapterError> {
    check_context(context)?;
    let result = nusb::list_devices().wait();
    check_context(context)?;
    let infos = result.map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    let mut candidates = Vec::new();

    for info in infos
        .into_iter()
        .filter(|info| info.vendor_id() == DBI_VENDOR_ID && info.product_id() == DBI_PRODUCT_ID)
    {
        check_context(context)?;
        if candidates.len() == MAX_PROFILE_MATCHES {
            return Err(DeviceAdapterError::DiscoveryFailed);
        }
        candidates.push(candidate(info, context)?);
    }
    check_context(context)?;
    Ok(candidates)
}

fn candidate(
    info: DeviceInfo,
    context: Option<&DeviceDiscoveryContext<'_>>,
) -> Result<Candidate, DeviceAdapterError> {
    let attachment = AttachmentIdentity {
        registry_entry_id: info.registry_entry_id(),
        location_id: info.location_id(),
        bus_id: info.bus_id().to_owned(),
        device_address: info.device_address(),
        port_chain: info.port_chain().to_vec(),
    };
    if !attachment.is_complete() {
        return Err(DeviceAdapterError::PrerequisiteUnavailable);
    }

    check_context(context)?;
    let serial_result = info.get_serial_number_string().wait();
    check_context(context)?;
    let serial = serial_result
        .map_err(|_| DeviceAdapterError::DiscoveryFailed)?
        .filter(|value| !value.is_empty());
    let selector = serial
        .as_deref()
        .map(|value| selector_for_serial(info.vendor_id(), info.product_id(), value))
        .transpose()
        .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    let identity = selector
        .as_ref()
        .map_or_else(DeviceIdentityEvidence::ambiguous, |selector| {
            DeviceIdentityEvidence::stable(selector.clone(), StableIdentityProof::AdapterVerified)
        });
    let has_mtp_interface = info.interfaces().any(|interface| {
        interface.class() == MTP_INTERFACE_CLASS
            && interface.subclass() == MTP_INTERFACE_SUBCLASS
            && interface.protocol() == MTP_INTERFACE_PROTOCOL
    });
    let observation = observation(identity, &attachment, has_mtp_interface);

    Ok(Candidate {
        serial,
        selector,
        attachment,
        observation,
    })
}

fn observation(
    identity: DeviceIdentityEvidence,
    attachment: &AttachmentIdentity,
    has_mtp_interface: bool,
) -> DeviceObservation {
    DeviceObservation::new_with_responder_continuity(
        identity,
        connection_identity(attachment),
        ResponderIdentity::new(
            if has_mtp_interface {
                "DBI MTP"
            } else {
                "USB device"
            },
            None,
        ),
        TransportIdentity::new(DeviceTransportKind::LocalUsb, TRANSPORT_INSTANCE),
        if has_mtp_interface {
            DeviceProtocol::Mtp
        } else {
            DeviceProtocol::Unknown
        },
        Vec::<CapabilityEvidence>::new(),
        ResponderInstanceContinuity::Unknown,
    )
}

fn selector_for_serial(
    vendor_id: u16,
    product_id: u16,
    serial: &str,
) -> Result<DeviceSelector, crate::device::DeviceSelectorParseError> {
    let mut hasher = Sha256::new();
    hasher.update(SELECTOR_DOMAIN);
    hasher.update(vendor_id.to_be_bytes());
    hasher.update(product_id.to_be_bytes());
    hasher.update((serial.len() as u64).to_be_bytes());
    hasher.update(serial.as_bytes());
    DeviceSelector::parse(format!("nscb-usb-v1-{}", digest_hex(hasher.finalize())))
}

fn connection_identity(attachment: &AttachmentIdentity) -> ConnectionIdentity {
    let mut hasher = Sha256::new();
    hasher.update(CONNECTION_DOMAIN);
    hasher.update(attachment.registry_entry_id.to_be_bytes());
    hasher.update(attachment.location_id.to_be_bytes());
    hasher.update((attachment.bus_id.len() as u64).to_be_bytes());
    hasher.update(attachment.bus_id.as_bytes());
    hasher.update([attachment.device_address]);
    hasher.update((attachment.port_chain.len() as u64).to_be_bytes());
    hasher.update(&attachment.port_chain);
    ConnectionIdentity::new(format!(
        "nscb-usb-connection-v1-{}",
        digest_hex(hasher.finalize())
    ))
}

fn digest_hex(digest: impl AsRef<[u8]>) -> String {
    let mut encoded = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

fn check_context(context: Option<&DeviceDiscoveryContext<'_>>) -> Result<(), DeviceAdapterError> {
    if context.is_some_and(DeviceDiscoveryContext::is_cancelled) {
        Err(DeviceAdapterError::Cancelled)
    } else {
        Ok(())
    }
}

fn map_adapter_error(error: DeviceAdapterError) -> DeviceDiscoveryError {
    let code = match error {
        DeviceAdapterError::AdapterUnavailable => DeviceDiscoveryErrorCode::AdapterUnavailable,
        DeviceAdapterError::DiscoveryFailed => DeviceDiscoveryErrorCode::DiscoveryFailed,
        DeviceAdapterError::PermissionDenied => DeviceDiscoveryErrorCode::PermissionDenied,
        DeviceAdapterError::DriverUnavailable => DeviceDiscoveryErrorCode::DriverUnavailable,
        DeviceAdapterError::PrerequisiteUnavailable => {
            DeviceDiscoveryErrorCode::PrerequisiteUnavailable
        }
        DeviceAdapterError::ProbeUnavailable => DeviceDiscoveryErrorCode::ProbeUnavailable,
        DeviceAdapterError::Cancelled => DeviceDiscoveryErrorCode::Cancelled,
    };
    DeviceDiscoveryError::new(code)
}

fn append_probe_diagnostics(
    result: &Result<ProbeReport, NativeError>,
    diagnostics: &mut Vec<String>,
) {
    match result {
        Ok(report) => {
            diagnostics.push("read_only_probe=completed".to_owned());
            append_probe_evidence(
                &report.evidence,
                report.session_state,
                report.transaction_state,
                report.close_attempted,
                report.settlement_threshold_exceeded,
                report.cancelled_transfer_settled,
                diagnostics,
            );
        }
        Err(NativeError::Probe(failure)) => {
            diagnostics.push(format!(
                "read_only_probe=failed; reason={}",
                probe_failure_label(&failure.kind)
            ));
            append_probe_evidence(
                &failure.evidence,
                failure.session_state,
                failure.transaction_state,
                failure.close_attempted,
                failure.settlement_threshold_exceeded,
                failure.cancelled_transfer_settled,
                diagnostics,
            );
        }
        Err(error) => diagnostics.push(format!(
            "read_only_probe=not_started; reason={}",
            error.label()
        )),
    }
}

fn append_probe_evidence(
    evidence: &ProbeEvidence,
    session_state: SessionState,
    transaction_state: TransactionState,
    close_attempted: bool,
    settlement_threshold_exceeded: bool,
    cancelled_transfer_settled: bool,
    diagnostics: &mut Vec<String>,
) {
    let operations = evidence.operations;
    diagnostics.push(format!(
        "operations=get_device_info={},open_session={},get_storage_ids={},get_storage_info={},close_session={}",
        operation_outcome_label(operations.get_device_info),
        operation_outcome_label(operations.open_session),
        operation_outcome_label(operations.get_storage_ids),
        operation_outcome_label(operations.get_storage_info),
        operation_outcome_label(operations.close_session),
    ));

    let storage_count = evidence
        .storage_count
        .map_or_else(|| "unavailable".to_owned(), |count| count.to_string());
    let (storage_scan_state, matching_entries) = match evidence.sd_card_mapping {
        crate::device::mtp::lifecycle::SdCardMappingState::NotEvaluated => (
            "not_evaluated",
            "matching_storage_entries=unavailable".to_owned(),
        ),
        crate::device::mtp::lifecycle::SdCardMappingState::Searching => (
            "incomplete",
            format!(
                "matching_storage_entries_observed={}",
                evidence.matching_storage_entries
            ),
        ),
        crate::device::mtp::lifecycle::SdCardMappingState::Unique
        | crate::device::mtp::lifecycle::SdCardMappingState::NotFound => (
            "complete",
            format!(
                "matching_storage_entries={}",
                evidence.matching_storage_entries
            ),
        ),
        crate::device::mtp::lifecycle::SdCardMappingState::Ambiguous => (
            "stopped_ambiguous",
            format!(
                "matching_storage_entries_at_least={}",
                evidence.matching_storage_entries
            ),
        ),
    };
    diagnostics.push(format!(
        "sd_mapping={}; storage_count={storage_count}; storage_scan={storage_scan_state}; {matching_entries}",
        sd_mapping_label(evidence.sd_card_mapping),
    ));
    if evidence.sd_card_mapping == SdCardMappingState::Unique {
        diagnostics.push(format!(
            "capacity_bytes={}; free_space_bytes={}",
            evidence
                .capacity_bytes
                .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
            evidence
                .free_space_bytes
                .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
        ));
    } else {
        diagnostics.push("capacity_bytes=unavailable; free_space_bytes=unavailable".to_owned());
    }

    diagnostics.push(format!(
        "session_state={}; transaction_state={}; close_attempted={close_attempted}",
        session_state_label(session_state),
        transaction_state_label(transaction_state),
    ));
    diagnostics.push(format!(
        "settlement_threshold_exceeded={settlement_threshold_exceeded}; cancelled_transfer_settled={cancelled_transfer_settled}"
    ));
    diagnostics.push(settlement_label(evidence.last_settlement));
}

fn operation_outcome_label(outcome: ProbeOperationOutcome) -> String {
    if outcome.attempts == 0 {
        "not_attempted".to_owned()
    } else if outcome.completed == outcome.attempts {
        format!("completed({}/{})", outcome.completed, outcome.attempts)
    } else {
        format!("partial({}/{})", outcome.completed, outcome.attempts)
    }
}

fn sd_mapping_label(state: SdCardMappingState) -> &'static str {
    match state {
        SdCardMappingState::NotEvaluated => "not_evaluated",
        SdCardMappingState::Searching => "search_incomplete",
        SdCardMappingState::Unique => "unique",
        SdCardMappingState::NotFound => "none",
        SdCardMappingState::Ambiguous => "ambiguous",
    }
}

fn session_state_label(state: SessionState) -> &'static str {
    match state {
        SessionState::NotOpened => "not_opened",
        SessionState::Owned => "owned",
        SessionState::Closed => "closed",
        SessionState::Unknown => "unknown",
    }
}

fn transaction_state_label(state: TransactionState) -> &'static str {
    match state {
        TransactionState::NotStarted => "not_started",
        TransactionState::Complete => "complete",
        TransactionState::Unknown => "unknown",
    }
}

fn settlement_label(settlement: Option<Settlement>) -> String {
    match settlement {
        Some(settlement) => format!(
            "transfer_settlement=terminal; elapsed_millis={}; within_threshold={}; cancellation_requested_against_pending={}; terminal_status={}",
            settlement.elapsed.as_millis(),
            settlement.within_threshold,
            settlement.cancellation_requested_against_pending,
            transfer_status_label(settlement.terminal_status),
        ),
        None => "transfer_settlement=none_recorded; pending_transfer=none_at_return".to_owned(),
    }
}

fn transfer_status_label(status: Option<TransferStatus>) -> &'static str {
    match status {
        Some(TransferStatus::Completed) => "completed",
        Some(TransferStatus::Cancelled) => "cancelled",
        Some(TransferStatus::Disconnected) => "disconnected",
        Some(TransferStatus::Failed) => "failed",
        None => "unknown",
    }
}

fn probe_failure_label(kind: &ProbeFailureKind) -> &'static str {
    match kind {
        ProbeFailureKind::CallerCancelled => "caller_cancelled",
        ProbeFailureKind::InvocationDeadline => "invocation_deadline",
        ProbeFailureKind::Transfer(_) => "transfer_failure",
        ProbeFailureKind::Protocol(_) => "protocol_failure",
        ProbeFailureKind::DeviceRejected(_) => "device_rejected",
        ProbeFailureKind::UnsupportedOperations => "unsupported_operations",
        ProbeFailureKind::NoSdCardMapping => "sd_card_mapping_not_found",
        ProbeFailureKind::AmbiguousSdCardMapping => "sd_card_mapping_ambiguous",
        ProbeFailureKind::ConnectionInvalid => "connection_invalid",
        ProbeFailureKind::CleanupFailed => "cleanup_failed",
    }
}

fn map_native_error(error: NativeError) -> DeviceDiscoveryError {
    let code = match error {
        NativeError::Cancelled | NativeError::DeadlineExpired => {
            DeviceDiscoveryErrorCode::Cancelled
        }
        NativeError::Selection(crate::device::mtp::identity::SelectionError::NoMatchingDevice) => {
            DeviceDiscoveryErrorCode::DeviceNotFound
        }
        NativeError::Selection(crate::device::mtp::identity::SelectionError::DuplicateSerial)
        | NativeError::Selection(crate::device::mtp::identity::SelectionError::TooManyCandidates)
        | NativeError::Selection(
            crate::device::mtp::identity::SelectionError::MtpInterfaceAmbiguous,
        ) => DeviceDiscoveryErrorCode::AmbiguousIdentity,
        NativeError::AttachmentChanged => DeviceDiscoveryErrorCode::ConnectionChanged,
        NativeError::InterfaceBusy
        | NativeError::DeviceLeaseContended
        | NativeError::DeviceLeaseUnavailable
        | NativeError::Selection(_)
        | NativeError::ProfileMismatch
        | NativeError::DeviceOpenFailed
        | NativeError::ConfigurationUnavailable
        | NativeError::InterfaceProfileMismatch
        | NativeError::InterfaceClaimFailed
        | NativeError::EndpointOpenFailed => DeviceDiscoveryErrorCode::PrerequisiteUnavailable,
        NativeError::EnumerationFailed => DeviceDiscoveryErrorCode::DiscoveryFailed,
        NativeError::Probe(failure) => match failure.kind {
            crate::device::mtp::lifecycle::ProbeFailureKind::CallerCancelled
            | crate::device::mtp::lifecycle::ProbeFailureKind::InvocationDeadline => {
                DeviceDiscoveryErrorCode::Cancelled
            }
            _ => DeviceDiscoveryErrorCode::ProbeUnavailable,
        },
    };
    DeviceDiscoveryError::new(code)
}

#[cfg(test)]
mod tests {
    use super::{SnapshotHost, connection_identity, digest_hex, observation, selector_for_serial};
    use crate::device::mtp::identity::AttachmentIdentity;
    use crate::device::mtp::lifecycle::{
        OperationOutcomes, ProbeEvidence, ProbeFailure, ProbeFailureKind, ProbeOperationOutcome,
        ProbeReport, SdCardMappingState, SessionState, Settlement, TransactionState,
        TransferStatus,
    };
    use crate::device::{
        DeviceIdentityEvidence, DeviceSelector, ResponderContinuityState, StableIdentityProof,
    };
    use crate::engine::Engine;

    #[test]
    fn selector_is_stable_domain_separated_and_does_not_expose_serial() {
        let first = selector_for_serial(0x057e, 0x201d, "fixture-serial")
            .expect("fixed-length selector is valid");
        let repeated = selector_for_serial(0x057e, 0x201d, "fixture-serial")
            .expect("fixed-length selector is valid");
        let other_device = selector_for_serial(0x057e, 0x201e, "fixture-serial")
            .expect("fixed-length selector is valid");

        assert_eq!(first, repeated);
        assert_ne!(first, other_device);
        assert!(first.as_str().starts_with("nscb-usb-v1-"));
        assert!(!first.as_str().contains("fixture-serial"));
    }

    #[test]
    fn connection_identity_changes_when_attachment_generation_changes() {
        let original = AttachmentIdentity {
            registry_entry_id: 1,
            location_id: 2,
            bus_id: "bus-a".to_owned(),
            device_address: 3,
            port_chain: vec![1, 2],
        };
        let mut replacement = original.clone();
        replacement.registry_entry_id += 1;

        assert_ne!(
            connection_identity(&original),
            connection_identity(&replacement)
        );
    }

    #[test]
    fn digest_hex_has_two_lowercase_digits_per_byte() {
        assert_eq!(digest_hex([0x00, 0x0f, 0xa5]), "000fa5");
    }

    #[test]
    fn adapter_observations_keep_responder_continuity_unknown_and_capabilities_unqualified() {
        let selector = DeviceSelector::parse("fixture-selector").unwrap();
        let observation = observation(
            DeviceIdentityEvidence::stable(selector.clone(), StableIdentityProof::AdapterVerified),
            &AttachmentIdentity {
                registry_entry_id: 1,
                location_id: 2,
                bus_id: "bus-a".to_owned(),
                device_address: 3,
                port_chain: vec![1],
            },
            true,
        );
        let host = SnapshotHost {
            observations: vec![observation],
        };

        let negotiation = Engine::new()
            .negotiate_capabilities(&host, &selector)
            .expect("the fixture selector is unique");

        assert_eq!(
            negotiation.responder_continuity(),
            ResponderContinuityState::Unknown
        );
        assert!(negotiation.assessments().iter().all(
            |assessment| assessment.state() != crate::device::DeviceCapabilityState::Qualified
        ));
    }

    #[test]
    fn interface_contention_is_actionable_without_displacing_the_other_client() {
        let error = super::map_native_error(super::NativeError::InterfaceBusy);

        assert_eq!(
            error.code(),
            super::DeviceDiscoveryErrorCode::PrerequisiteUnavailable
        );
        assert!(super::INTERFACE_CONTENTION_DIAGNOSTIC.contains("another_local_mtp_client"));
        assert!(super::INTERFACE_CONTENTION_DIAGNOSTIC.contains("no_client_displaced"));
        assert!(!super::INTERFACE_CONTENTION_DIAGNOSTIC.contains("serial"));
    }

    fn probe_failure(kind: ProbeFailureKind) -> ProbeFailure {
        ProbeFailure {
            kind,
            session_state: SessionState::NotOpened,
            transaction_state: TransactionState::NotStarted,
            close_attempted: false,
            settlement_threshold_exceeded: false,
            cancelled_transfer_settled: false,
            evidence: Box::new(ProbeEvidence::default()),
        }
    }

    fn completed_probe_evidence() -> ProbeEvidence {
        let one = ProbeOperationOutcome {
            attempts: 1,
            completed: 1,
        };
        ProbeEvidence {
            operations: OperationOutcomes {
                get_device_info: one,
                open_session: one,
                get_storage_ids: one,
                get_storage_info: ProbeOperationOutcome {
                    attempts: 2,
                    completed: 2,
                },
                close_session: one,
            },
            storage_count: Some(2),
            sd_card_mapping: SdCardMappingState::Unique,
            matching_storage_entries: 1,
            capacity_bytes: Some(900),
            free_space_bytes: Some(300),
            ..ProbeEvidence::default()
        }
    }

    #[test]
    fn probe_diagnostics_use_success_report_values() {
        let report = ProbeReport {
            sd_card_capacity_bytes: 900,
            sd_card_free_space_bytes: 300,
            storage_count: 2,
            session_state: SessionState::Closed,
            transaction_state: TransactionState::Complete,
            transactions_completed: 6,
            close_attempted: true,
            settlement_threshold_exceeded: false,
            cancelled_transfer_settled: false,
            evidence: completed_probe_evidence(),
        };
        let mut diagnostics = Vec::new();

        super::append_probe_diagnostics(&Ok(report), &mut diagnostics);

        let output = diagnostics.join("\n");
        assert!(output.contains("get_device_info=completed(1/1)"));
        assert!(output.contains("get_storage_info=completed(2/2)"));
        assert!(output.contains("sd_mapping=unique"));
        assert!(output.contains("capacity_bytes=900"));
        assert!(output.contains("free_space_bytes=300"));
        assert!(output.contains("session_state=closed"));
        assert!(output.contains("transaction_state=complete"));
        assert!(output.contains("close_attempted=true"));
        assert!(!output.contains("fixture-serial"));
    }

    #[test]
    fn probe_diagnostics_preserve_failure_settlement_and_threshold_evidence() {
        let mut failure = probe_failure(ProbeFailureKind::InvocationDeadline);
        failure.session_state = SessionState::Unknown;
        failure.transaction_state = TransactionState::Unknown;
        failure.close_attempted = true;
        failure.settlement_threshold_exceeded = true;
        failure.evidence = Box::new(ProbeEvidence {
            operations: OperationOutcomes {
                get_device_info: ProbeOperationOutcome {
                    attempts: 1,
                    completed: 1,
                },
                open_session: ProbeOperationOutcome {
                    attempts: 1,
                    completed: 1,
                },
                get_storage_ids: ProbeOperationOutcome {
                    attempts: 1,
                    completed: 1,
                },
                get_storage_info: ProbeOperationOutcome {
                    attempts: 3,
                    completed: 2,
                },
                ..OperationOutcomes::default()
            },
            storage_count: Some(3),
            sd_card_mapping: SdCardMappingState::Searching,
            matching_storage_entries: 1,
            last_settlement: Some(Settlement {
                elapsed: std::time::Duration::from_millis(5_200),
                within_threshold: false,
                cancellation_requested_against_pending: true,
                terminal_status: Some(TransferStatus::Completed),
            }),
            ..completed_probe_evidence()
        });
        let mut diagnostics = Vec::new();

        super::append_probe_diagnostics(&Err(super::NativeError::Probe(failure)), &mut diagnostics);

        let output = diagnostics.join("\n");
        assert!(output.contains("get_storage_info=partial(2/3)"));
        assert!(output.contains("sd_mapping=search_incomplete"));
        assert!(output.contains("storage_scan=incomplete"));
        assert!(output.contains("matching_storage_entries_observed=1"));
        assert!(output.contains("capacity_bytes=unavailable"));
        assert!(output.contains("free_space_bytes=unavailable"));
        assert!(output.contains("session_state=unknown"));
        assert!(output.contains("settlement_threshold_exceeded=true"));
        assert!(output.contains("elapsed_millis=5200"));
        assert!(output.contains("cancellation_requested_against_pending=true"));
        assert!(output.contains("terminal_status=completed"));
    }

    #[test]
    fn probe_diagnostics_report_ambiguous_match_count_as_a_lower_bound() {
        let mut failure = probe_failure(ProbeFailureKind::AmbiguousSdCardMapping);
        failure.evidence = Box::new(ProbeEvidence {
            sd_card_mapping: SdCardMappingState::Ambiguous,
            matching_storage_entries: 2,
            ..ProbeEvidence::default()
        });
        let mut diagnostics = Vec::new();

        super::append_probe_diagnostics(&Err(super::NativeError::Probe(failure)), &mut diagnostics);

        let output = diagnostics.join("\n");
        assert!(output.contains("storage_scan=stopped_ambiguous"));
        assert!(output.contains("matching_storage_entries_at_least=2"));
    }

    #[test]
    fn nested_probe_cancellation_and_deadline_map_to_the_cancelled_cli_class() {
        for kind in [
            ProbeFailureKind::CallerCancelled,
            ProbeFailureKind::InvocationDeadline,
        ] {
            let error = super::map_native_error(super::NativeError::Probe(probe_failure(kind)));
            assert_eq!(error.code(), super::DeviceDiscoveryErrorCode::Cancelled);
        }

        let error = super::map_native_error(super::NativeError::Probe(probe_failure(
            ProbeFailureKind::UnsupportedOperations,
        )));
        assert_eq!(
            error.code(),
            super::DeviceDiscoveryErrorCode::ProbeUnavailable
        );
    }
}
