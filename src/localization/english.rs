//! English presentation strings for the standalone command-line adapter.

use crate::standalone::history::{HistoryError, JobDetail, JobItem, JobSummary};
use nscb::{
    CapabilityNegotiation, ContainerProbeErrorCode, CopyBatchItemState, CopyBatchResult,
    DeviceCapability, DeviceCapabilityState, DeviceDiscoveryErrorCode, DeviceIdentityState,
    DeviceInspection, DeviceProtocol, DeviceSummary, DeviceTransportKind, EvidenceProvenance,
    InputResolutionErrorCode, InputResolutionResult, InspectionErrorCode, JobState, NcaContentType,
    NcaDistribution, NcaInspection, OperationFailureCode, OperationOutcome, OperationResult,
    ResponderContinuityState, VerificationErrorCode, VerificationLimitation, VerificationProfile,
    VerificationResult,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Deserialize)]
struct Messages {
    usage: String,
    recognition: String,
    recognition_usage: String,
    input_resolution_usage: String,
    input_resolution_success: String,
    input_resolution_errors: HashMap<String, String>,
    recognition_errors: HashMap<String, String>,
    success: SuccessMessages,
    output_failure: String,
    errors: HashMap<String, String>,
}

#[derive(Deserialize)]
struct SuccessMessages {
    one: String,
    other: String,
}

#[derive(Deserialize)]
struct InspectionMessages {
    usage: String,
    preflight_ready: String,
    preflight_provisioning_required: String,
    preflight_unknown: String,
    unsupported_result: String,
    result: String,
    partition: String,
    entry: String,
    content_program: String,
    distribution_game_card: String,
    distribution_download: String,
    errors: HashMap<String, String>,
}

fn messages() -> &'static Messages {
    static MESSAGES: OnceLock<Messages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("../../locales/en.json"))
            .expect("bundled English CLI localization resource must be valid")
    })
}

fn inspection_messages() -> &'static InspectionMessages {
    static MESSAGES: OnceLock<InspectionMessages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("inspection.en.json"))
            .expect("bundled English Inspection localization resource must be valid")
    })
}

#[derive(Deserialize)]
struct VerificationMessages {
    usage: String,
    passed: String,
    failed: String,
    limitations: String,
    profile_full: String,
    profile_structural: String,
    signatures_not_checked: String,
    hash_checks_not_run: String,
    payload_integrity_not_available: String,
    npdm_acid_authenticity_unverified: String,
    authenticity_not_established: String,
    device_write_authorization_not_evaluated: String,
    errors: HashMap<String, String>,
}

fn verification_messages() -> &'static VerificationMessages {
    static MESSAGES: OnceLock<VerificationMessages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("verification.en.json"))
            .expect("bundled English Verification localization resource must be valid")
    })
}

#[derive(Deserialize)]
struct DeviceMessages {
    usage: String,
    empty: String,
    list_entry: String,
    inspection_header: String,
    capability_line: String,
    identity_stable: String,
    identity_connection_only: String,
    identity_ambiguous: String,
    continuity_known: String,
    continuity_unknown: String,
    protocol_mtp: String,
    protocol_unknown: String,
    transport_local_usb: String,
    responder_unknown: String,
    capability_installation: String,
    capability_storage_transfer: String,
    capability_inventory: String,
    capability_dump: String,
    state_observed: String,
    state_qualified: String,
    state_unsupported: String,
    state_unknown: String,
    state_unavailable: String,
    provenance_synthetic: String,
    provenance_native_adapter: String,
    errors: HashMap<String, String>,
}

fn device_messages() -> &'static DeviceMessages {
    static MESSAGES: OnceLock<DeviceMessages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("device.en.json"))
            .expect("bundled English device localization resource must be valid")
    })
}

pub(crate) fn device_usage() -> &'static str {
    &device_messages().usage
}

pub(crate) fn device_error(code: DeviceDiscoveryErrorCode) -> &'static str {
    device_messages()
        .errors
        .get(code.as_str())
        .expect("every device discovery error code must have an English CLI message")
}

pub(crate) fn device_list(devices: &[DeviceSummary]) -> String {
    let messages = device_messages();
    if devices.is_empty() {
        return messages.empty.clone();
    }

    devices
        .iter()
        .map(|device| {
            let selector = device
                .selector()
                .map(nscb::DeviceSelector::as_str)
                .unwrap_or("[identity unavailable]");
            let mut line = interpolate(
                &messages.list_entry,
                &[
                    ("selector", selector),
                    ("identity", identity_label(device.identity_state())),
                    (
                        "continuity",
                        responder_continuity_label(device.responder_continuity()),
                    ),
                    ("protocol", protocol_label(device.protocol())),
                    ("transport", transport_label(device.transport())),
                ],
            );
            append_capability_lines(&mut line, device.capabilities());
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn device_inspection(inspection: &DeviceInspection) -> String {
    let messages = device_messages();
    let responder = inspection.responder();
    let responder_label = match responder.version() {
        Some(version) if !version.is_empty() => format!("{} ({version})", responder.name()),
        _ if responder.name().is_empty() => messages.responder_unknown.clone(),
        _ => responder.name().to_owned(),
    };
    let mut output = interpolate(
        &messages.inspection_header,
        &[
            ("selector", inspection.selector().as_str()),
            ("responder", &responder_label),
            (
                "continuity",
                responder_continuity_label(inspection.responder_continuity()),
            ),
            ("protocol", protocol_label(inspection.protocol())),
            ("transport", transport_label(inspection.transport())),
        ],
    );
    append_capability_lines(&mut output, inspection.capabilities());
    output
}

fn append_capability_lines(output: &mut String, negotiation: &CapabilityNegotiation) {
    let messages = device_messages();
    for assessment in negotiation.assessments() {
        output.push('\n');
        output.push_str(&interpolate(
            &messages.capability_line,
            &[
                ("capability", capability_label(assessment.capability())),
                ("state", state_label(assessment.state())),
                (
                    "provenance",
                    assessment.provenance().map(provenance_label).unwrap_or(""),
                ),
            ],
        ));
    }
}

fn identity_label(identity: DeviceIdentityState) -> &'static str {
    let messages = device_messages();
    match identity {
        DeviceIdentityState::Stable => &messages.identity_stable,
        DeviceIdentityState::ConnectionOnly => &messages.identity_connection_only,
        DeviceIdentityState::Ambiguous => &messages.identity_ambiguous,
    }
}

fn responder_continuity_label(state: ResponderContinuityState) -> &'static str {
    let messages = device_messages();
    match state {
        ResponderContinuityState::Known => &messages.continuity_known,
        ResponderContinuityState::Unknown => &messages.continuity_unknown,
    }
}

fn protocol_label(protocol: DeviceProtocol) -> &'static str {
    let messages = device_messages();
    match protocol {
        DeviceProtocol::Mtp => &messages.protocol_mtp,
        DeviceProtocol::Unknown => &messages.protocol_unknown,
    }
}

fn transport_label(transport: DeviceTransportKind) -> &'static str {
    match transport {
        DeviceTransportKind::LocalUsb => &device_messages().transport_local_usb,
    }
}

fn capability_label(capability: DeviceCapability) -> &'static str {
    let messages = device_messages();
    match capability {
        DeviceCapability::Installation => &messages.capability_installation,
        DeviceCapability::StorageTransfer => &messages.capability_storage_transfer,
        DeviceCapability::Inventory => &messages.capability_inventory,
        DeviceCapability::Dump => &messages.capability_dump,
    }
}

fn state_label(state: DeviceCapabilityState) -> &'static str {
    let messages = device_messages();
    match state {
        DeviceCapabilityState::Observed => &messages.state_observed,
        DeviceCapabilityState::Qualified => &messages.state_qualified,
        DeviceCapabilityState::Unsupported => &messages.state_unsupported,
        DeviceCapabilityState::Unknown => &messages.state_unknown,
        DeviceCapabilityState::Unavailable => &messages.state_unavailable,
    }
}

fn provenance_label(provenance: EvidenceProvenance) -> &'static str {
    let messages = device_messages();
    match provenance {
        EvidenceProvenance::Synthetic => &messages.provenance_synthetic,
        EvidenceProvenance::NativeAdapter => &messages.provenance_native_adapter,
    }
}

#[derive(Deserialize)]
struct CopyMessages {
    usage: String,
    batch_usage: String,
    batch_output_directory_unavailable: String,
    batch_item_singular: String,
    batch_item_plural: String,
    batch_succeeded: String,
    batch_completed_with_issues: String,
    batch_cancelled: String,
    batch_failed: String,
    batch_job_id: String,
    batch_failure: String,
    succeeded_copied: String,
    succeeded_skipped: String,
    succeeded_already_up_to_date: String,
    cancelled: String,
    failed: String,
    cleanup_warning: String,
    cleanup_artifacts_heading: String,
    signal_failure: String,
    internal_failure: String,
    unknown_error: String,
    history_error: String,
    errors: HashMap<String, String>,
}

#[derive(Deserialize)]
struct XciTrimMessages {
    usage: String,
    trimmed: String,
    already_trimmed: String,
    cancelled: String,
    failed: String,
    cleanup_warning: String,
    cleanup_artifacts_heading: String,
    signal_failure: String,
    internal_failure: String,
    unknown_error: String,
    errors: HashMap<String, String>,
}

#[derive(Deserialize)]
struct SplitMessages {
    usage: String,
    created: String,
    already_up_to_date: String,
    skipped: String,
    cancelled: String,
    failed: String,
    internal_failure: String,
    unknown_error: String,
    cleanup_warning: String,
    recovery_bundle: String,
}

#[derive(Deserialize)]
struct SplitFinalizationMessages {
    usage: String,
    error: String,
}

fn copy_messages() -> &'static CopyMessages {
    static MESSAGES: OnceLock<CopyMessages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("copy.en.json"))
            .expect("bundled English copy-through localization resource must be valid")
    })
}

fn xci_trim_messages() -> &'static XciTrimMessages {
    static MESSAGES: OnceLock<XciTrimMessages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("xci_trim.en.json"))
            .expect("bundled English XCI trim localization resource must be valid")
    })
}

fn split_messages() -> &'static SplitMessages {
    static MESSAGES: OnceLock<SplitMessages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("split.en.json"))
            .expect("bundled English Split localization resource must be valid")
    })
}

fn split_finalization_messages() -> &'static SplitFinalizationMessages {
    static MESSAGES: OnceLock<SplitFinalizationMessages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("split_finalization.en.json"))
            .expect("bundled English Split finalization localization resource must be valid")
    })
}

#[derive(Deserialize)]
struct HistoryMessages {
    list_empty: String,
    list_row: String,
    show: String,
    destination_row: String,
    workspace_row: String,
    show_item: String,
    terminal_not_recorded: String,
    independent_batch_source: String,
    not_assigned: String,
    clear_result: String,
    unknown_state: String,
    states: HashMap<String, String>,
    failures: HashMap<String, String>,
    errors: HashMap<String, String>,
}

fn history_messages() -> &'static HistoryMessages {
    static MESSAGES: OnceLock<HistoryMessages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("history.en.json"))
            .expect("bundled English Job history localization resource must be valid")
    })
}

pub(crate) fn copy_usage() -> &'static str {
    &copy_messages().usage
}

pub(crate) fn xci_trim_usage() -> &'static str {
    &xci_trim_messages().usage
}

pub(crate) fn xci_trim_signal_failure() -> &'static str {
    &xci_trim_messages().signal_failure
}

pub(crate) fn xci_trim_internal_failure() -> &'static str {
    &xci_trim_messages().internal_failure
}

pub(crate) fn copy_batch_usage() -> &'static str {
    &copy_messages().batch_usage
}

pub(crate) fn copy_batch_output_directory_unavailable() -> &'static str {
    &copy_messages().batch_output_directory_unavailable
}

pub(crate) fn copy_batch_result(result: &CopyBatchResult) -> String {
    let succeeded = result
        .items()
        .iter()
        .filter(|item| {
            matches!(
                item.state(),
                CopyBatchItemState::Succeeded | CopyBatchItemState::Skipped
            )
        })
        .count();
    let failed = result
        .items()
        .iter()
        .filter(|item| {
            matches!(
                item.state(),
                CopyBatchItemState::PreflightFailed
                    | CopyBatchItemState::Failed
                    | CopyBatchItemState::Uncertain
            )
        })
        .count();
    let cancelled = result
        .items()
        .iter()
        .filter(|item| item.state() == CopyBatchItemState::Cancelled)
        .count();
    let not_started = result
        .items()
        .iter()
        .filter(|item| item.state() == CopyBatchItemState::NotStarted)
        .count();
    let messages = copy_messages();
    let template = match result.state() {
        JobState::Succeeded => &messages.batch_succeeded,
        JobState::CompletedWithIssues => &messages.batch_completed_with_issues,
        JobState::Cancelled => &messages.batch_cancelled,
        _ => &messages.batch_failed,
    };
    let total_items = result.items().len();
    let total = total_items.to_string();
    let item_label = copy_batch_item_label(total_items, messages);
    let succeeded = succeeded.to_string();
    let failed = failed.to_string();
    let not_started = not_started.to_string();
    let cancelled = cancelled.to_string();
    interpolate(
        template,
        &[
            ("total", total.as_str()),
            ("item_label", item_label),
            ("succeeded", succeeded.as_str()),
            ("failed", failed.as_str()),
            ("not_started", not_started.as_str()),
            ("cancelled", cancelled.as_str()),
        ],
    )
}

fn copy_batch_item_label(total_items: usize, messages: &CopyMessages) -> &str {
    if total_items == 1 {
        &messages.batch_item_singular
    } else {
        &messages.batch_item_plural
    }
}

pub(crate) fn copy_batch_human_result(result: &CopyBatchResult, job_id: Option<&str>) -> String {
    let messages = copy_messages();
    let mut output = copy_batch_result(result);
    if let Some(job_id) = job_id {
        output.push('\n');
        output.push_str(&messages.batch_job_id.replace("{job_id}", job_id));
    }
    if result.state() == JobState::Failed
        && let Some(failure) = result.failure()
    {
        output.push('\n');
        output.push_str(
            &messages
                .batch_failure
                .replace("{reason}", copy_error(failure.code())),
        );
    }
    output
}

pub(crate) fn jobs_usage() -> &'static str {
    &standalone_config_messages().jobs_usage
}

/// Returns the localized message shown when no historical Jobs are available.
pub(crate) fn jobs_list_empty() -> &'static str {
    &history_messages().list_empty
}

/// Formats one human Job-history summary without exposing stored state tokens
/// or failure codes.
pub(crate) fn jobs_list_row(job: &JobSummary) -> String {
    let state = history_state_label(&job.state);
    let failure = job
        .failure_code
        .as_deref()
        .map(history_failure_label)
        .unwrap_or("");
    interpolate(
        &history_messages().list_row,
        &[
            ("job_id", &job.job_id),
            ("state", state),
            ("admitted_at", &job.admitted_at),
            ("failure", failure),
        ],
    )
}

/// Formats a human Job-history header with publication rows when they exist.
pub(crate) fn jobs_show(job: &JobDetail) -> String {
    let messages = history_messages();
    let state = history_state_label(&job.state);
    let terminal = job
        .terminal_at
        .as_deref()
        .unwrap_or(&messages.terminal_not_recorded);
    let fields = vec![
        ("job_id", job.job_id.as_str()),
        ("state", state),
        ("admitted_at", job.admitted_at.as_str()),
        ("terminal_at", terminal),
        (
            "source",
            job.source
                .as_deref()
                .unwrap_or(&messages.independent_batch_source),
        ),
    ];
    let mut rows = vec![interpolate(&messages.show, &fields)];
    rows.extend(publication_history_rows(
        job.destination.as_deref(),
        job.workspace.as_deref(),
    ));
    rows.join("\n")
}

fn publication_history_rows(destination: Option<&str>, workspace: Option<&str>) -> Vec<String> {
    let messages = history_messages();
    let mut rows = Vec::with_capacity(2);
    if let Some(destination) = destination {
        rows.push(interpolate(
            &messages.destination_row,
            &[("destination", destination)],
        ));
    }
    if let Some(workspace) = workspace {
        rows.push(interpolate(
            &messages.workspace_row,
            &[("workspace", workspace)],
        ));
    }
    rows
}

/// Formats one human Job-history item without exposing its stored state token.
pub(crate) fn jobs_show_item(item: &JobItem) -> String {
    let messages = history_messages();
    interpolate(
        &messages.show_item,
        &[
            ("item_key", &item.item_key),
            ("state", history_state_label(&item.state)),
            ("source", &item.source),
            (
                "destination",
                item.destination
                    .as_deref()
                    .unwrap_or(&messages.not_assigned),
            ),
        ],
    )
}

/// Formats the human summary emitted after terminal Job records are cleared.
pub(crate) fn jobs_clear_result(deleted: usize) -> String {
    let deleted = deleted.to_string();
    interpolate(
        &history_messages().clear_result,
        &[("deleted", deleted.as_str())],
    )
}

/// Returns the localized presentation for one stable Job-history error.
pub(crate) fn jobs_error(error: HistoryError) -> &'static str {
    history_messages()
        .errors
        .get(error.code())
        .map(String::as_str)
        .expect("every Job history error code must have an English CLI message")
}

fn history_state_label(state: &str) -> &'static str {
    let messages = history_messages();
    messages
        .states
        .get(state)
        .map(String::as_str)
        .unwrap_or(&messages.unknown_state)
}

fn history_failure_label(code: &str) -> &'static str {
    history_messages()
        .failures
        .get(code)
        .map(String::as_str)
        .unwrap_or_else(|| copy_error_message(code))
}

pub(crate) fn copy_error_message(code: &str) -> &'static str {
    let messages = copy_messages();
    messages
        .errors
        .get(code)
        .map(String::as_str)
        .unwrap_or(&messages.unknown_error)
}

pub(crate) fn copy_error(code: OperationFailureCode) -> &'static str {
    copy_error_message(code.as_str())
}

pub(crate) fn xci_trim_error_message(code: &str) -> &'static str {
    let messages = xci_trim_messages();
    messages
        .errors
        .get(code)
        .or_else(|| copy_messages().errors.get(code))
        .map(String::as_str)
        .unwrap_or(&messages.unknown_error)
}

pub(crate) fn xci_trim_error(code: OperationFailureCode) -> &'static str {
    xci_trim_error_message(code.as_str())
}

pub(crate) fn copy_signal_failure() -> &'static str {
    &copy_messages().signal_failure
}

pub(crate) fn copy_internal_failure() -> &'static str {
    &copy_messages().internal_failure
}

/// Explains a standalone history failure without changing the authoritative
/// filesystem result or implying that a retry is automatically safe.
pub(crate) fn copy_history_error(code: &'static str) -> &'static str {
    standalone_history_error(code)
}

pub(crate) fn xci_trim_history_error(code: &'static str) -> &'static str {
    standalone_history_error(code)
}

fn standalone_history_error(code: &'static str) -> &'static str {
    if code == "job_history_completion_failed" {
        history_messages()
            .errors
            .get(code)
            .map(String::as_str)
            .unwrap_or(&copy_messages().history_error)
    } else {
        &copy_messages().history_error
    }
}

/// Formats a human copy result and, when cleanup evidence is retained, lists
/// complete artifact records so a user can reconcile their paths and identities.
pub(crate) fn copy_result(result: &OperationResult) -> String {
    let messages = copy_messages();
    let mut message = match result.state() {
        JobState::Succeeded => match result.outcome() {
            Some(OperationOutcome::AlreadyUpToDate) => {
                messages.succeeded_already_up_to_date.clone()
            }
            Some(OperationOutcome::Skipped) => messages.succeeded_skipped.clone(),
            _ => messages.succeeded_copied.clone(),
        },
        JobState::Cancelled => messages.cancelled.clone(),
        JobState::Failed => messages.failed.replace(
            "{code}",
            result
                .failure()
                .map(|failure| copy_error(failure.code()))
                .unwrap_or(&messages.internal_failure),
        ),
        _ => messages.unknown_error.clone(),
    };
    if result.cleanup_artifact_retained() {
        message.push(' ');
        message.push_str(&messages.cleanup_warning);
        message.push('\n');
        message.push_str(&messages.cleanup_artifacts_heading);
        for artifact in result.artifacts() {
            message.push_str("\n  artifact: ");
            match serde_json::to_string(artifact) {
                Ok(record) => message.push_str(&record),
                Err(_) => message.push_str(&format!("{artifact:?}")),
            }
        }
    }
    message
}

pub(crate) fn xci_trim_result(result: &OperationResult) -> String {
    let messages = xci_trim_messages();
    let mut message = match result.state() {
        JobState::Succeeded => match result.outcome() {
            Some(OperationOutcome::Trimmed) => messages.trimmed.clone(),
            Some(OperationOutcome::AlreadyTrimmed) => messages.already_trimmed.clone(),
            _ => messages.unknown_error.clone(),
        },
        JobState::Cancelled => messages.cancelled.clone(),
        JobState::Failed => messages.failed.replace(
            "{reason}",
            result
                .failure()
                .map(|failure| xci_trim_error(failure.code()))
                .unwrap_or(&messages.internal_failure),
        ),
        _ => messages.unknown_error.clone(),
    };
    if result.cleanup_artifact_retained() {
        message.push(' ');
        message.push_str(&messages.cleanup_warning);
        message.push('\n');
        message.push_str(&messages.cleanup_artifacts_heading);
        for artifact in result.artifacts() {
            message.push_str("\n  artifact: ");
            match serde_json::to_string(artifact) {
                Ok(record) => message.push_str(&record),
                Err(_) => message.push_str(&format!("{artifact:?}")),
            }
        }
    }
    message
}

pub(crate) fn split_usage() -> &'static str {
    &split_messages().usage
}

pub(crate) fn split_finalization_usage() -> &'static str {
    &split_finalization_messages().usage
}

pub(crate) fn split_finalization_error(manifest_consistency: &str, code: &str) -> String {
    interpolate(
        &split_finalization_messages().error,
        &[
            ("manifest_consistency", manifest_consistency),
            ("error", code),
        ],
    )
}

pub(crate) fn split_error_message(code: &str) -> &'static str {
    copy_error_message(code)
}

pub(crate) fn split_signal_failure() -> &'static str {
    &split_messages().internal_failure
}

pub(crate) fn split_internal_failure() -> &'static str {
    &split_messages().internal_failure
}

/// Formats the terminal result of a Split job, including its canonical resolver path.
pub(crate) fn split_result(result: &OperationResult) -> String {
    let messages = split_messages();
    let paths = result.split_output_paths();
    let mut message = match result.state() {
        JobState::Succeeded => match result.outcome() {
            Some(OperationOutcome::AlreadyUpToDate) => messages.already_up_to_date.clone(),
            Some(OperationOutcome::Skipped) => messages.skipped.clone(),
            _ => messages.created.clone(),
        },
        JobState::Cancelled => messages.cancelled.clone(),
        JobState::Failed => messages.failed.replace(
            "{code}",
            result
                .failure()
                .map(|failure| copy_error(failure.code()))
                .unwrap_or(&messages.internal_failure),
        ),
        _ => messages.unknown_error.clone(),
    };
    if let Some(paths) = paths {
        message = message
            .replace("{bundle}", &paths.bundle_directory().display().to_string())
            .replace(
                "{canonical}",
                &paths.canonical_directory().display().to_string(),
            )
            .replace("{manifest}", &paths.manifest_path().display().to_string());
        if let Some(recovery) = paths.recovery_bundle_directory() {
            message.push(' ');
            message.push_str(
                &messages
                    .recovery_bundle
                    .replace("{path}", &recovery.display().to_string()),
            );
        }
    }
    if result.cleanup_artifact_retained() {
        message.push(' ');
        message.push_str(&messages.cleanup_warning);
    }
    if let Some(status) = result.split_archive_attribute_status() {
        message.push_str(&split_archive_attribute_suffix(status));
    }
    message
}

fn split_archive_attribute_suffix(
    status: nscb::split_finalization::SplitArchiveAttributeStatus,
) -> String {
    format!(" archive attribute: {}", status.as_str())
}

#[cfg(test)]
mod archive_attribute_tests {
    use super::split_archive_attribute_suffix;
    use nscb::split_finalization::SplitArchiveAttributeStatus;

    #[test]
    fn archive_attribute_failure_keeps_its_specific_human_label() {
        assert_eq!(
            split_archive_attribute_suffix(SplitArchiveAttributeStatus::AttributeReadFailed),
            " archive attribute: attribute_read_failed"
        );
    }
}

pub(crate) fn inspection_usage() -> &'static str {
    &inspection_messages().usage
}

pub(crate) fn inspection_preflight_ready() -> &'static str {
    &inspection_messages().preflight_ready
}

pub(crate) fn inspection_preflight_provisioning_required() -> &'static str {
    &inspection_messages().preflight_provisioning_required
}

pub(crate) fn inspection_preflight_unknown() -> &'static str {
    &inspection_messages().preflight_unknown
}

pub(crate) fn inspection_unsupported_result() -> &'static str {
    &inspection_messages().unsupported_result
}

pub(crate) fn inspection_error(code: InspectionErrorCode) -> &'static str {
    inspection_messages()
        .errors
        .get(code.as_str())
        .expect("every Inspection error code must have an English CLI message")
}

pub(crate) fn inspection_result(result: &NcaInspection) -> String {
    let messages = inspection_messages();
    let content_type = match result.content_type {
        NcaContentType::Program => &messages.content_program,
        _ => &messages.content_program,
    };
    let distribution = match result.distribution {
        NcaDistribution::GameCard => &messages.distribution_game_card,
        NcaDistribution::Download => &messages.distribution_download,
        _ => &messages.distribution_download,
    };
    let mut output = messages
        .result
        .replace("{content_type}", content_type)
        .replace("{distribution}", distribution)
        .replace("{program_id}", &result.program_id.to_hex())
        .replace("{key_generation}", &result.key_generation.to_string())
        .replace(
            "{signature_generation}",
            &result.signature_generation.to_string(),
        )
        .replace("{size}", &result.declared_size.to_string());
    for partition in &result.partitions {
        output.push('\n');
        output.push_str(
            &messages
                .partition
                .replace("{index}", &partition.index.to_string())
                .replace("{size}", &partition.size.to_string())
                .replace("{offset}", &format!("{:x}", partition.offset))
                .replace("{entry_count}", &partition.entries.len().to_string()),
        );
        for entry in &partition.entries {
            output.push('\n');
            output.push_str(
                &messages
                    .entry
                    .replace("{path}", &entry.path)
                    .replace("{size}", &entry.size.to_string()),
            );
        }
    }
    output
}

pub(crate) fn usage() -> &'static str {
    &messages().usage
}

pub(crate) fn success(entry_count: usize, payload_offset: u64) -> String {
    let template = if entry_count == 1 {
        &messages().success.one
    } else {
        &messages().success.other
    };
    template
        .replace("{entry_count}", &entry_count.to_string())
        .replace("{payload_offset}", &payload_offset.to_string())
}

pub(crate) fn error_message(code: ContainerProbeErrorCode) -> &'static str {
    messages()
        .errors
        .get(code.as_str())
        .expect("every Container Probe error code must have an English CLI message")
}

pub(crate) fn output_failure() -> &'static str {
    &messages().output_failure
}

/// Renders sanitized recognition facts with bundled presentation text.
pub(crate) fn recognition(result: &nscb::ContentRecognitionResult) -> String {
    let value = serde_json::to_value(result).expect("recognition facts serialize");
    messages()
        .recognition
        .replace(
            "{outcome}",
            value["recognition"]["outcome"]
                .as_str()
                .unwrap_or("unknown"),
        )
        .replace(
            "{family}",
            value["recognition"]["family"]
                .as_str()
                .unwrap_or("not_established"),
        )
        .replace(
            "{compression}",
            value["recognition"]["compression_variant"]
                .as_str()
                .unwrap_or("not_established"),
        )
        .replace(
            "{eligibility}",
            value["package_structure_eligibility"]
                .as_str()
                .unwrap_or("not_established"),
        )
        .replace(
            "{extension}",
            value["extension_observation"]
                .as_str()
                .unwrap_or("unrecognized"),
        )
}
/// Returns a localized sanitized recognition error.
pub(crate) fn recognition_error(code: nscb::ContentRecognitionErrorCode) -> &'static str {
    messages()
        .recognition_errors
        .get(code.as_str())
        .expect("recognition error message")
}

/// Renders the number of logical inputs and physical segments resolved.
pub(crate) fn input_resolution_success(result: &InputResolutionResult) -> String {
    let segment_count: usize = result.inputs.iter().map(|input| input.segments.len()).sum();
    messages()
        .input_resolution_success
        .replace("{input_count}", &result.inputs.len().to_string())
        .replace("{segment_count}", &segment_count.to_string())
}

/// Returns a sanitized English message for an input-resolution error.
pub(crate) fn input_resolution_error(code: InputResolutionErrorCode) -> &'static str {
    messages()
        .input_resolution_errors
        .get(code.as_str())
        .expect("every input-resolution error code must have an English CLI message")
}

/// Returns the input-resolution command syntax.
pub(crate) fn input_resolution_usage() -> &'static str {
    &messages().input_resolution_usage
}

pub(crate) fn recognition_usage() -> &'static str {
    &messages().recognition_usage
}

/// Returns the Verification command syntax.
pub(crate) fn verification_usage() -> &'static str {
    &verification_messages().usage
}

/// Returns the localized message for one Verification failure category.
pub(crate) fn verification_error(code: VerificationErrorCode) -> &'static str {
    verification_messages()
        .errors
        .get(code.as_str())
        .expect("every Verification error code must have an English CLI message")
}

/// Formats one completed Verification for human readers.
///
/// The limitations line is always present so a passing Full result cannot be
/// read as proof of payload integrity, authenticity, or device-write
/// authorization.
pub(crate) fn verification_result(result: &VerificationResult) -> String {
    let messages = verification_messages();
    let profile = match result.profile {
        VerificationProfile::Full => &messages.profile_full,
        VerificationProfile::Structural => &messages.profile_structural,
        _ => &messages.profile_full,
    };
    let required = result
        .checks
        .iter()
        .filter(|check| check.outcome == nscb::CheckOutcome::Passed)
        .count();
    let not_applicable = result
        .checks
        .iter()
        .filter(|check| check.outcome == nscb::CheckOutcome::NotApplicable)
        .count();
    let failures = result
        .checks
        .iter()
        .filter(|check| check.outcome == nscb::CheckOutcome::Failed)
        .map(|check| match check.partition {
            Some(partition) => format!("{} (partition {partition})", check.id.as_str()),
            None => check.id.as_str().to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ");
    let message = if failures.is_empty() {
        messages
            .passed
            .replace("{profile}", profile)
            .replace("{required}", &required.to_string())
            .replace("{not_applicable}", &not_applicable.to_string())
    } else {
        messages
            .failed
            .replace("{profile}", profile)
            .replace("{failures}", &failures)
    };
    let limitations = result
        .limitations
        .iter()
        .map(|limitation| {
            let text = match limitation {
                VerificationLimitation::SignaturesNotChecked => &messages.signatures_not_checked,
                VerificationLimitation::HashChecksNotRun => &messages.hash_checks_not_run,
                VerificationLimitation::PayloadIntegrityNotAvailable => {
                    &messages.payload_integrity_not_available
                }
                VerificationLimitation::NpdmAcidAuthenticityUnverified => {
                    &messages.npdm_acid_authenticity_unverified
                }
                VerificationLimitation::AuthenticityNotEstablished => {
                    &messages.authenticity_not_established
                }
                VerificationLimitation::DeviceWriteAuthorizationNotEvaluated => {
                    &messages.device_write_authorization_not_evaluated
                }
                _ => &messages.authenticity_not_established,
            };
            text.as_str()
        })
        .collect::<Vec<_>>()
        .join("; ");
    format!(
        "{message}\n{}",
        messages.limitations.replace("{limitations}", &limitations)
    )
}

#[derive(Deserialize)]
struct StandaloneConfigMessages {
    global_help: String,
    global_version: String,
    config_usage: String,
    jobs_usage: String,
    config_path: String,
    config_show_header: String,
    config_show_value: String,
    config_updated: String,
    config_reset: String,
    keys_usage: String,
    keys_set: String,
    keys_errors: HashMap<String, String>,
    config_errors: HashMap<String, String>,
}

fn standalone_config_messages() -> &'static StandaloneConfigMessages {
    static MESSAGES: OnceLock<StandaloneConfigMessages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("config.en.json"))
            .expect("bundled English standalone-configuration resource must be valid")
    })
}

pub(crate) fn global_help() -> &'static str {
    &standalone_config_messages().global_help
}

pub(crate) fn global_version(version: &str) -> String {
    standalone_config_messages()
        .global_version
        .replace("{version}", version)
}

pub(crate) fn config_usage() -> &'static str {
    &standalone_config_messages().config_usage
}

pub(crate) fn config_path(path: &str) -> String {
    standalone_config_messages()
        .config_path
        .replace("{path}", path)
}

pub(crate) fn config_show_header(path: &str, schema_version: i64) -> String {
    let schema_version = schema_version.to_string();
    interpolate(
        &standalone_config_messages().config_show_header,
        &[("path", path), ("schema_version", &schema_version)],
    )
}

/// Replaces named placeholders while scanning only the original template.
///
/// Each value is copied directly into the output, so braces or placeholder-like
/// text in a substituted value remain literal instead of being interpreted by
/// a later replacement pass.
fn interpolate(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut rendered = String::with_capacity(template.len());
    let mut cursor = 0;

    while cursor < template.len() {
        let Some(relative_open) = template[cursor..].find('{') else {
            rendered.push_str(&template[cursor..]);
            break;
        };
        let open = cursor + relative_open;
        rendered.push_str(&template[cursor..open]);

        let Some(relative_close) = template[open + 1..].find('}') else {
            rendered.push_str(&template[open..]);
            break;
        };
        let close = open + 1 + relative_close;
        let key = &template[open + 1..close];
        if let Some((_, value)) = replacements
            .iter()
            .find(|(placeholder, _)| *placeholder == key)
        {
            rendered.push_str(value);
        } else {
            rendered.push_str(&template[open..=close]);
        }
        cursor = close + 1;
    }

    rendered
}

pub(crate) fn config_show_value(name: &str, value: &str, source: &str) -> String {
    interpolate(
        &standalone_config_messages().config_show_value,
        &[("name", name), ("value", value), ("source", source)],
    )
}

pub(crate) fn config_updated(path: &str, name: &str, value: &str) -> String {
    interpolate(
        &standalone_config_messages().config_updated,
        &[("path", path), ("name", name), ("value", value)],
    )
}

pub(crate) fn config_reset(path: &str) -> String {
    standalone_config_messages()
        .config_reset
        .replace("{path}", path)
}

pub(crate) fn keys_usage() -> &'static str {
    &standalone_config_messages().keys_usage
}

pub(crate) fn keys_set(path: &str) -> String {
    standalone_config_messages()
        .keys_set
        .replace("{path}", path)
}

pub(crate) fn keys_error(code: &str) -> &str {
    standalone_config_messages()
        .keys_errors
        .get(code)
        .map(String::as_str)
        .unwrap_or("The key-file update failed.")
}

pub(crate) fn config_error(code: &str) -> &str {
    standalone_config_messages()
        .config_errors
        .get(code)
        .map(String::as_str)
        .unwrap_or("The standalone configuration operation failed.")
}

#[cfg(test)]
mod tests {
    use super::{error_message, success, usage};
    use crate::standalone::history::HistoryError;
    use nscb::{
        ContainerProbeErrorCode as Code, InputResolutionErrorCode as InputCode,
        OperationFailureCode,
    };

    #[test]
    fn interpolation_scans_only_the_original_template() {
        assert_eq!(
            super::interpolate(
                " {name} = {value} ({source})",
                &[
                    ("name", "translation.note"),
                    ("value", "{source}"),
                    ("source", "file"),
                ],
            ),
            " translation.note = {source} (file)"
        );
        assert_eq!(
            super::interpolate("{known} {unknown} {unclosed", &[("known", "value")]),
            "value {unknown} {unclosed"
        );
        assert_eq!(super::interpolate("plain", &[]), "plain");
    }

    #[test]
    fn copy_error_uses_localized_fallback_for_an_unknown_code() {
        assert_eq!(
            super::copy_error_message("future_unknown_code"),
            "An unrecognized operation failure occurred."
        );
    }

    #[test]
    fn copy_resource_localizes_every_public_operation_failure_code() {
        let codes = [
            OperationFailureCode::EmptyBatch,
            OperationFailureCode::EmptySelection,
            OperationFailureCode::DuplicateInput,
            OperationFailureCode::DestinationCollision,
            OperationFailureCode::SourceUnavailable,
            OperationFailureCode::SplitInputUnsupported,
            OperationFailureCode::SplitSourceSizeUnsupported,
            OperationFailureCode::SplitReplacementUnsupported,
            OperationFailureCode::SplitTrustUnavailable,
            OperationFailureCode::SourceChanged,
            OperationFailureCode::StalePlan,
            OperationFailureCode::WorkspaceUnavailable,
            OperationFailureCode::DestinationUnavailable,
            OperationFailureCode::DestinationConflict,
            OperationFailureCode::DestinationBusy,
            OperationFailureCode::DestinationChanged,
            OperationFailureCode::UnsafePath,
            OperationFailureCode::UnsupportedCapability,
            OperationFailureCode::InsufficientStorage,
            OperationFailureCode::Busy,
            OperationFailureCode::EventConsumerUnavailable,
            OperationFailureCode::SessionUnavailable,
            OperationFailureCode::Cancelled,
            OperationFailureCode::WriteFailed,
            OperationFailureCode::ValidationFailed,
            OperationFailureCode::PublicationFailed,
            OperationFailureCode::PublicationUncertain,
            OperationFailureCode::CleanupIncomplete,
            OperationFailureCode::CheckpointFailed,
        ];
        for code in codes {
            let message = super::copy_error(code);
            assert_ne!(
                message,
                super::copy_error_message("future_unknown_code"),
                "missing English copy error for {code}"
            );
        }
    }

    #[test]
    fn history_resource_contains_a_message_for_every_stable_error_code() {
        let errors = [
            HistoryError::DirectoryUnavailable,
            HistoryError::OpenFailed,
            HistoryError::Corrupt,
            HistoryError::VersionUnsupported,
            HistoryError::MigrationFailed,
            HistoryError::BackupFailed,
            HistoryError::LockFailed,
            HistoryError::AdmissionFailed,
            HistoryError::CompletionFailed,
            HistoryError::QueryFailed,
            HistoryError::PathUnrepresentable,
            HistoryError::UnknownJob,
            HistoryError::ActiveJob,
            HistoryError::IneligibleJob,
            HistoryError::UnsupportedFailedItems,
            HistoryError::NoFailedItems,
        ];
        for error in errors {
            let message = super::jobs_error(error);
            assert!(!message.is_empty(), "missing message for {error:?}");
            assert!(!message.contains(error.code()), "{message}");
        }
    }

    #[test]
    fn history_human_labels_hide_stored_tokens_and_use_localized_fallbacks() {
        assert_eq!(super::history_state_label("succeeded"), "Succeeded");
        assert_eq!(super::history_state_label("future_state"), "Unknown state");
        assert_eq!(
            super::history_failure_label("interrupted"),
            "Interrupted before completion; inspect the recorded evidence before retrying."
        );
        assert_eq!(
            super::history_failure_label("future_unknown_code"),
            "An unrecognized operation failure occurred."
        );
        assert_eq!(
            super::copy_history_error("job_history_unavailable"),
            "The standalone Job history could not be updated. The reported operation result and filesystem evidence remain unchanged; inspect them before retrying."
        );
        let messages = super::history_messages();
        assert_eq!(
            messages.independent_batch_source,
            "Independent batch (item sources below)"
        );
        assert_eq!(messages.not_assigned, "Not assigned");
    }

    #[test]
    fn history_resource_labels_cover_every_persisted_job_and_item_state() {
        let states = [
            ("admitted", "Admitted"),
            ("running", "Running"),
            ("planned", "Planned"),
            ("succeeded", "Succeeded"),
            ("completed_with_issues", "Completed with issues"),
            ("failed", "Failed"),
            ("skipped", "Skipped"),
            ("uncertain", "Uncertain"),
            ("cancelled", "Cancelled"),
            ("interrupted", "Interrupted"),
            ("not_started", "Not started"),
        ];

        for (state, expected) in states {
            assert_eq!(
                super::history_state_label(state),
                expected,
                "missing or incorrect human label for persisted state {state}"
            );
        }
    }

    #[test]
    fn copy_batch_item_labels_come_from_localization_resources() {
        let messages = super::copy_messages();
        assert_eq!(super::copy_batch_item_label(1, messages), "item");
        assert_eq!(super::copy_batch_item_label(2, messages), "items");
    }

    #[test]
    fn resource_contains_a_message_for_every_stable_error_code() {
        let codes = [
            Code::UnsupportedFormat,
            Code::TruncatedInput,
            Code::InvalidHeader,
            Code::InvalidStringTable,
            Code::InvalidEntry,
            Code::LimitExceeded,
            Code::NameTooLong,
            Code::InputUnavailable,
            Code::ResourceLimitExceeded,
        ];

        for code in codes {
            assert!(
                !error_message(code).is_empty(),
                "missing message for {code:?}"
            );
        }
    }

    #[test]
    fn resource_formats_singular_and_plural_success_messages() {
        assert_eq!(
            success(1, 46),
            "PFS0 container probe found one entry; payload begins at byte 46."
        );
        assert_eq!(
            success(2, 64),
            "PFS0 container probe found 2 entries; payload begins at byte 64."
        );
    }

    #[test]
    fn resource_contains_a_message_for_every_input_resolution_error_code() {
        let codes = [
            InputCode::EmptySelection,
            InputCode::InputUnavailable,
            InputCode::UnsupportedFilesystemEntry,
            InputCode::UnsupportedSplitLayout,
            InputCode::InvalidInputList,
            InputCode::UnsupportedInputListVersion,
            InputCode::UnsupportedRequiredFeature,
            InputCode::DuplicateSelection,
            InputCode::ResourceLimitExceeded,
            InputCode::InvalidBaseDirectory,
            InputCode::UnrepresentablePath,
            InputCode::SplitManifestMissing,
            InputCode::SplitEvidenceUntrusted,
            InputCode::SplitManifestInvalid,
            InputCode::SplitManifestVersionUnsupported,
            InputCode::SplitSetIncomplete,
            InputCode::SplitIntegrityMismatch,
            InputCode::SplitInputChanged,
            InputCode::SplitStateUnavailable,
            InputCode::SplitTrustStoreConfigurationInvalid,
            InputCode::SplitResolutionCancelled,
        ];

        for code in codes {
            assert!(
                !super::input_resolution_error(code).is_empty(),
                "missing message for {code:?}"
            );
        }
    }

    #[test]
    fn input_resolution_success_formats_counts_and_usage_documents_the_command() {
        use nscb::{Engine, InputResolutionRequest};
        use std::time::{SystemTime, UNIX_EPOCH};

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "nscb-input-message-{}-{suffix}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("item.bin"), b"x").unwrap();
        let result = Engine::new()
            .resolve_inputs(InputResolutionRequest::new(directory.clone()).with_path("item.bin"))
            .unwrap();
        let _ = std::fs::remove_dir_all(directory);

        assert_eq!(
            super::input_resolution_success(&result),
            "Resolved 1 logical input(s) across 1 physical segment(s)."
        );
        assert!(super::input_resolution_usage().contains("--input-list"));
    }

    #[test]
    fn resource_provides_cli_usage() {
        assert_eq!(
            usage(),
            "Usage: nscb probe <path> [--json]\n       nscb finalize-split-set <canonical-directory> [--json]\n       nscb xci-trim --source <path> --output <path> --workspace <path> --xci-verification-key <path> [--json | --jsonl]"
        );
    }

    #[test]
    fn split_usage_does_not_claim_existing_replacement_is_supported() {
        assert!(!super::split_usage().contains("qualified replacement path"));
        assert!(super::split_usage().contains("already up to date"));
        assert!(super::split_usage().contains("before job admission"));
    }

    #[test]
    fn inspection_resource_has_a_message_for_every_stable_error_code() {
        use nscb::InspectionErrorCode as InspectionCode;
        let codes = [
            InspectionCode::InvalidCacheDirectory,
            InspectionCode::InvalidKeyPath,
            InspectionCode::InputUnavailable,
            InspectionCode::UnsupportedFormat,
            InspectionCode::UnsupportedInspectionProfile,
            InspectionCode::TruncatedInput,
            InspectionCode::MalformedInput,
            InspectionCode::InputLimitExceeded,
            InspectionCode::KeyFileUnavailable,
            InspectionCode::KeyFileMalformed,
            InspectionCode::KeyFileLimitExceeded,
            InspectionCode::MissingHeaderKey,
            InspectionCode::ProviderCacheMissing,
            InspectionCode::ProviderArtifactMismatch,
            InspectionCode::ProviderArtifactIncomplete,
            InspectionCode::ProviderArchiveInvalid,
            InspectionCode::ProviderUnsupportedTarget,
            InspectionCode::ProviderUnqualifiedTarget,
            InspectionCode::ProviderContainmentUnsupported,
            InspectionCode::PhysicalFootprintMonitoringUnsupported,
            InspectionCode::ProvisioningDenied,
            InspectionCode::ProvisioningFailed,
            InspectionCode::InputChangedDuringInspection,
            InspectionCode::KeyFileChangedDuringInspection,
            InspectionCode::ProviderCacheBusy,
            InspectionCode::ProviderExecutionBusy,
            InspectionCode::ProviderLaunchFailed,
            InspectionCode::ProviderExitedUnsuccessfully,
            InspectionCode::ProviderCrashed,
            InspectionCode::ProviderTimedOut,
            InspectionCode::ProviderOutputExceeded,
            InspectionCode::ProviderOutputMalformed,
            InspectionCode::ProviderContentUnreadable,
            InspectionCode::ProviderPostconditionMismatch,
            InspectionCode::ProviderInconsistent,
            InspectionCode::Cancelled,
            InspectionCode::ProviderManifestInvalid,
            InspectionCode::CacheLockFailed,
            InspectionCode::CacheCleanupFailed,
            InspectionCode::AllocationFailed,
            InspectionCode::InternalIo,
            InspectionCode::SignalHandlerFailed,
        ];
        for code in codes {
            assert!(
                !super::inspection_error(code).is_empty(),
                "missing message for {code:?}"
            );
        }
        assert_eq!(
            super::inspection_error(InspectionCode::ProviderExecutionBusy),
            "This inspection host session already has an active provider execution."
        );
    }

    #[test]
    fn inspection_human_output_is_localized_and_contains_only_normalized_facts() {
        use nscb::{InspectionEntry, NcaPartition, ProgramId};
        let result = nscb::NcaInspection {
            format_version: 3,
            distribution: nscb::NcaDistribution::GameCard,
            content_type: nscb::NcaContentType::Program,
            key_generation: 0,
            signature_generation: 5,
            program_id: ProgramId::from_u64(0x0102_0304_0506_0708),
            content_index: 0,
            declared_size: 0xe00,
            partitions: vec![NcaPartition {
                index: 0,
                offset: 0xc00,
                size: 0x200,
                filesystem: nscb::NcaFilesystem::PartitionFs,
                hash_type: nscb::NcaHashType::None,
                encryption: nscb::NcaEncryptionType::None,
                entries: vec![InspectionEntry {
                    path: "0/hello.nca".to_owned(),
                    size: 4,
                }],
            }],
        };
        let output = super::inspection_result(&result);
        assert!(output.contains("program ID 0102030405060708"));
        assert!(output.contains("signature generation 5"));
        assert!(output.contains("Partition 0: PartitionFs"));
        assert!(output.contains("0/hello.nca (4 bytes)"));
        assert!(!output.contains("NSTool"));
    }

    #[test]
    fn inspection_usage_documents_human_and_json_invocation() {
        let usage = super::inspection_usage();
        assert!(usage.contains("nscb inspect <path> [--keys <path>]"));
        assert!(usage.contains("[--preflight]"));
        assert!(usage.contains("[--json]"));
    }

    #[test]
    fn resource_contains_a_message_for_every_verification_error_code() {
        use nscb::VerificationErrorCode as VerificationCode;
        let codes = [
            VerificationCode::InvalidKeyPath,
            VerificationCode::InputUnavailable,
            VerificationCode::UnsupportedFormat,
            VerificationCode::TruncatedInput,
            VerificationCode::MalformedInput,
            VerificationCode::InputLimitExceeded,
            VerificationCode::KeyFileUnavailable,
            VerificationCode::KeyFileMalformed,
            VerificationCode::KeyFileLimitExceeded,
            VerificationCode::MissingHeaderKey,
            VerificationCode::MissingTrustAnchor,
            VerificationCode::MissingAnchorGeneration,
            VerificationCode::TrustAnchorUnavailable,
            VerificationCode::TrustAnchorMalformed,
            VerificationCode::TrustAnchorLimitExceeded,
            VerificationCode::AnchorNotApplicable,
            VerificationCode::InputChangedDuringVerification,
            VerificationCode::KeyFileChangedDuringVerification,
            VerificationCode::TrustAnchorChangedDuringVerification,
            VerificationCode::Cancelled,
            VerificationCode::AllocationFailed,
            VerificationCode::InternalIo,
            VerificationCode::SignalHandlerFailed,
        ];
        for code in codes {
            assert!(
                !super::verification_error(code).is_empty(),
                "missing message {code:?}"
            );
        }
        let usage = super::verification_usage();
        assert!(usage.contains("nscb verify <input>"));
        assert!(usage.contains("[--profile full|structural]"));
        assert!(usage.contains("[--trust-anchor <path> --anchor-generation <n>]"));
    }

    #[test]
    fn verification_human_output_states_every_required_limitation() {
        let result = nscb::VerificationResult {
            profile: nscb::VerificationProfile::Full,
            outcome: nscb::VerificationOutcome::Passed,
            checks: Vec::new(),
            limitations: vec![
                nscb::VerificationLimitation::PayloadIntegrityNotAvailable,
                nscb::VerificationLimitation::NpdmAcidAuthenticityUnverified,
                nscb::VerificationLimitation::AuthenticityNotEstablished,
                nscb::VerificationLimitation::DeviceWriteAuthorizationNotEvaluated,
            ],
        };
        let output = super::verification_result(&result);
        assert!(output.contains("Verification (full) passed"));
        assert!(output.contains("partition payload integrity is not available"));
        assert!(output.contains("the NPDM and ACID are not authenticated"));
        assert!(output.contains("content authenticity is not established"));
        assert!(output.contains("device-write authorization was not evaluated"));
    }

    #[test]
    fn device_list_and_inspection_localize_negotiated_responder_continuity() {
        struct Host(nscb::DeviceObservation);

        impl nscb::DeviceDiscoveryHost for Host {
            fn discover(&self) -> Result<Vec<nscb::DeviceObservation>, nscb::DeviceAdapterError> {
                Ok(vec![self.0.clone()])
            }
        }

        let selector = nscb::DeviceSelector::parse("localized-device").unwrap();
        let observation = nscb::DeviceObservation::new_with_responder_continuity(
            nscb::DeviceIdentityEvidence::stable(
                selector.clone(),
                nscb::StableIdentityProof::SyntheticFixture,
            ),
            nscb::ConnectionIdentity::new("localized-connection"),
            nscb::ResponderIdentity::new("fixture", None),
            nscb::TransportIdentity::new(
                nscb::DeviceTransportKind::LocalUsb,
                "localized-transport",
            ),
            nscb::DeviceProtocol::Mtp,
            Vec::new(),
            nscb::ResponderInstanceContinuity::Unknown,
        );
        let engine = nscb::Engine::new();
        let host = Host(observation.clone());

        let summaries = engine.discover_devices(&host).unwrap();
        assert!(super::device_list(&summaries).contains("responder continuity is unknown"));

        let inspection = engine.inspect_device(&host, &selector).unwrap();
        assert!(super::device_inspection(&inspection).contains("responder continuity is unknown"));
    }

    #[test]
    fn device_resource_covers_every_discovery_error_and_command() {
        use nscb::DeviceDiscoveryErrorCode as Code;
        let codes = [
            Code::AdapterUnavailable,
            Code::DiscoveryFailed,
            Code::PermissionDenied,
            Code::DriverUnavailable,
            Code::PrerequisiteUnavailable,
            Code::ProbeUnavailable,
            Code::Cancelled,
            Code::ResponderContinuityUnknown,
            Code::InvalidSelector,
            Code::DeviceNotFound,
            Code::AmbiguousIdentity,
            Code::HostChanged,
            Code::ConnectionChanged,
            Code::DeviceChanged,
            Code::ResponderChanged,
            Code::TransportChanged,
            Code::ProtocolChanged,
            Code::EvidenceChanged,
            Code::CapabilityChanged,
            Code::CapabilityNotQualified,
        ];
        for code in codes {
            assert!(!super::device_error(code).is_empty(), "missing {code:?}");
        }

        let usage = super::device_usage();
        assert!(usage.contains("nscb device list"));
        assert!(usage.contains("nscb device inspect --device <selector>"));
        assert!(usage.contains("--diagnostics"));
    }

    #[test]
    fn publication_history_rows_include_only_present_fields() {
        assert!(super::publication_history_rows(None, None).is_empty());
        assert_eq!(
            super::publication_history_rows(Some("/destination"), None),
            ["Destination: /destination"]
        );
        assert_eq!(
            super::publication_history_rows(None, Some("/workspace")),
            ["Workspace: /workspace"]
        );
        assert_eq!(
            super::publication_history_rows(Some("/destination"), Some("/workspace")),
            ["Destination: /destination", "Workspace: /workspace"]
        );
    }
}
