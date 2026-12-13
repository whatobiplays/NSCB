//! Unit coverage for schema recovery, admission, leases, retention, and clearing.

use super::storage::create_recovery_backup;
#[cfg(target_os = "macos")]
use super::store::artifact_projection_rows;
use super::store::{
    CompletionTestInput, NoPublicationTestTerminal, classify_publication,
    completion_entry_is_pruneable, published_destination_artifact_for_test,
    serialize_artifact_projection_evidence, serialize_operation_evidence,
    xci_trim_operation_result_shape_is_valid,
};
use super::*;
#[cfg(unix)]
use fs2::FileExt;
#[cfg(target_os = "macos")]
use nscb::{CopyThroughRequest, Engine, JobState, OperationSession};
use nscb::{OperationArtifactRole, OperationKind};
use rusqlite::{Connection, OpenFlags, params, types::Value};
#[cfg(target_os = "macos")]
use serde_json::Value as JsonValue;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::process::Stdio;
use std::sync::{
    Arc, Barrier, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

#[cfg(unix)]
const CHILD_OWNER_DATABASE: &str = "NSCB_TEST_CHILD_OWNER_DATABASE";
#[cfg(unix)]
const CHILD_OWNER_JOB_ID: &str = "NSCB_TEST_CHILD_OWNER_JOB_ID";
#[cfg(unix)]
const CHILD_OWNER_READY: &str = "NSCB_TEST_CHILD_OWNER_READY";
#[cfg(unix)]
const CHILD_OWNER_RELEASE: &str = "NSCB_TEST_CHILD_OWNER_RELEASE";

const CHILD_V1_MIGRATION_DATABASE: &str = "NSCB_TEST_V1_MIGRATION_DATABASE";
const CHILD_V1_MIGRATION_DDL_REACHED: &str = "NSCB_TEST_V1_MIGRATION_DDL_REACHED";
const CHILD_V3_MIGRATION_DATABASE: &str = "NSCB_TEST_V3_MIGRATION_DATABASE";
const CHILD_V3_MIGRATION_DDL_REACHED: &str = "NSCB_TEST_V3_MIGRATION_DDL_REACHED";
const CHILD_V4_MIGRATION_DATABASE: &str = "NSCB_TEST_V4_MIGRATION_DATABASE";
const CHILD_V4_MIGRATION_DDL_REACHED: &str = "NSCB_TEST_V4_MIGRATION_DDL_REACHED";
#[cfg(target_os = "macos")]
const BASELINE_V4_EXECUTABLE: &str = "NSCB_TEST_BASELINE_V4_EXECUTABLE";
#[cfg(target_os = "macos")]
const CHILD_DIRECT_SPLIT_HISTORY_DATABASE: &str = "NSCB_TEST_DIRECT_SPLIT_HISTORY_DATABASE";
#[cfg(target_os = "macos")]
const CHILD_DIRECT_SPLIT_HISTORY_JOB_ID: &str = "NSCB_TEST_DIRECT_SPLIT_HISTORY_JOB_ID";
#[cfg(target_os = "macos")]
const CHILD_DIRECT_SPLIT_HISTORY_RETAINED_BYTES: &str =
    "NSCB_TEST_DIRECT_SPLIT_HISTORY_RETAINED_BYTES";
#[cfg(target_os = "macos")]
const CHILD_DIRECT_SPLIT_HISTORY_ARCHIVE_STATUS: &str =
    "NSCB_TEST_DIRECT_SPLIT_HISTORY_ARCHIVE_STATUS";
#[cfg(target_os = "macos")]
const DIRECT_SPLIT_HISTORY_OUTPUT_PARENT: &str = "NSCB_TEST_DIRECT_SPLIT_HISTORY_OUTPUT_PARENT";
#[cfg(target_os = "macos")]
const DIRECT_SPLIT_HISTORY_SOURCE: &str = "NSCB_TEST_DIRECT_SPLIT_HISTORY_SOURCE";
#[cfg(target_os = "macos")]
const DIRECT_SPLIT_HISTORY_REPORT: &str = "NSCB_TEST_DIRECT_SPLIT_HISTORY_REPORT";
#[cfg(target_os = "macos")]
const DIRECT_SPLIT_HISTORY_INJECT_ARCHIVE_ATTRIBUTE_READ_FAILURE: &str =
    "NSCB_TEST_DIRECT_SPLIT_HISTORY_INJECT_ARCHIVE_ATTRIBUTE_READ_FAILURE";

static V1_MIGRATION_WRITER_RELEASE: OnceLock<Barrier> = OnceLock::new();
static V1_MIGRATION_RELEASE_ON_BUSY: AtomicBool = AtomicBool::new(false);

fn release_v1_migration_writer_on_busy(_retry_count: i32) -> bool {
    if V1_MIGRATION_RELEASE_ON_BUSY.swap(false, Ordering::SeqCst) {
        V1_MIGRATION_WRITER_RELEASE
            .get()
            .expect("migration race barrier is initialized")
            .wait();
    }
    std::thread::sleep(std::time::Duration::from_millis(1));
    true
}

fn admission() -> AdmissionInput {
    AdmissionInput {
        kind: JobKind::CopyThrough,
        submission_kind: SubmissionKind::Single,
        invocation_cwd: PathBuf::from("/fixture"),
        source: AdmissionSource::Single(PathBuf::from("/fixture/source.bin")),
        publication_applicability: nscb::PublicationApplicability::Publishing,
        publication: Some(PublicationMetadata {
            destination: PathBuf::from("/fixture/output.bin"),
            destination_selection: DestinationSelection::Explicit,
            workspace: PathBuf::from("/fixture/workspace"),
            workspace_selection: WorkspaceSelection::Explicit,
            conflict_policy: ConflictPolicyRecord::Fail,
            conflict_policy_provenance: ConflictPolicyProvenance::Default,
        }),
        parent_conflict_policy: None,
        parent_conflict_policy_provenance: None,
        parent_job_id: None,
        retry_scope: RetryScope::All,
        required_providers: Vec::new(),
        required_keys: Vec::new(),
        batch_intent: None,
        items: vec![AdmissionItem {
            item_key: "copy-through-0".to_owned(),
            source: PathBuf::from("/fixture/source.bin"),
            destination: Some(PathBuf::from("/fixture/output.bin")),
            provenance: None,
            evidence: None,
            split_qualification: None,
            split_manifest_sha256: None,
        }],
    }
}

#[test]
fn batch_admission_preserves_split_hashes_and_unrelated_hashes() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let original_hash = format!("{:064x}", 7);
    let manifest_hash = format!("{:064x}", 8);
    let provenance = serde_json::json!({
        "schema_version": 1,
        "kind": "nscb.copy_batch_item_provenance",
        "split_qualification": {
            "kind": "local_split_receipt",
            "manifest_schema_version": 1,
            "original_size_bytes": 512,
            "original_sha256": original_hash,
            "manifest_sha256": manifest_hash,
        }
    });
    let mut input = admission();
    input.submission_kind = SubmissionKind::IndependentBatch;
    input.source = AdmissionSource::IndependentBatch;
    input.retry_scope = RetryScope::FailedItems;
    input.batch_intent = Some(serde_json::json!({
        "schema_version": 1,
        "kind": "nscb.copy_batch_intent",
        "selections": [provenance],
        "unrelated_hashes": {
            "sha256": format!("{:064x}", 9),
            "recorded_sha256": format!("{:064x}", 10),
        }
    }));
    input.items[0].provenance = Some(provenance);

    let pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(input)
        .unwrap();
    let job_id = pending.job_id().to_owned();
    pending.commit().unwrap();

    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let item_provenance = connection
        .query_row(
            "SELECT provenance_json FROM job_items WHERE job_id = ?1",
            [&job_id],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    let batch_intent = connection
        .query_row(
            "SELECT intent_json FROM batch_intents WHERE job_id = ?1",
            [&job_id],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    let batch_source_intent = connection
        .query_row(
            "SELECT intent_json FROM batch_source_intents WHERE job_id = ?1",
            [&job_id],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    let item_provenance: serde_json::Value = serde_json::from_str(&item_provenance).unwrap();
    let batch_intent: serde_json::Value = serde_json::from_str(&batch_intent).unwrap();
    let batch_source_intent: serde_json::Value =
        serde_json::from_str(&batch_source_intent).unwrap();
    assert_eq!(
        item_provenance["split_qualification"]["original_sha256"],
        original_hash
    );
    assert_eq!(
        batch_source_intent["items"][0]["provenance"]["split_qualification"]["original_sha256"],
        original_hash
    );
    assert_eq!(
        batch_intent["selections"][0]["split_qualification"]["original_sha256"],
        original_hash
    );
    assert_eq!(
        item_provenance["split_qualification"]["manifest_sha256"],
        manifest_hash
    );
    assert_eq!(
        batch_intent["unrelated_hashes"]["sha256"],
        format!("{:064x}", 9)
    );
    assert_eq!(
        batch_intent["unrelated_hashes"]["recorded_sha256"],
        format!("{:064x}", 10)
    );
}

fn xci_trim_admission(authority: nscb::PublicationApplicability) -> AdmissionInput {
    let source = PathBuf::from("/fixture/source.xci");
    let publication = if authority == nscb::PublicationApplicability::Publishing {
        Some(PublicationMetadata {
            destination: PathBuf::from("/fixture/trimmed.xci"),
            destination_selection: DestinationSelection::Explicit,
            workspace: PathBuf::from("/fixture/workspace"),
            workspace_selection: WorkspaceSelection::Explicit,
            conflict_policy: ConflictPolicyRecord::Fail,
            conflict_policy_provenance: ConflictPolicyProvenance::Default,
        })
    } else {
        None
    };
    let destination = publication
        .as_ref()
        .map(|metadata| metadata.destination.clone());
    AdmissionInput {
        kind: JobKind::XciTrim,
        submission_kind: SubmissionKind::Single,
        invocation_cwd: PathBuf::from("/fixture"),
        source: AdmissionSource::Single(source.clone()),
        publication_applicability: authority,
        publication,
        parent_conflict_policy: None,
        parent_conflict_policy_provenance: None,
        parent_job_id: None,
        retry_scope: RetryScope::All,
        required_providers: Vec::new(),
        required_keys: Vec::new(),
        items: vec![AdmissionItem {
            item_key: "xci-trim-0".to_owned(),
            source,
            destination,
            provenance: None,
            evidence: Some(serde_json::json!({
                "kind": "operation_plan",
                "operation_kind": "xci_trim",
                "source": {
                    "sha256": "source-digest",
                    "recorded_sha256": "recorded-source-digest",
                },
                "image": {
                    "source_sha256": "nested-source-digest",
                    "metadata": "retained",
                },
            })),
            split_qualification: None,
            split_manifest_sha256: None,
        }],
        batch_intent: None,
    }
}

fn contains_sha256_field(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Array(values) => values.iter().any(contains_sha256_field),
        serde_json::Value::Object(object) => {
            object.keys().any(|key| key.contains("sha256"))
                || object.values().any(contains_sha256_field)
        }
        _ => false,
    }
}

fn complete_terminal_case(
    admission_kind: JobKind,
    admission_authority: nscb::PublicationApplicability,
    operation_kind: OperationKind,
    state: &'static str,
    outcome: Option<&'static str>,
    authority: nscb::PublicationApplicability,
    publication_state: &'static str,
) -> Result<(), HistoryError> {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut input = xci_trim_admission(admission_authority);
    input.kind = admission_kind;
    let pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(input)?;
    let job_id = pending.job_id().to_owned();
    let _admitted = pending.commit()?;

    let mut store = HistoryStore::open_at(&path).unwrap();
    store.begin_running(&job_id)?;
    let result = store.complete_terminal_for_test(
        &job_id,
        operation_kind,
        state,
        outcome,
        authority,
        publication_state,
    );
    if result.is_err() {
        let detail = store.load(&job_id).unwrap();
        assert_eq!(detail.state, "running");
        assert_eq!(detail.outcome, None);
    } else {
        let detail = store.load(&job_id).unwrap();
        assert_eq!(detail.state, state);
        assert_eq!(detail.outcome.as_deref(), outcome);
    }
    result
}

#[test]
fn xci_trim_admission_redacts_sha256_fields_for_both_applicability_modes() {
    for authority in [
        nscb::PublicationApplicability::Publishing,
        nscb::PublicationApplicability::NotApplicable,
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let input = xci_trim_admission(authority);
        let pending = HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(input)
            .unwrap();
        let job_id = pending.job_id().to_owned();
        pending.commit().unwrap();

        let detail = HistoryStore::open_at(&path).unwrap().load(&job_id).unwrap();
        assert_eq!(detail.kind, "xci_trim");
        assert_eq!(detail.items.len(), 1);
        let evidence = detail.items[0].evidence.as_ref().unwrap();
        assert!(!contains_sha256_field(evidence));
        assert_eq!(evidence["image"]["metadata"], "retained");
        if let Some(provenance) = detail.items[0].provenance.as_ref() {
            assert!(!contains_sha256_field(provenance));
        }
    }
}

#[test]
fn xci_trim_terminal_serializers_redact_hashes_and_preserve_other_jobs() {
    let evidence = serde_json::json!({
        "sha256": "source-digest",
        "recorded_sha256": "recorded-source-digest",
        "source_sha256": "source-evidence-digest",
        "nested": [{
            "image_sha256": "nested-image-digest",
            "metadata": "retained",
        }],
    });
    for authority in [
        nscb::PublicationApplicability::Publishing,
        nscb::PublicationApplicability::NotApplicable,
    ] {
        for projection in ["result", "snapshot", "item"] {
            let value = if projection == "item" {
                serde_json::json!({ "sequence": 3, "snapshot": evidence })
            } else {
                evidence.clone()
            };
            let serialized =
                serialize_operation_evidence(&value, OperationKind::XciTrim, authority).unwrap();
            let serialized: serde_json::Value = serde_json::from_str(&serialized).unwrap();
            assert!(!contains_sha256_field(&serialized), "{projection}");
        }
    }
    let artifact =
        serialize_artifact_projection_evidence(&evidence, OperationKind::XciTrim).unwrap();
    assert!(!contains_sha256_field(
        &serde_json::from_str::<serde_json::Value>(&artifact).unwrap()
    ));

    let copy_through = serialize_operation_evidence(
        &evidence,
        OperationKind::CopyThrough,
        nscb::PublicationApplicability::Publishing,
    )
    .unwrap();
    let copy_through: serde_json::Value = serde_json::from_str(&copy_through).unwrap();
    assert_eq!(copy_through, evidence);

    let split = serialize_operation_evidence(
        &evidence,
        OperationKind::MultiContentSplit,
        nscb::PublicationApplicability::Publishing,
    )
    .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&split).unwrap(),
        evidence
    );
    let split_artifact =
        serialize_artifact_projection_evidence(&evidence, OperationKind::MultiContentSplit)
            .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&split_artifact).unwrap(),
        evidence
    );
}

#[test]
fn xci_trim_store_item_evidence_redacts_terminal_and_admission_hashes() {
    for (authority, state, outcome, publication_state) in [
        (
            nscb::PublicationApplicability::Publishing,
            "succeeded",
            Some("trimmed"),
            "completed",
        ),
        (
            nscb::PublicationApplicability::NotApplicable,
            "succeeded",
            Some("already_trimmed"),
            "not_applicable",
        ),
        (
            nscb::PublicationApplicability::Publishing,
            "failed",
            None,
            "uncertain",
        ),
        (
            nscb::PublicationApplicability::NotApplicable,
            "failed",
            None,
            "not_applicable",
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let pending = HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(xci_trim_admission(authority))
            .unwrap();
        let job_id = pending.job_id().to_owned();
        pending.commit().unwrap();
        let terminal_evidence = serde_json::json!({
            "terminal": {
                "sha256": "terminal-digest",
                "nested": {
                    "image_sha256": "nested-terminal-digest",
                    "status": "retained",
                },
            },
        });
        let mut store = HistoryStore::open_at(&path).unwrap();
        store.begin_running(&job_id).unwrap();
        store
            .complete_terminal_with_evidence_for_test(
                &job_id,
                CompletionTestInput {
                    operation_kind: OperationKind::XciTrim,
                    state,
                    outcome,
                    authority,
                    publication_state,
                    item_evidence: &terminal_evidence,
                    artifact_rows: if outcome == Some("trimmed") {
                        vec![published_destination_artifact_for_test(
                            "/fixture/trimmed.xci",
                            true,
                            true,
                            true,
                            Some(true),
                        )]
                    } else {
                        Vec::new()
                    },
                },
            )
            .unwrap();

        let detail = store.load(&job_id).unwrap();
        assert_eq!(detail.state, state);
        assert_eq!(detail.outcome.as_deref(), outcome);
        let evidence = detail.items[0].evidence.as_ref().unwrap();
        assert!(!contains_sha256_field(evidence));
        assert_eq!(evidence["terminal"]["nested"]["status"], "retained");
        if authority == nscb::PublicationApplicability::NotApplicable {
            assert_eq!(
                evidence["admission_evidence"]["image"]["metadata"],
                "retained"
            );
        }
    }
}

#[test]
fn xci_trim_completion_accepts_only_matching_success_contracts() {
    assert!(xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "succeeded",
        Some("trimmed"),
        nscb::PublicationApplicability::Publishing,
    ));
    assert!(xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "succeeded",
        Some("already_trimmed"),
        nscb::PublicationApplicability::NotApplicable,
    ));
    assert!(!xci_trim_operation_result_shape_is_valid(
        OperationKind::CopyThrough,
        "succeeded",
        Some("trimmed"),
        nscb::PublicationApplicability::Publishing,
    ));
    assert!(!xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "failed",
        Some("already_trimmed"),
        nscb::PublicationApplicability::NotApplicable,
    ));
    assert!(!xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "succeeded",
        None,
        nscb::PublicationApplicability::Publishing,
    ));
    assert!(!xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "completed_with_issues",
        Some("trimmed"),
        nscb::PublicationApplicability::Publishing,
    ));
    assert!(!xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "failed",
        Some("trimmed"),
        nscb::PublicationApplicability::Publishing,
    ));
    assert!(!xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "completed_with_issues",
        None,
        nscb::PublicationApplicability::Publishing,
    ));
    assert!(!xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "interrupted",
        None,
        nscb::PublicationApplicability::NotApplicable,
    ));
    assert!(xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "failed",
        None,
        nscb::PublicationApplicability::NotApplicable,
    ));
    assert!(xci_trim_operation_result_shape_is_valid(
        OperationKind::XciTrim,
        "cancelled",
        None,
        nscb::PublicationApplicability::Publishing,
    ));

    complete_terminal_case(
        JobKind::XciTrim,
        nscb::PublicationApplicability::Publishing,
        OperationKind::XciTrim,
        "succeeded",
        Some("trimmed"),
        nscb::PublicationApplicability::Publishing,
        "completed",
    )
    .unwrap();
    complete_terminal_case(
        JobKind::XciTrim,
        nscb::PublicationApplicability::NotApplicable,
        OperationKind::XciTrim,
        "succeeded",
        Some("already_trimmed"),
        nscb::PublicationApplicability::NotApplicable,
        "not_applicable",
    )
    .unwrap();

    for (
        admission_kind,
        admission_authority,
        operation_kind,
        state,
        outcome,
        authority,
        publication_state,
    ) in [
        (
            JobKind::CopyThrough,
            nscb::PublicationApplicability::Publishing,
            OperationKind::XciTrim,
            "succeeded",
            Some("trimmed"),
            nscb::PublicationApplicability::Publishing,
            "completed",
        ),
        (
            JobKind::XciTrim,
            nscb::PublicationApplicability::Publishing,
            OperationKind::CopyThrough,
            "succeeded",
            Some("trimmed"),
            nscb::PublicationApplicability::Publishing,
            "completed",
        ),
        (
            JobKind::XciTrim,
            nscb::PublicationApplicability::NotApplicable,
            OperationKind::XciTrim,
            "succeeded",
            Some("trimmed"),
            nscb::PublicationApplicability::NotApplicable,
            "not_applicable",
        ),
        (
            JobKind::XciTrim,
            nscb::PublicationApplicability::Publishing,
            OperationKind::XciTrim,
            "succeeded",
            Some("already_trimmed"),
            nscb::PublicationApplicability::Publishing,
            "completed",
        ),
        (
            JobKind::XciTrim,
            nscb::PublicationApplicability::NotApplicable,
            OperationKind::XciTrim,
            "failed",
            Some("already_trimmed"),
            nscb::PublicationApplicability::NotApplicable,
            "not_applicable",
        ),
        (
            JobKind::XciTrim,
            nscb::PublicationApplicability::Publishing,
            OperationKind::XciTrim,
            "completed_with_issues",
            Some("trimmed"),
            nscb::PublicationApplicability::Publishing,
            "completed",
        ),
        (
            JobKind::XciTrim,
            nscb::PublicationApplicability::Publishing,
            OperationKind::XciTrim,
            "completed_with_issues",
            None,
            nscb::PublicationApplicability::Publishing,
            "not_completed",
        ),
        (
            JobKind::XciTrim,
            nscb::PublicationApplicability::Publishing,
            OperationKind::XciTrim,
            "succeeded",
            None,
            nscb::PublicationApplicability::Publishing,
            "completed",
        ),
    ] {
        assert_eq!(
            complete_terminal_case(
                admission_kind,
                admission_authority,
                operation_kind,
                state,
                outcome,
                authority,
                publication_state,
            ),
            Err(HistoryError::CompletionFailed),
            "accepted mismatched terminal contract: {admission_kind:?} {operation_kind:?} {state} {outcome:?} {authority:?}",
        );
    }
}

#[test]
fn trimmed_completion_rejects_missing_or_mismatched_publication_artifacts_atomically() {
    for artifact_rows in [
        Vec::new(),
        vec![published_destination_artifact_for_test(
            "/fixture/other-output.xci",
            true,
            true,
            true,
            Some(true),
        )],
        vec![published_destination_artifact_for_test(
            "/fixture/trimmed.xci",
            false,
            true,
            true,
            Some(true),
        )],
        vec![published_destination_artifact_for_test(
            "/fixture/trimmed.xci",
            true,
            false,
            true,
            Some(true),
        )],
        vec![published_destination_artifact_for_test(
            "/fixture/trimmed.xci",
            true,
            false,
            false,
            Some(false),
        )],
        vec![published_destination_artifact_for_test(
            "/fixture/trimmed.xci",
            true,
            true,
            true,
            Some(false),
        )],
        vec![published_destination_artifact_for_test(
            "/fixture/trimmed.xci",
            true,
            true,
            true,
            None,
        )],
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let pending = HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(xci_trim_admission(
                nscb::PublicationApplicability::Publishing,
            ))
            .unwrap();
        let job_id = pending.job_id().to_owned();
        let _admitted = pending.commit().unwrap();
        let mut store = HistoryStore::open_at(&path).unwrap();
        store.begin_running(&job_id).unwrap();
        let before = store.load(&job_id).unwrap();

        assert_eq!(
            store.complete_terminal_with_evidence_for_test(
                &job_id,
                CompletionTestInput {
                    operation_kind: OperationKind::XciTrim,
                    state: "succeeded",
                    outcome: Some("trimmed"),
                    authority: nscb::PublicationApplicability::Publishing,
                    publication_state: "completed",
                    item_evidence: &serde_json::json!({"terminal": true}),
                    artifact_rows,
                },
            ),
            Err(HistoryError::CompletionFailed)
        );

        let after = store.load(&job_id).unwrap();
        assert_eq!(after, before);
        let (artifact_count, claim_state, resolved_at): (i64, String, Option<String>) = store
            .connection
            .query_row(
                "SELECT (SELECT COUNT(*) FROM job_artifacts WHERE job_id = ?1),
                        state, resolved_at
                 FROM job_lease_claims WHERE job_id = ?1",
                [&job_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(artifact_count, 0);
        assert_eq!(claim_state, "outstanding");
        assert_eq!(resolved_at, None);
        assert_eq!(
            store
                .connection
                .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn trimmed_completion_persists_typed_published_destination_identity_evidence() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source.xci");
    let destination = root.path().join("trimmed.xci");
    let workspace = root.path().join("workspace");
    fs::write(&source, b"synthetic source bytes").unwrap();
    fs::create_dir(&workspace).unwrap();

    let engine = Engine::new();
    let plan = engine
        .plan_copy_through(CopyThroughRequest::new(&source, &destination, &workspace))
        .unwrap();
    let result = engine.execute_operation(plan, &OperationSession::new());
    assert_eq!(result.state(), JobState::Succeeded, "{result:?}");
    let published_artifact = result
        .artifacts()
        .iter()
        .find(|artifact| artifact.role() == OperationArtifactRole::PublishedDestination)
        .expect("the operation result contains a published destination artifact");
    let destination = published_artifact.path().to_path_buf();
    assert_eq!(published_artifact.path(), destination);
    assert!(published_artifact.retained());
    assert!(published_artifact.device().is_some() && published_artifact.inode().is_some());
    assert_eq!(published_artifact.path_identity_matches(), Some(true));
    let serialized_evidence: JsonValue = serde_json::from_str(
        &serialize_artifact_projection_evidence(published_artifact, OperationKind::XciTrim)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(serialized_evidence["path_identity_matches"], true);
    let artifact_rows = artifact_projection_rows(result.artifacts(), OperationKind::XciTrim)
        .expect("project the typed published artifact through the history serializer");

    let database_path = root.path().join("jobs.sqlite3");
    let mut input = xci_trim_admission(nscb::PublicationApplicability::Publishing);
    input.source = AdmissionSource::Single(source.clone());
    input.items[0].source = source;
    input.items[0].destination = Some(destination.clone());
    let publication = input.publication.as_mut().unwrap();
    publication.destination = destination.clone();
    publication.workspace = workspace;
    let pending = HistoryStore::open_at(&database_path)
        .unwrap()
        .begin_admission(input)
        .unwrap();
    let job_id = pending.job_id().to_owned();
    let _admitted = pending.commit().unwrap();

    let mut store = HistoryStore::open_at(&database_path).unwrap();
    store.begin_running(&job_id).unwrap();
    let (job_kind, job_state, publication_state, job_destination): (
        String,
        String,
        String,
        Option<String>,
    ) = store
        .connection
        .query_row(
            "SELECT kind, state, publication_state, destination FROM jobs WHERE job_id = ?1",
            [&job_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(job_kind, "xci_trim");
    assert_eq!(job_state, "running");
    assert_eq!(publication_state, "not_started");
    assert_eq!(job_destination.as_deref(), destination.to_str());
    let item_destination: Option<String> = store
        .connection
        .query_row(
            "SELECT destination FROM job_items WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(item_destination.as_deref(), destination.to_str());
    let item_evidence = serde_json::json!({"terminal": true});
    store
        .complete_terminal_with_evidence_for_test(
            &job_id,
            CompletionTestInput {
                operation_kind: OperationKind::XciTrim,
                state: "succeeded",
                outcome: Some("trimmed"),
                authority: nscb::PublicationApplicability::Publishing,
                publication_state: "completed",
                item_evidence: &item_evidence,
                artifact_rows,
            },
        )
        .expect("complete the Job with the typed published artifact evidence");

    let published_artifact_count: i64 = store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM job_artifacts
             WHERE job_id = ?1 AND role = 'published_destination'",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(published_artifact_count, 1);
    let (artifact_path, retained, identity_known, evidence_json): (String, i64, i64, String) =
        store
            .connection
            .query_row(
                "SELECT path, retained, identity_known, evidence_json FROM job_artifacts
             WHERE job_id = ?1 AND role = 'published_destination'",
                [&job_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
    assert_eq!(artifact_path, destination.to_str().unwrap());
    assert_eq!(retained, 1);
    assert_eq!(identity_known, 1);
    let evidence: JsonValue = serde_json::from_str(&evidence_json).unwrap();
    assert_eq!(evidence["path_identity_matches"], true);
}

#[test]
fn xci_trim_admission_rejects_inconsistent_publication_metadata() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");

    let mut publishing_without_destination =
        xci_trim_admission(nscb::PublicationApplicability::Publishing);
    publishing_without_destination.items[0].destination = None;
    assert!(matches!(
        HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(publishing_without_destination),
        Err(HistoryError::AdmissionFailed)
    ));

    let mut no_op_with_destination =
        xci_trim_admission(nscb::PublicationApplicability::NotApplicable);
    no_op_with_destination.items[0].destination = Some(PathBuf::from("/fixture/trimmed.xci"));
    assert!(matches!(
        HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(no_op_with_destination),
        Err(HistoryError::AdmissionFailed)
    ));

    let mut with_parent_policy = xci_trim_admission(nscb::PublicationApplicability::Publishing);
    with_parent_policy.parent_job_id = Some("parent-job".to_owned());
    with_parent_policy.parent_conflict_policy = Some(ConflictPolicyRecord::Fail);
    with_parent_policy.parent_conflict_policy_provenance = Some(ConflictPolicyProvenance::Default);
    assert!(matches!(
        HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(with_parent_policy),
        Err(HistoryError::AdmissionFailed)
    ));

    let mut with_item_provenance = xci_trim_admission(nscb::PublicationApplicability::Publishing);
    with_item_provenance.items[0].provenance =
        Some(serde_json::json!({ "source_sha256": "provenance-digest" }));
    assert!(matches!(
        HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(with_item_provenance),
        Err(HistoryError::AdmissionFailed)
    ));
}

fn claim_coordinates(path: &Path, job_id: &str) -> (String, String, String) {
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    connection
        .query_row(
            "SELECT s.slot_key, s.slot_id, c.claim_token
             FROM job_lease_claims c
             JOIN lease_slots s ON s.slot_id = c.slot_id
             WHERE c.job_id = ?1",
            [job_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
}

fn query_rows_for_test(connection: &Connection, query: &str) -> Vec<Vec<Value>> {
    let mut statement = connection.prepare(query).unwrap();
    let column_count = statement.column_count();
    statement
        .query_map([], |row| {
            (0..column_count)
                .map(|index| row.get::<_, Value>(index))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn no_publication_history_fixture(root: &Path, name: &str) -> AdmissionInput {
    let source = root.join(format!("{name}-source.bin"));
    let plan_snapshot = serde_json::json!({
        "kind": "operation_plan",
        "source": {
            "path": source,
            "sha256": format!("{:064x}", 3),
        },
        "sources": [{
            "path": source,
            "sha256": format!("{:064x}", 4),
        }],
    });
    AdmissionInput {
        kind: JobKind::CopyThrough,
        submission_kind: SubmissionKind::Single,
        invocation_cwd: root.to_path_buf(),
        source: AdmissionSource::Single(source.clone()),
        publication_applicability: nscb::PublicationApplicability::NotApplicable,
        publication: None,
        parent_conflict_policy: None,
        parent_conflict_policy_provenance: None,
        parent_job_id: None,
        retry_scope: RetryScope::All,
        required_providers: Vec::new(),
        required_keys: Vec::new(),
        items: vec![AdmissionItem {
            item_key: "copy-through-0".to_owned(),
            source,
            destination: None,
            provenance: None,
            evidence: Some(plan_snapshot),
            split_qualification: None,
            split_manifest_sha256: None,
        }],
        batch_intent: None,
    }
}

fn database_schema_snapshot_for_test(connection: &Connection) -> Vec<Vec<Value>> {
    query_rows_for_test(
        connection,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    )
}

fn database_data_snapshot_for_test(connection: &Connection) -> Vec<(String, Vec<Vec<Value>>)> {
    let table_names = {
        let mut statement = connection
            .prepare(
                "SELECT name FROM sqlite_schema
                 WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    table_names
        .into_iter()
        .map(|name| {
            let quoted_name = name.replace('"', "\"\"");
            let rows = query_rows_for_test(
                connection,
                &format!("SELECT * FROM \"{quoted_name}\" ORDER BY rowid"),
            );
            (name, rows)
        })
        .collect()
}

fn assert_private_plan_content_hashes_absent(value: &serde_json::Value) {
    match value {
        serde_json::Value::Array(values) => {
            for value in values {
                assert_private_plan_content_hashes_absent(value);
            }
        }
        serde_json::Value::Object(object) => {
            if object.get("kind").and_then(serde_json::Value::as_str) == Some("operation_plan") {
                if let Some(source) = object.get("source") {
                    assert!(source.get("sha256").is_none(), "{source}");
                }
                if let Some(sources) = object.get("sources").and_then(serde_json::Value::as_array) {
                    for source in sources {
                        assert!(source.get("sha256").is_none(), "{source}");
                    }
                }
            }
            for value in object.values() {
                assert_private_plan_content_hashes_absent(value);
            }
        }
        _ => {}
    }
}

fn create_v1_database(path: &Path) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(&format!(
            "PRAGMA application_id = {APPLICATION_ID};\n\
                 PRAGMA user_version = 1;\n\
                 CREATE TABLE jobs (\n\
                     job_id TEXT PRIMARY KEY,\n\
                     parent_job_id TEXT,\n\
                     kind TEXT NOT NULL,\n\
                     submission_kind TEXT NOT NULL,\n\
                     source TEXT NOT NULL,\n\
                     source_provenance TEXT NOT NULL,\n\
                     destination TEXT NOT NULL,\n\
                     workspace TEXT NOT NULL,\n\
                     state TEXT NOT NULL,\n\
                     admitted_at TEXT NOT NULL,\n\
                     started_at TEXT,\n\
                     terminal_at TEXT,\n\
                     outcome TEXT,\n\
                     failure_code TEXT,\n\
                     cleanup_warning_code TEXT\n\
                 );\n\
                 INSERT INTO jobs VALUES (\n\
                     'legacy-job', NULL, 'copy_through', 'single',\n\
                     '/fixture/source.bin', 'cli_argument', '/fixture/output.bin',\n\
                     '/fixture/workspace', 'succeeded', '2026-01-01T00:00:00Z',\n\
                     '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z',\n\
                     'copied', NULL, NULL\n\
                 );"
        ))
        .unwrap();
    connection
}

fn create_v2_database(path: &Path, job_id: &str, state: &str) -> Connection {
    let mut connection = create_v1_database(path);
    connection
        .execute(
            "UPDATE jobs
             SET job_id = ?1, state = ?2,
                 started_at = CASE WHEN ?2 = 'running' THEN admitted_at ELSE NULL END,
                 terminal_at = NULL, outcome = NULL, failure_code = NULL",
            params![job_id, state],
        )
        .unwrap();
    super::storage::migrate_v1_to_v2(&mut connection, path).unwrap();
    connection
}

#[test]
fn fresh_store_initializes_current_schema_and_private_state() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("state").join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert!(store.list().unwrap().is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn canonical_current_schema_is_valid_after_reopen() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(HistoryStore::open_at(&path).unwrap());

    let reopened = HistoryStore::open_at(&path)
        .expect("a freshly initialized canonical database must pass health validation");
    assert_eq!(reopened.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
}

#[test]
fn v6_publication_contract_accepts_all_states_and_rejects_partial_metadata() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let store = HistoryStore::open_at(&path).unwrap();
    let publication_states = [
        "not_started",
        "unknown",
        "uncertain",
        "published_unresolved",
        "completed",
        "not_completed",
    ];
    let fields = [
        "destination",
        "destination_selection",
        "workspace",
        "workspace_selection",
        "conflict_policy",
        "conflict_policy_provenance",
    ];
    for publication_state in publication_states {
        store
            .connection
            .execute(
                "UPDATE jobs SET publication_state = ?2,
                    destination = 'legacy-destination',
                    destination_selection = 'legacy-selection',
                    workspace = 'legacy-workspace',
                    workspace_selection = 'legacy-workspace-selection',
                    conflict_policy = 'legacy-policy',
                    conflict_policy_provenance = 'legacy-provenance'
                 WHERE job_id = ?1",
                params![admitted.job_id, publication_state],
            )
            .unwrap();
        for field in fields {
            let error = store
                .connection
                .execute(
                    &format!("UPDATE jobs SET {field} = NULL WHERE job_id = ?1"),
                    [&admitted.job_id],
                )
                .unwrap_err();
            assert!(error.to_string().contains("CHECK constraint failed"));
        }
    }
    store
        .connection
        .execute(
            "UPDATE jobs SET state = 'failed', terminal_at = '2026-01-01T00:00:01Z',
                    failure_code = 'fixture', publication_state = 'completed'
             WHERE job_id = ?1",
            [&admitted.job_id],
        )
        .unwrap();
    store
        .connection
        .execute(
            "UPDATE job_lease_claims SET state = 'released',
                    resolved_at = '2026-01-01T00:00:01Z' WHERE job_id = ?1",
            [&admitted.job_id],
        )
        .unwrap();
    let historical = store.load(&admitted.job_id).unwrap();
    assert_eq!(
        historical.destination_selection.as_deref(),
        Some("legacy-selection")
    );
    assert_eq!(historical.conflict_policy.as_deref(), Some("legacy-policy"));
    assert_eq!(
        store.retry_intent(&admitted.job_id),
        Err(HistoryError::IneligibleJob),
        "unknown historical values remain inspectable but cannot authorize retry"
    );

    store
        .connection
        .execute(
            "UPDATE jobs SET publication_state = 'not_applicable',
                    destination = NULL, destination_selection = NULL,
                    workspace = NULL, workspace_selection = NULL,
                    conflict_policy = NULL, conflict_policy_provenance = NULL
             WHERE job_id = ?1",
            [&admitted.job_id],
        )
        .unwrap();
    for field in fields {
        let error = store
            .connection
            .execute(
                &format!("UPDATE jobs SET {field} = 'contradiction' WHERE job_id = ?1"),
                [&admitted.job_id],
            )
            .unwrap_err();
        assert!(error.to_string().contains("CHECK constraint failed"));
    }
    let error = store
        .connection
        .execute(
            "UPDATE jobs SET publication_state = 'future_state' WHERE job_id = ?1",
            [&admitted.job_id],
        )
        .unwrap_err();
    assert!(error.to_string().contains("CHECK constraint failed"));
    assert_eq!(
        super::storage::verify_database_health_for_open(&store.connection),
        Ok(())
    );
}

#[test]
fn typed_admission_rejects_conflict_policy_provenance_mismatches() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut bad_publication = admission();
    bad_publication
        .publication
        .as_mut()
        .unwrap()
        .conflict_policy = ConflictPolicyRecord::Replace;
    assert!(matches!(
        HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(bad_publication),
        Err(HistoryError::AdmissionFailed)
    ));

    let mut bad_parent = admission();
    bad_parent.parent_job_id = Some("parent-job".to_owned());
    bad_parent.parent_conflict_policy = Some(ConflictPolicyRecord::Replace);
    bad_parent.parent_conflict_policy_provenance = Some(ConflictPolicyProvenance::Default);
    assert!(matches!(
        HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(bad_parent),
        Err(HistoryError::AdmissionFailed)
    ));
    assert!(
        HistoryStore::open_at(&path)
            .unwrap()
            .list()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn no_publication_typed_history_completions_persist_null_metadata_and_reject_retry() {
    for (index, terminal) in [
        NoPublicationTestTerminal::Succeeded,
        NoPublicationTestTerminal::Failed,
        NoPublicationTestTerminal::Cancelled,
    ]
    .into_iter()
    .enumerate()
    {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let input = no_publication_history_fixture(root.path(), &format!("terminal-{index}"));
        let pending = HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(input)
            .unwrap();
        let job_id = pending.job_id().to_owned();
        let admitted = pending.commit().unwrap();
        let mut store = HistoryStore::open_at(&path).unwrap();
        store.begin_running(&job_id).unwrap();
        store
            .complete_no_publication_for_test(&job_id, terminal)
            .unwrap();

        let detail = store.load(&job_id).unwrap();
        let human = crate::localization::english::jobs_show(&detail);
        assert!(!human.contains("Destination:"));
        assert!(!human.contains("Workspace:"));
        assert_eq!(detail.publication_state, "not_applicable");
        assert_eq!(detail.outcome, None);
        assert_eq!(detail.destination, None);
        assert_eq!(detail.destination_selection, None);
        assert_eq!(detail.workspace, None);
        assert_eq!(detail.workspace_selection, None);
        assert_eq!(detail.conflict_policy, None);
        assert_eq!(detail.conflict_policy_provenance, None);
        assert_eq!(detail.items.len(), 1);
        assert_eq!(detail.items[0].destination, None);
        let item_evidence = detail.items[0].evidence.as_ref().unwrap();
        assert_private_plan_content_hashes_absent(item_evidence);
        assert!(item_evidence["admission_evidence"]["source"]["sha256"].is_null());
        let (claim_state, pruneable): (String, i64) = store
            .connection
            .query_row(
                "SELECT c.state, j.pruneable FROM job_lease_claims c
                 JOIN jobs j ON j.job_id = c.job_id WHERE c.job_id = ?1",
                [&job_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(claim_state, "released");
        assert_eq!(pruneable, 1);
        assert_eq!(
            store.retry_intent(&job_id),
            Err(HistoryError::IneligibleJob)
        );
        assert_eq!(
            store.failed_items_retry_intent(&job_id),
            Err(HistoryError::UnsupportedFailedItems)
        );
        drop(admitted);
    }
}

#[test]
fn publishing_job_human_details_keep_destination_and_workspace_rows() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let detail = HistoryStore::open_at(&path)
        .unwrap()
        .load(&admitted.job_id)
        .unwrap();

    let human = crate::localization::english::jobs_show(&detail);

    assert!(human.contains("Destination: /fixture/output.bin"));
    assert!(human.contains("Workspace: /fixture/workspace"));
}

#[derive(Debug, PartialEq)]
struct NoPublicationJobState {
    state: String,
    terminal_at: Option<String>,
    outcome: Option<String>,
    failure_code: Option<String>,
    publication_state: String,
    pruneable: i64,
    result_json: Option<String>,
    snapshot_json: Option<String>,
}

#[derive(Debug, PartialEq)]
struct NoPublicationItemState {
    state: String,
    outcome: Option<String>,
    failure_code: Option<String>,
    evidence_json: Option<String>,
}

#[derive(Debug, PartialEq)]
struct NoPublicationCompletionSnapshot {
    job: NoPublicationJobState,
    item: NoPublicationItemState,
    claim_state: String,
    artifact_count: i64,
}

fn no_publication_completion_snapshot(
    connection: &Connection,
    job_id: &str,
) -> NoPublicationCompletionSnapshot {
    let job = connection
        .query_row(
            "SELECT state, terminal_at, outcome, failure_code, publication_state,
                    pruneable, result_json, snapshot_json
             FROM jobs WHERE job_id = ?1",
            [job_id],
            |row| {
                Ok(NoPublicationJobState {
                    state: row.get(0)?,
                    terminal_at: row.get(1)?,
                    outcome: row.get(2)?,
                    failure_code: row.get(3)?,
                    publication_state: row.get(4)?,
                    pruneable: row.get(5)?,
                    result_json: row.get(6)?,
                    snapshot_json: row.get(7)?,
                })
            },
        )
        .unwrap();
    let item = connection
        .query_row(
            "SELECT state, outcome, failure_code, evidence_json
             FROM job_items WHERE job_id = ?1",
            [job_id],
            |row| {
                Ok(NoPublicationItemState {
                    state: row.get(0)?,
                    outcome: row.get(1)?,
                    failure_code: row.get(2)?,
                    evidence_json: row.get(3)?,
                })
            },
        )
        .unwrap();
    let claim_state = connection
        .query_row(
            "SELECT state FROM job_lease_claims WHERE job_id = ?1",
            [job_id],
            |row| row.get(0),
        )
        .unwrap();
    let artifact_count = connection
        .query_row(
            "SELECT COUNT(*) FROM job_artifacts WHERE job_id = ?1",
            [job_id],
            |row| row.get(0),
        )
        .unwrap();
    NoPublicationCompletionSnapshot {
        job,
        item,
        claim_state,
        artifact_count,
    }
}

#[test]
fn no_publication_completion_rolls_back_after_job_update_and_reuses_connection() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let input = no_publication_history_fixture(root.path(), "terminal-update-failure");
    let pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(input)
        .unwrap();
    let job_id = pending.job_id().to_owned();
    let admitted = pending.commit().unwrap();
    let mut store = HistoryStore::open_at(&path).unwrap();
    store.begin_running(&job_id).unwrap();
    store
        .connection
        .execute_batch(
            "CREATE TEMP TRIGGER reject_no_publication_item_completion
             BEFORE UPDATE OF state ON job_items
             WHEN NEW.state IN ('succeeded', 'failed', 'cancelled')
             BEGIN SELECT RAISE(ABORT, 'injected item completion failure'); END;",
        )
        .unwrap();
    let before = no_publication_completion_snapshot(&store.connection, &job_id);
    assert_eq!(before.claim_state, "outstanding");
    assert_eq!(before.artifact_count, 0);

    assert_eq!(
        store.complete_no_publication_for_test(&job_id, NoPublicationTestTerminal::Succeeded),
        Err(HistoryError::CompletionFailed)
    );

    assert_eq!(
        no_publication_completion_snapshot(&store.connection, &job_id),
        before
    );
    assert!(store.connection.is_autocommit());
    assert_eq!(
        store
            .connection
            .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    store
        .connection
        .execute_batch("DROP TRIGGER reject_no_publication_item_completion")
        .unwrap();
    store
        .complete_no_publication_for_test(&job_id, NoPublicationTestTerminal::Succeeded)
        .unwrap();
    assert_eq!(store.load(&job_id).unwrap().state, "succeeded");
    drop(admitted);
}

#[test]
fn no_publication_admission_evidence_decode_failure_rolls_back_and_reuses_connection() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let input = no_publication_history_fixture(root.path(), "admission-evidence-decode-failure");
    let pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(input)
        .unwrap();
    let job_id = pending.job_id().to_owned();
    let admitted = pending.commit().unwrap();
    let mut store = HistoryStore::open_at(&path).unwrap();
    store.begin_running(&job_id).unwrap();
    let admission_evidence = store
        .connection
        .query_row(
            "SELECT evidence_json FROM job_items WHERE job_id = ?1",
            [&job_id],
            |row| row.get::<_, Option<String>>(0),
        )
        .unwrap()
        .expect("admission evidence was persisted");
    store
        .connection
        .execute(
            "UPDATE job_items SET evidence_json = ?2 WHERE job_id = ?1",
            rusqlite::params![job_id, "{"],
        )
        .unwrap();
    let before = no_publication_completion_snapshot(&store.connection, &job_id);

    assert_eq!(
        store.complete_no_publication_for_test(&job_id, NoPublicationTestTerminal::Succeeded),
        Err(HistoryError::CompletionFailed)
    );

    assert_eq!(
        no_publication_completion_snapshot(&store.connection, &job_id),
        before
    );
    assert_eq!(before.claim_state, "outstanding");
    assert_eq!(before.artifact_count, 0);
    assert!(store.connection.is_autocommit());
    assert_eq!(
        store
            .connection
            .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    store
        .connection
        .execute(
            "UPDATE job_items SET evidence_json = ?2 WHERE job_id = ?1",
            rusqlite::params![job_id, admission_evidence],
        )
        .unwrap();
    store
        .complete_no_publication_for_test(&job_id, NoPublicationTestTerminal::Succeeded)
        .unwrap();
    assert_eq!(store.load(&job_id).unwrap().state, "succeeded");
    drop(admitted);
}

#[test]
fn sqlite_rejects_artifact_inserts_for_no_publication_jobs() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let input = no_publication_history_fixture(root.path(), "artifact-insert");
    let pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(input)
        .unwrap();
    let job_id = pending.job_id().to_owned();
    let admitted = pending.commit().unwrap();
    let store = HistoryStore::open_at(&path).unwrap();

    assert!(
        store
            .connection
            .execute(
                "INSERT INTO job_artifacts
         (job_id, item_key, ordinal, role, path, retained, identity_known,
          content_known, evidence_json)
         VALUES (?1, NULL, 0, 'workspace', '/fixture/artifact', 0, 0, 0, '{}')",
                [&job_id],
            )
            .is_err()
    );
    assert_eq!(
        store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM job_artifacts WHERE job_id = ?1",
                [&job_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store.load(&job_id).unwrap().publication_state,
        "not_applicable"
    );
    drop(admitted);
}

#[test]
fn sqlite_rejects_reparenting_artifacts_to_no_publication_jobs() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let no_publication = no_publication_history_fixture(root.path(), "artifact-reparent");
    let no_publication = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(no_publication)
        .unwrap()
        .commit()
        .unwrap();
    let publishing = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let store = HistoryStore::open_at(&path).unwrap();
    store
        .connection
        .execute(
            "INSERT INTO job_artifacts
         (job_id, item_key, ordinal, role, path, retained, identity_known,
          content_known, evidence_json)
         VALUES (?1, NULL, 0, 'workspace', '/fixture/artifact', 0, 0, 0, '{}')",
            [&publishing.job_id],
        )
        .unwrap();

    assert!(
        store
            .connection
            .execute(
                "UPDATE job_artifacts SET job_id = ?2 WHERE job_id = ?1",
                rusqlite::params![publishing.job_id, no_publication.job_id],
            )
            .is_err()
    );
    let owner: String = store
        .connection
        .query_row(
            "SELECT job_id FROM job_artifacts WHERE path = '/fixture/artifact'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(owner, publishing.job_id);
}

#[test]
fn sqlite_rejects_no_publication_transition_while_artifacts_exist() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let publishing = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let store = HistoryStore::open_at(&path).unwrap();
    store
        .connection
        .execute(
            "INSERT INTO job_artifacts
         (job_id, item_key, ordinal, role, path, retained, identity_known,
          content_known, evidence_json)
         VALUES (?1, NULL, 0, 'workspace', '/fixture/artifact', 0, 0, 0, '{}')",
            [&publishing.job_id],
        )
        .unwrap();

    assert!(
        store
            .connection
            .execute(
                "UPDATE jobs SET publication_state = 'not_applicable',
             destination = NULL, destination_selection = NULL,
             workspace = NULL, workspace_selection = NULL,
             conflict_policy = NULL, conflict_policy_provenance = NULL
         WHERE job_id = ?1",
                [&publishing.job_id],
            )
            .is_err()
    );
    let state: String = store
        .connection
        .query_row(
            "SELECT publication_state FROM jobs WHERE job_id = ?1",
            [&publishing.job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "not_started");
}

#[test]
fn database_health_rejects_legacy_no_publication_artifact_contradictions() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let input = no_publication_history_fixture(root.path(), "health-artifact-contradiction");
    let admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(input)
        .unwrap()
        .commit()
        .unwrap();
    let store = HistoryStore::open_at(&path).unwrap();
    store
        .connection
        .execute_batch("DROP TRIGGER job_artifact_publication_guard_on_insert;")
        .unwrap();
    store
        .connection
        .execute(
            "INSERT INTO job_artifacts
             (job_id, item_key, ordinal, role, path, retained, identity_known,
              content_known, evidence_json)
             VALUES (?1, NULL, 0, 'workspace', '/fixture/artifact', 0, 0, 0, '{}')",
            [&admitted.job_id],
        )
        .unwrap();
    store
        .connection
        .execute_batch(super::storage::V6_ARTIFACT_ON_INSERT)
        .unwrap();

    assert_eq!(
        super::storage::verify_database_health_for_open(&store.connection),
        Err(HistoryError::Corrupt)
    );
}

#[test]
fn verified_no_publication_interruption_releases_claim_and_retains_history() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let input = no_publication_history_fixture(root.path(), "interruption");
    let pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(input)
        .unwrap();
    let job_id = pending.job_id().to_owned();
    let admitted = pending.commit().unwrap();
    let store = HistoryStore::open_at(&path).unwrap();
    store.begin_running(&job_id).unwrap();
    drop(admitted);

    assert_eq!(store.reconcile_interrupted().unwrap(), 1);
    let detail = store.load(&job_id).unwrap();
    assert_eq!(detail.state, "interrupted");
    assert_eq!(detail.publication_state, "not_applicable");
    assert_eq!(detail.items.len(), 1);
    assert_eq!(detail.items[0].state, "interrupted");
    assert_eq!(detail.items[0].destination, None);
    let (claim_state, resolved_at, pruneable): (String, Option<String>, i64) = store
        .connection
        .query_row(
            "SELECT c.state, c.resolved_at, j.pruneable FROM job_lease_claims c
             JOIN jobs j ON j.job_id = c.job_id WHERE c.job_id = ?1",
            [&job_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(claim_state, "released");
    assert!(resolved_at.is_some());
    assert_eq!(pruneable, 0);
    store.connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    store.prune_in_transaction().unwrap();
    store.connection.execute_batch("COMMIT").unwrap();
    assert_eq!(store.load(&job_id).unwrap().state, "interrupted");
    assert_eq!(
        store.retry_intent(&job_id),
        Err(HistoryError::IneligibleJob)
    );
    assert_eq!(
        store.failed_items_retry_intent(&job_id),
        Err(HistoryError::UnsupportedFailedItems)
    );
}

#[test]
fn xci_trim_interruption_releases_its_claim_and_keeps_the_record() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(xci_trim_admission(
            nscb::PublicationApplicability::NotApplicable,
        ))
        .unwrap();
    let job_id = pending.job_id().to_owned();
    let admitted = pending.commit().unwrap();
    let store = HistoryStore::open_at(&path).unwrap();
    store.begin_running(&job_id).unwrap();
    drop(admitted);

    assert_eq!(store.reconcile_interrupted().unwrap(), 1);
    let detail = store.load(&job_id).unwrap();
    assert_eq!(detail.kind, "xci_trim");
    assert_eq!(detail.state, "interrupted");
    assert_eq!(detail.publication_state, "not_applicable");
    assert_eq!(detail.items[0].destination, None);
    let (claim_state, resolved_at, pruneable, artifact_count): (String, Option<String>, i64, i64) =
        store
            .connection
            .query_row(
                "SELECT c.state, c.resolved_at, j.pruneable,
                    (SELECT COUNT(*) FROM job_artifacts a WHERE a.job_id = j.job_id)
             FROM job_lease_claims c JOIN jobs j ON j.job_id = c.job_id
             WHERE c.job_id = ?1",
                [&job_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
    assert_eq!(claim_state, "released");
    assert!(resolved_at.is_some());
    assert_eq!(pruneable, 0);
    assert_eq!(artifact_count, 0);
    assert_eq!(
        store.retry_intent(&job_id),
        Err(HistoryError::IneligibleJob)
    );
}

#[test]
fn xci_trim_success_is_not_retryable_for_either_disposition() {
    for (authority, outcome, publication_state) in [
        (
            nscb::PublicationApplicability::Publishing,
            "trimmed",
            "completed",
        ),
        (
            nscb::PublicationApplicability::NotApplicable,
            "already_trimmed",
            "not_applicable",
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let pending = HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(xci_trim_admission(authority))
            .unwrap();
        let job_id = pending.job_id().to_owned();
        pending.commit().unwrap();
        let mut store = HistoryStore::open_at(&path).unwrap();
        store.begin_running(&job_id).unwrap();
        store
            .complete_terminal_with_evidence_for_test(
                &job_id,
                CompletionTestInput {
                    operation_kind: OperationKind::XciTrim,
                    state: "succeeded",
                    outcome: Some(outcome),
                    authority,
                    publication_state,
                    item_evidence: &serde_json::json!({}),
                    artifact_rows: if outcome == "trimmed" {
                        vec![published_destination_artifact_for_test(
                            "/fixture/trimmed.xci",
                            true,
                            true,
                            true,
                            Some(true),
                        )]
                    } else {
                        Vec::new()
                    },
                },
            )
            .unwrap();
        assert_eq!(
            store.retry_intent(&job_id),
            Err(HistoryError::IneligibleJob)
        );
    }
}

#[test]
fn no_publication_reconciliation_fails_closed_without_exact_claim_ownership() {
    for missing_claim in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let input = no_publication_history_fixture(root.path(), "missing-claim");
        let pending = HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(input)
            .unwrap();
        let job_id = pending.job_id().to_owned();
        let admitted = pending.commit().unwrap();
        let store = HistoryStore::open_at(&path).unwrap();
        store.begin_running(&job_id).unwrap();
        if missing_claim {
            store
                .connection
                .execute("DELETE FROM job_lease_claims WHERE job_id = ?1", [&job_id])
                .unwrap();
        } else {
            store
                .connection
                .execute(
                    "UPDATE job_lease_claims SET claim_token = 'contradictory-token'
                     WHERE job_id = ?1",
                    [&job_id],
                )
                .unwrap();
        }
        let before_job = query_rows_for_test(
            &store.connection,
            &format!("SELECT * FROM jobs WHERE job_id = '{job_id}'"),
        );
        let before_claims = query_rows_for_test(
            &store.connection,
            &format!("SELECT * FROM job_lease_claims WHERE job_id = '{job_id}'"),
        );
        drop(admitted);

        assert_eq!(store.reconcile_interrupted().unwrap(), 0);
        assert_eq!(
            query_rows_for_test(
                &store.connection,
                &format!("SELECT * FROM jobs WHERE job_id = '{job_id}'"),
            ),
            before_job
        );
        assert_eq!(
            query_rows_for_test(
                &store.connection,
                &format!("SELECT * FROM job_lease_claims WHERE job_id = '{job_id}'"),
            ),
            before_claims
        );
        assert_eq!(store.load(&job_id).unwrap().state, "running");
    }
}

#[test]
fn fresh_pending_schema_finishes_slot_initialization_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = Connection::open(&path).unwrap();
    super::storage::create_schema(&mut connection).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        CURRENT_SCHEMA_VERSION
    );
    assert_eq!(
        connection
            .query_row("SELECT ready FROM history_registry", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
    drop(connection);

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(
        store
            .connection
            .query_row("SELECT ready FROM history_registry", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
    assert!(
        super::lease::slot_paths_for_test(&path)
            .unwrap()
            .iter()
            .all(|slot| fs::read(slot).is_ok())
    );
}

#[test]
fn pending_registry_rejects_partial_slot_identity_without_resolving_claim() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let job_id = admitted.job_id.clone();
    let running_store = HistoryStore::open_at(&path).unwrap();
    running_store.begin_running(&job_id).unwrap();
    let (slot_key, _, claim_token) = claim_coordinates(&path, &job_id);
    let slot_path = root.path().join("job-locks").join(slot_key);
    let complete_identity = fs::read(&slot_path).unwrap();
    assert!(complete_identity.len() > 1);
    let partial_identity = complete_identity[..complete_identity.len() / 2].to_vec();
    assert!(!partial_identity.is_empty());
    drop(admitted);
    drop(running_store);

    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(&format!(
            "UPDATE history_registry SET ready = 0; PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"
        ))
        .unwrap();
    drop(connection);
    fs::write(&slot_path, partial_identity).unwrap();

    assert!(matches!(
        HistoryStore::open_at(&path),
        Err(HistoryError::LockFailed)
    ));

    let connection = Connection::open(&path).unwrap();
    let ready: i64 = connection
        .query_row("SELECT ready FROM history_registry", [], |row| row.get(0))
        .unwrap();
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(ready, 0);
    assert_eq!(version, 6);

    let (job_state, item_state): (String, String) = connection
        .query_row(
            "SELECT j.state, i.state
             FROM jobs j JOIN job_items i ON i.job_id = j.job_id
             WHERE j.job_id = ?1",
            [&job_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (job_state.as_str(), item_state.as_str()),
        ("running", "running")
    );

    let (claim_state, resolved_at, recorded_token): (String, Option<String>, String) = connection
        .query_row(
            "SELECT state, resolved_at, claim_token
             FROM job_lease_claims WHERE job_id = ?1",
            [&job_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(claim_state, "outstanding");
    assert_eq!(resolved_at, None);
    assert_eq!(recorded_token, claim_token);
}

#[cfg(unix)]
#[test]
fn private_database_symlink_is_rejected_without_opening_its_target() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target.sqlite3");
    drop(HistoryStore::open_at(&target).unwrap());
    let before = fs::read(&target).unwrap();
    let alias = root.path().join("alias.sqlite3");
    symlink(&target, &alias).unwrap();

    assert_eq!(
        HistoryStore::open_at(&alias).unwrap_err(),
        HistoryError::OpenFailed
    );
    assert_eq!(fs::read(&target).unwrap(), before);
    assert!(
        fs::symlink_metadata(alias)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    let pinned_path = root.path().join("pinned-directory");
    let displaced_path = root.path().join("displaced-directory");
    let replacement_path = root.path().join("replacement-directory");
    fs::create_dir(&pinned_path).unwrap();
    fs::create_dir(&replacement_path).unwrap();
    let pinned_directory =
        super::storage::open_directory_components(&fs::canonicalize(&pinned_path).unwrap())
            .unwrap();
    fs::rename(&pinned_path, &displaced_path).unwrap();
    symlink(&replacement_path, &pinned_path).unwrap();

    let lock_file = super::storage::open_private_lock_file_at(
        &pinned_directory,
        std::ffi::OsStr::new("history-schema.lock"),
        true,
    )
    .unwrap();
    drop(lock_file);
    assert!(displaced_path.join("history-schema.lock").is_file());
    assert!(!replacement_path.join("history-schema.lock").exists());
    assert!(super::storage::open_directory_components(&pinned_path).is_err());
}

#[cfg(unix)]
#[test]
fn symlinked_slot_does_not_redirect_admission_from_healthy_slots() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(HistoryStore::open_at(&path).unwrap());
    let slots = super::lease::slot_paths_for_test(&path).unwrap();
    let target = root.path().join("outside.lock");
    fs::write(&target, b"untouched target").unwrap();
    fs::remove_file(&slots[0]).unwrap();
    symlink(&target, &slots[0]).unwrap();

    let pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap();
    let admitted = pending.commit().unwrap();
    let (slot_key, _, _) = claim_coordinates(&path, &admitted.job_id);

    assert_ne!(slot_key, "lease-slot-000.lock");
    assert_eq!(fs::read(target).unwrap(), b"untouched target");
    assert!(
        fs::symlink_metadata(&slots[0])
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[cfg(unix)]
#[test]
fn existing_history_parent_permissions_are_preserved() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("caller-owned");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();

    HistoryStore::open_at(parent.join("jobs.sqlite3")).unwrap();

    assert_eq!(
        fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[cfg(unix)]
#[test]
fn newly_created_history_leaf_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("history");

    HistoryStore::open_at(parent.join("jobs.sqlite3")).unwrap();

    assert_eq!(
        fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn dropping_uncommitted_admission_leaves_no_job() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    let pending = store.begin_admission(admission()).unwrap();
    assert_eq!(pending.job_id().len(), 32);
    drop(pending);
    let reopened = HistoryStore::open_at(&path).unwrap();
    assert!(reopened.list().unwrap().is_empty());
}

#[test]
fn admitted_job_owns_lease_until_the_owner_drops_it() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap();
    let admitted = pending.commit().unwrap();
    let job_id = admitted.job_id.clone();
    let reopened = HistoryStore::open_at(&path).unwrap();

    assert_eq!(reopened.reconcile_interrupted().unwrap(), 0);
    assert_eq!(reopened.load(&job_id).unwrap().state, "admitted");

    drop(admitted);
    assert_eq!(reopened.reconcile_interrupted().unwrap(), 1);
    assert_eq!(reopened.load(&job_id).unwrap().state, "interrupted");
}

#[test]
fn missing_owner_lease_preserves_unresolved_job_state() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let job_id = admitted.job_id.clone();
    drop(admitted);
    let (slot_key, _, _) = claim_coordinates(&path, &job_id);
    fs::remove_file(root.path().join("job-locks").join(slot_key)).unwrap();

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.reconcile_interrupted().unwrap(), 0);
    assert_eq!(store.load(&job_id).unwrap().state, "admitted");
}

fn lease_token(seed: u8) -> String {
    format!("{seed:02x}").repeat(16)
}

#[cfg(unix)]
#[test]
fn slot_registry_is_bounded_stable_and_leaves_legacy_locks_untouched() {
    use std::os::unix::fs::MetadataExt;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(HistoryStore::open_at(&path).unwrap());
    let legacy = root.path().join("job-locks").join("legacy-owner.lock");
    fs::write(&legacy, b"preserve this historical owner record").unwrap();
    let slots = super::lease::slot_paths_for_test(&path).unwrap();
    let inodes_before = slots
        .iter()
        .map(|slot| fs::metadata(slot).unwrap().ino())
        .collect::<Vec<_>>();

    let admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    drop(admitted);
    let inodes_after = slots
        .iter()
        .map(|slot| fs::metadata(slot).unwrap().ino())
        .collect::<Vec<_>>();

    assert_eq!(slots.len(), super::lease::LEASE_SLOT_COUNT);
    assert_eq!(inodes_before, inodes_after);
    assert_eq!(
        fs::read(&legacy).unwrap(),
        b"preserve this historical owner record"
    );
    let entries = fs::read_dir(root.path().join("job-locks"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), super::lease::LEASE_SLOT_COUNT + 2);
}

#[cfg(unix)]
#[test]
fn slot_exhaustion_fails_closed_and_releases_only_owned_capacity() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(HistoryStore::open_at(&path).unwrap());
    let excluded = std::collections::HashSet::new();
    let mut leases = Vec::new();
    for seed in 0..super::lease::LEASE_SLOT_COUNT {
        let reservation = super::lease::acquire_available_slot(&path, &excluded).unwrap();
        leases.push(
            reservation
                .bind(&lease_token(seed as u8), &lease_token(seed as u8))
                .unwrap(),
        );
    }
    assert_eq!(
        super::lease::acquire_available_slot(&path, &excluded).err(),
        Some(HistoryError::LockFailed)
    );
    leases.pop();
    assert!(super::lease::acquire_available_slot(&path, &excluded).is_ok());
}

#[cfg(unix)]
#[test]
fn durable_outstanding_claims_prevent_a_sixty_fifth_job() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut owners = Vec::new();
    for _ in 0..64 {
        let pending = HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(admission())
            .unwrap();
        owners.push(pending.commit().unwrap());
    }

    // Release process locks so only the durable SQLite claims can block admission.
    drop(owners);
    let store = HistoryStore::open_at(&path).unwrap();
    let (job_count, outstanding_claim_count, distinct_slot_count): (i64, i64, i64) = store
        .connection
        .query_row(
            "SELECT (SELECT COUNT(*) FROM jobs),
                    (SELECT COUNT(*) FROM job_lease_claims WHERE state = 'outstanding'),
                    (SELECT COUNT(DISTINCT slot_id) FROM job_lease_claims
                     WHERE state = 'outstanding')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (job_count, outstanding_claim_count, distinct_slot_count),
        (64, 64, 64)
    );

    for slot_path in super::lease::slot_paths_for_test(&path).unwrap() {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(slot_path)
            .unwrap();
        file.try_lock_exclusive().unwrap();
        FileExt::unlock(&file).unwrap();
    }

    assert!(matches!(
        store.begin_admission(admission()),
        Err(HistoryError::LockFailed)
    ));

    let connection = Connection::open(&path).unwrap();
    let (job_count, outstanding_claim_count): (i64, i64) = connection
        .query_row(
            "SELECT (SELECT COUNT(*) FROM jobs),
                    (SELECT COUNT(*) FROM job_lease_claims WHERE state = 'outstanding')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((job_count, outstanding_claim_count), (64, 64));
}

#[test]
fn slot_claim_token_mismatch_never_authorizes_recovery() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    let pending = store.begin_admission(admission()).unwrap();
    let lease = pending.acquire_lease().unwrap();
    let admitted = pending.commit().unwrap();
    let job_id = admitted.job_id.clone();
    let (slot_key, slot_id, claim_token) = claim_coordinates(&path, &job_id);
    fs::write(
        root.path().join("job-locks").join(&slot_key),
        format!("NSCB-LEASE-SLOT-V2\nslot={slot_id}\njob={job_id}\nclaim={claim_token}\n"),
    )
    .unwrap();
    assert_eq!(lease.slot_id(), slot_id);
    assert_eq!(lease.claim_token(), claim_token);
    assert_eq!(
        super::lease::try_acquire_existing_claim(
            &path,
            &slot_key,
            &slot_id,
            &job_id,
            &lease_token(99),
        )
        .err(),
        Some(HistoryError::LockFailed)
    );
    drop(lease);
    drop(admitted);
    assert_eq!(
        super::lease::try_acquire_existing_claim(
            &path,
            &slot_key,
            &slot_id,
            &job_id,
            &lease_token(99),
        )
        .err(),
        Some(HistoryError::LockFailed)
    );
    assert!(
        super::lease::try_acquire_existing_claim(&path, &slot_key, &slot_id, &job_id, &claim_token)
            .is_ok()
    );
}

#[cfg(unix)]
#[test]
fn replaced_active_lease_slot_with_blank_v2_owner_is_rejected() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let job_id = admitted.job_id.clone();
    let (slot_key, slot_id, claim_token) = claim_coordinates(&path, &job_id);
    let slot_path = root.path().join("job-locks").join(&slot_key);
    let original_inode = fs::metadata(&slot_path).unwrap().ino();

    fs::remove_file(&slot_path).unwrap();
    fs::write(
        &slot_path,
        format!("NSCB-LEASE-SLOT-V2\nslot={slot_id}\njob=-\nclaim=-\n"),
    )
    .unwrap();
    fs::set_permissions(&slot_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_ne!(fs::metadata(&slot_path).unwrap().ino(), original_inode);

    assert_eq!(
        super::lease::try_acquire_existing_claim(
            &path,
            &slot_key,
            &slot_id,
            &job_id,
            &claim_token,
        )
        .err(),
        Some(HistoryError::LockFailed)
    );
    drop(admitted);
}

#[test]
fn slot_identity_is_unchanged_by_admission_and_survives_owner_exit() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    let slot_paths = super::lease::slot_paths_for_test(&path).unwrap();
    let identities_before = slot_paths
        .iter()
        .map(fs::read)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let pending = store.begin_admission(admission()).unwrap();
    let lease = pending.acquire_lease().unwrap();
    let admitted = pending.commit().unwrap();
    let job_id = admitted.job_id.clone();
    let (slot_key, slot_id, _) = claim_coordinates(&path, &job_id);
    let slot = root.path().join("job-locks").join(slot_key);
    let index = slot_paths.iter().position(|path| path == &slot).unwrap();
    let recorded = fs::read(&slot).unwrap();
    assert_eq!(recorded, identities_before[index]);
    let recorded = String::from_utf8(recorded).unwrap();
    assert!(recorded.contains(&format!("slot={slot_id}")));
    assert!(!recorded.contains(&format!("job={job_id}")));
    assert!(!recorded.contains("claim="));
    drop(lease);
    drop(admitted);
    assert_eq!(fs::read(&slot).unwrap(), identities_before[index]);
}

#[test]
fn damaged_slot_does_not_prevent_admission_through_another_healthy_slot() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(HistoryStore::open_at(&path).unwrap());
    let slots = super::lease::slot_paths_for_test(&path).unwrap();
    fs::write(&slots[0], b"damaged slot identity").unwrap();

    let store = HistoryStore::open_at(&path).unwrap();
    let pending = store.begin_admission(admission()).unwrap();
    let admitted = pending.commit().unwrap();
    let (slot_key, _, _) = claim_coordinates(&path, &admitted.job_id);
    assert_ne!(slot_key, "lease-slot-000.lock");
}

#[test]
fn all_unavailable_slots_fail_closed_without_admitting_a_job() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(HistoryStore::open_at(&path).unwrap());
    for slot in super::lease::slot_paths_for_test(&path).unwrap() {
        fs::write(slot, b"damaged slot identity").unwrap();
    }

    assert!(matches!(
        HistoryStore::open_at(&path),
        Err(HistoryError::LockFailed)
    ));
    let connection = Connection::open(path).unwrap();
    let jobs: i64 = connection
        .query_row("SELECT COUNT(*) FROM jobs", [], |row| row.get(0))
        .unwrap();
    assert_eq!(jobs, 0);
}

#[test]
fn recovering_one_stale_claim_does_not_interrupt_a_live_peer() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let live = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let abandoned = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let live_id = live.job_id.clone();
    let abandoned_id = abandoned.job_id.clone();
    let (abandoned_slot_key, abandoned_slot_id, abandoned_claim_token) =
        claim_coordinates(&path, &abandoned_id);
    let abandoned_slot_path = root.path().join("job-locks").join(&abandoned_slot_key);
    let abandoned_legacy_record = format!(
        "NSCB-LEASE-SLOT-V2\nslot={abandoned_slot_id}\njob={abandoned_id}\nclaim={abandoned_claim_token}\n"
    );
    fs::write(&abandoned_slot_path, &abandoned_legacy_record).unwrap();
    drop(abandoned);

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.reconcile_interrupted().unwrap(), 1);
    assert_eq!(store.load(&live_id).unwrap().state, "admitted");
    assert_eq!(store.load(&abandoned_id).unwrap().state, "interrupted");
    let claim_state = store
        .connection
        .query_row(
            "SELECT state FROM job_lease_claims WHERE job_id = ?1",
            [&abandoned_id],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    assert_eq!(claim_state, "unresolved");
    let next = store
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let (next_slot_key, _, _) = claim_coordinates(&path, &next.job_id);
    assert_ne!(next_slot_key, abandoned_slot_key);
    assert_eq!(
        fs::read(&abandoned_slot_path).unwrap(),
        abandoned_legacy_record.as_bytes()
    );
    drop(next);
    drop(live);
}

#[test]
fn committed_admission_is_durable_and_deterministically_listed() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    let pending = store.begin_admission(admission()).unwrap();
    let lease = pending.acquire_lease().unwrap();
    let admitted = pending.commit().unwrap();
    assert_eq!(lease.job_id(), admitted.job_id);
    drop(lease);

    let reopened = HistoryStore::open_at(&path).unwrap();
    let jobs = reopened.list().unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].job_id, admitted.job_id);
    assert_eq!(jobs[0].state, "admitted");
    assert_eq!(jobs[0].kind, "copy_through");
}

#[test]
fn future_schema_and_non_database_files_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let future = root.path().join("future.sqlite3");
    let connection = Connection::open(&future).unwrap();
    connection
        .execute_batch(&format!(
            "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = {};",
            CURRENT_SCHEMA_VERSION + 1
        ))
        .unwrap();
    drop(connection);
    assert_eq!(
        HistoryStore::open_at(&future).unwrap_err(),
        HistoryError::VersionUnsupported
    );

    let corrupt = root.path().join("corrupt.sqlite3");
    fs::write(&corrupt, b"not sqlite").unwrap();
    assert_eq!(
        HistoryStore::open_at(&corrupt).unwrap_err(),
        HistoryError::Corrupt
    );
}

#[test]
fn current_schema_validation_rejects_missing_required_tables_and_child_columns() {
    let mutations = [
        "DROP TABLE job_items",
        "DROP TABLE job_artifacts",
        "ALTER TABLE job_items DROP COLUMN evidence_json",
        "ALTER TABLE job_artifacts DROP COLUMN evidence_json",
    ];
    for mutation in mutations {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        drop(HistoryStore::open_at(&path).unwrap());
        let slots = super::lease::slot_paths_for_test(&path).unwrap();
        let identity_files = slots
            .iter()
            .map(fs::read)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        Connection::open(&path)
            .unwrap()
            .execute_batch(mutation)
            .unwrap_or_else(|error| {
                panic!("could not apply schema corruption fixture {mutation}: {error}")
            });

        assert!(
            matches!(HistoryStore::open_at(&path), Err(HistoryError::Corrupt)),
            "accepted damaged schema after {mutation}"
        );
        assert_eq!(
            slots
                .iter()
                .map(fs::read)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            identity_files,
            "schema validation changed durable slot files after {mutation}"
        );
    }
}

#[test]
fn current_schema_validation_rejects_missing_v4_objects_and_contracts() {
    let mutations = [
        "DROP TRIGGER independent_batch_source_intent_on_terminal",
        "DROP TRIGGER batch_artifact_owner_on_insert;
         CREATE TRIGGER batch_artifact_owner_on_insert BEFORE INSERT ON job_artifacts
         BEGIN SELECT 1; END;",
        "DROP TRIGGER job_batch_intent_owner_on_update;
         CREATE TRIGGER job_batch_intent_owner_on_update
         BEFORE UPDATE OF submission_kind ON jobs
         WHEN NEW.submission_kind = 'single'
           AND EXISTS (SELECT 1 FROM batch_intents WHERE job_id = NEW.job_id)
         BEGIN SELECT RAISE(ABORT, 'single job cannot own a batch intent'); END;",
        "DROP TRIGGER independent_batch_source_intent_on_terminal;
         CREATE TRIGGER independent_batch_source_intent_on_terminal
         BEFORE UPDATE OF state ON jobs
         BEGIN SELECT 1; END;",
        "DROP INDEX job_lease_claims_blocking_slot;
         CREATE INDEX job_lease_claims_blocking_slot
         ON job_lease_claims(slot_id) WHERE state != 'released';",
        "DROP TRIGGER batch_artifact_owner_on_insert",
        "DROP INDEX job_artifacts_item_owner",
        "ALTER TABLE batch_source_intents DROP COLUMN intent_json",
        "PRAGMA foreign_keys = OFF; DROP TABLE batch_source_intents;",
        "PRAGMA foreign_keys = OFF; ALTER TABLE job_artifacts RENAME TO damaged_artifacts;
         CREATE TABLE job_artifacts (
             job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
             item_key TEXT, ordinal INTEGER NOT NULL, role TEXT NOT NULL,
             path TEXT NOT NULL, retained INTEGER NOT NULL, identity_known INTEGER NOT NULL,
             content_known INTEGER NOT NULL, evidence_json TEXT NOT NULL,
             PRIMARY KEY (job_id, ordinal)
         );
         DROP TABLE damaged_artifacts;",
        "PRAGMA foreign_keys = OFF; ALTER TABLE batch_item_checkpoints RENAME TO damaged_checkpoints;
         CREATE TABLE batch_item_checkpoints (
             job_id TEXT NOT NULL, item_key TEXT NOT NULL, sequence INTEGER NOT NULL,
             item_state TEXT NOT NULL, outcome TEXT, failure_code TEXT,
             publication_state TEXT NOT NULL, evidence_json TEXT NOT NULL,
             recorded_at TEXT NOT NULL, PRIMARY KEY (job_id, item_key),
             UNIQUE (job_id, sequence),
             FOREIGN KEY (job_id, item_key) REFERENCES job_items(job_id, item_key)
         );
         DROP TABLE damaged_checkpoints;",
        "PRAGMA foreign_keys = OFF; ALTER TABLE jobs RENAME TO damaged_jobs;
         CREATE TABLE jobs (
             job_id TEXT PRIMARY KEY, parent_job_id TEXT, kind TEXT NOT NULL,
             submission_kind TEXT NOT NULL, source TEXT, invocation_cwd TEXT NOT NULL,
             source_provenance TEXT NOT NULL, destination TEXT NOT NULL,
             destination_selection TEXT NOT NULL, workspace TEXT NOT NULL,
             workspace_selection TEXT NOT NULL, conflict_policy TEXT NOT NULL,
             conflict_policy_provenance TEXT NOT NULL, parent_conflict_policy TEXT,
             parent_conflict_policy_provenance TEXT, retry_scope TEXT NOT NULL,
             state TEXT NOT NULL, admitted_at TEXT NOT NULL, started_at TEXT,
             terminal_at TEXT, outcome TEXT, failure_code TEXT,
             cleanup_warning_code TEXT, publication_state TEXT NOT NULL,
             pruneable INTEGER NOT NULL DEFAULT 0,
             required_providers_json TEXT NOT NULL DEFAULT '[]',
             required_keys_json TEXT NOT NULL DEFAULT '[]', result_json TEXT,
             snapshot_json TEXT, lease_slot_id TEXT REFERENCES lease_slots(slot_id)
         );
         INSERT INTO jobs SELECT * FROM damaged_jobs;
         DROP TABLE damaged_jobs;
         CREATE INDEX jobs_history_order ON jobs(state, terminal_at DESC, admitted_at DESC, job_id DESC);
         CREATE INDEX jobs_parent ON jobs(parent_job_id);
         CREATE INDEX jobs_lease_slot ON jobs(lease_slot_id);",
        "PRAGMA foreign_keys = OFF;
         PRAGMA legacy_alter_table = ON;
         ALTER TABLE job_items RENAME TO damaged_job_items;
         CREATE TABLE job_items (
             job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
             ordinal INTEGER NOT NULL, item_key TEXT NOT NULL, kind TEXT NOT NULL,
             source TEXT NOT NULL, destination TEXT NOT NULL, state TEXT NOT NULL,
             outcome TEXT, failure_code TEXT, evidence_json TEXT, provenance_json TEXT,
             PRIMARY KEY (job_id, ordinal), UNIQUE (job_id, item_key)
         );
         DROP TABLE damaged_job_items;",
        "PRAGMA foreign_keys = OFF;
         PRAGMA legacy_alter_table = ON;
         ALTER TABLE job_items RENAME TO damaged_job_items;
         CREATE TABLE job_items (
             job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
             ordinal INTEGER NOT NULL, item_key TEXT NOT NULL, kind TEXT NOT NULL,
             source TEXT NOT NULL, destination TEXT NOT NULL,
             destination_assigned INTEGER NOT NULL DEFAULT 1,
             state TEXT NOT NULL, outcome TEXT, failure_code TEXT,
             evidence_json TEXT, provenance_json TEXT,
             PRIMARY KEY (job_id, ordinal), UNIQUE (job_id, item_key)
         );
         DROP TABLE damaged_job_items;",
        "PRAGMA foreign_keys = OFF;
         PRAGMA legacy_alter_table = ON;
         ALTER TABLE job_items RENAME TO damaged_job_items;
         CREATE TABLE job_items (
             job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
             ordinal INTEGER NOT NULL, item_key TEXT NOT NULL, kind TEXT NOT NULL,
             source TEXT NOT NULL, destination TEXT NOT NULL,
             destination_assigned INTEGER NOT NULL DEFAULT 1
                 CHECK (destination_assigned IN (0, 1)),
             state TEXT NOT NULL, outcome TEXT, failure_code TEXT,
             evidence_json TEXT, provenance_json TEXT,
             PRIMARY KEY (job_id, ordinal), UNIQUE (job_id, item_key)
         );
         DROP TABLE damaged_job_items;",
"PRAGMA foreign_keys = OFF;
PRAGMA legacy_alter_table = ON;
ALTER TABLE job_items RENAME TO damaged_job_items;
CREATE TABLE job_items (
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL, item_key TEXT NOT NULL, kind TEXT NOT NULL,
    source TEXT NOT NULL, destination TEXT NOT NULL,
    destination_assigned INTEGER DEFAULT 1,
    state TEXT NOT NULL, outcome TEXT, failure_code TEXT,
    evidence_json TEXT, provenance_json TEXT,
    PRIMARY KEY (job_id, ordinal), UNIQUE (job_id, item_key),
    CONSTRAINT job_items_destination_representation CHECK (
        (destination_assigned = 1 AND length(destination) > 0)
        OR (destination_assigned = 0 AND destination = '')
    )
);
DROP TABLE damaged_job_items;",
    ];

    let rebuild_job_items = |destination: &str, destination_assigned: &str, constraint: &str| {
        format!(
            "PRAGMA foreign_keys = OFF;
             PRAGMA legacy_alter_table = ON;
             ALTER TABLE job_items RENAME TO damaged_job_items;
             CREATE TABLE job_items (
                 job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
                 ordinal INTEGER NOT NULL, item_key TEXT NOT NULL, kind TEXT NOT NULL,
                 source TEXT NOT NULL, destination {destination},
                 destination_assigned {destination_assigned},
                 state TEXT NOT NULL, outcome TEXT, failure_code TEXT,
                 evidence_json TEXT, provenance_json TEXT,
                 PRIMARY KEY (job_id, ordinal), UNIQUE (job_id, item_key){constraint}
             );
             DROP TABLE damaged_job_items;"
        )
    };
    let expected_destination_check = ",
        CONSTRAINT job_items_destination_representation CHECK (
            (destination_assigned = 1 AND length(destination) > 0)
            OR (destination_assigned = 0 AND destination = '')
        )";
    let spoofed_destination_check = "( (destination_assigned = 1 AND length(destination) > 0) OR (destination_assigned = 0 AND destination = '') )";
    let spoofed_single_quoted_literal =
        format!("'CHECK {}'", spoofed_destination_check.replace('\'', "''"));
    let metadata_mutations = [
        (
            "destination wrong declared type",
            rebuild_job_items(
                "INTEGER NOT NULL",
                "INTEGER NOT NULL DEFAULT 1",
                expected_destination_check,
            ),
        ),
        (
            "destination_assigned wrong declared type",
            rebuild_job_items(
                "TEXT NOT NULL",
                "TEXT NOT NULL DEFAULT 1",
                expected_destination_check,
            ),
        ),
        (
            "destination wrong default",
            rebuild_job_items(
                "TEXT NOT NULL DEFAULT ''",
                "INTEGER NOT NULL DEFAULT 1",
                expected_destination_check,
            ),
        ),
        (
            "destination_assigned missing default",
            rebuild_job_items(
                "TEXT NOT NULL",
                "INTEGER NOT NULL",
                expected_destination_check,
            ),
        ),
        (
            "destination_assigned wrong default",
            rebuild_job_items(
                "TEXT NOT NULL",
                "INTEGER NOT NULL DEFAULT 0",
                expected_destination_check,
            ),
        ),
        (
            "destination nullable",
            rebuild_job_items(
                "TEXT",
                "INTEGER NOT NULL DEFAULT 1",
                expected_destination_check,
            ),
        ),
        (
            "expected check text only in double-quoted constraint name",
            rebuild_job_items(
                "TEXT NOT NULL",
                "INTEGER NOT NULL DEFAULT 1",
                ",
                 CONSTRAINT \"CHECK ((destination_assigned = 1 AND length(destination) > 0) OR (destination_assigned = 0 AND destination = ''))\"
                 CHECK (destination_assigned IN (0, 1))",
            ),
        ),
        (
            "expected check text only in a line comment",
            rebuild_job_items(
                "TEXT NOT NULL",
                "INTEGER NOT NULL DEFAULT 1",
                &format!(
                    ",
                     CONSTRAINT job_items_destination_representation CHECK (
                         destination_assigned IN (0, 1) -- CHECK {spoofed_destination_check}
                     )"
                ),
            ),
        ),
        (
            "expected check text only in a block comment",
            rebuild_job_items(
                "TEXT NOT NULL",
                "INTEGER NOT NULL DEFAULT 1",
                &format!(
                    ",
                     CONSTRAINT job_items_destination_representation CHECK (
                         destination_assigned IN (0, 1) /* CHECK {spoofed_destination_check} */
                     )"
                ),
            ),
        ),
        (
            "expected check text only in a single-quoted literal",
            rebuild_job_items(
                "TEXT NOT NULL",
                "INTEGER NOT NULL DEFAULT 1",
                &format!(
                    ",
                     CONSTRAINT job_items_destination_representation CHECK (
                         destination_assigned IN (0, 1)
                         AND {spoofed_single_quoted_literal} IS NOT NULL
                     )"
                ),
            ),
        ),
        (
            "expected check text only in a backtick-quoted constraint name",
            rebuild_job_items(
                "TEXT NOT NULL",
                "INTEGER NOT NULL DEFAULT 1",
                &format!(
                    ",
                     CONSTRAINT `CHECK {spoofed_destination_check}`
                     CHECK (destination_assigned IN (0, 1))"
                ),
            ),
        ),
        (
            "expected check text only in a bracket-quoted constraint name",
            rebuild_job_items(
                "TEXT NOT NULL",
                "INTEGER NOT NULL DEFAULT 1",
                &format!(
                    ",
                     CONSTRAINT [CHECK {spoofed_destination_check}]
                     CHECK (destination_assigned IN (0, 1))"
                ),
            ),
        ),
    ];
    for (case, mutation) in mutations
        .into_iter()
        .map(|mutation| ("existing fixture", mutation.to_owned()))
        .chain(metadata_mutations)
    {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        drop(HistoryStore::open_at(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .execute_batch(&mutation)
            .unwrap();
        assert!(
            matches!(HistoryStore::open_at(&path), Err(HistoryError::Corrupt)),
            "accepted damaged current schema after {case}: {mutation}"
        );
    }

    let commented_destination_check = ",
        CONSTRAINT job_items_destination_representation CHECK (
            -- Comments do not change the required expression.
            (destination_assigned = 1 AND length(destination) > 0)
            /* Block comments are also inert. */
            OR (destination_assigned = 0 AND destination = '')
        )";
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(HistoryStore::open_at(&path).unwrap());
    Connection::open(&path)
        .unwrap()
        .execute_batch(&rebuild_job_items(
            "TEXT NOT NULL",
            "INTEGER NOT NULL DEFAULT 1",
            commented_destination_check,
        ))
        .unwrap();
    assert!(
        HistoryStore::open_at(&path).is_ok(),
        "rejected canonical destination constraint with internal comments"
    );
}

#[test]
fn batch_intent_ownership_is_enforced_and_checked_when_loading_jobs() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    let admitted = store
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let store = HistoryStore::open_at(&path).unwrap();
    let insert = "INSERT INTO batch_intents (job_id, schema_version, kind, intent_json)
                  VALUES (?1, 1, 'nscb.copy_batch_intent', '{}')";

    assert!(
        store
            .connection
            .execute(insert, [&admitted.job_id])
            .is_err()
    );
    store
        .connection
        .execute("DROP TRIGGER batch_intent_owner_on_insert", [])
        .unwrap();
    store
        .connection
        .execute(insert, [&admitted.job_id])
        .unwrap();
    assert!(
        store
            .connection
            .execute(
                "UPDATE jobs SET submission_kind = 'single', source = '/fixture/source.bin'
             WHERE job_id = ?1",
                [&admitted.job_id],
            )
            .is_err()
    );
    store
        .connection
        .execute("DROP TRIGGER job_batch_intent_owner_on_update", [])
        .unwrap();
    store
        .connection
        .execute(
            "UPDATE jobs SET submission_kind = 'single', source = '/fixture/source.bin'
             WHERE job_id = ?1",
            [&admitted.job_id],
        )
        .unwrap();

    assert_eq!(store.load(&admitted.job_id), Err(HistoryError::QueryFailed));
}

#[test]
fn batch_source_intent_ownership_is_enforced_when_submission_kind_changes() {
    let store = valid_failed_batch_store();
    let update = "UPDATE jobs SET submission_kind = 'single', source = '/fixture/first.bin'
                  WHERE job_id = 'batch'";

    store
        .connection
        .execute("DELETE FROM batch_intents WHERE job_id = 'batch'", [])
        .unwrap();
    store
        .connection
        .execute(
            "DELETE FROM batch_item_checkpoints WHERE job_id = 'batch'",
            [],
        )
        .unwrap();
    assert!(store.connection.execute(update, []).is_err());

    store
        .connection
        .execute("DROP TRIGGER job_batch_intent_owner_on_update", [])
        .unwrap();
    store.connection.execute(update, []).unwrap();
    assert_eq!(store.load("batch"), Err(HistoryError::QueryFailed));
}

#[test]
fn begin_running_rolls_back_job_when_the_item_update_fails() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    let pending = store.begin_admission(admission()).unwrap();
    let admitted = pending.commit().unwrap();
    let store = HistoryStore::open_at(&path).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER reject_running_item
             BEFORE UPDATE ON job_items
             WHEN NEW.state = 'running'
             BEGIN SELECT RAISE(ABORT, 'injected item transition failure'); END;",
        )
        .unwrap();

    assert!(store.begin_running(&admitted.job_id).is_err());
    let connection = Connection::open(&path).unwrap();
    let job_state: String = connection
        .query_row(
            "SELECT state FROM jobs WHERE job_id = ?1",
            [&admitted.job_id],
            |row| row.get(0),
        )
        .unwrap();
    let item_state: String = connection
        .query_row(
            "SELECT state FROM job_items WHERE job_id = ?1",
            [&admitted.job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(job_state, "admitted");
    assert_eq!(item_state, "planned");
}

#[test]
fn recovery_backup_rejects_child_item_and_artifact_row_mismatches() {
    for table in ["job_items", "job_artifacts"] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let connection = create_v2_database(&path, "legacy-job", "succeeded");
        if table == "job_items" {
            connection
                .execute(
                    "INSERT INTO job_items
                     (job_id, ordinal, item_key, kind, source, destination, state,
                      outcome, failure_code, evidence_json)
                     VALUES ('legacy-job', 0, 'item-0', 'copy', '/source', '/destination',
                             'succeeded', 'copied', NULL, NULL)",
                    [],
                )
                .unwrap();
        } else {
            connection
                .execute(
                    "INSERT INTO job_artifacts
                     (job_id, ordinal, role, path, retained, identity_known,
                      content_known, evidence_json)
                     VALUES ('legacy-job', 0, 'workspace', '/workspace', 1, 1, 1, '{}')",
                    [],
                )
                .unwrap();
        }
        let backup = create_recovery_backup(&connection, &path, 2).unwrap();
        drop(connection);

        let backup_connection = Connection::open(backup).unwrap();
        backup_connection
            .execute(
                &format!(
                    "UPDATE {table} SET {} = '{}' WHERE job_id = 'legacy-job'",
                    if table == "job_items" {
                        "outcome"
                    } else {
                        "path"
                    },
                    "changed"
                ),
                [],
            )
            .unwrap();
        drop(backup_connection);

        assert!(
            matches!(
                HistoryStore::open_at(&path),
                Err(HistoryError::BackupFailed)
            ),
            "accepted changed {table} rows in the recovery backup"
        );
        let connection = Connection::open(path).unwrap();
        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 2);
    }
}
#[test]
fn nontrivial_migration_preserves_rows_and_creates_recovery_backup() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(create_v1_database(&path));

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    let jobs = store.list().unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].job_id, "legacy-job");

    let backup = path.with_extension("sqlite3.v1.bak");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let backup_connection =
        Connection::open_with_flags(backup, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        backup_connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn v1_migration_backup_includes_a_writer_waiting_to_commit() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let connection = create_v1_database(&path);
    connection
        .execute_batch("PRAGMA journal_mode = WAL;")
        .unwrap();
    drop(connection);

    let writer_ready = Arc::new(Barrier::new(2));
    let release_writer = V1_MIGRATION_WRITER_RELEASE.get_or_init(|| Barrier::new(2));
    let writer_path = path.clone();
    let writer_ready_for_thread = Arc::clone(&writer_ready);
    let writer = std::thread::spawn(move || {
        let writer = Connection::open(writer_path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
        writer
            .execute(
                "UPDATE jobs SET outcome = 'writer-committed' WHERE job_id = 'legacy-job'",
                [],
            )
            .unwrap();
        writer_ready_for_thread.wait();
        release_writer.wait();
        writer.execute_batch("COMMIT;").unwrap();
    });
    writer_ready.wait();

    let mut migration = Connection::open(&path).unwrap();
    V1_MIGRATION_RELEASE_ON_BUSY.store(true, Ordering::SeqCst);
    migration
        .busy_handler(Some(release_v1_migration_writer_on_busy))
        .unwrap();

    super::storage::migrate_v1_to_v2(&mut migration, &path).unwrap();
    writer.join().unwrap();

    let backup_path = path.with_extension("sqlite3.v1.bak");
    let backup =
        Connection::open_with_flags(backup_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let backup_outcome: String = backup
        .query_row(
            "SELECT outcome FROM jobs WHERE job_id = 'legacy-job'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(backup_outcome, "writer-committed");

    let migrated_outcome: String = migration
        .query_row(
            "SELECT outcome FROM jobs WHERE job_id = 'legacy-job'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(migrated_outcome, "writer-committed");
}

#[test]
fn version_one_upgrades_through_version_two_before_adding_lease_slots() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = create_v1_database(&path);
    super::storage::migrate_v1_to_v2(&mut connection, &path).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'lease_slots'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );
    drop(connection);

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(store.list().unwrap()[0].job_id, "legacy-job");
    assert!(path.with_extension("sqlite3.v1.bak").is_file());
    assert!(path.with_extension("sqlite3.v2.bak").is_file());
}

#[test]
fn v2_migration_rolls_back_when_backup_parent_sync_fails() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(create_v2_database(&path, "sync-failure-job", "succeeded"));
    let mut connection = Connection::open(&path).unwrap();
    let sync_called = std::cell::Cell::new(false);

    let result = super::storage::migrate_v2_to_v3_with_parent_sync(&mut connection, &path, |_| {
        sync_called.set(true);
        Err(std::io::Error::other(
            "injected parent directory sync failure",
        ))
    });

    assert!(
        path.with_extension("sqlite3.v2.bak").exists(),
        "the recovery backup must be published before its parent is synced"
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'lease_slots'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0,
        "schema changes must roll back when backup parent sync fails",
    );
    assert_eq!(result.unwrap_err(), HistoryError::BackupFailed);
    assert!(sync_called.get(), "backup parent sync must be attempted");
}

#[test]
fn v2_migration_succeeds_when_parent_directory_sync_is_unsupported() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(create_v2_database(
        &path,
        "unsupported-sync-job",
        "succeeded",
    ));
    let original = Connection::open(&path).unwrap();
    let old_schema = query_rows_for_test(
        &original,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    let old_jobs = query_rows_for_test(&original, "SELECT * FROM jobs ORDER BY rowid");
    drop(original);

    let mut connection = Connection::open(&path).unwrap();
    let result = super::storage::migrate_v2_to_v3_with_parent_sync(&mut connection, &path, |_| {
        Ok(super::storage::ParentDirectorySyncOutcome::Unsupported)
    });

    assert_eq!(result, Ok(()));
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
    let backup_path = path.with_extension("sqlite3.v2.bak");
    assert!(backup_path.is_file());
    let backup =
        Connection::open_with_flags(&backup_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        query_rows_for_test(
            &backup,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    assert_eq!(
        query_rows_for_test(&backup, "SELECT * FROM jobs ORDER BY rowid"),
        old_jobs
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT state FROM jobs WHERE job_id = 'unsupported-sync-job'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "succeeded"
    );
    drop(backup);
    drop(connection);

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(
        store.load("unsupported-sync-job").unwrap().state,
        "succeeded"
    );
}

#[test]
fn version_two_backup_failure_preserves_the_complete_version_two_database() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = create_v1_database(&path);
    super::storage::migrate_v1_to_v2(&mut connection, &path).unwrap();
    drop(connection);
    fs::create_dir(path.with_extension("sqlite3.v2.bak")).unwrap();

    assert_eq!(
        HistoryStore::open_at(&path).unwrap_err(),
        HistoryError::BackupFailed
    );
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM jobs", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[cfg(unix)]
#[test]
fn v2_migration_never_interrupts_a_job_with_a_live_legacy_lock() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let job_id = lease_token(1);
    drop(create_v2_database(&path, &job_id, "running"));
    let lock_directory = root.path().join("job-locks");
    fs::create_dir_all(&lock_directory).unwrap();
    let lock_path = lock_directory.join(format!("{job_id}.lock"));
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(lock_path)
        .unwrap();
    lock_file.lock_exclusive().unwrap();

    assert!(matches!(
        HistoryStore::open_at(&path),
        Err(HistoryError::LockFailed | HistoryError::MigrationFailed)
    ));
    let connection = Connection::open(&path).unwrap();
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    let state: String = connection
        .query_row(
            "SELECT state FROM jobs WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, 2);
    assert_eq!(state, "running");
    assert!(!path.with_extension("sqlite3.v2.bak").exists());
}

#[test]
fn v2_migration_fails_closed_when_an_active_job_has_no_legacy_lock_file() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let job_id = lease_token(3);
    drop(create_v2_database(&path, &job_id, "admitted"));

    assert!(matches!(
        HistoryStore::open_at(&path),
        Err(HistoryError::LockFailed)
    ));
    let connection = Connection::open(&path).unwrap();
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    let state: String = connection
        .query_row(
            "SELECT state FROM jobs WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, 2);
    assert_eq!(state, "admitted");
    assert!(!path.with_extension("sqlite3.v2.bak").exists());
}

#[test]
fn v2_migration_marks_abandoned_active_jobs_interrupted_and_unresolved() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let job_id = lease_token(2);
    let connection = create_v2_database(&path, &job_id, "running");
    connection
        .execute(
            "INSERT INTO job_items
             (job_id, ordinal, item_key, kind, source, destination, state,
              outcome, failure_code, evidence_json)
             VALUES (?1, 0, 'item-0', 'copy', '/source', '/destination',
                     'running', NULL, NULL, NULL)",
            [&job_id],
        )
        .unwrap();
    drop(connection);
    let lock_directory = root.path().join("job-locks");
    fs::create_dir_all(&lock_directory).unwrap();
    fs::write(lock_directory.join(format!("{job_id}.lock")), b"").unwrap();

    let store = HistoryStore::open_at(&path).unwrap();
    let connection = Connection::open(&path).unwrap();
    let state: String = connection
        .query_row(
            "SELECT state FROM jobs WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    let item_state: String = connection
        .query_row(
            "SELECT state FROM job_items WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    let claim_state: String = connection
        .query_row(
            "SELECT state FROM job_lease_claims WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "interrupted");
    assert_eq!(item_state, "interrupted");
    assert_eq!(claim_state, "unresolved");
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
}

#[test]
fn pending_v2_schema_finishes_slot_initialization_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = create_v2_database(&path, "legacy-job", "succeeded");
    super::storage::migrate_v2_to_v3(&mut connection, &path).unwrap();
    let pending_version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    drop(connection);

    assert_eq!(pending_version, 2);
    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    let pending = store.begin_admission(admission()).unwrap();
    assert!(pending.commit().is_ok());
}

#[test]
fn migration_backup_failure_leaves_old_database_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(create_v1_database(&path));
    fs::create_dir(path.with_extension("sqlite3.v1.bak")).unwrap();

    assert_eq!(
        HistoryStore::open_at(&path).unwrap_err(),
        HistoryError::BackupFailed
    );
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM jobs", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[cfg(unix)]
#[test]
fn recovery_backup_rejects_public_backup_left_by_interrupted_creation() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let source = create_v1_database(&path);
    let backup = path.with_extension("sqlite3.v1.bak");
    source
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o644)).unwrap();

    assert_eq!(
        create_recovery_backup(&source, &path, 1),
        Err(HistoryError::BackupFailed)
    );
    assert_eq!(
        fs::metadata(backup).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[test]
fn migration_rolls_back_after_a_recovery_backup_when_schema_change_fails() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let connection = create_v1_database(&path);
    connection
        // This conflicts after the migration has added columns, tables, and an index.
        .execute_batch("CREATE INDEX jobs_parent ON jobs(parent_job_id);")
        .unwrap();
    let old_schema = query_rows_for_test(
        &connection,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    let old_jobs = query_rows_for_test(&connection, "SELECT * FROM jobs ORDER BY rowid");
    drop(connection);

    assert_eq!(
        HistoryStore::open_at(&path).unwrap_err(),
        HistoryError::MigrationFailed
    );
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        query_rows_for_test(
            &connection,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    assert_eq!(
        query_rows_for_test(&connection, "SELECT * FROM jobs ORDER BY rowid"),
        old_jobs
    );

    let backup_path = path.with_extension("sqlite3.v1.bak");
    assert!(backup_path.is_file());
    let backup =
        Connection::open_with_flags(&backup_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        query_rows_for_test(
            &backup,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    assert_eq!(
        query_rows_for_test(&backup, "SELECT * FROM jobs ORDER BY rowid"),
        old_jobs
    );
}

#[test]
fn v1_migration_process_crash_before_commit_preserves_backup_and_retries() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let original = create_v1_database(&path);
    let old_schema = query_rows_for_test(
        &original,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    let old_jobs = query_rows_for_test(&original, "SELECT * FROM jobs ORDER BY rowid");
    drop(original);

    let crash_marker = root.path().join("migration-ddl-reached");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "standalone::history::tests::child_v1_migration_crash_injection",
            "--nocapture",
        ])
        .env(CHILD_V1_MIGRATION_DATABASE, &path)
        .env(CHILD_V1_MIGRATION_DDL_REACHED, &crash_marker)
        .current_dir(root.path())
        .spawn()
        .unwrap();
    await_migration_crash_marker(&mut child, &crash_marker);
    child
        .kill()
        .expect("migration child could not be killed at DDL marker");
    let child_status = child.wait().expect("migration child could not be reaped");
    assert!(
        !child_status.success(),
        "migration child unexpectedly exited successfully after being killed"
    );

    let backup_path = path.with_extension("sqlite3.v1.bak");
    assert!(backup_path.is_file());
    let connection = Connection::open(&path).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        query_rows_for_test(
            &connection,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    assert_eq!(
        query_rows_for_test(&connection, "SELECT * FROM jobs ORDER BY rowid"),
        old_jobs
    );
    let backup =
        Connection::open_with_flags(&backup_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        query_rows_for_test(
            &backup,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    assert_eq!(
        query_rows_for_test(&backup, "SELECT * FROM jobs ORDER BY rowid"),
        old_jobs
    );
    drop(backup);
    drop(connection);

    let retried = HistoryStore::open_at(&path).unwrap();
    assert_eq!(retried.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(retried.load("legacy-job").unwrap().state, "succeeded");
    let migrated_job: (String, String, String, String, String, Option<String>) = retried
        .connection
        .query_row(
            "SELECT job_id, source, destination, workspace, state, outcome
             FROM jobs WHERE job_id = 'legacy-job'",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        migrated_job,
        (
            "legacy-job".to_owned(),
            "/fixture/source.bin".to_owned(),
            "/fixture/output.bin".to_owned(),
            "/fixture/workspace".to_owned(),
            "succeeded".to_owned(),
            Some("copied".to_owned()),
        )
    );
}

/// Waits until the child publishes the complete migration DDL marker payload.
///
/// The marker path can exist before its contents become visible, so file existence alone does not
/// establish that the child reached the crash boundary. This helper also stops and reaps the child
/// when waiting fails.
fn await_migration_crash_marker(child: &mut std::process::Child, path: &Path) {
    const EXPECTED_CONTENT: &[u8] = b"ddl-applied";
    let deadline = Instant::now() + Duration::from_secs(10);

    loop {
        match fs::read(path) {
            Ok(contents) if contents == EXPECTED_CONTENT => return,
            Ok(contents) if EXPECTED_CONTENT.starts_with(&contents) => {}
            Ok(contents) => {
                let cleanup = stop_migration_child(child);
                panic!(
                    "migration DDL marker {} had unexpected content: {:?}{cleanup}",
                    path.display(),
                    String::from_utf8_lossy(&contents),
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                let cleanup = stop_migration_child(child);
                panic!(
                    "could not read migration DDL marker {}: {error}{cleanup}",
                    path.display(),
                );
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => panic!("migration child exited before DDL marker: {status}"),
            Ok(None) => {}
            Err(error) => {
                let cleanup = stop_migration_child(child);
                panic!("could not check migration child status: {error}{cleanup}");
            }
        }

        if Instant::now() >= deadline {
            let cleanup = stop_migration_child(child);
            panic!("timed out waiting for complete migration DDL marker{cleanup}");
        }
        std::thread::yield_now();
    }
}

fn stop_migration_child(child: &mut std::process::Child) -> String {
    let kill_error = child.kill().err();
    let wait_error = child.wait().err();
    match (kill_error, wait_error) {
        (None, None) => String::new(),
        (Some(error), None) => {
            format!("; additionally could not kill migration child: {error}")
        }
        (None, Some(error)) => {
            format!("; additionally could not reap migration child: {error}")
        }
        (Some(kill_error), Some(wait_error)) => format!(
            "; additionally could not kill migration child: {kill_error}; \
             could not reap migration child: {wait_error}"
        ),
    }
}

#[test]
fn child_v1_migration_crash_injection() {
    let Some(path) = std::env::var_os(CHILD_V1_MIGRATION_DATABASE) else {
        return;
    };
    drop(HistoryStore::open_at(path).unwrap());
}

#[test]
fn v3_migration_process_crash_rolls_back_and_reopens_safely() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let original = v3_database_for_migration(&path);
    original
        .execute(
            "INSERT INTO job_items
             (job_id, ordinal, item_key, kind, source, destination, state, evidence_json)
             VALUES ('migration-job', 0, 'legacy-item', 'copy_through', '/source',
                     '/destination', 'succeeded', '{}')",
            [],
        )
        .unwrap();
    original
        .execute(
            "INSERT INTO job_artifacts
             (job_id, ordinal, role, path, retained, identity_known, content_known, evidence_json)
             VALUES ('migration-job', 0, 'workspace', '/workspace', 1, 1, 1, '{}')",
            [],
        )
        .unwrap();
    let slot_id = original
        .query_row(
            "SELECT slot_id FROM lease_slots ORDER BY ordinal LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    original
        .execute(
            "UPDATE jobs SET lease_slot_id = ?1 WHERE job_id = 'migration-job'",
            [&slot_id],
        )
        .unwrap();
    original
        .execute(
            "INSERT INTO job_lease_claims
             (claim_id, job_id, slot_id, claim_token, state, created_at, resolved_at)
             VALUES ('legacy-claim', 'migration-job', ?1, 'legacy-token',
                     'released', '2026-01-01T00:00:00Z',
                     '2026-01-01T00:00:01Z')",
            [&slot_id],
        )
        .unwrap();
    let old_schema = query_rows_for_test(
        &original,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    let old_jobs = query_rows_for_test(&original, "SELECT * FROM jobs ORDER BY rowid");
    let old_items = query_rows_for_test(&original, "SELECT * FROM job_items ORDER BY rowid");
    let old_artifacts =
        query_rows_for_test(&original, "SELECT * FROM job_artifacts ORDER BY rowid");
    let old_claims =
        query_rows_for_test(&original, "SELECT * FROM job_lease_claims ORDER BY rowid");
    let old_registry =
        query_rows_for_test(&original, "SELECT * FROM history_registry ORDER BY rowid");
    drop(original);

    let crash_marker = root.path().join("v3-migration-ddl-reached");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "standalone::history::tests::child_v3_migration_crash_injection",
            "--nocapture",
        ])
        .env(CHILD_V3_MIGRATION_DATABASE, &path)
        .env(CHILD_V3_MIGRATION_DDL_REACHED, &crash_marker)
        .current_dir(root.path())
        .spawn()
        .unwrap();
    await_migration_crash_marker(&mut child, &crash_marker);
    child
        .kill()
        .expect("v3 migration child could not be killed at DDL marker");
    assert!(
        !child
            .wait()
            .expect("v3 migration child could not be reaped")
            .success(),
        "v3 migration child unexpectedly exited after DDL marker"
    );

    let rolled_back = Connection::open(&path).unwrap();
    assert_eq!(
        rolled_back
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        3
    );
    assert_eq!(
        query_rows_for_test(
            &rolled_back,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    assert_eq!(
        query_rows_for_test(&rolled_back, "SELECT * FROM jobs ORDER BY rowid"),
        old_jobs
    );
    assert_eq!(
        query_rows_for_test(&rolled_back, "SELECT * FROM job_items ORDER BY rowid"),
        old_items
    );
    assert_eq!(
        query_rows_for_test(&rolled_back, "SELECT * FROM job_artifacts ORDER BY rowid"),
        old_artifacts
    );
    assert_eq!(
        query_rows_for_test(
            &rolled_back,
            "SELECT * FROM job_lease_claims ORDER BY rowid"
        ),
        old_claims
    );
    assert_eq!(
        query_rows_for_test(
            &rolled_back,
            "SELECT * FROM history_registry ORDER BY rowid"
        ),
        old_registry
    );
    assert!(path.with_extension("sqlite3.v3.bak").is_file());
    drop(rolled_back);

    let reopened = HistoryStore::open_at(&path).unwrap();
    assert_eq!(reopened.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(
        reopened
            .connection
            .query_row(
                "SELECT path FROM job_artifacts WHERE job_id = 'migration-job'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "/workspace"
    );
    assert_eq!(
        reopened
            .connection
            .query_row(
                "SELECT state FROM job_lease_claims WHERE job_id = 'migration-job'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "released"
    );
}

#[test]
fn child_v3_migration_crash_injection() {
    let Some(path) = std::env::var_os(CHILD_V3_MIGRATION_DATABASE) else {
        return;
    };
    drop(HistoryStore::open_at(path).unwrap());
}

#[test]
fn migration_rejects_a_different_existing_recovery_backup() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(create_v1_database(&path));
    let backup = path.with_extension("sqlite3.v1.bak");
    let backup_connection = create_v1_database(&backup);
    backup_connection.execute("DELETE FROM jobs", []).unwrap();
    drop(backup_connection);

    assert_eq!(
        HistoryStore::open_at(&path).unwrap_err(),
        HistoryError::BackupFailed
    );
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM jobs", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn migration_rejects_a_recovery_backup_with_different_job_content() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    drop(create_v1_database(&path));
    let backup = path.with_extension("sqlite3.v1.bak");
    let backup_connection = create_v1_database(&backup);
    backup_connection
        .execute("UPDATE jobs SET destination = '/different/output.bin'", [])
        .unwrap();
    drop(backup_connection);
    assert_eq!(
        HistoryStore::open_at(&path).unwrap_err(),
        HistoryError::BackupFailed
    );
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        connection
            .query_row("SELECT destination FROM jobs", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
        "/fixture/output.bin"
    );
}

#[test]
fn recovery_backup_comparison_covers_every_job_column() {
    let column_probe = tempfile::tempdir().unwrap();
    let column_path = column_probe.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&column_path).unwrap();
    store
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let connection = Connection::open(&column_path).unwrap();
    let mut statement = connection.prepare("PRAGMA table_info(jobs)").unwrap();
    let columns = statement
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(columns.len() > 15, "regression must cover post-v1 columns");
    drop(statement);
    drop(connection);

    for column in columns {
        // The source contract makes `submission_kind` inseparable from `source`.
        // Its recovery comparison is covered as a coupled row update below.
        if column == "submission_kind" {
            continue;
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let store = HistoryStore::open_at(&path).unwrap();
        store
            .begin_admission(admission())
            .unwrap()
            .commit()
            .unwrap();
        let source = Connection::open(&path).unwrap();
        let backup = create_recovery_backup(&source, &path, CURRENT_SCHEMA_VERSION).unwrap();
        let backup_connection = Connection::open(&backup).unwrap();
        backup_connection
            .execute_batch("PRAGMA foreign_keys = OFF;")
            .unwrap();
        let replacement = if column == "publication_state" {
            "unknown"
        } else {
            "different-value"
        };
        backup_connection
            .execute(&format!("UPDATE jobs SET \"{column}\" = ?1"), [replacement])
            .unwrap();
        drop(backup_connection);
        assert_eq!(
            create_recovery_backup(&source, &path, CURRENT_SCHEMA_VERSION),
            Err(HistoryError::BackupFailed),
            "column {column} was omitted from recovery comparison"
        );
    }
}

#[test]
fn recovery_backup_comparison_covers_source_submission_contract_as_a_pair() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    store
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let source = Connection::open(&path).unwrap();
    create_recovery_backup(&source, &path, CURRENT_SCHEMA_VERSION).unwrap();

    let backup = path.with_extension(format!("sqlite3.v{CURRENT_SCHEMA_VERSION}.bak"));
    let backup_connection = Connection::open(&backup).unwrap();
    backup_connection
        .execute_batch("PRAGMA foreign_keys = OFF;")
        .unwrap();
    backup_connection
        .execute(
            "UPDATE jobs SET submission_kind = 'independent_batch', source = NULL",
            [],
        )
        .unwrap();
    drop(backup_connection);

    assert_eq!(
        create_recovery_backup(&source, &path, CURRENT_SCHEMA_VERSION),
        Err(HistoryError::BackupFailed)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn completion_persists_authoritative_result_items_and_recovery_evidence() {
    use nscb::{CopyThroughRequest, Engine, OperationSession};

    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source.bin");
    let destination = root.path().join("destination.bin");
    let workspace = root.path().join("workspace");
    fs::write(&source, b"durable history source").unwrap();
    fs::create_dir(&workspace).unwrap();
    let plan = Engine::new()
        .plan_copy_through(CopyThroughRequest::new(&source, &destination, &workspace))
        .unwrap();
    let database = root.path().join("jobs.sqlite3");
    let mut input = admission();
    input.source = AdmissionSource::Single(source.clone());
    let publication = input.publication.as_mut().unwrap();
    publication.destination = destination.clone();
    publication.workspace = workspace.clone();
    input.items[0].source = source;
    input.items[0].destination = Some(destination);
    let pending = HistoryStore::open_at(&database)
        .unwrap()
        .begin_admission(input)
        .unwrap();
    let lease = pending.acquire_lease().unwrap();
    let admitted = pending.commit().unwrap();
    let mut store = HistoryStore::open_at(&database).unwrap();
    store.begin_running(&admitted.job_id).unwrap();
    let session = OperationSession::new();
    let result = Engine::new().execute_operation(plan, &session);
    assert_eq!(result.state(), JobState::Succeeded);
    let completion = session.last_completion().unwrap().unwrap();
    assert!(
        completion.result().artifacts().iter().any(|artifact| {
            artifact.sha256().is_some() || artifact.recorded_sha256().is_some()
        })
    );
    store.complete(&admitted.job_id, &completion).unwrap();
    drop(lease);

    let detail = store.load(&admitted.job_id).unwrap();
    assert_eq!(detail.state, "succeeded");
    assert_eq!(detail.outcome.as_deref(), Some("copied"));
    assert_eq!(detail.publication_state, "completed");
    assert_eq!(detail.items.len(), 1);
    assert_eq!(detail.items[0].state, "succeeded");
    assert!(detail.items[0].evidence.is_some());
    assert!(detail.result.is_some());
    assert!(detail.snapshot.is_some());
    assert_eq!(
        detail.result.as_ref().unwrap(),
        &serde_json::to_value(completion.result()).unwrap()
    );
    assert_eq!(
        detail.snapshot.as_ref().unwrap(),
        &serde_json::to_value(completion.snapshot()).unwrap()
    );
    assert_eq!(
        detail.items[0].evidence.as_ref().unwrap(),
        &serde_json::json!({
            "sequence": completion.sequence(),
            "snapshot": completion.snapshot(),
        })
    );
    let mut artifact_evidence = store
        .connection
        .prepare("SELECT evidence_json FROM job_artifacts WHERE job_id = ?1 ORDER BY ordinal")
        .unwrap();
    let artifact_evidence = artifact_evidence
        .query_map([&admitted.job_id], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(!artifact_evidence.is_empty());
    let artifact_evidence = artifact_evidence
        .into_iter()
        .map(|evidence| serde_json::from_str::<serde_json::Value>(&evidence).unwrap())
        .collect::<Vec<_>>();
    let expected_artifact_evidence = completion
        .result()
        .artifacts()
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(artifact_evidence, expected_artifact_evidence);
    let artifacts: i64 = store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM job_artifacts WHERE job_id = ?1",
            [&admitted.job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(artifacts > 0);
}

#[cfg(target_os = "macos")]
#[test]
fn direct_split_result_survives_history_process_restart() {
    use nscb::{Engine, JobState, LocalSplitTrustStore, OperationSession, SplitRequest};

    let root = tempfile::tempdir().unwrap();
    let external_source = std::env::var_os(DIRECT_SPLIT_HISTORY_SOURCE).map(PathBuf::from);
    let source = external_source
        .clone()
        .unwrap_or_else(|| root.path().join("source.nsp"));
    let output_parent = std::env::var_os(DIRECT_SPLIT_HISTORY_OUTPUT_PARENT)
        .map(PathBuf::from)
        .unwrap_or_else(|| root.path().join("output"));
    fs::create_dir(&output_parent).unwrap();
    let bundle_name = format!("{}.split", source.file_name().unwrap().to_string_lossy());
    let bundle = output_parent.join(bundle_name);
    let workspace = root.path().join("workspace");
    if external_source.is_none() {
        fs::write(&source, b"small standalone Split history fixture").unwrap();
    }
    fs::create_dir(&workspace).unwrap();

    let trust = LocalSplitTrustStore::new(root.path().join("state").join("split-trust"));
    let engine = Engine::new();
    let mut plan = engine
        .plan_split(SplitRequest::new(&source, &bundle), &trust)
        .unwrap();
    let inject_archive_attribute_failure =
        std::env::var_os(DIRECT_SPLIT_HISTORY_INJECT_ARCHIVE_ATTRIBUTE_READ_FAILURE).is_some();
    if inject_archive_attribute_failure {
        plan.inject_archive_attribute_read_failure_for_test();
    }
    let session = OperationSession::new();
    let published = engine.execute_split(plan, &session);
    assert_eq!(published.state(), JobState::Succeeded);
    let completion = session.last_completion().unwrap().unwrap();
    let result_json = serde_json::to_value(completion.result()).unwrap();
    let retained_bytes = result_json["retained_storage_bytes"]
        .as_u64()
        .expect("known retained storage must be serialized");
    let archive_status = completion
        .result()
        .split_archive_attribute_status()
        .map(|status| status.as_str().to_owned());
    if inject_archive_attribute_failure {
        assert_eq!(archive_status.as_deref(), Some("attribute_read_failed"));
    }
    if std::env::var_os(DIRECT_SPLIT_HISTORY_OUTPUT_PARENT).is_some() {
        assert!(retained_bytes > 0);
        assert!(archive_status.is_some());
    } else {
        assert_eq!(retained_bytes, 0);
        assert!(archive_status.is_none());
    }

    let database = root.path().join("jobs.sqlite3");
    let pending = HistoryStore::open_at(&database)
        .unwrap()
        .begin_admission(admission())
        .unwrap();
    let lease = pending.acquire_lease().unwrap();
    let admitted = pending.commit().unwrap();
    let mut store = HistoryStore::open_at(&database).unwrap();
    store.begin_running(&admitted.job_id).unwrap();
    store.complete(&admitted.job_id, &completion).unwrap();
    drop(store);
    drop(lease);

    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "standalone::history::tests::child_reopens_direct_split_history_result",
            "--nocapture",
        ])
        .env(CHILD_DIRECT_SPLIT_HISTORY_DATABASE, &database)
        .env(CHILD_DIRECT_SPLIT_HISTORY_JOB_ID, &admitted.job_id)
        .env(
            CHILD_DIRECT_SPLIT_HISTORY_RETAINED_BYTES,
            retained_bytes.to_string(),
        )
        .env(
            CHILD_DIRECT_SPLIT_HISTORY_ARCHIVE_STATUS,
            archive_status.as_deref().unwrap_or("none"),
        )
        .output();
    let child = child.unwrap();
    assert!(
        child.status.success(),
        "history child failed: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    if let Some(report) = std::env::var_os(DIRECT_SPLIT_HISTORY_REPORT) {
        let report = PathBuf::from(report);
        let database_report = report.with_file_name("history-after-restart.sqlite3");
        fs::copy(&database, database_report).unwrap();
    }
}

#[cfg(target_os = "macos")]
#[test]
fn child_reopens_direct_split_history_result() {
    let Some(database) = std::env::var_os(CHILD_DIRECT_SPLIT_HISTORY_DATABASE) else {
        return;
    };
    let job_id = std::env::var(CHILD_DIRECT_SPLIT_HISTORY_JOB_ID).unwrap();
    let expected_retained_bytes = std::env::var(CHILD_DIRECT_SPLIT_HISTORY_RETAINED_BYTES)
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let expected_archive_status = std::env::var(CHILD_DIRECT_SPLIT_HISTORY_ARCHIVE_STATUS).unwrap();
    let store = HistoryStore::open_at(database).unwrap();
    let detail = store.load(&job_id).unwrap();
    let result = detail.result.expect("durable operation result is missing");

    assert_eq!(result["retained_storage_bytes"], expected_retained_bytes);
    if expected_archive_status == "none" {
        assert!(result.get("split_archive_attribute_status").is_none());
    } else {
        assert_eq!(
            result["split_archive_attribute_status"],
            expected_archive_status
        );
    }
    if let Some(report) = std::env::var_os(DIRECT_SPLIT_HISTORY_REPORT) {
        let report = PathBuf::from(report);
        if let Some(parent) = report.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(report, serde_json::to_vec_pretty(&result).unwrap()).unwrap();
    }
}

#[test]
fn publication_classification_preserves_published_artifacts_without_an_outcome() {
    assert_eq!(
        classify_publication(false, None, [OperationArtifactRole::PublishedDestination]),
        "published_unresolved"
    );
    assert_eq!(classify_publication(false, None, []), "not_completed");
    assert_eq!(
        classify_publication(true, None, [OperationArtifactRole::PublishedDestination]),
        "completed"
    );
    assert_eq!(
        classify_publication(
            false,
            Some(nscb::OperationFailureCode::PublicationUncertain),
            [OperationArtifactRole::PublishedDestination]
        ),
        "uncertain"
    );
}

#[test]
fn completion_pruneability_preserves_uncertain_and_unknown_publication_evidence() {
    for publication_state in [
        "published_unresolved",
        "uncertain",
        "unknown",
        "future_publication",
    ] {
        assert!(
            !completion_entry_is_pruneable("failed", publication_state, false),
            "completion entry with {publication_state} publication state was pruneable"
        );
    }

    assert!(!completion_entry_is_pruneable(
        "interrupted",
        "not_started",
        false
    ));
    assert!(!completion_entry_is_pruneable(
        "failed",
        "not_completed",
        true
    ));
    assert!(completion_entry_is_pruneable(
        "failed",
        "not_completed",
        false
    ));
    assert!(completion_entry_is_pruneable(
        "succeeded",
        "completed",
        false
    ));
}

#[test]
fn live_lease_prevents_interruption_and_released_lease_proves_abandonment() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    let pending = store.begin_admission(admission()).unwrap();
    let lease = pending.acquire_lease().unwrap();
    let admitted = pending.commit().unwrap();
    let job_id = admitted.job_id.clone();
    let reopened = HistoryStore::open_at(&path).unwrap();
    reopened.begin_running(&job_id).unwrap();

    assert_eq!(reopened.reconcile_interrupted().unwrap(), 0);
    assert_eq!(reopened.load(&job_id).unwrap().state, "running");
    drop(lease);
    drop(admitted);
    assert_eq!(reopened.reconcile_interrupted().unwrap(), 1);
    let detail = reopened.load(&job_id).unwrap();
    assert_eq!(detail.state, "interrupted");
    assert_eq!(detail.failure_code.as_deref(), Some("interrupted"));
    assert_eq!(detail.publication_state, "unknown");
    assert_eq!(detail.items[0].state, "interrupted");
}

#[test]
fn item_interruption_failure_rolls_back_job_recovery() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    let pending = store.begin_admission(admission()).unwrap();
    let lease = pending.acquire_lease().unwrap();
    let admitted = pending.commit().unwrap();
    let job_id = admitted.job_id.clone();
    drop(lease);
    drop(admitted);

    let reopened = HistoryStore::open_at(&path).unwrap();
    reopened.begin_running(&job_id).unwrap();
    reopened
        .connection
        .execute_batch(
            "CREATE TRIGGER reject_item_interruption
             BEFORE UPDATE OF state ON job_items
             WHEN OLD.state = 'running' AND NEW.state = 'interrupted'
             BEGIN SELECT RAISE(ABORT, 'injected item interruption failure'); END;",
        )
        .unwrap();

    assert_eq!(
        reopened.reconcile_interrupted(),
        Err(HistoryError::CompletionFailed)
    );

    let detail = reopened.load(&job_id).unwrap();
    assert_eq!(detail.state, "running");
    assert_eq!(detail.failure_code, None);
    assert_eq!(detail.terminal_at, None);
    assert_eq!(detail.publication_state, "not_started");
    assert_eq!(detail.items[0].state, "running");
    assert_eq!(detail.items[0].failure_code, None);

    let (claim_state, resolved_at): (String, Option<String>) = reopened
        .connection
        .query_row(
            "SELECT state, resolved_at
             FROM job_lease_claims WHERE job_id = ?1",
            [&job_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(claim_state, "outstanding");
    assert_eq!(resolved_at, None);
}

#[cfg(unix)]
#[test]
fn cross_process_owner_lease_prevents_interruption() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let job_id = admitted.job_id.clone();
    drop(admitted);
    let (slot_key, slot_id, claim_token) = claim_coordinates(&path, &job_id);
    let slot_path = root.path().join("job-locks").join(slot_key);
    let legacy_record =
        format!("NSCB-LEASE-SLOT-V2\nslot={slot_id}\njob={job_id}\nclaim={claim_token}\n");
    fs::write(&slot_path, legacy_record.as_bytes()).unwrap();
    use std::os::unix::fs::MetadataExt;
    let slot_inode = fs::metadata(&slot_path).unwrap().ino();

    let ready = root.path().join("child-ready");
    let release = root.path().join("child-release");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "standalone::history::tests::child_process_lease_holder",
            "--nocapture",
        ])
        .env(CHILD_OWNER_DATABASE, &path)
        .env(CHILD_OWNER_JOB_ID, &job_id)
        .env(CHILD_OWNER_READY, &ready)
        .env(CHILD_OWNER_RELEASE, &release)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    await_file(&mut child, &ready);

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.reconcile_interrupted().unwrap(), 0);
    assert_eq!(store.load(&job_id).unwrap().state, "admitted");
    assert_eq!(fs::read(&slot_path).unwrap(), legacy_record.as_bytes());
    assert_eq!(fs::metadata(&slot_path).unwrap().ino(), slot_inode);

    fs::write(&release, b"release").unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(store.reconcile_interrupted().unwrap(), 1);
    assert_eq!(store.load(&job_id).unwrap().state, "interrupted");
}

#[cfg(unix)]
#[test]
fn legacy_slot_reuse_transitions_in_place_and_crash_recovery_uses_sqlite_claim() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let old_admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let old_job_id = old_admitted.job_id.clone();
    drop(old_admitted);

    let (slot_key, slot_id, old_claim_token) = claim_coordinates(&path, &old_job_id);
    let slot_path = root.path().join("job-locks").join(&slot_key);
    use std::os::unix::fs::MetadataExt;
    let slot_inode = fs::metadata(&slot_path).unwrap().ino();
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE jobs
             SET state = 'succeeded', terminal_at = '2026-01-01T00:00:01Z',
                 outcome = 'copied', publication_state = 'completed', pruneable = 1
             WHERE job_id = ?1",
            [&old_job_id],
        )
        .unwrap();
    connection
        .execute(
            "UPDATE job_lease_claims
             SET state = 'released', resolved_at = '2026-01-01T00:00:01Z'
             WHERE job_id = ?1",
            [&old_job_id],
        )
        .unwrap();
    drop(connection);
    let legacy_record =
        format!("NSCB-LEASE-SLOT-V2\nslot={slot_id}\njob={old_job_id}\nclaim={old_claim_token}\n");
    fs::write(&slot_path, legacy_record).unwrap();

    let new_admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let job_id = new_admitted.job_id.clone();
    drop(new_admitted);
    let (reused_slot_key, reused_slot_id, claim_token) = claim_coordinates(&path, &job_id);
    assert_eq!(reused_slot_key, slot_key);
    assert_eq!(reused_slot_id, slot_id);
    assert_eq!(
        fs::read(&slot_path).unwrap(),
        format!("NSCB-LEASE-SLOT-V3\nslot={slot_id}\n").as_bytes()
    );
    assert_eq!(fs::metadata(&slot_path).unwrap().ino(), slot_inode);

    let ready = root.path().join("recovery-ready");
    let release = root.path().join("recovery-release");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "standalone::history::tests::child_process_lease_holder",
            "--nocapture",
        ])
        .env(CHILD_OWNER_DATABASE, &path)
        .env(CHILD_OWNER_JOB_ID, &job_id)
        .env(CHILD_OWNER_READY, &ready)
        .env(CHILD_OWNER_RELEASE, &release)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    await_file(&mut child, &ready);
    assert_eq!(
        super::lease::try_acquire_existing_claim(
            &path,
            &reused_slot_key,
            &reused_slot_id,
            &job_id,
            &claim_token
        )
        .err(),
        Some(HistoryError::LockFailed)
    );
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());

    let recovered = HistoryStore::open_at(&path).unwrap();
    assert_eq!(recovered.reconcile_interrupted().unwrap(), 1);
    assert_eq!(recovered.load(&job_id).unwrap().state, "interrupted");
    assert_eq!(
        recovered
            .connection
            .query_row(
                "SELECT state FROM job_lease_claims WHERE job_id = ?1",
                [&job_id],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "unresolved"
    );

    let interrupted_root = root.path().join("interrupted-transition");
    fs::create_dir(&interrupted_root).unwrap();
    let interrupted_database = interrupted_root.join("jobs.sqlite3");
    let old_job = HistoryStore::open_at(&interrupted_database)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let old_job_id = old_job.job_id.clone();
    drop(old_job);
    let (old_slot_key, old_slot_id, old_claim_token) =
        claim_coordinates(&interrupted_database, &old_job_id);
    let old_slot_path = interrupted_root.join("job-locks").join(&old_slot_key);
    let old_connection = Connection::open(&interrupted_database).unwrap();
    old_connection
        .execute(
            "UPDATE jobs
             SET state = 'succeeded', terminal_at = '2026-01-01T00:00:01Z',
                 outcome = 'copied', publication_state = 'completed', pruneable = 1
             WHERE job_id = ?1",
            [&old_job_id],
        )
        .unwrap();
    old_connection
        .execute(
            "UPDATE job_lease_claims
             SET state = 'released', resolved_at = '2026-01-01T00:00:01Z'
             WHERE job_id = ?1",
            [&old_job_id],
        )
        .unwrap();
    drop(old_connection);
    fs::write(
        &old_slot_path,
        format!(
            "NSCB-LEASE-SLOT-V2\nslot={old_slot_id}\njob={old_job_id}\nclaim={old_claim_token}\n"
        ),
    )
    .unwrap();
    let old_slot_inode = fs::metadata(&old_slot_path).unwrap().ino();
    let mut interrupted_conversion = fs::OpenOptions::new()
        .write(true)
        .open(&old_slot_path)
        .unwrap();
    use std::io::{Seek, SeekFrom, Write};
    interrupted_conversion
        .seek(SeekFrom::Start("NSCB-LEASE-SLOT-V2".len() as u64 - 1))
        .unwrap();
    interrupted_conversion.write_all(b"3").unwrap();
    interrupted_conversion.sync_all().unwrap();
    drop(interrupted_conversion);

    let replacement = HistoryStore::open_at(&interrupted_database)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let (replacement_slot_key, replacement_slot_id, _) =
        claim_coordinates(&interrupted_database, &replacement.job_id);
    assert_eq!(replacement_slot_key, old_slot_key);
    assert_eq!(replacement_slot_id, old_slot_id);
    assert_eq!(
        fs::read(&old_slot_path).unwrap(),
        format!("NSCB-LEASE-SLOT-V3\nslot={old_slot_id}\n").as_bytes()
    );
    assert_eq!(fs::metadata(&old_slot_path).unwrap().ino(), old_slot_inode);
}

#[cfg(unix)]
#[test]
fn child_process_lease_holder() {
    let Some(database) = std::env::var_os(CHILD_OWNER_DATABASE) else {
        return;
    };
    let job_id = std::env::var(CHILD_OWNER_JOB_ID).unwrap();
    let ready = PathBuf::from(std::env::var_os(CHILD_OWNER_READY).unwrap());
    let release = PathBuf::from(std::env::var_os(CHILD_OWNER_RELEASE).unwrap());
    let database = Path::new(&database);
    let (slot_key, slot_id, claim_token) = claim_coordinates(database, &job_id);
    let _lease = super::lease::try_acquire_existing_claim(
        database,
        &slot_key,
        &slot_id,
        &job_id,
        &claim_token,
    )
    .unwrap();
    fs::write(ready, b"ready").unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while !release.exists() {
        assert!(
            Instant::now() < deadline,
            "parent did not release child lease"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn await_file(child: &mut std::process::Child, path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("child owner exited before becoming ready: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "child owner did not become ready"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn valid_failed_batch_intent() -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "kind": "nscb.copy_batch_intent",
        "parent_job_id": "parent",
        "retry_scope": "failed_items",
        "plan": {
            "kind": "copy_batch_plan",
            "nscb_version": env!("CARGO_PKG_VERSION"),
            "destination_directory": "/output",
            "workspace": "/work",
            "conflict_policy": "fail",
            "items": [
                {
                    "item_key": "failed-item",
                    "source": "/fixture/first.bin",
                    "destination": "/output/first.bin",
                    "state": "preflight_failed",
                    "failure_code": "source_unavailable"
                },
                {
                    "item_key": "successful-item",
                    "source": "/fixture/second.bin",
                    "destination": "/output/second.bin",
                    "state": "viable",
                    "failure_code": null
                }
            ]
        },
        "selections": [
            {
                "schema_version": 1,
                "kind": "nscb.copy_batch_item_provenance",
                "selection_index": 0,
                "source": "path",
                "selection_path": "first.bin",
                "base_directory": "/fixture",
                "input_list_entry_index": null,
                "input_list_entry_path": null,
                "discovered_directory": null,
                "discovered_relative_path": null,
                "requested_path": "/fixture/first.bin",
                "failure_code": "input_unavailable",
                "phase": "resolution"
            },
            {
                "schema_version": 1,
                "kind": "nscb.copy_batch_item_provenance",
                "selection_index": 1,
                "source": "path",
                "selection_path": "second.bin",
                "base_directory": "/fixture",
                "input_list_entry_index": null,
                "input_list_entry_path": null,
                "discovered_directory": null,
                "discovered_relative_path": null
            }
        ]
    })
}

fn batch_source_intent_for_retry(intent: &serde_json::Value) -> serde_json::Value {
    let selections = intent["selections"].as_array().unwrap();
    let items = intent["plan"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .zip(selections)
        .map(|(item, provenance)| {
            serde_json::json!({
                "item_key": item["item_key"],
                "source": item["source"],
                "provenance": provenance,
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "schema_version": 1,
        "kind": "nscb.copy_batch_sources",
        "items": items,
    })
}

fn failed_batch_checkpoint_evidence(
    sequence: u64,
    item_key: &str,
    source: &str,
    destination: &str,
    state: &str,
    outcome: Option<&str>,
    failure_code: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "sequence": sequence,
        "item": {
            "item_key": item_key,
            "source": source,
            "destination": destination,
            "state": state,
            "outcome": outcome,
            "failure": failure_code.map(|code| serde_json::json!({ "code": code })),
            "artifacts": []
        }
    })
}

fn valid_failed_batch_store() -> HistoryStore {
    let root = tempfile::tempdir().unwrap();
    let path = root.keep().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    insert_valid_failed_batch_records(&store.connection);
    store
}

fn insert_valid_failed_batch_records(connection: &Connection) {
    connection
        .execute(
            "INSERT INTO jobs
             (job_id, parent_job_id, kind, submission_kind, invocation_cwd, source,
              source_provenance, destination, destination_selection, workspace,
              workspace_selection, conflict_policy, conflict_policy_provenance,
              retry_scope, state, admitted_at, terminal_at, publication_state, pruneable)
             VALUES ('batch', 'parent', 'copy_through', 'independent_batch', '/fixture', NULL,
                     'cli_argument', '/output', 'explicit', '/work', 'explicit',
                     'fail', 'retry_default', 'failed_items', 'completed_with_issues',
                     '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z', 'completed', 0)",
            [],
        )
        .unwrap();
    let slot_id = connection
        .query_row(
            "SELECT slot_id FROM lease_slots ORDER BY ordinal LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    connection
        .execute(
            "UPDATE jobs SET lease_slot_id = ?1 WHERE job_id = 'batch'",
            [&slot_id],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO job_lease_claims
             (claim_id, job_id, slot_id, claim_token, state, created_at, resolved_at)
             VALUES ('batch-claim', 'batch', ?1, 'batch-token', 'released',
                     '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z')",
            [&slot_id],
        )
        .unwrap();
    let intent = valid_failed_batch_intent();
    connection
        .execute(
            "INSERT INTO batch_intents (job_id, schema_version, kind, intent_json)
             VALUES ('batch', 1, 'nscb.copy_batch_intent', ?1)",
            [intent.to_string()],
        )
        .unwrap();
    for (ordinal, key, source, destination, state, outcome, failure_code, provenance) in [
        (
            0,
            "failed-item",
            "/fixture/first.bin",
            "/output/first.bin",
            "failed",
            None,
            Some("source_unavailable"),
            intent["selections"][0].clone(),
        ),
        (
            1,
            "successful-item",
            "/fixture/second.bin",
            "/output/second.bin",
            "succeeded",
            Some("copied"),
            None,
            intent["selections"][1].clone(),
        ),
    ] {
        let evidence = failed_batch_checkpoint_evidence(
            ordinal as u64,
            key,
            source,
            destination,
            state,
            outcome,
            failure_code,
        );
        connection
            .execute(
                "INSERT INTO job_items
                 (job_id, ordinal, item_key, kind, source, destination, state,
                  outcome, failure_code, evidence_json, provenance_json)
                 VALUES ('batch', ?1, ?2, 'copy_through', ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    ordinal,
                    key,
                    source,
                    destination,
                    state,
                    outcome,
                    failure_code,
                    evidence.to_string(),
                    provenance.to_string()
                ],
            )
            .unwrap();
    }
    for (sequence, key, source, destination, state, outcome, failure_code, publication_state) in [
        (
            0,
            "failed-item",
            "/fixture/first.bin",
            "/output/first.bin",
            "failed",
            None,
            Some("source_unavailable"),
            "not_completed",
        ),
        (
            1,
            "successful-item",
            "/fixture/second.bin",
            "/output/second.bin",
            "succeeded",
            Some("copied"),
            None,
            "completed",
        ),
    ] {
        let evidence = failed_batch_checkpoint_evidence(
            sequence,
            key,
            source,
            destination,
            state,
            outcome,
            failure_code,
        );
        connection
            .execute(
                "INSERT INTO batch_item_checkpoints
                 (job_id, item_key, sequence, item_state, outcome, failure_code,
                  publication_state, evidence_json, recorded_at)
                 VALUES ('batch', ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                         '2026-01-01T00:00:02Z')",
                params![
                    key,
                    sequence,
                    state,
                    outcome,
                    failure_code,
                    publication_state,
                    evidence.to_string()
                ],
            )
            .unwrap();
    }
    let source_intent = batch_source_intent_for_retry(&intent);
    connection
        .execute(
            "INSERT INTO batch_source_intents
             (job_id, schema_version, kind, intent_json)
             VALUES ('batch', 1, 'nscb.copy_batch_sources', ?1)",
            [source_intent.to_string()],
        )
        .unwrap();
}

fn parent_v4_unversioned_batch_store() -> HistoryStore {
    let store = valid_failed_batch_store();
    let mut batch_intent = valid_failed_batch_intent();
    for provenance in batch_intent["selections"].as_array_mut().unwrap() {
        let provenance = provenance.as_object_mut().unwrap();
        provenance.remove("schema_version");
        provenance.remove("kind");
    }
    batch_intent["selections"][0]
        .as_object_mut()
        .unwrap()
        .remove("discovered_directory");
    batch_intent["selections"][0]
        .as_object_mut()
        .unwrap()
        .remove("discovered_relative_path");
    store
        .connection
        .execute(
            "UPDATE jobs SET source_provenance = 'independent_batch_items'
             WHERE job_id = 'batch'",
            [],
        )
        .unwrap();
    store
        .connection
        .execute(
            "UPDATE batch_intents SET intent_json = ?1 WHERE job_id = 'batch'",
            [batch_intent.to_string()],
        )
        .unwrap();
    let source_intent = batch_source_intent_for_retry(&batch_intent);
    store
        .connection
        .execute(
            "UPDATE batch_source_intents SET intent_json = ?1 WHERE job_id = 'batch'",
            [source_intent.to_string()],
        )
        .unwrap();
    for (ordinal, provenance) in batch_intent["selections"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        store
            .connection
            .execute(
                "UPDATE job_items SET provenance_json = ?1
                 WHERE job_id = 'batch' AND ordinal = ?2",
                params![provenance.to_string(), ordinal],
            )
            .unwrap();
    }
    store
}

fn replace_parent_v4_batch_provenance(store: &HistoryStore, replacement: &serde_json::Value) {
    store
        .connection
        .execute(
            "UPDATE job_items SET provenance_json = ?1
             WHERE job_id = 'batch' AND ordinal = 0",
            [replacement.to_string()],
        )
        .unwrap();

    let source_intent = store
        .connection
        .query_row(
            "SELECT intent_json FROM batch_source_intents WHERE job_id = 'batch'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    let mut source_intent: serde_json::Value = serde_json::from_str(&source_intent).unwrap();
    source_intent["items"][0]["provenance"] = replacement.clone();
    store
        .connection
        .execute(
            "UPDATE batch_source_intents SET intent_json = ?1 WHERE job_id = 'batch'",
            [source_intent.to_string()],
        )
        .unwrap();

    let batch_intent = store
        .connection
        .query_row(
            "SELECT intent_json FROM batch_intents WHERE job_id = 'batch'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    let mut batch_intent: serde_json::Value = serde_json::from_str(&batch_intent).unwrap();
    batch_intent["selections"][0] = replacement.clone();
    store
        .connection
        .execute(
            "UPDATE batch_intents SET intent_json = ?1 WHERE job_id = 'batch'",
            [batch_intent.to_string()],
        )
        .unwrap();
}

fn replace_batch_intent(store: &HistoryStore, intent: &serde_json::Value) {
    store
        .connection
        .execute(
            "UPDATE batch_intents SET intent_json = ?1 WHERE job_id = 'batch'",
            [intent.to_string()],
        )
        .unwrap();
}

fn replace_batch_source_intent(store: &HistoryStore, intent: &serde_json::Value) {
    let source_intent = batch_source_intent_for_retry(intent);
    store
        .connection
        .execute(
            "UPDATE batch_source_intents SET intent_json = ?1 WHERE job_id = 'batch'",
            [source_intent.to_string()],
        )
        .unwrap();
}

fn assert_mutated_retry_intent_is_rejected(
    label: &str,
    mutate: impl FnOnce(&mut serde_json::Value),
) {
    let store = valid_failed_batch_store();
    let mut intent = valid_failed_batch_intent();
    mutate(&mut intent);
    replace_batch_intent(&store, &intent);
    assert_eq!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::UnsupportedFailedItems),
        "accepted malformed retry intent: {label}"
    );
}

#[test]
fn failed_items_retry_validation_rejects_destinationless_empty_selection() {
    let store = valid_failed_batch_store();
    let mut job = store.load("batch").unwrap();
    let mut intent = valid_failed_batch_intent();

    job.items[0].destination = None;
    job.items[0].state = "failed".to_owned();
    job.items[0].failure_code = Some("empty_selection".to_owned());
    intent["plan"]["items"][0]["destination"] = serde_json::Value::Null;
    intent["plan"]["items"][0]["state"] = serde_json::Value::String("preflight_failed".to_owned());
    intent["plan"]["items"][0]["failure_code"] =
        serde_json::Value::String("empty_selection".to_owned());
    intent["selections"][0]["failure_code"] =
        serde_json::Value::String("empty_selection".to_owned());
    intent["selections"][0]["phase"] = serde_json::Value::String("resolution".to_owned());
    job.items[0].provenance = Some(intent["selections"][0].clone());

    assert_eq!(
        super::store::validate_failed_items_retry_intent(&job, &intent),
        Err(HistoryError::UnsupportedFailedItems)
    );
}

#[test]
fn failed_items_retry_validation_rejects_destinationful_empty_selection() {
    let store = valid_failed_batch_store();
    let mut job = store.load("batch").unwrap();
    let mut intent = valid_failed_batch_intent();

    assert!(job.items[0].destination.is_some());
    assert!(intent["plan"]["items"][0]["destination"].is_string());
    job.items[0].state = "failed".to_owned();
    job.items[0].failure_code = Some("empty_selection".to_owned());
    intent["plan"]["items"][0]["failure_code"] =
        serde_json::Value::String("empty_selection".to_owned());
    intent["selections"][0]["failure_code"] =
        serde_json::Value::String("empty_selection".to_owned());
    intent["selections"][0]["phase"] = serde_json::Value::String("resolution".to_owned());
    job.items[0].provenance = Some(intent["selections"][0].clone());

    assert_eq!(
        super::store::validate_failed_items_retry_intent(&job, &intent),
        Err(HistoryError::UnsupportedFailedItems)
    );
}

#[test]
fn failed_items_retry_rejects_viable_empty_selection_contradiction_before_admission() {
    let store = valid_failed_batch_store();
    let mut intent = valid_failed_batch_intent();
    intent["plan"]["items"][0]["state"] = serde_json::Value::String("viable".to_owned());
    intent["plan"]["items"][0]["failure_code"] = serde_json::Value::Null;
    intent["selections"][0]
        .as_object_mut()
        .unwrap()
        .retain(|field, _| !matches!(field.as_str(), "requested_path" | "failure_code" | "phase"));
    replace_batch_intent(&store, &intent);
    replace_batch_source_intent(&store, &intent);

    let evidence = failed_batch_checkpoint_evidence(
        0,
        "failed-item",
        "/fixture/first.bin",
        "/output/first.bin",
        "failed",
        None,
        Some("empty_selection"),
    );
    store
        .connection
        .execute(
            "UPDATE job_items
             SET failure_code = 'empty_selection', evidence_json = ?1,
                 provenance_json = ?2
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
            params![evidence.to_string(), intent["selections"][0].to_string()],
        )
        .unwrap();
    store
        .connection
        .execute(
            "UPDATE batch_item_checkpoints
             SET failure_code = 'empty_selection', evidence_json = ?1
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
            [evidence.to_string()],
        )
        .unwrap();
    assert_eq!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::UnsupportedFailedItems)
    );
}

#[test]
fn failed_items_retry_accepts_viable_runtime_failure() {
    let store = valid_failed_batch_store();
    let mut intent = valid_failed_batch_intent();
    intent["plan"]["items"][0]["state"] = serde_json::Value::String("viable".to_owned());
    intent["plan"]["items"][0]["failure_code"] = serde_json::Value::Null;
    intent["selections"][0]
        .as_object_mut()
        .unwrap()
        .retain(|field, _| !matches!(field.as_str(), "requested_path" | "failure_code" | "phase"));
    replace_batch_intent(&store, &intent);
    replace_batch_source_intent(&store, &intent);

    let evidence = failed_batch_checkpoint_evidence(
        0,
        "failed-item",
        "/fixture/first.bin",
        "/output/first.bin",
        "failed",
        None,
        Some("write_failed"),
    );
    store
        .connection
        .execute(
            "UPDATE job_items
             SET failure_code = 'write_failed', evidence_json = ?1,
                 provenance_json = ?2
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
            params![evidence.to_string(), intent["selections"][0].to_string()],
        )
        .unwrap();
    store
        .connection
        .execute(
            "UPDATE batch_item_checkpoints
             SET failure_code = 'write_failed', evidence_json = ?1
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
            [evidence.to_string()],
        )
        .unwrap();

    let retry = store.failed_items_retry_intent("batch").unwrap();
    assert_eq!(retry.items.len(), 1);
    assert_eq!(retry.items[0].item_key, "failed-item");
    assert_eq!(
        retry.items[0].destination,
        Some(PathBuf::from("/output/first.bin"))
    );
}

#[test]
fn failed_items_retry_rejects_unsafe_publication_states_and_unreleased_claims() {
    for state in ["published_unresolved", "uncertain", "unknown"] {
        let store = valid_failed_batch_store();
        store
            .connection
            .execute(
                "UPDATE jobs SET publication_state = ?1 WHERE job_id = 'batch'",
                [state],
            )
            .unwrap();
        assert_eq!(
            store.failed_items_retry_intent("batch"),
            Err(HistoryError::UnsupportedFailedItems),
            "accepted batch publication state {state}"
        );

        let store = valid_failed_batch_store();
        store
            .connection
            .execute(
                "UPDATE batch_item_checkpoints SET publication_state = ?1
                 WHERE job_id = 'batch' AND item_key = 'failed-item'",
                [state],
            )
            .unwrap();
        assert_eq!(
            store.failed_items_retry_intent("batch"),
            Err(HistoryError::QueryFailed),
            "accepted item publication state {state}"
        );
    }

    for (state, resolved_at) in [
        ("outstanding", None),
        ("unresolved", Some("2026-01-01T00:00:01Z")),
        ("future_state", Some("2026-01-01T00:00:01Z")),
    ] {
        let store = valid_failed_batch_store();
        if state == "future_state" {
            store
                .connection
                .execute_batch("PRAGMA ignore_check_constraints = ON;")
                .unwrap();
        }
        store
            .connection
            .execute(
                "UPDATE job_lease_claims
                 SET state = ?1, resolved_at = ?2
                 WHERE job_id = 'batch'",
                params![state, resolved_at],
            )
            .unwrap();
        assert_eq!(
            store.failed_items_retry_intent("batch"),
            Err(HistoryError::UnsupportedFailedItems),
            "accepted a {state} lease claim"
        );
    }
}

#[test]
fn failed_items_retry_rejects_checkpoint_result_contradictions_before_admission() {
    for (label, statement) in [
        (
            "item state",
            "UPDATE batch_item_checkpoints SET item_state = 'succeeded'
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
        ),
        (
            "outcome",
            "UPDATE batch_item_checkpoints SET outcome = 'copied'
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
        ),
        (
            "failure code",
            "UPDATE batch_item_checkpoints SET failure_code = 'destination_conflict'
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
        ),
        (
            "publication state",
            "UPDATE batch_item_checkpoints SET publication_state = 'completed'
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
        ),
        (
            "sequence",
            "UPDATE batch_item_checkpoints SET sequence = 2
             WHERE job_id = 'batch' AND item_key = 'successful-item'",
        ),
        (
            "evidence",
            "UPDATE batch_item_checkpoints
                SET evidence_json = replace(evidence_json, '\"sequence\":1', '\"sequence\":2')
              WHERE job_id = 'batch' AND item_key = 'successful-item'",
        ),
    ] {
        let store = valid_failed_batch_store();
        let jobs_before: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM jobs", [], |row| row.get(0))
            .unwrap();
        store.connection.execute(statement, []).unwrap();

        assert_eq!(
            store.failed_items_retry_intent("batch"),
            Err(HistoryError::QueryFailed),
            "accepted contradictory checkpoint {label}"
        );
        let jobs_after: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM jobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(jobs_after, jobs_before, "admitted a child for {label}");
    }
}

#[test]
fn failed_items_retry_rejects_missing_extra_and_malformed_intent_fields() {
    assert_mutated_retry_intent_is_rejected("missing parent job id", |intent| {
        intent.as_object_mut().unwrap().remove("parent_job_id");
    });
    assert_mutated_retry_intent_is_rejected("extra top-level field", |intent| {
        intent["future"] = serde_json::Value::Bool(true);
    });
    assert_mutated_retry_intent_is_rejected("malformed schema version", |intent| {
        intent["schema_version"] = serde_json::Value::String("1".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("missing plan workspace", |intent| {
        intent["plan"].as_object_mut().unwrap().remove("workspace");
    });
    assert_mutated_retry_intent_is_rejected("missing plan item state", |intent| {
        intent["plan"]["items"][0]
            .as_object_mut()
            .unwrap()
            .remove("state");
    });
    assert_mutated_retry_intent_is_rejected("extra plan item field", |intent| {
        intent["plan"]["items"][0]["future"] = serde_json::Value::Bool(true);
    });
    assert_mutated_retry_intent_is_rejected("missing selection path", |intent| {
        intent["selections"][0]
            .as_object_mut()
            .unwrap()
            .remove("selection_path");
    });
    assert_mutated_retry_intent_is_rejected("extra selection field", |intent| {
        intent["selections"][0]["future"] = serde_json::Value::Bool(true);
    });
    assert_mutated_retry_intent_is_rejected("missing provenance version", |intent| {
        intent["selections"][0]
            .as_object_mut()
            .unwrap()
            .remove("schema_version");
    });
    assert_mutated_retry_intent_is_rejected("unknown provenance kind", |intent| {
        intent["selections"][0]["kind"] =
            serde_json::Value::String("nscb.future_item_provenance".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("partial discovery evidence", |intent| {
        intent["selections"][0]["discovered_directory"] =
            serde_json::Value::String("/fixture".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("unknown selection source", |intent| {
        intent["selections"][0]["source"] = serde_json::Value::String("future".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("unknown selection failure code", |intent| {
        intent["selections"][0]["failure_code"] =
            serde_json::Value::String("future_failure".to_owned());
    });
    assert_mutated_retry_intent_is_rejected(
        "operation failure used as resolution provenance",
        |intent| {
            intent["selections"][0]["failure_code"] =
                serde_json::Value::String("source_unavailable".to_owned());
        },
    );
}

#[test]
fn failed_items_retry_verifies_intent_against_durable_job_and_item_rows() {
    assert!(
        valid_failed_batch_store()
            .failed_items_retry_intent("batch")
            .is_ok()
    );
    let store = valid_failed_batch_store();
    let mut empty_selection = valid_failed_batch_intent();
    empty_selection["plan"]["items"][0]["failure_code"] =
        serde_json::Value::String("empty_selection".to_owned());
    empty_selection["selections"][0]["failure_code"] =
        serde_json::Value::String("empty_selection".to_owned());
    replace_batch_intent(&store, &empty_selection);
    replace_batch_source_intent(&store, &empty_selection);
    store
        .connection
        .execute(
            "UPDATE job_items
             SET failure_code = 'empty_selection',
                 evidence_json = json_set(
                     evidence_json,
                     '$.item.failure.code',
                     'empty_selection'
                 ),
                 provenance_json = ?1
             WHERE item_key = 'failed-item'",
            [empty_selection["selections"][0].to_string()],
        )
        .unwrap();
    store
        .connection
        .execute(
            "UPDATE batch_item_checkpoints
             SET failure_code = 'empty_selection',
                 evidence_json = json_set(
                     evidence_json,
                     '$.item.failure.code',
                     'empty_selection'
                 )
             WHERE item_key = 'failed-item'",
            [],
        )
        .unwrap();
    assert_eq!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::UnsupportedFailedItems),
        "empty selections must never authorize failed-item retry"
    );
    let store = valid_failed_batch_store();
    let mut unavailable_list = valid_failed_batch_intent();
    unavailable_list["selections"][0]["source"] =
        serde_json::Value::String("input_list".to_owned());
    replace_batch_intent(&store, &unavailable_list);
    replace_batch_source_intent(&store, &unavailable_list);
    store
        .connection
        .execute(
            "UPDATE job_items SET provenance_json = ?1 WHERE item_key = 'failed-item'",
            [unavailable_list["selections"][0].to_string()],
        )
        .unwrap();
    assert_eq!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::UnsupportedFailedItems),
        "a failed input-list file must not be retried as a concrete copy path"
    );
    assert_mutated_retry_intent_is_rejected("parent job mismatch", |intent| {
        intent["parent_job_id"] = serde_json::Value::String("other-parent".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("retry scope mismatch", |intent| {
        intent["retry_scope"] = serde_json::Value::String("all".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("selection count mismatch", |intent| {
        intent["selections"].as_array_mut().unwrap().pop();
    });
    assert_mutated_retry_intent_is_rejected("item order mismatch", |intent| {
        intent["plan"]["items"].as_array_mut().unwrap().swap(0, 1);
    });
    assert_mutated_retry_intent_is_rejected("plan kind mismatch", |intent| {
        intent["plan"]["kind"] = serde_json::Value::String("future_plan".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("destination directory mismatch", |intent| {
        intent["plan"]["destination_directory"] =
            serde_json::Value::String("/other-output".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("workspace mismatch", |intent| {
        intent["plan"]["workspace"] = serde_json::Value::String("/other-work".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("conflict policy mismatch", |intent| {
        intent["plan"]["conflict_policy"] = serde_json::Value::String("skip".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("plan source mismatch", |intent| {
        intent["plan"]["items"][0]["source"] =
            serde_json::Value::String("/fixture/other.bin".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("plan destination mismatch", |intent| {
        intent["plan"]["items"][0]["destination"] =
            serde_json::Value::String("/output/other.bin".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("plan prior state mismatch", |intent| {
        intent["plan"]["items"][0]["state"] = serde_json::Value::String("viable".to_owned());
        intent["plan"]["items"][0]["failure_code"] = serde_json::Value::Null;
    });
    assert_mutated_retry_intent_is_rejected("failure code mismatch", |intent| {
        intent["plan"]["items"][0]["failure_code"] =
            serde_json::Value::String("destination_conflict".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("selection item source mismatch", |intent| {
        intent["selections"][1]["selection_path"] =
            serde_json::Value::String("other.bin".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("selection path base mismatch", |intent| {
        intent["selections"][0]["requested_path"] =
            serde_json::Value::String("/fixture/first.bin/child".to_owned());
    });
    assert_mutated_retry_intent_is_rejected("persisted provenance mismatch", |intent| {
        intent["selections"][1]["selection_index"] = serde_json::json!(7);
    });

    let store = valid_failed_batch_store();
    store
        .connection
        .execute(
            "UPDATE job_items SET source = '/fixture/other.bin' WHERE item_key = 'failed-item'",
            [],
        )
        .unwrap();
    assert_eq!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::QueryFailed)
    );

    let store = valid_failed_batch_store();
    store
        .connection
        .execute(
            "UPDATE job_items SET destination = '/output/other.bin'
             WHERE item_key = 'failed-item'",
            [],
        )
        .unwrap();
    assert_eq!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::QueryFailed)
    );

    let store = valid_failed_batch_store();
    store
        .connection
        .execute(
            "UPDATE job_items SET state = 'succeeded' WHERE item_key = 'failed-item'",
            [],
        )
        .unwrap();
    assert_eq!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::QueryFailed)
    );
}

#[test]
fn parent_v4_unversioned_batch_provenance_is_inspectable_without_retry_authority() {
    let store = parent_v4_unversioned_batch_store();
    let stored_before = store
        .connection
        .query_row(
            "SELECT source.intent_json, item.provenance_json
             FROM batch_source_intents source
             JOIN job_items item ON item.job_id = source.job_id
             WHERE source.job_id = 'batch' AND item.ordinal = 0",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .unwrap();

    let job = store.load("batch").unwrap();
    assert_eq!(job.job_id, "batch");
    assert_eq!(job.submission_kind, "independent_batch");
    assert_eq!(job.items.len(), 2);
    let source_intent = job.batch_source_intent.as_ref().unwrap();
    assert_eq!(source_intent.items.len(), job.items.len());
    let legacy_provenance = job.items[0].provenance.as_ref().unwrap();
    assert!(legacy_provenance.is_object());
    assert!(legacy_provenance.get("schema_version").is_none());
    assert!(legacy_provenance.get("kind").is_none());
    assert_eq!(source_intent.items[0].provenance, legacy_provenance.clone());
    assert_eq!(
        job.batch_intent.as_ref().unwrap()["selections"][0],
        legacy_provenance.clone()
    );

    let stored_after = store
        .connection
        .query_row(
            "SELECT source.intent_json, item.provenance_json
             FROM batch_source_intents source
             JOIN job_items item ON item.job_id = source.job_id
             WHERE source.job_id = 'batch' AND item.ordinal = 0",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .unwrap();
    assert_eq!(stored_after, stored_before);
    assert_eq!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::UnsupportedFailedItems),
        "legacy provenance must remain inspectable without granting retry authority"
    );
}

#[test]
fn parent_v4_legacy_batch_provenance_rejects_mixed_and_malformed_records() {
    let replacements = [
        (
            "mixed versioned and unversioned provenance",
            valid_failed_batch_intent()["selections"][0].clone(),
        ),
        (
            "partial provenance version",
            serde_json::json!({ "schema_version": 1, "selection_index": 0 }),
        ),
        (
            "non-object provenance",
            serde_json::Value::String("not provenance".to_owned()),
        ),
    ];

    for (case, replacement) in replacements {
        let store = parent_v4_unversioned_batch_store();
        assert!(
            store.load("batch").is_ok(),
            "parent-v4 fixture did not load before applying {case}"
        );
        replace_parent_v4_batch_provenance(&store, &replacement);
        assert_eq!(
            store.load("batch"),
            Err(HistoryError::QueryFailed),
            "accepted {case}"
        );
    }
}

#[test]
fn failed_items_retry_accepts_directory_discovered_resolution_failure() {
    let store = valid_failed_batch_store();
    let mut intent = valid_failed_batch_intent();
    intent["plan"]["items"][0]["source"] =
        serde_json::Value::String("/fixture/inputs/first.bin".to_owned());
    intent["selections"][0]["schema_version"] = serde_json::json!(1);
    intent["selections"][0]["kind"] =
        serde_json::Value::String("nscb.copy_batch_item_provenance".to_owned());
    intent["selections"][0]["selection_path"] = serde_json::Value::String("inputs".to_owned());
    intent["selections"][0]["base_directory"] = serde_json::Value::String("/fixture".to_owned());
    intent["selections"][0]["discovered_directory"] =
        serde_json::Value::String("/fixture/inputs".to_owned());
    intent["selections"][0]["discovered_relative_path"] =
        serde_json::Value::String("first.bin".to_owned());
    intent["selections"][0]["requested_path"] =
        serde_json::Value::String("/fixture/inputs/first.bin".to_owned());
    replace_batch_intent(&store, &intent);
    replace_batch_source_intent(&store, &intent);
    store
        .connection
        .execute(
            "UPDATE job_items
             SET source = '/fixture/inputs/first.bin', provenance_json = ?1,
                 evidence_json = json_set(
                     evidence_json, '$.item.source', '/fixture/inputs/first.bin'
                 )
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
            [intent["selections"][0].to_string()],
        )
        .unwrap();
    store
        .connection
        .execute(
            "UPDATE batch_item_checkpoints
             SET evidence_json = json_set(
                 evidence_json, '$.item.source', '/fixture/inputs/first.bin'
             )
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
            [],
        )
        .unwrap();

    let retry = store.failed_items_retry_intent("batch").unwrap();
    assert_eq!(retry.items.len(), 1);
    assert_eq!(retry.items[0].item_key, "failed-item");
    assert_eq!(
        retry.items[0].source,
        PathBuf::from("/fixture/inputs/first.bin")
    );
    assert_eq!(
        retry.items[0].destination,
        Some(PathBuf::from("/output/first.bin"))
    );
    assert_eq!(
        retry.items[0].provenance.as_ref().unwrap()["discovered_relative_path"],
        "first.bin"
    );
}

#[test]
fn failed_items_retry_accepts_an_item_local_qualified_split_failure() {
    let store = valid_failed_batch_store();
    let split_selection = serde_json::json!({
        "schema_version": 1,
        "kind": "nscb.copy_batch_item_provenance",
        "selection_index": 0,
        "source": "path",
        "selection_path": "first.bin",
        "base_directory": "/fixture",
        "input_list_entry_index": null,
        "input_list_entry_path": null,
        "discovered_directory": null,
        "discovered_relative_path": null,
        "split_qualification": {
            "kind": "local_split_receipt",
            "manifest_schema_version": 1,
            "original_size_bytes": 512,
            "original_sha256": format!("{:064x}", 0),
            "manifest_sha256": format!("{:064x}", 1),
        }
    });
    let mut intent = valid_failed_batch_intent();
    intent["plan"]["items"][0]["failure_code"] =
        serde_json::Value::String("split_input_unsupported".to_owned());
    intent["selections"][0] = split_selection.clone();
    replace_batch_intent(&store, &intent);
    replace_batch_source_intent(&store, &intent);
    store
        .connection
        .execute(
            "UPDATE job_items
             SET failure_code = 'split_input_unsupported', provenance_json = ?1,
                 evidence_json = ?2
             WHERE item_key = 'failed-item'",
            params![
                split_selection.to_string(),
                failed_batch_checkpoint_evidence(
                    0,
                    "failed-item",
                    "/fixture/first.bin",
                    "/output/first.bin",
                    "failed",
                    None,
                    Some("split_input_unsupported"),
                )
                .to_string()
            ],
        )
        .unwrap();
    store
        .connection
        .execute(
            "UPDATE batch_item_checkpoints
                SET failure_code = 'split_input_unsupported', evidence_json = ?1
              WHERE job_id = 'batch' AND item_key = 'failed-item'",
            [failed_batch_checkpoint_evidence(
                0,
                "failed-item",
                "/fixture/first.bin",
                "/output/first.bin",
                "failed",
                None,
                Some("split_input_unsupported"),
            )
            .to_string()],
        )
        .unwrap();

    assert!(store.failed_items_retry_intent("batch").is_ok());

    let mut redacted_intent = intent;
    redacted_intent["selections"][0]["split_qualification"]
        .as_object_mut()
        .unwrap()
        .remove("original_sha256");
    let redacted_selection = redacted_intent["selections"][0].clone();
    replace_batch_intent(&store, &redacted_intent);
    replace_batch_source_intent(&store, &redacted_intent);
    store
        .connection
        .execute(
            "UPDATE job_items SET provenance_json = ?1
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
            [redacted_selection.to_string()],
        )
        .unwrap();

    assert_eq!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::UnsupportedFailedItems),
        "publishing retry requires the qualified source image hash"
    );
}

#[test]
fn retry_intent_rejects_unreleased_and_unknown_claims_before_planning() {
    for (state, resolved_at) in [
        ("outstanding", None),
        ("unresolved", Some("2026-01-01T00:00:01Z")),
        ("future_state", Some("2026-01-01T00:00:01Z")),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let admitted = HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(admission())
            .unwrap()
            .commit()
            .unwrap();
        let store = HistoryStore::open_at(&path).unwrap();
        if state == "future_state" {
            store
                .connection
                .execute_batch("PRAGMA ignore_check_constraints = ON;")
                .unwrap();
        }
        store
            .connection
            .execute(
                "UPDATE jobs SET state = 'succeeded' WHERE job_id = ?1",
                [&admitted.job_id],
            )
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE job_lease_claims SET state = ?2, resolved_at = ?3
                 WHERE job_id = ?1",
                params![&admitted.job_id, state, resolved_at],
            )
            .unwrap();

        assert_eq!(
            store.retry_intent(&admitted.job_id),
            Err(HistoryError::IneligibleJob),
            "accepted a {state} lease claim"
        );
    }
}

#[test]
fn retry_intent_rejects_future_and_malformed_job_contracts_before_copy_planning() {
    for (column, value) in [
        ("kind", "future_job"),
        ("retry_scope", "failed_items"),
        ("destination_selection", "future_destination"),
        ("workspace_selection", "future_workspace"),
        ("conflict_policy", "future_conflict"),
        ("invocation_cwd", "relative-cwd"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let admitted = HistoryStore::open_at(&path)
            .unwrap()
            .begin_admission(admission())
            .unwrap()
            .commit()
            .unwrap();
        let store = HistoryStore::open_at(&path).unwrap();
        store
            .connection
            .execute(
                &format!("UPDATE jobs SET {column} = ?1, state = 'succeeded' WHERE job_id = ?2"),
                params![value, admitted.job_id],
            )
            .unwrap();
        assert_eq!(
            store.retry_intent(&admitted.job_id),
            Err(HistoryError::IneligibleJob),
            "accepted malformed {column}={value}"
        );
    }
}

#[test]
fn clear_deletes_terminal_history_but_preserves_active_jobs_and_outputs() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let output = root.path().join("published.bin");
    fs::write(&output, b"published bytes survive history clear").unwrap();
    let configuration = root.path().join("config.toml");
    let key_file = root.path().join("prod.keys");
    let cache = root.path().join("cache.bin");
    let workspace = root.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let modified = workspace.join("modified.bin");
    let foreign = workspace.join("foreign.bin");
    let displaced = workspace.join("displaced.bin");
    let unproven = workspace.join("unproven.bin");
    fs::write(&configuration, b"unchanged configuration").unwrap();
    fs::write(&key_file, b"unchanged key fixture").unwrap();
    fs::write(&cache, b"unchanged cache fixture").unwrap();
    fs::write(&modified, b"locally modified").unwrap();
    fs::write(&foreign, b"foreign content").unwrap();
    fs::write(&displaced, b"displaced content").unwrap();
    fs::write(&unproven, b"unproven content").unwrap();
    #[cfg(unix)]
    let symlink_path = workspace.join("symlink.bin");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&foreign, &symlink_path).unwrap();
    let store = HistoryStore::open_at(&path).unwrap();
    let active = store
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let mut store = HistoryStore::open_at(&path).unwrap();
    for (job_id, state) in [("terminal", "succeeded"), ("future-state", "future_state")] {
        store
            .connection
            .execute(
                "INSERT INTO jobs
                (job_id, kind, submission_kind, invocation_cwd, source, source_provenance,
                destination, destination_selection, workspace,
                workspace_selection, conflict_policy,
                conflict_policy_provenance, retry_scope, state, admitted_at,
                terminal_at, publication_state, pruneable)
                VALUES (?1, 'copy_through', 'single', '/fixture', '/s',
                'cli_argument', '/d', 'explicit', '/w', 'explicit',
                'fail', 'default', 'all', ?2,
                '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z',
                'completed', 1)",
                rusqlite::params![job_id, state],
            )
            .unwrap();
    }
    let mut artifacts = vec![
        ("staged_output", &modified),
        ("uncertain_entry", &foreign),
        ("displaced_destination", &displaced),
        ("uncertain_entry", &unproven),
    ];
    #[cfg(unix)]
    artifacts.push(("uncertain_entry", &symlink_path));
    for (ordinal, (role, path)) in artifacts.into_iter().enumerate() {
        store
            .connection
            .execute(
                "INSERT INTO job_artifacts
                 (job_id, ordinal, role, path, retained, identity_known, content_known, evidence_json)
                 VALUES ('terminal', ?1, ?2, ?3, 1, 0, 0, '{}')",
                params![ordinal as i64, role, path.to_str().unwrap()],
            )
            .unwrap();
    }
    assert_eq!(store.clear_terminal().unwrap(), 1);
    let jobs = store.list().unwrap();
    assert_eq!(jobs.len(), 2);
    assert!(jobs.iter().any(|job| job.job_id == active.job_id));
    assert!(jobs.iter().any(|job| job.job_id == "future-state"));
    assert_eq!(
        fs::read(output).unwrap(),
        b"published bytes survive history clear"
    );
    assert_eq!(fs::read(configuration).unwrap(), b"unchanged configuration");
    assert_eq!(fs::read(key_file).unwrap(), b"unchanged key fixture");
    assert_eq!(fs::read(cache).unwrap(), b"unchanged cache fixture");
    assert_eq!(fs::read(modified).unwrap(), b"locally modified");
    assert_eq!(fs::read(&foreign).unwrap(), b"foreign content");
    assert_eq!(fs::read(displaced).unwrap(), b"displaced content");
    assert_eq!(fs::read(unproven).unwrap(), b"unproven content");
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(workspace.join("symlink.bin")).unwrap(),
        foreign
    );
}

#[test]
fn clear_removes_unresolved_interruption_evidence_without_touching_outputs_or_retry_links() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = HistoryStore::open_at(&path).unwrap();
    let parent = store.begin_admission(admission()).unwrap();
    let parent_lease = parent.acquire_lease().unwrap();
    let parent = parent.commit().unwrap();
    let parent_id = parent.job_id.clone();
    let (parent_slot_key, _, _) = claim_coordinates(&path, &parent_id);
    let store = HistoryStore::open_at(&path).unwrap();

    let mut retry_input = admission();
    retry_input.parent_job_id = Some(parent_id.clone());
    retry_input.parent_conflict_policy = Some(ConflictPolicyRecord::Fail);
    retry_input.parent_conflict_policy_provenance = Some(ConflictPolicyProvenance::Default);
    let retry_pending = store.begin_admission(retry_input).unwrap();
    let retry_lease = retry_pending.acquire_lease().unwrap();
    let retry = retry_pending.commit().unwrap();
    let retry_id = retry.job_id.clone();
    let mut store = HistoryStore::open_at(&path).unwrap();

    drop(parent_lease);
    drop(parent);
    assert_eq!(store.reconcile_interrupted().unwrap(), 1);

    let output = root.path().join("published.bin");
    let config = root.path().join("config.toml");
    let cache = root.path().join("cache.bin");
    fs::write(&output, b"published data").unwrap();
    fs::write(&config, b"configuration").unwrap();
    fs::write(&cache, b"cache data").unwrap();
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO job_artifacts
             (job_id, ordinal, role, path, retained, identity_known,
              content_known, evidence_json)
             VALUES (?1, 0, 'published_output', ?2, 1, 1, 1, '{}')",
            params![parent_id, output.to_string_lossy()],
        )
        .unwrap();

    assert_eq!(store.clear_terminal().unwrap(), 1);
    let connection = Connection::open(&path).unwrap();
    let parent_rows: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM jobs WHERE job_id = ?1",
            [&parent_id],
            |row| row.get(0),
        )
        .unwrap();
    let child_parent: String = connection
        .query_row(
            "SELECT parent_job_id FROM jobs WHERE job_id = ?1",
            [&retry_id],
            |row| row.get(0),
        )
        .unwrap();
    let unresolved_claims: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM job_lease_claims
             WHERE job_id = ?1 AND state = 'unresolved'",
            [&parent_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(parent_rows, 0);
    assert_eq!(child_parent, parent_id);
    assert_eq!(unresolved_claims, 0);
    assert!(output.is_file());
    assert!(config.is_file());
    assert!(cache.is_file());

    let new_pending = store.begin_admission(admission()).unwrap();
    let new_job = new_pending.commit().unwrap();
    let (reused_slot_key, _, _) = claim_coordinates(&path, &new_job.job_id);
    assert_eq!(reused_slot_key, parent_slot_key);
    drop(retry_lease);
    drop(retry);
}

#[test]
fn failed_item_selection_uses_only_failed_independent_batch_items() {
    let store = valid_failed_batch_store();
    assert_eq!(
        store.retry_failed_item_keys("batch").unwrap(),
        vec!["failed-item".to_owned()]
    );
}

#[test]
fn failed_item_retry_requires_a_durable_released_batch_claim() {
    let store = valid_failed_batch_store();
    store
        .connection
        .execute("DELETE FROM job_lease_claims WHERE job_id = 'batch'", [])
        .unwrap();

    assert!(matches!(
        store.failed_items_retry_intent("batch"),
        Err(HistoryError::UnsupportedFailedItems)
    ));
}

#[test]
fn failed_item_selection_rejects_unsupported_future_record_shapes() {
    for (column, value) in [
        ("kind", "future_job"),
        ("submission_kind", "single"),
        ("retry_scope", "all"),
        ("retry_scope", "future_scope"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let store = HistoryStore::open_at(&path).unwrap();
        store
            .connection
            .execute(
                "INSERT INTO jobs
                 (job_id, kind, submission_kind, invocation_cwd, source, source_provenance,
                  destination, destination_selection, workspace, workspace_selection,
                  conflict_policy, conflict_policy_provenance, retry_scope, state, admitted_at,
                  terminal_at, publication_state, pruneable)
                 VALUES ('batch', 'copy_through', 'independent_batch', '/fixture', NULL,
                 'cli_argument', '/d', 'explicit', '/w', 'explicit', 'fail', 'default',
                 'failed_items', 'completed_with_issues', '2026-01-01T00:00:00Z',
                 '2026-01-01T00:00:01Z', 'completed', 1)",
                [],
            )
            .unwrap();
        let provenance = serde_json::json!({
            "schema_version": 1,
            "kind": "nscb.copy_batch_item_provenance",
            "selection_index": 0,
            "source": "path",
            "selection_path": "/s",
        });
        store
            .connection
            .execute(
                "INSERT INTO job_items
                 (job_id, ordinal, item_key, kind, source, destination, state, provenance_json)
                 VALUES ('batch', 0, 'failed-item', 'copy_through', '/s', '/d', 'failed', ?1)",
                [provenance.to_string()],
            )
            .unwrap();
        let source_intent = serde_json::json!({
            "schema_version": 1,
            "kind": "nscb.copy_batch_sources",
            "items": [{
                "item_key": "failed-item",
                "source": "/s",
                "provenance": provenance,
            }]
        });
        store
            .connection
            .execute(
                "INSERT INTO batch_source_intents (job_id, schema_version, kind, intent_json)
                 VALUES ('batch', 1, 'nscb.copy_batch_sources', ?1)",
                [source_intent.to_string()],
            )
            .unwrap();
        if column == "submission_kind" {
            store
                .connection
                .execute(
                    "DELETE FROM batch_source_intents WHERE job_id = 'batch'",
                    [],
                )
                .unwrap();
            store
                .connection
                .execute(
                    "UPDATE jobs
                     SET submission_kind = 'single', source = '/s'
                     WHERE job_id = 'batch'",
                    [],
                )
                .unwrap();
        } else {
            store
                .connection
                .execute(
                    &format!("UPDATE jobs SET {column} = ?1 WHERE job_id = 'batch'"),
                    [value],
                )
                .unwrap();
        }
        assert_eq!(
            store.retry_failed_item_keys("batch"),
            Err(HistoryError::UnsupportedFailedItems),
            "accepted unsupported failed-item record {column}={value}"
        );
    }
}

#[test]
fn retention_cap_protects_interrupted_evidence_and_keeps_parent_ids() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let retained_artifact = root.path().join("retained-artifact.bin");
    fs::write(&retained_artifact, b"retained evidence").unwrap();
    let no_publication_input = no_publication_history_fixture(root.path(), "retention");
    let no_publication_pending = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(no_publication_input)
        .unwrap();
    let no_publication_id = no_publication_pending.job_id().to_owned();
    let no_publication_admitted = no_publication_pending.commit().unwrap();
    let mut no_publication_store = HistoryStore::open_at(&path).unwrap();
    no_publication_store
        .begin_running(&no_publication_id)
        .unwrap();
    no_publication_store
        .complete_no_publication_for_test(&no_publication_id, NoPublicationTestTerminal::Succeeded)
        .unwrap();
    drop(no_publication_admitted);
    drop(no_publication_store);
    let store = HistoryStore::open_at(&path).unwrap();
    store
        .connection
        .execute(
            "UPDATE jobs SET terminal_at = '2000-01-01T00:00:00Z' WHERE job_id = ?1",
            [&no_publication_id],
        )
        .unwrap();
    store.connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    for index in 0..(RETENTION_LIMIT + 2) {
        let parent = (index == RETENTION_LIMIT + 1).then_some("job-0001");
        let state = if index == 0 {
            "interrupted"
        } else {
            "succeeded"
        };
        let pruneable = if index == 0 { 0 } else { 1 };
        store
            .connection
            .execute(
                "INSERT INTO jobs
                (job_id, parent_job_id, kind, submission_kind, invocation_cwd, source,
                      source_provenance, destination, destination_selection,
                      workspace, workspace_selection, conflict_policy,
                      conflict_policy_provenance, retry_scope, state, admitted_at,
                      terminal_at, publication_state, pruneable)
                VALUES (?1, ?2, 'copy_through', 'single', '/fixture', '/s',
                             'cli_argument', '/d', 'explicit', '/w', 'explicit',
                             'fail', 'default', 'all', ?3, ?4, ?4, 'unknown', ?5)",
                params![
                    format!("job-{index:04}"),
                    parent,
                    state,
                    format!("2026-01-01T00:{:02}:{:02}Z", index / 60, index % 60),
                    pruneable,
                ],
            )
            .unwrap();
    }
    store
        .connection
        .execute(
            "INSERT INTO jobs
            (job_id, kind, submission_kind, invocation_cwd, source, source_provenance,
            destination, destination_selection, workspace, workspace_selection,
            conflict_policy, conflict_policy_provenance, retry_scope, state, admitted_at,
            terminal_at, publication_state, pruneable)
            VALUES ('uncertain-artifact', 'copy_through', 'single', '/fixture', '/s',
            'cli_argument', '/d', 'explicit', '/w', 'explicit', 'fail', 'default', 'all',
            'failed', '2020-01-01T00:00:00Z', '2020-01-01T00:00:01Z', 'uncertain', 0)",
            [],
        )
        .unwrap();
    store
        .connection
        .execute(
            "INSERT INTO jobs
             (job_id, kind, submission_kind, invocation_cwd, source, source_provenance,
              destination, destination_selection, workspace, workspace_selection,
              conflict_policy, conflict_policy_provenance, retry_scope, state, admitted_at,
              terminal_at, publication_state, pruneable)
             VALUES ('published-unresolved', 'copy_through', 'single', '/fixture', '/s',
             'cli_argument', '/d', 'explicit', '/w', 'explicit', 'fail', 'default', 'all',
             'failed', '2020-01-01T00:00:00Z', '2020-01-01T00:00:01Z',
             'published_unresolved', 0)",
            [],
        )
        .unwrap();
    store
        .connection
        .execute(
            "INSERT INTO job_artifacts
             (job_id, ordinal, role, path, retained, identity_known, content_known, evidence_json)
             VALUES ('published-unresolved', 0, 'published_destination', ?1, 0, 1, 1, '{}')",
            [retained_artifact.to_str().unwrap()],
        )
        .unwrap();
    store
        .connection
        .execute(
            "INSERT INTO job_artifacts
            (job_id, ordinal, role, path, retained, identity_known, content_known, evidence_json)
            VALUES ('uncertain-artifact', 0, 'uncertain_entry', ?1, 1, 0, 0, '{}')",
            [retained_artifact.to_str().unwrap()],
        )
        .unwrap();
    store.connection.execute_batch("COMMIT").unwrap();
    store.connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    store.prune_in_transaction().unwrap();
    store.connection.execute_batch("COMMIT").unwrap();

    let jobs = store.list().unwrap();
    let ordinary: i64 = store
        .connection
        .query_row("SELECT COUNT(*) FROM jobs WHERE pruneable = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(ordinary, RETENTION_LIMIT as i64);
    assert!(jobs.iter().any(|job| job.job_id == "job-0000"));
    assert!(jobs.iter().all(|job| job.job_id != no_publication_id));
    assert!(jobs.iter().any(|job| job.job_id == "uncertain-artifact"));
    assert!(jobs.iter().any(|job| job.job_id == "published-unresolved"));
    assert!(jobs.iter().all(|job| job.job_id != "job-0001"));
    let artifact_count: i64 = store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM job_artifacts WHERE job_id = 'uncertain-artifact'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(artifact_count, 1);
    assert_eq!(fs::read(retained_artifact).unwrap(), b"retained evidence");
    assert!(
        jobs.iter()
            .any(|job| job.parent_job_id.as_deref() == Some("job-0001"))
    );
}

#[cfg(target_os = "macos")]
fn admit_copy_batch_for_history(
    root: &Path,
    output: &Path,
    workspace: &Path,
    plan: &nscb::CopyBatchPlan,
) -> (HistoryStore, super::store::AdmittedJob) {
    let snapshot = plan.snapshot();
    let items = snapshot
        .items()
        .iter()
        .enumerate()
        .map(|(index, item)| AdmissionItem {
            item_key: item.item_key().to_owned(),
            source: item.source().to_path_buf(),
            destination: item.destination().map(Path::to_path_buf),
            provenance: Some(serde_json::json!({
                "schema_version": 1,
                "kind": "nscb.copy_batch_item_provenance",
                "selection_index": index,
                "source": "path",
                "selection_path": item.source(),
                "base_directory": root,
                "input_list_entry_index": null,
                "input_list_entry_path": null,
                "discovered_directory": null,
                "discovered_relative_path": null,
            })),
            evidence: None,
            split_qualification: None,
            split_manifest_sha256: None,
        })
        .collect::<Vec<_>>();
    let batch_intent = serde_json::json!({
        "schema_version": 1,
        "kind": "nscb.copy_batch_intent",
        "plan": snapshot,
    });
    let input = AdmissionInput {
        kind: JobKind::CopyThrough,
        submission_kind: SubmissionKind::IndependentBatch,
        invocation_cwd: root.to_path_buf(),
        source: AdmissionSource::IndependentBatch,
        publication_applicability: nscb::PublicationApplicability::Publishing,
        publication: Some(PublicationMetadata {
            destination: output.to_path_buf(),
            destination_selection: DestinationSelection::Explicit,
            workspace: workspace.to_path_buf(),
            workspace_selection: WorkspaceSelection::Explicit,
            conflict_policy: ConflictPolicyRecord::Fail,
            conflict_policy_provenance: ConflictPolicyProvenance::Default,
        }),
        parent_conflict_policy: None,
        parent_conflict_policy_provenance: None,
        parent_job_id: None,
        retry_scope: RetryScope::FailedItems,
        required_providers: Vec::new(),
        required_keys: Vec::new(),
        items,
        batch_intent: Some(batch_intent),
    };
    let store = HistoryStore::open_at(root.join("jobs.sqlite3")).unwrap();
    let admitted = store.begin_admission(input).unwrap().commit().unwrap();
    let store = HistoryStore::open_at(root.join("jobs.sqlite3")).unwrap();
    store.begin_running(&admitted.job_id).unwrap();
    (store, admitted)
}

#[cfg(target_os = "macos")]
fn two_item_batch(root: &Path, output: &Path, workspace: &Path) -> nscb::CopyBatchPlan {
    let first = root.join("first.bin");
    let second = root.join("second.bin");
    fs::write(&first, b"first durable item").unwrap();
    fs::write(&second, b"second durable item").unwrap();
    nscb::Engine::new()
        .plan_copy_batch(
            nscb::CopyBatchRequest::new(output, workspace)
                .with_item(&first, output.join("first.bin"))
                .with_item(&second, output.join("second.bin")),
        )
        .unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn checkpoint_sequence_query_failure_rolls_back_item_update() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("output");
    let workspace = root.path().join("workspace");
    fs::create_dir(&output).unwrap();
    fs::create_dir(&workspace).unwrap();
    let plan = two_item_batch(root.path(), &output, &workspace);
    let (mut store, admitted) =
        admit_copy_batch_for_history(root.path(), &output, &workspace, &plan);
    store.fail_checkpoint_sequence_query = true;
    let session = nscb::CopyBatchSession::new();
    let execution = nscb::Engine::new().execute_copy_batch_with_checkpoint(
        plan,
        &session,
        nscb::CancellationHandle::new(),
        |checkpoint| {
            store
                .checkpoint_batch_item(&admitted.job_id, &checkpoint)
                .map_err(|_| nscb::CopyBatchCheckpointError)
        },
    );

    assert!(execution.checkpoint_failed());
    let detail = store.load(&admitted.job_id).unwrap();
    assert_eq!(detail.state, "running");
    assert_eq!(detail.items[0].state, "running");
    assert_eq!(detail.items[0].checkpoint_sequence, None);
    let checkpoint_count: i64 = store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM batch_item_checkpoints WHERE job_id = ?1",
            [&admitted.job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(checkpoint_count, 0);
}

#[cfg(target_os = "macos")]
#[test]
fn checkpoint_callback_failure_is_durable_after_atomic_batch_completion() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("output");
    let workspace = root.path().join("workspace");
    fs::create_dir(&output).unwrap();
    fs::create_dir(&workspace).unwrap();
    let plan = two_item_batch(root.path(), &output, &workspace);
    let (mut store, admitted) =
        admit_copy_batch_for_history(root.path(), &output, &workspace, &plan);
    let session = nscb::CopyBatchSession::new();
    let execution = nscb::Engine::new().execute_copy_batch_with_checkpoint(
        plan,
        &session,
        nscb::CancellationHandle::new(),
        |_| Err(nscb::CopyBatchCheckpointError),
    );
    assert!(execution.checkpoint_failed());
    let completion = session.last_completion().unwrap().unwrap();
    store
        .complete_batch(&admitted.job_id, &completion, execution.failed_checkpoint())
        .unwrap();

    let (job_state, failure_code): (String, Option<String>) = store
        .connection
        .query_row(
            "SELECT state, failure_code FROM jobs WHERE job_id = ?1",
            [&admitted.job_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(job_state, "failed");
    assert_eq!(failure_code.as_deref(), Some("checkpoint_failed"));
    let checkpoints = query_rows_for_test(
        &store.connection,
        &format!(
            "SELECT item_key, item_state FROM batch_item_checkpoints
             WHERE job_id = '{}' ORDER BY sequence",
            admitted.job_id
        ),
    );
    assert_eq!(checkpoints.len(), 1);
    assert!(matches!(&checkpoints[0][0], Value::Text(value) if value == "batch-item-0001"));
    assert!(matches!(&checkpoints[0][1], Value::Text(value) if value == "succeeded"));
    let item_states = query_rows_for_test(
        &store.connection,
        &format!(
            "SELECT state FROM job_items WHERE job_id = '{}' ORDER BY ordinal",
            admitted.job_id
        ),
    );
    assert!(matches!(&item_states[0][0], Value::Text(value) if value == "succeeded"));
    assert!(matches!(&item_states[1][0], Value::Text(value) if value == "not_started"));
}

#[cfg(target_os = "macos")]
#[test]
fn failed_batch_completion_rolls_back_aggregate_but_preserves_item_checkpoints() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("output");
    let workspace = root.path().join("workspace");
    fs::create_dir(&output).unwrap();
    fs::create_dir(&workspace).unwrap();
    let plan = two_item_batch(root.path(), &output, &workspace);
    let (mut store, admitted) =
        admit_copy_batch_for_history(root.path(), &output, &workspace, &plan);
    let session = nscb::CopyBatchSession::new();
    let execution = nscb::Engine::new().execute_copy_batch_with_checkpoint(
        plan,
        &session,
        nscb::CancellationHandle::new(),
        |checkpoint| {
            store
                .checkpoint_batch_item(&admitted.job_id, &checkpoint)
                .map_err(|_| nscb::CopyBatchCheckpointError)
        },
    );
    assert_eq!(execution.result().state(), JobState::Succeeded);
    store
        .connection
        .execute_batch(
            "CREATE TRIGGER reject_batch_completion
             BEFORE UPDATE OF state ON jobs
             WHEN OLD.state = 'running'
             BEGIN SELECT RAISE(ABORT, 'injected aggregate completion failure'); END;",
        )
        .unwrap();
    let completion = session.last_completion().unwrap().unwrap();
    assert_eq!(
        store.complete_batch(&admitted.job_id, &completion, execution.failed_checkpoint(),),
        Err(HistoryError::CompletionFailed)
    );
    let state: String = store
        .connection
        .query_row(
            "SELECT state FROM jobs WHERE job_id = ?1",
            [&admitted.job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "running");
    let checkpoint_count: i64 = store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM batch_item_checkpoints WHERE job_id = ?1",
            [&admitted.job_id],
            |row| row.get(0),
        )
        .unwrap();
    let artifact_count: i64 = store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM job_artifacts
             WHERE job_id = ?1 AND item_key IS NULL",
            [&admitted.job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(checkpoint_count, 2);
    assert_eq!(artifact_count, 0);
    let item_artifact_count: i64 = store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM job_artifacts
             WHERE job_id = ?1 AND item_key IS NOT NULL
               AND role = 'published_destination'",
            [&admitted.job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(item_artifact_count, 2);
}

#[cfg(target_os = "macos")]
#[test]
fn interrupted_batch_recovery_retains_checkpoint_evidence_and_unresolved_publication() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("output");
    let workspace = root.path().join("workspace");
    fs::create_dir(&output).unwrap();
    fs::create_dir(&workspace).unwrap();
    let source = root.path().join("published.bin");
    fs::write(&source, b"published before the checkpoint").unwrap();
    let plan = nscb::Engine::new()
        .plan_copy_batch(
            nscb::CopyBatchRequest::new(&output, &workspace)
                .with_item(&source, output.join("published.bin")),
        )
        .unwrap();
    let (store, admitted) = admit_copy_batch_for_history(root.path(), &output, &workspace, &plan);
    let job_id = admitted.job_id.clone();
    let session = nscb::CopyBatchSession::new();
    let execution = nscb::Engine::new().execute_copy_batch(plan, &session);
    assert_eq!(execution.state(), JobState::Succeeded);
    // Model a crash after publication but before the planned item was checkpointed.
    let mut evidence = serde_json::json!({
        "sequence": 0,
        "item": execution.items()[0],
    });
    assert!(
        evidence["item"]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|artifact| artifact["role"] == "published_destination"),
        "the crash fixture must retain destination publication evidence: {evidence}"
    );
    evidence["item"]["state"] = serde_json::json!("failed");
    evidence["item"]["outcome"] = JsonValue::Null;
    evidence["item"]["failure"] = serde_json::json!({"code": "publication_failed"});
    store.connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(
        store
            .connection
            .execute(
                "UPDATE job_items
                 SET state = 'failed', outcome = NULL, failure_code = 'publication_failed',
                     evidence_json = ?1
                 WHERE job_id = ?2 AND item_key = 'batch-item-0001'
                   AND state IN ('planned', 'running')",
                params![evidence.to_string(), job_id],
            )
            .unwrap(),
        1
    );
    store
        .connection
        .execute(
            "INSERT INTO batch_item_checkpoints
             (job_id, item_key, sequence, item_state, outcome, failure_code,
              publication_state, evidence_json, recorded_at)
             VALUES (?1, 'batch-item-0001', 0, 'failed', NULL, 'publication_failed',
                     'published_unresolved', ?2, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![job_id, evidence.to_string()],
        )
        .unwrap();
    for (ordinal, artifact) in evidence["item"]["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let identity_known = artifact["device"].is_number() && artifact["inode"].is_number();
        let content_known =
            artifact["sha256"].is_string() || artifact["recorded_sha256"].is_string();
        store
            .connection
            .execute(
                "INSERT INTO job_artifacts
                 (job_id, item_key, ordinal, role, path, retained, identity_known,
                  content_known, evidence_json)
                 VALUES (?1, 'batch-item-0001', ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    job_id,
                    i64::try_from(ordinal).unwrap(),
                    artifact["role"].as_str().unwrap(),
                    artifact["path"].as_str().unwrap(),
                    artifact["retained"].as_bool().unwrap(),
                    identity_known,
                    content_known,
                    serde_json::to_string(artifact).unwrap(),
                ],
            )
            .unwrap();
    }
    store.connection.execute_batch("COMMIT").unwrap();
    let seeded = store.load(&job_id).unwrap();
    assert_eq!(seeded.items[0].state, "failed");
    assert_eq!(seeded.items[0].publication_state, "published_unresolved");
    let claim_state: String = store
        .connection
        .query_row(
            "SELECT state FROM job_lease_claims WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(claim_state, "outstanding");
    drop(admitted);
    let job_state: String = store
        .connection
        .query_row(
            "SELECT state FROM jobs WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(job_state, "running");
    assert_eq!(store.reconcile_interrupted().unwrap(), 1);

    let checkpoints = query_rows_for_test(
        &store.connection,
        &format!(
            "SELECT item_key, item_state FROM batch_item_checkpoints
             WHERE job_id = '{}' ORDER BY sequence",
            job_id
        ),
    );
    assert_eq!(checkpoints.len(), 1);
    assert!(matches!(&checkpoints[0][0], Value::Text(value) if value == "batch-item-0001"));
    assert!(matches!(&checkpoints[0][1], Value::Text(value) if value == "failed"));
    let (publication_state, evidence_json): (String, String) = store
        .connection
        .query_row(
            "SELECT publication_state, evidence_json FROM batch_item_checkpoints
             WHERE job_id = ?1 AND item_key = 'batch-item-0001'",
            [&job_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(publication_state, "published_unresolved");
    let evidence: JsonValue = serde_json::from_str(&evidence_json).unwrap();
    assert!(
        evidence["item"]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|artifact| artifact["role"] == "published_destination"),
        "recovery must retain unresolved destination evidence: {evidence}"
    );
    let (artifact_item_key, artifact_path, artifact_evidence_json): (String, String, String) =
        store
            .connection
            .query_row(
                "SELECT item_key, path, evidence_json FROM job_artifacts
             WHERE job_id = ?1 AND role = 'published_destination'
             ORDER BY ordinal LIMIT 1",
                [&job_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
    assert_eq!(artifact_item_key, "batch-item-0001");
    let projected_artifact: JsonValue = serde_json::from_str(&artifact_evidence_json).unwrap();
    let checkpoint_artifact = evidence["item"]["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| artifact["role"] == "published_destination")
        .unwrap();
    assert_eq!(artifact_path, checkpoint_artifact["path"].as_str().unwrap());
    assert_eq!(projected_artifact, *checkpoint_artifact);
    let claim_state: String = store
        .connection
        .query_row(
            "SELECT state FROM job_lease_claims WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(claim_state, "unresolved");
    let job_state: String = store
        .connection
        .query_row(
            "SELECT state FROM jobs WHERE job_id = ?1",
            [&job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(job_state, "interrupted");
    let item_states = query_rows_for_test(
        &store.connection,
        &format!(
            "SELECT state FROM job_items WHERE job_id = '{}' ORDER BY ordinal",
            job_id
        ),
    );
    assert_eq!(item_states.len(), 1);
    assert!(matches!(&item_states[0][0], Value::Text(value) if value == "failed"));
    let recovered = store.load(&job_id).unwrap();
    let unresolved_item = &recovered.items[0];
    assert_eq!(unresolved_item.state, "failed");
    assert_eq!(
        unresolved_item.failure_code.as_deref(),
        Some("publication_failed")
    );
    assert_eq!(unresolved_item.publication_state, "published_unresolved");
    assert!(
        unresolved_item.evidence.as_ref().unwrap()["item"]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|artifact| artifact["role"] == "published_destination")
    );
}

fn v3_database_for_migration(path: &Path) -> Connection {
    drop(create_v2_database(path, "migration-job", "succeeded"));
    let mut connection = Connection::open(path).unwrap();
    super::storage::migrate_v2_to_v3(&mut connection, path).unwrap();
    connection.execute_batch("PRAGMA user_version = 3").unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        3
    );
    connection
}

fn v4_database_for_migration(path: &Path) -> Connection {
    let mut connection = v3_database_for_migration(path);
    super::storage::migrate_v3_to_v4(&mut connection, path).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
    connection
}

fn v5_database_for_v6_migration(path: &Path) -> Connection {
    let mut connection = v4_database_for_migration(path);
    super::storage::migrate_v4_to_v5(&mut connection, path).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap();
    connection
        .execute(
            "UPDATE jobs
             SET destination = '/legacy/output', destination_selection = 'legacy-selection',
                 workspace = '/legacy/workspace', workspace_selection = 'legacy-workspace',
                 conflict_policy = 'legacy-policy',
                 conflict_policy_provenance = 'legacy-provenance',
                 publication_state = 'published_unresolved',
                 result_json = '{\"private\":{\"sha256\":\"legacy-result\"}}',
                 snapshot_json = '{\"private\":{\"recorded_sha256\":\"legacy-snapshot\"}}'
             WHERE job_id = 'migration-job'",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO job_items
             (job_id, ordinal, item_key, kind, source, destination,
              destination_assigned, state, outcome, evidence_json)
             VALUES ('migration-job', 0, 'legacy-item', 'copy_through',
                     '/legacy/source', '/legacy/item-output', 1, 'succeeded', 'copied',
                     '{\"private\":{\"original_sha256\":\"legacy-item\"}}')",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO job_artifacts
             (job_id, item_key, ordinal, role, path, retained, identity_known,
              content_known, evidence_json)
             VALUES ('migration-job', NULL, 0, 'workspace', '/legacy/workspace',
                     0, 0, 1, '{\"private\":{\"sha256\":\"legacy-artifact\"}}')",
            [],
        )
        .unwrap();
    connection
}

// Models the fresh-v5 jobs definition; the current initializer creates v6.
const FRESH_V5_JOBS_REBUILD: &str = r#"CREATE TABLE jobs_fresh_v5 (
    job_id TEXT PRIMARY KEY,
    parent_job_id TEXT,
    kind TEXT NOT NULL,
    submission_kind TEXT NOT NULL,
    source TEXT,
    invocation_cwd TEXT NOT NULL,
    source_provenance TEXT NOT NULL,
    destination TEXT NOT NULL,
    destination_selection TEXT NOT NULL,
    workspace TEXT NOT NULL,
    workspace_selection TEXT NOT NULL,
    conflict_policy TEXT NOT NULL,
    conflict_policy_provenance TEXT NOT NULL,
    parent_conflict_policy TEXT,
    parent_conflict_policy_provenance TEXT,
    retry_scope TEXT NOT NULL,
    state TEXT NOT NULL,
    admitted_at TEXT NOT NULL,
    started_at TEXT,
    terminal_at TEXT,
    outcome TEXT,
    failure_code TEXT,
    cleanup_warning_code TEXT,
    publication_state TEXT NOT NULL,
    pruneable INTEGER NOT NULL DEFAULT 0,
    required_providers_json TEXT NOT NULL DEFAULT '[]',
    required_keys_json TEXT NOT NULL DEFAULT '[]',
    result_json TEXT,
    snapshot_json TEXT,
    lease_slot_id TEXT REFERENCES lease_slots(slot_id),
    CONSTRAINT jobs_source_submission_contract CHECK (
        (submission_kind = 'single' AND source IS NOT NULL)
        OR (submission_kind = 'independent_batch' AND source IS NULL)
    )
);
INSERT INTO jobs_fresh_v5 (
    job_id, parent_job_id, kind, submission_kind, source, invocation_cwd,
    source_provenance, destination, destination_selection, workspace,
    workspace_selection, conflict_policy, conflict_policy_provenance,
    parent_conflict_policy, parent_conflict_policy_provenance, retry_scope,
    state, admitted_at, started_at, terminal_at, outcome, failure_code,
    cleanup_warning_code, publication_state, pruneable,
    required_providers_json, required_keys_json, result_json, snapshot_json,
    lease_slot_id
)
SELECT
    job_id, parent_job_id, kind, submission_kind, source, invocation_cwd,
    source_provenance, destination, destination_selection, workspace,
    workspace_selection, conflict_policy, conflict_policy_provenance,
    parent_conflict_policy, parent_conflict_policy_provenance, retry_scope,
    state, admitted_at, started_at, terminal_at, outcome, failure_code,
    cleanup_warning_code, publication_state, pruneable,
    required_providers_json, required_keys_json, result_json, snapshot_json,
    lease_slot_id
FROM jobs;
DROP TABLE jobs;
ALTER TABLE jobs_fresh_v5 RENAME TO jobs;"#;

fn fresh_v5_database_for_v6_migration(path: &Path, ready: i64) -> Connection {
    let mut connection = v5_database_for_v6_migration(path);
    let invocation_cwd = path
        .parent()
        .expect("v5 fixture has a containing directory")
        .to_string_lossy()
        .into_owned();
    connection
        .execute(
            "UPDATE jobs SET invocation_cwd = ?1 WHERE job_id = 'migration-job'",
            [&invocation_cwd],
        )
        .unwrap();
    connection
        .execute("UPDATE history_registry SET ready = ?1", [ready])
        .unwrap();

    let foreign_keys_enabled = connection
        .pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
        .unwrap();
    if foreign_keys_enabled {
        connection
            .execute_batch("PRAGMA foreign_keys = OFF")
            .unwrap();
    }
    {
        let transaction = connection.transaction().unwrap();
        for (name, _) in super::storage::V4_REQUIRED_TRIGGERS
            .iter()
            .chain(super::storage::V5_REQUIRED_TRIGGERS)
        {
            transaction
                .execute_batch(&format!("DROP TRIGGER IF EXISTS \"{name}\";"))
                .unwrap();
        }
        transaction.execute_batch(FRESH_V5_JOBS_REBUILD).unwrap();
        for (name, definition) in super::storage::V4_REQUIRED_INDEXES {
            if matches!(
                *name,
                "jobs_history_order" | "jobs_parent" | "jobs_lease_slot"
            ) {
                transaction.execute_batch(definition).unwrap();
            }
        }
        for (_, definition) in super::storage::V4_REQUIRED_TRIGGERS
            .iter()
            .chain(super::storage::V5_REQUIRED_TRIGGERS)
        {
            transaction.execute_batch(definition).unwrap();
        }
        transaction.commit().unwrap();
    }
    if foreign_keys_enabled {
        connection
            .execute_batch("PRAGMA foreign_keys = ON")
            .unwrap();
    }
    connection
}

fn invocation_cwd_is_not_null(connection: &Connection) -> bool {
    let mut statement = connection.prepare("PRAGMA table_info(jobs)").unwrap();
    let columns = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(1)?, row.get::<_, bool>(3)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    columns
        .into_iter()
        .find(|(name, _)| name == "invocation_cwd")
        .expect("jobs includes invocation_cwd")
        .1
}

fn populate_v3_migration_evidence(connection: &Connection) -> (String, String) {
    let (slot_id, slot_key) = connection
        .query_row(
            "SELECT slot_id, slot_key FROM lease_slots ORDER BY ordinal LIMIT 1",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .unwrap();
    connection
        .execute(
            "UPDATE jobs
             SET submission_kind = 'independent_batch', state = 'failed',
                 invocation_cwd = '/fixture',
                 started_at = '2026-01-01T00:00:00Z',
                 terminal_at = '2026-01-01T00:00:01Z', failure_code = 'source_unavailable',
                 publication_state = 'not_completed', retry_scope = 'failed_items',
                 lease_slot_id = ?1
             WHERE job_id = 'migration-job'",
            [&slot_id],
        )
        .unwrap();
    connection
        .execute_batch(
            "INSERT INTO job_items
                 (job_id, ordinal, item_key, kind, source, destination, state,
                  outcome, failure_code, evidence_json)
             VALUES
                 ('migration-job', 0, 'legacy-item', 'copy_through',
'/fixture/inputs/source.bin', '/fixture/output.bin', 'failed',
                  NULL, 'source_unavailable', '{\"legacy_item\":true}');
             INSERT INTO job_artifacts
                 (job_id, ordinal, role, path, retained, identity_known,
                  content_known, evidence_json)
             VALUES
                 ('migration-job', 0, 'workspace', '/fixture/workspace', 1, 1, 1,
                  '{\"legacy_artifact\":true}');",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO job_lease_claims
                 (claim_id, job_id, slot_id, claim_token, state, created_at, resolved_at)
             VALUES
                 ('legacy-claim', 'migration-job', ?1, 'legacy-token', 'released',
                  '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z')",
            [&slot_id],
        )
        .unwrap();
    (slot_id, slot_key)
}

#[test]
fn finalized_v3_store_migrates_and_preserves_legacy_evidence() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let connection = v3_database_for_migration(&path);
    let (slot_id, slot_key) = populate_v3_migration_evidence(&connection);
    super::lease::initialize_slot_files(&connection, &path, true).unwrap();
    connection
        .execute_batch("UPDATE history_registry SET ready = 1")
        .unwrap();
    let original_schema = query_rows_for_test(
        &connection,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    let original_jobs = query_rows_for_test(&connection, "SELECT * FROM jobs ORDER BY rowid");
    let original_items = query_rows_for_test(&connection, "SELECT * FROM job_items ORDER BY rowid");
    let original_artifacts =
        query_rows_for_test(&connection, "SELECT * FROM job_artifacts ORDER BY rowid");
    let original_claims =
        query_rows_for_test(&connection, "SELECT * FROM job_lease_claims ORDER BY rowid");
    let original_slots =
        query_rows_for_test(&connection, "SELECT * FROM lease_slots ORDER BY rowid");
    let original_registry =
        query_rows_for_test(&connection, "SELECT * FROM history_registry ORDER BY rowid");
    drop(connection);

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(
        store
            .connection
            .query_row("SELECT ready FROM history_registry", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
    let job = store.load("migration-job").unwrap();
    assert_eq!(job.submission_kind, "independent_batch");
    assert_eq!(job.state, "failed");
    assert_eq!(job.retry_scope, "failed_items");
    assert_eq!(job.items.len(), 1);
    assert_eq!(job.items[0].item_key, "legacy-item");
    assert_eq!(job.items[0].state, "failed");
    assert_eq!(
        job.items[0].provenance.as_ref().unwrap()["kind"],
        "nscb.legacy_unqualified_copy_batch_item_provenance"
    );
    assert_eq!(
        job.batch_source_intent.as_ref().unwrap().kind,
        "nscb.legacy_unqualified_batch_sources"
    );
    assert!(
        matches!(
            &store.failed_items_retry_intent("migration-job"),
            Err(HistoryError::UnsupportedFailedItems)
        ),
        "legacy provenance must not authorize failed item retry"
    );

    assert_eq!(
        store
            .connection
            .query_row("SELECT lease_slot_id FROM jobs", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
        slot_id
    );
    assert_eq!(
        store
            .connection
            .query_row(
                "SELECT role, path, evidence_json FROM job_artifacts",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .unwrap(),
        (
            "workspace".to_owned(),
            "/fixture/workspace".to_owned(),
            "{\"legacy_artifact\":true}".to_owned()
        )
    );
    assert_eq!(
        store
            .connection
            .query_row(
                "SELECT c.claim_token, s.slot_key FROM job_lease_claims c
                 JOIN lease_slots s USING (slot_id) WHERE c.job_id = 'migration-job'",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap(),
        ("legacy-token".to_owned(), slot_key)
    );

    let backup_path = path.with_extension("sqlite3.v3.bak");
    assert!(backup_path.is_file());
    let backup =
        Connection::open_with_flags(&backup_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        backup
            .pragma_query_value(None, "application_id", |row| row.get::<_, i64>(0))
            .unwrap(),
        APPLICATION_ID
    );
    assert_eq!(
        backup
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        3
    );
    assert_eq!(
        backup
            .query_row("PRAGMA quick_check(1)", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    assert_eq!(
        query_rows_for_test(
            &backup,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        original_schema
    );
    assert_eq!(
        query_rows_for_test(&backup, "SELECT * FROM jobs ORDER BY rowid"),
        original_jobs
    );
    assert_eq!(
        query_rows_for_test(&backup, "SELECT * FROM job_items ORDER BY rowid"),
        original_items
    );
    assert_eq!(
        query_rows_for_test(&backup, "SELECT * FROM job_artifacts ORDER BY rowid"),
        original_artifacts
    );
    assert_eq!(
        query_rows_for_test(&backup, "SELECT * FROM job_lease_claims ORDER BY rowid"),
        original_claims
    );
    assert_eq!(
        query_rows_for_test(&backup, "SELECT * FROM lease_slots ORDER BY rowid"),
        original_slots
    );
    assert_eq!(
        query_rows_for_test(&backup, "SELECT * FROM history_registry ORDER BY rowid"),
        original_registry
    );
}

#[test]
fn malformed_v3_schema_or_registry_fails_closed_before_migration() {
    for malformation in [
        "DROP TABLE job_artifacts",
        "DROP TABLE history_registry;
         CREATE TABLE history_registry (singleton INTEGER NOT NULL, ready INTEGER NOT NULL);
         INSERT INTO history_registry VALUES (1, 2);",
        "DROP TABLE history_registry;
         CREATE TABLE history_registry (singleton INTEGER NOT NULL, ready INTEGER NOT NULL);
         INSERT INTO history_registry VALUES (1, 1), (2, 1);",
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let connection = v3_database_for_migration(&path);
        connection.execute_batch(malformation).unwrap();
        drop(connection);

        assert_eq!(
            HistoryStore::open_at(&path).unwrap_err(),
            HistoryError::Corrupt
        );
        let connection = Connection::open(&path).unwrap();
        assert_eq!(
            connection
                .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            3
        );
        assert!(!path.with_extension("sqlite3.v3.bak").exists());
    }
}

#[test]
fn v3_to_v4_migration_preserves_history_and_creates_batch_evidence_schema() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = v3_database_for_migration(&path);
    super::storage::migrate_v3_to_v4(&mut connection, &path).unwrap();

    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
    assert!(path.with_extension("sqlite3.v3.bak").is_file());
    assert_eq!(
        connection
            .query_row(
                "SELECT state FROM jobs WHERE job_id = 'migration-job'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "succeeded"
    );
    let provenance_column: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('job_items')
             WHERE name = 'provenance_json'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(provenance_column, 1);
    for table in [
        "batch_intents",
        "batch_source_intents",
        "batch_item_checkpoints",
    ] {
        assert!(super::storage::database_has_table(&connection, table).unwrap());
    }
    let source: String = connection
        .query_row(
            "SELECT source FROM jobs WHERE job_id = 'migration-job'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(source, "/fixture/source.bin");
}

#[test]
fn v4_commit_before_registry_finalization_reopens_and_finalizes() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = v3_database_for_migration(&path);

    super::storage::migrate_v3_to_v4(&mut connection, &path).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
    assert_eq!(
        connection
            .query_row("SELECT ready FROM history_registry", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
    drop(connection);

    let reopened = HistoryStore::open_at(&path).unwrap();
    assert_eq!(reopened.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(
        reopened
            .connection
            .query_row("SELECT ready FROM history_registry", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
    assert_eq!(reopened.load("migration-job").unwrap().state, "succeeded");
}

#[test]
fn v4_pending_finalization_still_rejects_incomplete_schema() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = v3_database_for_migration(&path);
    super::storage::migrate_v3_to_v4(&mut connection, &path).unwrap();
    connection
        .execute_batch("DROP TRIGGER batch_source_intent_owner_on_insert")
        .unwrap();
    drop(connection);

    assert_eq!(
        HistoryStore::open_at(&path).unwrap_err(),
        HistoryError::Corrupt
    );

    let connection = Connection::open(&path).unwrap();
    assert_eq!(
        connection
            .query_row("SELECT ready FROM history_registry", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
}

#[test]
fn pending_v3_batch_history_remains_readable_with_incomplete_nonretryable_provenance() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let connection = v3_database_for_migration(&path);
    assert_eq!(
        connection
            .query_row("SELECT ready FROM history_registry", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
    connection
        .execute_batch(
            "UPDATE jobs
             SET submission_kind = 'independent_batch', state = 'failed',
                 retry_scope = 'failed_items'
             WHERE job_id = 'migration-job';
             INSERT INTO job_items
                 (job_id, ordinal, item_key, kind, source, destination, state,
                  outcome, failure_code, evidence_json)
             VALUES
                 ('migration-job', 0, 'legacy-item', 'copy_through',
'/fixture/inputs/source.bin', '/fixture/output.bin', 'failed',
                  NULL, 'source_unavailable', NULL);",
        )
        .unwrap();

    drop(connection);

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(
        store
            .connection
            .query_row("SELECT ready FROM history_registry", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
    let job = store.load("migration-job").unwrap();
    assert_eq!(job.submission_kind, "independent_batch");
    assert_eq!(job.items.len(), 1);
    assert_eq!(
        job.items[0].provenance.as_ref().unwrap()["kind"],
        "nscb.legacy_unqualified_copy_batch_item_provenance"
    );
    let source_intent = job.batch_source_intent.as_ref().unwrap();
    assert_eq!(source_intent.kind, "nscb.legacy_unqualified_batch_sources");
    assert!(source_intent.items.is_empty());
    assert!(matches!(
        store.failed_items_retry_intent("migration-job"),
        Err(HistoryError::UnsupportedFailedItems)
    ));
}

#[test]
fn failed_v3_to_v4_migration_rolls_back_schema_and_retains_recovery_copy() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = v3_database_for_migration(&path);
    connection
        .execute_batch("CREATE TABLE batch_intents (conflict INTEGER);")
        .unwrap();
    connection
        .execute_batch("UPDATE history_registry SET ready = 1")
        .unwrap();

    assert_eq!(
        super::storage::migrate_v3_to_v4(&mut connection, &path),
        Err(HistoryError::MigrationFailed)
    );
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        3
    );
    assert_eq!(
        connection
            .query_row("SELECT ready FROM history_registry", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
    let provenance_column: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('job_items')
             WHERE name = 'provenance_json'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(provenance_column, 0);
    assert!(!super::storage::database_has_table(&connection, "batch_item_checkpoints").unwrap());
    assert!(path.with_extension("sqlite3.v3.bak").is_file());
    assert_eq!(
        connection
            .query_row(
                "SELECT state FROM jobs WHERE job_id = 'migration-job'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "succeeded"
    );
}

#[test]
fn v4_constraints_reject_malformed_batch_intent_checkpoint_and_terminal_state() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let store = v4_database_for_migration(&path);
    store.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    assert!(
        store
            .execute(
                "INSERT INTO batch_intents (job_id, schema_version, kind, intent_json)
             VALUES ('migration-job', 2, 'nscb.copy_batch_intent', '{}')",
                [],
            )
            .is_err()
    );
    for (ordinal, item_key) in [(0, "item"), (1, "second-item")] {
        store
            .execute(
                "INSERT INTO job_items
                 (job_id, ordinal, item_key, kind, source, destination, state,
                  provenance_json)
                 VALUES ('migration-job', ?1, ?2, 'copy_through', '/s', '/d',
                         'planned', '{}')",
                params![ordinal, item_key],
            )
            .unwrap();
    }
    assert!(
        store
            .execute(
                "INSERT INTO batch_item_checkpoints
             (job_id, item_key, sequence, item_state, publication_state,
              evidence_json, recorded_at)
             VALUES ('migration-job', 'item', 0, 'future_state', 'unknown',
                     '{}', '2026-01-01T00:00:00Z')",
                [],
            )
            .is_err()
    );
    assert!(
        store
            .execute(
                "INSERT INTO batch_item_checkpoints
             (job_id, item_key, sequence, item_state, publication_state,
              evidence_json, recorded_at)
             VALUES ('migration-job', 'missing-item', 0, 'succeeded', 'completed',
                     '{}', '2026-01-01T00:00:00Z')",
                [],
            )
            .is_err()
    );
    store
        .execute(
            "INSERT INTO batch_item_checkpoints
             (job_id, item_key, sequence, item_state, publication_state,
              evidence_json, recorded_at)
             VALUES ('migration-job', 'item', 0, 'succeeded', 'completed',
                     '{}', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
    assert!(
        store
            .execute(
                "INSERT INTO batch_item_checkpoints
             (job_id, item_key, sequence, item_state, publication_state,
              evidence_json, recorded_at)
             VALUES ('migration-job', 'second-item', 0, 'failed', 'completed',
                     '{}', '2026-01-01T00:00:00Z')",
                [],
            )
            .is_err()
    );
    store
        .execute(
            "UPDATE jobs SET submission_kind = 'independent_batch', source = NULL,
         state = 'running'
             WHERE job_id = 'migration-job'",
            [],
        )
        .unwrap();
    assert!(
        store
            .execute(
                "UPDATE jobs SET state = 'succeeded'
             WHERE job_id = 'migration-job'",
                [],
            )
            .is_err()
    );
}

fn insert_checkpoint_test_item(
    connection: &Connection,
    job_id: &str,
    ordinal: i64,
    item_key: &str,
) {
    connection
        .execute(
            "INSERT INTO job_items
             (job_id, ordinal, item_key, kind, source, destination, state,
              evidence_json, provenance_json)
             VALUES (?1, ?2, ?3, 'copy_through', '/source', '/destination',
                     'planned', '{}', '{}')",
            params![job_id, ordinal, item_key],
        )
        .unwrap();
}

fn insert_checkpoint_test_row(
    connection: &Connection,
    job_id: &str,
    item_key: &str,
    sequence: i64,
    item_state: &str,
    publication_state: &str,
) -> rusqlite::Result<usize> {
    connection.execute(
        "INSERT INTO batch_item_checkpoints
         (job_id, item_key, sequence, item_state, publication_state,
          evidence_json, recorded_at)
         VALUES (?1, ?2, ?3, ?4, ?5, '{}', '2026-01-01T00:00:00Z')",
        params![job_id, item_key, sequence, item_state, publication_state],
    )
}

fn current_single_job_with_item() -> (tempfile::TempDir, HistoryStore, String, String) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let admitted = HistoryStore::open_at(&path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let job_id = admitted.job_id.clone();
    drop(admitted);
    let store = HistoryStore::open_at(&path).unwrap();
    let item_key = store
        .connection
        .query_row(
            "SELECT item_key FROM job_items WHERE job_id = ?1 ORDER BY ordinal LIMIT 1",
            [&job_id],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    (root, store, job_id, item_key)
}

#[test]
fn v5_checkpoint_owner_triggers_reject_insert_reparent_and_parent_transition() {
    let (_root, store, single_job_id, single_item_key) = current_single_job_with_item();
    let insert_error = insert_checkpoint_test_row(
        &store.connection,
        &single_job_id,
        &single_item_key,
        0,
        "succeeded",
        "completed",
    )
    .unwrap_err();
    assert!(
        insert_error
            .to_string()
            .contains("batch checkpoint owner is not an independent batch")
    );

    let reparent_store = valid_failed_batch_store();
    let database_path: String = reparent_store
        .connection
        .query_row("PRAGMA database_list", [], |row| row.get(2))
        .unwrap();
    let admitted = HistoryStore::open_at(&database_path)
        .unwrap()
        .begin_admission(admission())
        .unwrap()
        .commit()
        .unwrap();
    let single_job_id = admitted.job_id.clone();
    drop(admitted);
    let single_item_key = reparent_store
        .connection
        .query_row(
            "SELECT item_key FROM job_items WHERE job_id = ?1 ORDER BY ordinal LIMIT 1",
            [&single_job_id],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    let reparent_error = reparent_store
        .connection
        .execute(
            "UPDATE batch_item_checkpoints
             SET job_id = ?1, item_key = ?2
             WHERE job_id = 'batch' AND item_key = 'failed-item'",
            params![single_job_id, single_item_key],
        )
        .unwrap_err();
    assert!(
        reparent_error
            .to_string()
            .contains("batch checkpoint owner is not an independent batch")
    );

    let (_root, transition_store, job_id, item_key) = current_single_job_with_item();
    transition_store
        .connection
        .execute(
            "UPDATE jobs
             SET submission_kind = 'independent_batch', source = NULL
             WHERE job_id = ?1",
            [&job_id],
        )
        .unwrap();
    insert_checkpoint_test_row(
        &transition_store.connection,
        &job_id,
        &item_key,
        0,
        "succeeded",
        "completed",
    )
    .unwrap();
    assert_eq!(
        transition_store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM batch_intents WHERE job_id = ?1",
                [&job_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0,
        "the parent-transition case must not depend on batch-intent guards"
    );
    let transition_error = transition_store
        .connection
        .execute(
            "UPDATE jobs
             SET submission_kind = 'single', source = '/source'
             WHERE job_id = ?1",
            [&job_id],
        )
        .unwrap_err();
    assert!(
        transition_error
            .to_string()
            .contains("Job cannot change kind while batch checkpoints remain")
    );
}

#[test]
fn v5_checkpoint_constraints_and_job_cascade_remain_independent() {
    let store = valid_failed_batch_store();
    assert_eq!(
        store
            .connection
            .pragma_query_value(None, "foreign_keys", |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    insert_checkpoint_test_item(&store.connection, "batch", 2, "third-item");
    insert_checkpoint_test_item(&store.connection, "batch", 3, "fourth-item");

    let state_error = insert_checkpoint_test_row(
        &store.connection,
        "batch",
        "third-item",
        2,
        "future_state",
        "completed",
    )
    .unwrap_err();
    assert!(state_error.to_string().contains("CHECK constraint failed"));

    insert_checkpoint_test_row(
        &store.connection,
        "batch",
        "third-item",
        2,
        "succeeded",
        "completed",
    )
    .unwrap();
    let sequence_error = insert_checkpoint_test_row(
        &store.connection,
        "batch",
        "fourth-item",
        2,
        "failed",
        "not_completed",
    )
    .unwrap_err();
    assert!(
        sequence_error
            .to_string()
            .contains("UNIQUE constraint failed")
    );

    store
        .connection
        .execute_batch("DROP TRIGGER batch_item_checkpoint_owner_on_insert;")
        .unwrap();
    let foreign_key_error = insert_checkpoint_test_row(
        &store.connection,
        "batch",
        "missing-item",
        3,
        "succeeded",
        "completed",
    )
    .unwrap_err();
    assert!(
        foreign_key_error
            .to_string()
            .contains("FOREIGN KEY constraint failed")
    );
    store
        .connection
        .execute_batch(super::storage::V5_REQUIRED_TRIGGERS[0].1)
        .unwrap();

    store
        .connection
        .execute("DELETE FROM jobs WHERE job_id = 'batch'", [])
        .unwrap();
    assert_eq!(
        store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM batch_item_checkpoints WHERE job_id = 'batch'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0,
        "deleting the parent Job must continue to cascade its checkpoints"
    );
}

#[test]
fn v5_health_rejects_missing_inert_and_case_altered_ownership_triggers() {
    for (name, expected) in super::storage::V5_REQUIRED_TRIGGERS {
        for alteration in ["missing", "inert", "case"] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("jobs.sqlite3");
            let store = HistoryStore::open_at(&path).unwrap();
            store
                .connection
                .execute_batch(&format!("DROP TRIGGER {name};"))
                .unwrap();
            if alteration != "missing" {
                let replacement = match alteration {
                    "inert" => {
                        let body_start = expected.find("BEGIN").unwrap() + "BEGIN".len();
                        let body_end = expected.rfind("END;").unwrap();
                        format!(
                            "{}\n    SELECT 1;\n{}",
                            &expected[..body_start],
                            &expected[body_end..]
                        )
                    }
                    "case" => expected.replace("'independent_batch'", "'INDEPENDENT_BATCH'"),
                    _ => unreachable!(),
                };
                store.connection.execute_batch(&replacement).unwrap();
            }
            assert_eq!(
                super::storage::verify_database_health_for_open(&store.connection),
                Err(HistoryError::Corrupt),
                "health validation accepted {alteration} trigger {name}"
            );
        }
    }
}

#[test]
fn v5_health_rejects_existing_cross_kind_checkpoint_rows() {
    let (_root, store, job_id, item_key) = current_single_job_with_item();
    store
        .connection
        .execute_batch("DROP TRIGGER batch_item_checkpoint_owner_on_insert;")
        .unwrap();
    insert_checkpoint_test_row(
        &store.connection,
        &job_id,
        &item_key,
        0,
        "succeeded",
        "completed",
    )
    .unwrap();
    store
        .connection
        .execute_batch(super::storage::V5_REQUIRED_TRIGGERS[0].1)
        .unwrap();

    assert_eq!(
        super::storage::verify_database_health_for_open(&store.connection),
        Err(HistoryError::Corrupt)
    );
}

#[test]
fn v4_migration_rejects_cross_kind_checkpoint_without_changing_evidence() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = v4_database_for_migration(&path);
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap();
    insert_checkpoint_test_item(&connection, "migration-job", 0, "single-item");
    insert_checkpoint_test_row(
        &connection,
        "migration-job",
        "single-item",
        0,
        "succeeded",
        "completed",
    )
    .unwrap();
    let old_schema = query_rows_for_test(
        &connection,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    let old_checkpoint = query_rows_for_test(
        &connection,
        "SELECT * FROM batch_item_checkpoints ORDER BY sequence",
    );

    assert_eq!(
        super::storage::migrate_v4_to_v5(&mut connection, &path),
        Err(HistoryError::Corrupt)
    );
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
    assert_eq!(
        query_rows_for_test(
            &connection,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    assert_eq!(
        query_rows_for_test(
            &connection,
            "SELECT * FROM batch_item_checkpoints ORDER BY sequence",
        ),
        old_checkpoint
    );
    assert!(!path.with_extension("sqlite3.v4.bak").exists());
}

#[test]
fn v4_to_v5_preserves_ready_and_pending_registry_states_in_recovery_backups() {
    for ready in [0_i64, 1_i64] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let mut connection = v4_database_for_migration(&path);
        connection
            .execute("UPDATE history_registry SET ready = ?1", [ready])
            .unwrap();
        let old_schema = query_rows_for_test(
            &connection,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        );
        let old_registry =
            query_rows_for_test(&connection, "SELECT * FROM history_registry ORDER BY rowid");
        let old_jobs = query_rows_for_test(&connection, "SELECT * FROM jobs ORDER BY rowid");

        super::storage::migrate_v4_to_v5_with_parent_sync(&mut connection, &path, |_| {
            Ok(super::storage::ParentDirectorySyncOutcome::Unsupported)
        })
        .unwrap();
        assert_eq!(
            connection
                .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            5
        );
        assert_eq!(
            connection
                .query_row("SELECT ready FROM history_registry", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            ready
        );

        let backup = Connection::open_with_flags(
            path.with_extension("sqlite3.v4.bak"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_eq!(
            backup
                .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            4
        );
        assert_eq!(
            query_rows_for_test(
                &backup,
                "SELECT type, name, tbl_name, sql FROM sqlite_schema
                 WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
            ),
            old_schema
        );
        assert_eq!(
            query_rows_for_test(&backup, "SELECT * FROM history_registry ORDER BY rowid"),
            old_registry
        );
        assert_eq!(
            query_rows_for_test(&backup, "SELECT * FROM jobs ORDER BY rowid"),
            old_jobs
        );
        drop(backup);
        drop(connection);

        if ready == 0 {
            let finalized = HistoryStore::open_at(&path).unwrap();
            assert_eq!(finalized.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
            assert_eq!(
                finalized
                    .connection
                    .query_row("SELECT ready FROM history_registry", [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                1
            );
        }
    }
}

#[test]
fn v5_to_v6_rebuild_preserves_rows_and_restores_actual_inherited_triggers() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = v5_database_for_v6_migration(&path);
    let before_schema = database_schema_snapshot_for_test(&connection);
    let before_data = database_data_snapshot_for_test(&connection);
    let before_triggers = query_rows_for_test(
        &connection,
        "SELECT name, tbl_name FROM sqlite_schema
         WHERE type = 'trigger' ORDER BY name",
    );
    let inherited_child_triggers = query_rows_for_test(
        &connection,
        "SELECT name FROM sqlite_schema
         WHERE type = 'trigger' AND name IN (
             'batch_intent_owner_on_insert', 'batch_intent_owner_on_update',
             'batch_source_intent_owner_on_insert', 'batch_source_intent_owner_on_update',
             'batch_artifact_owner_on_insert', 'batch_artifact_owner_on_update',
             'batch_item_checkpoint_owner_on_insert',
             'batch_item_checkpoint_owner_on_update') ORDER BY name",
    );
    assert_eq!(inherited_child_triggers.len(), 8);

    super::storage::migrate_v5_to_v6(&mut connection, &path).unwrap();

    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        6
    );
    assert!(
        connection
            .pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
            .unwrap()
    );
    assert_eq!(database_data_snapshot_for_test(&connection), before_data);
    assert_eq!(
        query_rows_for_test(
            &connection,
            "SELECT name, tbl_name FROM sqlite_schema
             WHERE type = 'trigger'
               AND name NOT IN (
                   'job_artifact_publication_guard_on_insert',
                   'job_artifact_publication_guard_on_reparent',
                   'job_publication_state_artifact_guard'
               )
             ORDER BY name",
        ),
        before_triggers
    );
    assert_eq!(
        query_rows_for_test(
            &connection,
            "SELECT name, tbl_name FROM sqlite_schema
             WHERE type = 'trigger' AND name IN (
                 'job_artifact_publication_guard_on_insert',
                 'job_artifact_publication_guard_on_reparent',
                 'job_publication_state_artifact_guard'
             ) ORDER BY name",
        ),
        vec![
            vec![
                rusqlite::types::Value::Text("job_artifact_publication_guard_on_insert".to_owned()),
                rusqlite::types::Value::Text("job_artifacts".to_owned()),
            ],
            vec![
                rusqlite::types::Value::Text(
                    "job_artifact_publication_guard_on_reparent".to_owned()
                ),
                rusqlite::types::Value::Text("job_artifacts".to_owned()),
            ],
            vec![
                rusqlite::types::Value::Text("job_publication_state_artifact_guard".to_owned()),
                rusqlite::types::Value::Text("jobs".to_owned()),
            ],
        ]
    );
    assert_eq!(
        super::storage::verify_database_health_for_open(&connection),
        Ok(())
    );
    connection
        .execute(
            "INSERT INTO jobs (
                job_id, kind, submission_kind, source, invocation_cwd,
                source_provenance, retry_scope, state, admitted_at,
                publication_state
             ) VALUES (
                'migrated-no-publication', 'copy_through', 'single',
                '/fixture/source', '/fixture', '{}', 'all', 'succeeded',
                '2026-01-01T00:00:00Z', 'not_applicable'
             )",
            [],
        )
        .unwrap();
    assert!(
        connection
            .execute(
                "INSERT INTO job_artifacts
             (job_id, item_key, ordinal, role, path, retained, identity_known,
              content_known, evidence_json)
             VALUES ('migrated-no-publication', NULL, 0, 'workspace',
                     '/fixture/artifact', 0, 0, 0, '{}')",
                [],
            )
            .is_err()
    );
    let batch_intent_error = connection
        .execute(
            "INSERT INTO batch_intents (job_id, schema_version, kind, intent_json)
             VALUES ('migration-job', 1, 'nscb.copy_batch_intent', '{}')",
            [],
        )
        .unwrap_err();
    assert!(
        batch_intent_error
            .to_string()
            .contains("batch intent owner")
    );

    let backup = Connection::open_with_flags(
        path.with_extension("sqlite3.v5.bak"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    assert_eq!(
        backup
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        5
    );
    assert_eq!(database_schema_snapshot_for_test(&backup), before_schema);
    assert_eq!(database_data_snapshot_for_test(&backup), before_data);
}

#[test]
fn v5_to_v6_preserves_invocation_cwd_nullability_and_registry_state() {
    for fresh_v5 in [false, true] {
        for ready in [0_i64, 1_i64] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("jobs.sqlite3");
            let mut connection = if fresh_v5 {
                fresh_v5_database_for_v6_migration(&path, ready)
            } else {
                let connection = v5_database_for_v6_migration(&path);
                connection
                    .execute("UPDATE jobs SET invocation_cwd = NULL", [])
                    .unwrap();
                connection
                    .execute("UPDATE history_registry SET ready = ?1", [ready])
                    .unwrap();
                connection
            };
            let invocation_cwd_before: Option<String> = connection
                .query_row(
                    "SELECT invocation_cwd FROM jobs WHERE job_id = 'migration-job'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(invocation_cwd_is_not_null(&connection), fresh_v5);
            assert_eq!(
                connection
                    .query_row("SELECT ready FROM history_registry", [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                ready
            );
            assert_eq!(
                super::storage::verify_database_health_for_open(&connection),
                Ok(())
            );
            let before_schema = database_schema_snapshot_for_test(&connection);
            let before_data = database_data_snapshot_for_test(&connection);

            super::storage::migrate_v5_to_v6(&mut connection, &path).unwrap();

            assert_eq!(invocation_cwd_is_not_null(&connection), fresh_v5);
            assert_eq!(database_data_snapshot_for_test(&connection), before_data);
            assert_eq!(
                connection
                    .query_row(
                        "SELECT invocation_cwd FROM jobs WHERE job_id = 'migration-job'",
                        [],
                        |row| row.get::<_, Option<String>>(0),
                    )
                    .unwrap(),
                invocation_cwd_before
            );
            assert_eq!(
                connection
                    .query_row("SELECT ready FROM history_registry", [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                ready
            );
            assert_eq!(
                super::storage::verify_database_health_for_open(&connection),
                Ok(())
            );

            let backup = Connection::open_with_flags(
                path.with_extension("sqlite3.v5.bak"),
                OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            assert_eq!(
                backup
                    .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                    .unwrap(),
                5
            );
            assert_eq!(invocation_cwd_is_not_null(&backup), fresh_v5);
            assert_eq!(database_schema_snapshot_for_test(&backup), before_schema);
            assert_eq!(database_data_snapshot_for_test(&backup), before_data);
            drop(backup);
            drop(connection);

            if ready == 0 {
                let finalized = HistoryStore::open_at(&path).unwrap();
                assert_eq!(finalized.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
                assert_eq!(invocation_cwd_is_not_null(&finalized.connection), fresh_v5);
                assert_eq!(
                    finalized
                        .connection
                        .query_row(
                            "SELECT invocation_cwd FROM jobs WHERE job_id = 'migration-job'",
                            [],
                            |row| row.get::<_, Option<String>>(0),
                        )
                        .unwrap(),
                    invocation_cwd_before
                );
                assert_eq!(
                    finalized
                        .connection
                        .query_row("SELECT ready FROM history_registry", [], |row| row
                            .get::<_, i64>(0))
                        .unwrap(),
                    1
                );
            }
        }
    }
}

#[test]
fn v5_to_v6_injected_failure_rolls_back_schema_rows_and_foreign_key_setting() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = v5_database_for_v6_migration(&path);
    let before_schema = database_schema_snapshot_for_test(&connection);
    let before_data = database_data_snapshot_for_test(&connection);
    let before_triggers = query_rows_for_test(
        &connection,
        "SELECT name, tbl_name, sql FROM sqlite_schema
         WHERE type = 'trigger' ORDER BY name",
    );

    assert_eq!(
        super::storage::migrate_v5_to_v6_injecting_failure(&mut connection, &path),
        Err(HistoryError::MigrationFailed)
    );

    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        5
    );
    assert!(
        connection
            .pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
            .unwrap()
    );
    assert_eq!(
        database_schema_snapshot_for_test(&connection),
        before_schema
    );
    assert_eq!(database_data_snapshot_for_test(&connection), before_data);
    assert_eq!(
        query_rows_for_test(
            &connection,
            "SELECT name, tbl_name, sql FROM sqlite_schema
             WHERE type = 'trigger' ORDER BY name",
        ),
        before_triggers
    );

    let backup = Connection::open_with_flags(
        path.with_extension("sqlite3.v5.bak"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    assert_eq!(
        backup
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        5
    );
    assert_eq!(database_schema_snapshot_for_test(&backup), before_schema);
    assert_eq!(database_data_snapshot_for_test(&backup), before_data);
}

#[test]
fn fresh_and_migrated_v5_schemas_use_identical_ownership_triggers() {
    let fresh_root = tempfile::tempdir().unwrap();
    let fresh_path = fresh_root.path().join("jobs.sqlite3");
    let fresh = HistoryStore::open_at(&fresh_path).unwrap();
    let fresh_triggers = query_rows_for_test(
        &fresh.connection,
        "SELECT name, sql FROM sqlite_schema
         WHERE type = 'trigger' AND name IN (
             'batch_item_checkpoint_owner_on_insert',
             'batch_item_checkpoint_owner_on_update',
             'job_batch_checkpoint_owner_on_update'
         ) ORDER BY name",
    );

    let migrated_root = tempfile::tempdir().unwrap();
    let migrated_path = migrated_root.path().join("jobs.sqlite3");
    let mut migrated = v4_database_for_migration(&migrated_path);
    super::storage::migrate_v4_to_v5(&mut migrated, &migrated_path).unwrap();
    let migrated_triggers = query_rows_for_test(
        &migrated,
        "SELECT name, sql FROM sqlite_schema
         WHERE type = 'trigger' AND name IN (
             'batch_item_checkpoint_owner_on_insert',
             'batch_item_checkpoint_owner_on_update',
             'job_batch_checkpoint_owner_on_update'
         ) ORDER BY name",
    );

    assert_eq!(
        fresh_triggers.len(),
        super::storage::V5_REQUIRED_TRIGGERS.len()
    );
    assert_eq!(migrated_triggers, fresh_triggers);
}

#[test]
fn legacy_marker_zero_pending_v4_migrates_before_registry_finalization() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let connection = v4_database_for_migration(&path);
    connection
        .execute_batch("UPDATE history_registry SET ready = 0; PRAGMA user_version = 0;")
        .unwrap();
    drop(connection);

    let store = HistoryStore::open_at(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(
        store
            .connection
            .query_row("SELECT ready FROM history_registry", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    let backup = Connection::open_with_flags(
        path.with_extension("sqlite3.v4.bak"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    assert_eq!(
        backup
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        backup
            .query_row("SELECT ready FROM history_registry", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        backup
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'trigger'
                 AND name IN ('batch_item_checkpoint_owner_on_insert',
                              'batch_item_checkpoint_owner_on_update',
                              'job_batch_checkpoint_owner_on_update')",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );
}

#[test]
fn marker_zero_v5_schema_is_not_reclassified_as_a_legacy_pending_database() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = Connection::open(&path).unwrap();
    super::storage::create_schema(&mut connection).unwrap();
    connection
        .execute_batch("PRAGMA user_version = 0;")
        .unwrap();
    drop(connection);

    assert_eq!(
        HistoryStore::open_at(&path).unwrap_err(),
        HistoryError::Corrupt
    );
    let connection = Connection::open(&path).unwrap();
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn v4_migration_does_not_change_rows_when_backup_parent_sync_fails() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = v4_database_for_migration(&path);
    let old_schema = query_rows_for_test(
        &connection,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    let old_jobs = query_rows_for_test(&connection, "SELECT * FROM jobs ORDER BY rowid");
    let sync_called = std::cell::Cell::new(false);

    let result = super::storage::migrate_v4_to_v5_with_parent_sync(&mut connection, &path, |_| {
        sync_called.set(true);
        Err(std::io::Error::other(
            "injected parent directory sync failure",
        ))
    });

    assert_eq!(result, Err(HistoryError::BackupFailed));
    assert!(sync_called.get());
    assert!(path.with_extension("sqlite3.v4.bak").is_file());
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
    assert_eq!(
        query_rows_for_test(
            &connection,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    assert_eq!(
        query_rows_for_test(&connection, "SELECT * FROM jobs ORDER BY rowid"),
        old_jobs
    );
    let backup = Connection::open_with_flags(
        path.with_extension("sqlite3.v4.bak"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    assert_eq!(
        backup
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
}

#[test]
fn v4_migration_excludes_writers_after_validation_and_backup() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut migration = v4_database_for_migration(&path);
    let writer = Connection::open(&path).unwrap();
    writer.busy_timeout(Duration::from_millis(25)).unwrap();
    let sync_called = std::cell::Cell::new(false);

    super::storage::migrate_v4_to_v5_with_parent_sync(&mut migration, &path, |_| {
        sync_called.set(true);
        let result = writer.execute_batch("BEGIN IMMEDIATE;");
        assert!(
            result.is_err(),
            "another writer acquired the database between backup and schema commit"
        );
        Ok(super::storage::ParentDirectorySyncOutcome::Unsupported)
    })
    .unwrap();
    assert!(sync_called.get());
    assert!(path.with_extension("sqlite3.v4.bak").is_file());
    writer.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").unwrap();
}

#[test]
fn v4_migration_ddl_failure_rolls_back_independently_of_process_crash() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let mut connection = v4_database_for_migration(&path);
    connection
        .execute_batch(
            "CREATE TRIGGER job_batch_checkpoint_owner_on_update
             BEFORE UPDATE OF submission_kind ON jobs
             BEGIN SELECT 1; END;",
        )
        .unwrap();
    let old_schema = query_rows_for_test(
        &connection,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );

    assert_eq!(
        super::storage::migrate_v4_to_v5(&mut connection, &path),
        Err(HistoryError::MigrationFailed)
    );
    assert!(path.with_extension("sqlite3.v4.bak").is_file());
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
    assert_eq!(
        query_rows_for_test(
            &connection,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    for (name, _) in &super::storage::V5_REQUIRED_TRIGGERS[..2] {
        let present: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND name = ?1)",
                [name],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!present, "partial DDL left trigger {name} behind");
    }
}

#[test]
fn v4_migration_rejects_incomplete_or_changed_existing_backups() {
    for altered_backup in ["incomplete", "changed"] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("jobs.sqlite3");
        let mut connection = v4_database_for_migration(&path);
        let original_invocation_cwd: Option<String> = connection
            .query_row(
                "SELECT invocation_cwd FROM jobs WHERE job_id = 'migration-job'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let backup_path = path.with_extension("sqlite3.v4.bak");
        if altered_backup == "incomplete" {
            fs::write(&backup_path, b"incomplete recovery database").unwrap();
        } else {
            super::storage::create_recovery_backup(&connection, &path, 4).unwrap();
            let backup = Connection::open(&backup_path).unwrap();
            let source_ready: i64 = connection
                .query_row("SELECT ready FROM history_registry", [], |row| row.get(0))
                .unwrap();
            backup
                .execute("UPDATE history_registry SET ready = ?1", [1 - source_ready])
                .unwrap();
        }

        assert_eq!(
            super::storage::migrate_v4_to_v5(&mut connection, &path),
            Err(HistoryError::BackupFailed),
            "migration accepted {altered_backup} recovery backup"
        );
        assert_eq!(
            connection
                .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            4
        );
        assert_eq!(
            connection
                .query_row(
                    "SELECT invocation_cwd FROM jobs WHERE job_id = 'migration-job'",
                    [],
                    |row| row.get::<_, Option<String>>(0),
                )
                .unwrap(),
            original_invocation_cwd
        );
    }
}

#[test]
fn valid_v4_batch_migration_preserves_checkpoints_artifacts_claims_and_retry_authority() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let connection = v4_database_for_migration(&path);
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .unwrap();
    insert_valid_failed_batch_records(&connection);
    connection
        .execute(
            "INSERT INTO job_artifacts
             (job_id, ordinal, role, path, retained, identity_known, content_known, evidence_json)
             VALUES ('migration-job', 0, 'workspace', '/work', 1, 1, 1, '{\"fixture\":true}')",
            [],
        )
        .unwrap();
    let before = [
        query_rows_for_test(&connection, "SELECT * FROM jobs WHERE job_id = 'batch'"),
        query_rows_for_test(
            &connection,
            "SELECT * FROM job_items WHERE job_id = 'batch' ORDER BY ordinal",
        ),
        query_rows_for_test(
            &connection,
            "SELECT * FROM job_artifacts ORDER BY job_id, ordinal",
        ),
        query_rows_for_test(
            &connection,
            "SELECT * FROM job_lease_claims WHERE job_id = 'batch' ORDER BY claim_id",
        ),
        query_rows_for_test(
            &connection,
            "SELECT * FROM batch_intents WHERE job_id = 'batch'",
        ),
        query_rows_for_test(
            &connection,
            "SELECT * FROM batch_source_intents WHERE job_id = 'batch'",
        ),
        query_rows_for_test(
            &connection,
            "SELECT * FROM batch_item_checkpoints WHERE job_id = 'batch' ORDER BY sequence",
        ),
    ];
    drop(connection);

    let migrated = HistoryStore::open_at(&path).unwrap();
    let after = [
        query_rows_for_test(
            &migrated.connection,
            "SELECT * FROM jobs WHERE job_id = 'batch'",
        ),
        query_rows_for_test(
            &migrated.connection,
            "SELECT * FROM job_items WHERE job_id = 'batch' ORDER BY ordinal",
        ),
        query_rows_for_test(
            &migrated.connection,
            "SELECT * FROM job_artifacts ORDER BY job_id, ordinal",
        ),
        query_rows_for_test(
            &migrated.connection,
            "SELECT * FROM job_lease_claims WHERE job_id = 'batch' ORDER BY claim_id",
        ),
        query_rows_for_test(
            &migrated.connection,
            "SELECT * FROM batch_intents WHERE job_id = 'batch'",
        ),
        query_rows_for_test(
            &migrated.connection,
            "SELECT * FROM batch_source_intents WHERE job_id = 'batch'",
        ),
        query_rows_for_test(
            &migrated.connection,
            "SELECT * FROM batch_item_checkpoints WHERE job_id = 'batch' ORDER BY sequence",
        ),
    ];
    assert_eq!(after, before);
    let _retry_intent = migrated.failed_items_retry_intent("batch").unwrap();

    let backup = Connection::open_with_flags(
        path.with_extension("sqlite3.v4.bak"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    assert_eq!(
        query_rows_for_test(
            &backup,
            "SELECT * FROM batch_item_checkpoints WHERE job_id = 'batch' ORDER BY sequence",
        ),
        before[6]
    );
    assert_eq!(
        query_rows_for_test(
            &backup,
            "SELECT * FROM job_artifacts ORDER BY job_id, ordinal"
        ),
        before[2]
    );
}

#[test]
fn child_v4_migration_crash_injection() {
    let Some(path) = std::env::var_os(CHILD_V4_MIGRATION_DATABASE) else {
        return;
    };
    drop(HistoryStore::open_at(path).unwrap());
}

#[test]
fn v4_migration_process_crash_rolls_back_ddl_and_reopens_safely() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jobs.sqlite3");
    let original = v4_database_for_migration(&path);
    original.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    insert_valid_failed_batch_records(&original);
    let old_schema = query_rows_for_test(
        &original,
        "SELECT type, name, tbl_name, sql FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    let old_jobs = query_rows_for_test(&original, "SELECT * FROM jobs ORDER BY rowid");
    let old_checkpoints = query_rows_for_test(
        &original,
        "SELECT * FROM batch_item_checkpoints ORDER BY job_id, sequence",
    );
    drop(original);

    let crash_marker = root.path().join("v4-migration-ddl-reached");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "standalone::history::tests::child_v4_migration_crash_injection",
            "--nocapture",
        ])
        .env(CHILD_V4_MIGRATION_DATABASE, &path)
        .env(CHILD_V4_MIGRATION_DDL_REACHED, &crash_marker)
        .current_dir(root.path())
        .spawn()
        .unwrap();
    await_migration_crash_marker(&mut child, &crash_marker);
    child
        .kill()
        .expect("v4 migration child could not be killed at DDL marker");
    assert!(
        !child
            .wait()
            .expect("v4 migration child could not be reaped")
            .success(),
        "v4 migration child unexpectedly exited after DDL marker"
    );

    let rolled_back = Connection::open(&path).unwrap();
    assert_eq!(
        rolled_back
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
    assert_eq!(
        query_rows_for_test(
            &rolled_back,
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        ),
        old_schema
    );
    assert_eq!(
        query_rows_for_test(&rolled_back, "SELECT * FROM jobs ORDER BY rowid"),
        old_jobs
    );
    assert_eq!(
        query_rows_for_test(
            &rolled_back,
            "SELECT * FROM batch_item_checkpoints ORDER BY job_id, sequence",
        ),
        old_checkpoints
    );
    assert!(path.with_extension("sqlite3.v4.bak").is_file());
    drop(rolled_back);

    let reopened = HistoryStore::open_at(&path).unwrap();
    assert_eq!(reopened.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    let _retry_intent = reopened.failed_items_retry_intent("batch").unwrap();
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires the captured baseline v4 executable; run during native Mac qualification"]
fn baseline_v4_executable_rejects_ready_and_pending_v5_databases() {
    let executable = std::env::var_os(BASELINE_V4_EXECUTABLE)
        .expect("native Mac qualification must provide the captured v4 executable");

    for pending in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let path = root
            .path()
            .join("Library/Application Support/NSCB/jobs.sqlite3");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        if pending {
            let mut connection = Connection::open(&path).unwrap();
            super::storage::create_schema(&mut connection).unwrap();
        } else {
            drop(HistoryStore::open_at(&path).unwrap());
        }
        let expected_ready = i64::from(!pending);

        let output = Command::new(&executable)
            .args(["jobs", "list", "--json"])
            .env("HOME", root.path())
            .output()
            .unwrap();
        assert!(
            !output.status.success() && output.status.code().is_some(),
            "the v4 executable did not reject a {pending:?} v5 database cleanly: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let error: JsonValue = serde_json::from_slice(&output.stdout).unwrap_or_else(|parse_error| {
            panic!(
                "the v4 executable did not report a JSON compatibility error: {parse_error}; stdout: {}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
        assert_eq!(error["kind"], "error");
        assert_eq!(error["error"]["code"], "job_history_version_unsupported");

        let connection = Connection::open(&path).unwrap();
        assert_eq!(
            connection
                .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            5
        );
        assert_eq!(
            connection
                .query_row("SELECT ready FROM history_registry", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            expected_ready
        );
    }
}
