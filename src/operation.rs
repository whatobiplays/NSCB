//! Plan-first copy operations with validated, fail-closed publication.
//!
//! A plan records the resolved source and destination state before an
//! operation can write. Execution consumes that plan, rechecks the recorded
//! state, writes to a private staging file, validates the staged bytes, and
//! only then promotes the file into the destination.
//!
#[cfg(any(target_os = "macos", test))]
mod extraction;
#[cfg(target_os = "macos")]
mod program_repack_operation;

#[cfg(target_os = "macos")]
use crate::file_identity::path_identity;
use crate::file_identity::{FileIdentity, FileSnapshot};
#[cfg(target_os = "macos")]
use crate::file_identity::{file_snapshot, handle_identity};
#[cfg(target_os = "macos")]
use crate::input_resolution::{
    InputResolutionErrorCode, InputResolutionRequest, looks_like_split_segment,
};
use crate::input_resolution::{ResolvedInput, SplitQualification};
use crate::inspection::CancellationHandle;
#[cfg(target_os = "macos")]
use crate::multi_content_format::FormatError;
#[cfg(target_os = "macos")]
use crate::multi_content_format::{ContentGroup, ContentMember};
use crate::sha256::Sha256Digest;
use crate::split_operation::{SplitOutputPaths, SplitReceiptCommitState};
#[cfg(target_os = "macos")]
use crate::split_resolution::{directory_has_canonical_member, has_adjacent_sidecar};
#[cfg(target_os = "macos")]
use fs2::FileExt as _;
use serde::Serialize;
#[cfg(target_os = "macos")]
use sha2::{Digest as _, Sha256};
#[cfg(target_os = "macos")]
use std::collections::HashSet;
#[cfg(target_os = "macos")]
use std::ffi::CString;
#[cfg(target_os = "macos")]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fmt;
#[cfg(target_os = "macos")]
use std::fs::File;
#[cfg(target_os = "macos")]
use std::fs::{self, OpenOptions};
#[cfg(target_os = "macos")]
use std::io;
#[cfg(target_os = "macos")]
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(target_os = "macos")]
use unicode_normalization::UnicodeNormalization;

#[cfg(target_os = "macos")]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "macos")]
use std::os::unix::fs::OpenOptionsExt;

#[cfg(target_os = "macos")]
const IO_BUFFER_SIZE: usize = 64 * 1024;
#[cfg(target_os = "macos")]
const MAX_STAGE_NAME_ATTEMPTS: usize = 128;
#[cfg(target_os = "macos")]
const LOCK_FILE_OPEN_ATTEMPTS: usize = 16;
#[cfg(target_os = "macos")]
const MINIMUM_FREE_SPACE_RESERVE: u64 = 64 * 1024 * 1024;
#[cfg(target_os = "macos")]
static NEXT_ARTIFACT_ID: AtomicU64 = AtomicU64::new(1);

/// Selects how an operation handles a destination that already exists.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ConflictPolicy {
    /// Refuse to replace a different existing destination.
    #[default]
    Fail,
    /// Replace using qualified Darwin renameatx_np(RENAME_SWAP) exchange semantics.
    /// Existing-destination replacement is unsupported for Split requests; an exact
    /// qualified match may still return `AlreadyUpToDate`.
    Replace,
    /// Leave an existing different destination unchanged and report a skipped item.
    Skip,
}

#[cfg(all(test, target_os = "macos"))]
mod copy_batch_completion_tests {
    use super::{
        CancellationHandle, CopyBatchEventKind, CopyBatchSession, CopyBatchSessionPhase,
        CopyBatchSessionStatus,
    };
    use std::sync::{Arc, Barrier};

    #[test]
    fn cancellation_racing_with_completion_is_serialized_and_late_cancel_is_refused() {
        let session = CopyBatchSession::new();
        let consumer = session.subscribe_events_with_capacity(8).unwrap();
        session.admit(&CancellationHandle::new(), 0, 0).unwrap();
        let gate = Arc::new(Barrier::new(2));
        let racing_session = session.clone();
        let racing_gate = Arc::clone(&gate);
        let cancellation = std::thread::spawn(move || {
            racing_gate.wait();
            racing_session.cancel()
        });

        gate.wait();
        session.begin_completing().unwrap();
        let accepted_before_completion = cancellation.join().unwrap();

        assert_eq!(
            session.current_operation().unwrap().phase(),
            CopyBatchSessionPhase::Completing
        );
        assert!(!session.cancel(), "completion rejects late cancellation");
        let mut transitions = Vec::new();
        while let Ok(event) = consumer.try_recv() {
            if let CopyBatchEventKind::CancellationRequested { accepted } = event.event() {
                transitions.push(*accepted);
            }
        }
        assert_eq!(
            transitions,
            if accepted_before_completion {
                vec![true, false]
            } else {
                vec![false]
            }
        );
        assert_eq!(
            session.current_operation().unwrap().status(),
            if accepted_before_completion {
                CopyBatchSessionStatus::CancellationRequested
            } else {
                CopyBatchSessionStatus::Running
            }
        );
    }

    #[test]
    fn pre_cancelled_handle_emits_exactly_one_cancellation_transition() {
        let session = CopyBatchSession::new();
        let consumer = session.subscribe_events_with_capacity(8).unwrap();
        let cancellation = CancellationHandle::new();
        cancellation.cancel();
        session.admit(&cancellation, 1, 0).unwrap();

        assert!(session.cancel());
        let mut events = Vec::new();
        while let Ok(event) = consumer.try_recv() {
            events.push(event);
        }
        assert_eq!(
            events
                .iter()
                .filter(|event| {
                    matches!(
                        event.event(),
                        CopyBatchEventKind::CancellationRequested { accepted: true }
                    )
                })
                .count(),
            1
        );
        let snapshot = session.current_operation().unwrap();
        assert_eq!(snapshot.phase(), CopyBatchSessionPhase::Running);
        assert_eq!(
            snapshot.status(),
            CopyBatchSessionStatus::CancellationRequested
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod xci_trim_tests {
    use super::{
        OperationKind, OperationOutcome, OperationSession, PublicationApplicability,
        XciTrimDisposition, plan_xci_trim_with_key,
    };
    use crate::inspection::CancellationHandle;
    use crate::xci_trimming::{XciTrimRequest, XciVerificationKey};
    use rsa::Pkcs1v15Sign;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::io::{Read, Seek, SeekFrom, Write};

    fn authenticated_xci(suffix_length: usize) -> (Vec<u8>, usize) {
        let mut image = crate::test_synthetic_xci::valid().image;
        assert_eq!(image.len() % 0x200, 0, "fixture ends on an XCI page");
        let endpoint = image.len();
        let pages = u32::try_from(endpoint / 0x200).expect("synthetic page count fits u32");
        image[0x108..0x10c].copy_from_slice(&u32::MAX.to_le_bytes());
        image[0x10e] = 0;
        image[0x10f] = 0;
        image[0x118..0x11c].copy_from_slice(&(pages - 1).to_le_bytes());
        image[0x11c..0x120].fill(0);

        let root_length = usize::try_from(u64::from_le_bytes(
            image[0x138..0x140]
                .try_into()
                .expect("fixed root header length"),
        ))
        .expect("synthetic root length fits usize");
        let root_end = 0xF000_usize
            .checked_add(root_length)
            .expect("synthetic root range fits usize");
        let root_digest = Sha256::digest(&image[0xF000..root_end]);
        image[0x140..0x160].copy_from_slice(&root_digest);

        resign_card_header(&mut image);

        image.extend(std::iter::repeat_n(0xff, suffix_length));
        (image, endpoint)
    }

    fn authenticated_compressed_xci() -> Vec<u8> {
        let mut image =
            crate::test_synthetic_xci::with_page_aligned_compressed_secure_member().image;
        let pages = u32::try_from(image.len() / 0x200).expect("synthetic page count fits u32");
        image[0x108..0x10c].copy_from_slice(&u32::MAX.to_le_bytes());
        image[0x10e] = 0;
        image[0x10f] = 0;
        image[0x118..0x11c].copy_from_slice(&(pages - 1).to_le_bytes());
        image[0x11c..0x120].fill(0);
        let (_, secure_start) = root_member(&image, "secure");
        image[0x104..0x108]
            .copy_from_slice(&u32::try_from(secure_start / 0x200).unwrap().to_le_bytes());
        let root_length = usize::try_from(u64::from_le_bytes(
            image[0x138..0x140]
                .try_into()
                .expect("fixed root header length"),
        ))
        .expect("synthetic root length fits usize");
        let root_end = 0xF000_usize
            .checked_add(root_length)
            .expect("synthetic root range fits usize");
        let root_digest = Sha256::digest(&image[0xF000..root_end]);
        image[0x140..0x160].copy_from_slice(&root_digest);
        resign_card_header(&mut image);
        image
    }

    fn resign_card_header(image: &mut [u8]) {
        let keys = crate::test_synthetic_verification::keys();
        let digest = Sha256::digest(&image[0x100..0x200]);
        let signature = keys
            .anchor
            .sign_with_rng(
                &mut rand::thread_rng(),
                Pkcs1v15Sign::new::<Sha256>(),
                &digest,
            )
            .expect("sign synthetic XCI card header");
        assert_eq!(signature.len(), 0x100);
        image[..0x100].copy_from_slice(&signature);
    }

    fn test_key() -> XciVerificationKey {
        XciVerificationKey::for_test(
            &crate::test_synthetic_verification::keys()
                .anchor
                .to_public_key(),
        )
    }

    fn root_member(image: &[u8], wanted: &str) -> (usize, usize) {
        let root = usize::try_from(u64::from_le_bytes(
            image[0x130..0x138].try_into().expect("root offset field"),
        ))
        .expect("synthetic root offset fits usize");
        let count = u32::from_le_bytes(
            image[root + 4..root + 8]
                .try_into()
                .expect("root entry count field"),
        ) as usize;
        let names_start = root + 16 + count * 64;
        let data_start = root
            + usize::try_from(u64::from_le_bytes(
                image[0x138..0x140]
                    .try_into()
                    .expect("root header size field"),
            ))
            .expect("synthetic root header fits usize");
        for index in 0..count {
            let record = root + 16 + index * 64;
            let name_offset = u32::from_le_bytes(
                image[record + 16..record + 20]
                    .try_into()
                    .expect("root name offset field"),
            ) as usize;
            let name = names_start + name_offset;
            let name_end = image[name..]
                .iter()
                .position(|byte| *byte == 0)
                .map(|length| name + length)
                .expect("root name is terminated");
            if &image[name..name_end] == wanted.as_bytes() {
                let member_offset = usize::try_from(u64::from_le_bytes(
                    image[record..record + 8]
                        .try_into()
                        .expect("root member offset field"),
                ))
                .expect("synthetic member offset fits usize");
                return (record, data_start + member_offset);
            }
        }
        panic!("synthetic root has no {wanted} member");
    }

    fn refresh_root_digest_and_signature(image: &mut [u8]) {
        let root = usize::try_from(u64::from_le_bytes(
            image[0x130..0x138].try_into().expect("root offset field"),
        ))
        .expect("synthetic root offset fits usize");
        let header_length = usize::try_from(u64::from_le_bytes(
            image[0x138..0x140]
                .try_into()
                .expect("root header length field"),
        ))
        .expect("synthetic root header fits usize");
        let digest = Sha256::digest(&image[root..root + header_length]);
        image[0x140..0x160].copy_from_slice(&digest);
        resign_card_header(image);
    }

    fn expect_trim_rejected(image: Vec<u8>, expected: super::OperationFailureCode) {
        let root = tempfile::tempdir().expect("create invalid-profile test root");
        let source = root.path().join("source.xci");
        fs::write(&source, image).expect("write invalid synthetic XCI");
        let failure = plan_xci_trim_with_key(
            XciTrimRequest::new(
                &source,
                root.path().join("output.xci"),
                root.path().join("workspace"),
                "unused-key-path",
            ),
            CancellationHandle::new(),
            test_key(),
        )
        .err()
        .expect("invalid synthetic XCI must be rejected");
        assert_eq!(failure.code(), expected);
    }

    #[test]
    fn already_trimmed_uses_typed_plan_without_destination_or_workspace_effects() {
        let root = tempfile::tempdir().expect("create synthetic trim root");
        let (image, endpoint) = authenticated_xci(0);
        let source = root.path().join("source.xci");
        let destination = root.path().join("uncreated").join("output.xci");
        let workspace = root.path().join("uncreated-workspace");
        fs::write(&source, &image).expect("write authenticated synthetic XCI");
        let plan = plan_xci_trim_with_key(
            XciTrimRequest::new(&source, &destination, &workspace, "unused-key-path"),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan already-trimmed XCI");
        assert_eq!(
            plan.xci_trim.as_ref().expect("typed trim plan").disposition,
            XciTrimDisposition::AlreadyTrimmed
        );
        assert_eq!(plan.snapshot().operation_kind(), OperationKind::XciTrim);
        assert_eq!(
            plan.publication_applicability(),
            PublicationApplicability::NotApplicable
        );
        assert!(plan.snapshot().publication().is_none());
        assert_eq!(plan.snapshot().source().size(), endpoint as u64);
        assert!(plan.snapshot().source().sha256_is_redacted());
        let serialized = serde_json::to_value(plan.snapshot()).expect("serialize inspection view");
        assert!(serialized["source"].get("sha256").is_none());

        let session = OperationSession::new();
        let result = super::execute_operation(plan, &session);
        assert_eq!(
            result.state(),
            crate::JobState::Succeeded,
            "already-trimmed completion failed: {:?}",
            result.failure()
        );
        assert_eq!(result.outcome(), Some(OperationOutcome::AlreadyTrimmed));
        assert!(result.artifacts().is_empty());
        assert!(!destination.parent().unwrap().exists());
        assert!(!workspace.exists());
        let completion = session
            .last_completion()
            .expect("read terminal completion")
            .expect("completion exists");
        assert_eq!(completion.operation_kind(), OperationKind::XciTrim);
        assert_eq!(
            completion.publication_applicability(),
            PublicationApplicability::NotApplicable
        );
    }

    #[test]
    fn trimmed_publication_writes_exact_authenticated_prefix_and_redacts_artifacts() {
        let root = tempfile::tempdir().expect("create synthetic trim root");
        let suffix_length = 0x1800;
        let (image, endpoint) = authenticated_xci(suffix_length);
        let source = root.path().join("source.xci");
        let destination = root.path().join("output.xci");
        let workspace = root.path().join("workspace");
        fs::create_dir(&workspace).expect("create publication workspace");
        fs::write(&source, &image).expect("write authenticated synthetic XCI");
        let plan = plan_xci_trim_with_key(
            XciTrimRequest::new(&source, &destination, &workspace, "unused-key-path"),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan authenticated trim");
        assert_eq!(
            plan.xci_trim.as_ref().expect("typed trim plan").disposition,
            XciTrimDisposition::Trimmed
        );
        assert_eq!(plan.snapshot().operation_kind(), OperationKind::XciTrim);
        assert_eq!(
            plan.snapshot().source().sha256(),
            crate::Sha256Digest::from_bytes([0; 32])
        );
        let session = OperationSession::new();
        let result = super::execute_operation(plan, &session);
        assert_eq!(
            result.state(),
            crate::JobState::Succeeded,
            "trim publication failed: {:?}",
            result.failure()
        );
        assert_eq!(result.outcome(), Some(OperationOutcome::Trimmed));
        assert_eq!(
            fs::read(&destination).expect("read trimmed output"),
            image[..endpoint]
        );
        assert!(result
            .artifacts()
            .iter()
            .all(|artifact| artifact.sha256().is_none() && artifact.recorded_sha256().is_none()));
        let completion = session
            .last_completion()
            .expect("read terminal completion")
            .expect("completion exists");
        assert_eq!(completion.operation_kind(), OperationKind::XciTrim);
        assert_eq!(
            completion.publication_applicability(),
            PublicationApplicability::Publishing
        );
    }

    #[test]
    fn cancellation_during_final_trim_source_or_stage_hash_prevents_promotion() {
        for target in [
            super::ExecutionCheckpoint::XciTrimFinalStagedHashChunk,
            super::ExecutionCheckpoint::XciTrimFinalSourceHashChunk,
        ] {
            let root = tempfile::tempdir().expect("create synthetic trim root");
            let suffix_length = 0x1800;
            let (image, endpoint) = authenticated_xci(suffix_length);
            let source_path = root.path().join("source.xci");
            let destination = root.path().join("output.xci");
            let workspace = root.path().join("workspace");
            fs::create_dir(&workspace).expect("create publication workspace");
            fs::write(&source_path, &image).expect("write authenticated XCI with suffix");
            let plan = plan_xci_trim_with_key(
                XciTrimRequest::new(&source_path, &destination, &workspace, "unused-key-path"),
                CancellationHandle::new(),
                test_key(),
            )
            .expect("plan authenticated trim");
            let cancellation = CancellationHandle::new();
            let mut reached_target = false;

            let result = super::execute_with_producer_and_checkpoint_and_cancellation(
                plan,
                &OperationSession::new(),
                |source, stage, _session| {
                    source
                        .seek(SeekFrom::Start(0))
                        .map_err(|_| super::OperationFailureCode::SourceUnavailable)?;
                    let mut prefix = source.take(endpoint as u64);
                    let copied = std::io::copy(&mut prefix, stage)
                        .map_err(|_| super::OperationFailureCode::WriteFailed)?;
                    if copied != endpoint as u64 {
                        return Err(super::OperationFailureCode::SourceChanged);
                    }
                    Ok(())
                },
                |checkpoint| {
                    if checkpoint == target {
                        reached_target = true;
                        cancellation.cancel();
                    }
                },
                &cancellation,
            );

            assert!(reached_target, "expected final hash checkpoint {target:?}");
            assert_eq!(result.state(), crate::JobState::Cancelled);
            assert_eq!(
                result.failure().map(|failure| failure.code()),
                Some(super::OperationFailureCode::Cancelled)
            );
            assert!(
                !result
                    .milestones()
                    .contains(&crate::OperationMilestone::Published)
            );
            assert_eq!(
                fs::read(&source_path).expect("read source after cancellation"),
                image
            );
            assert!(!destination.exists());
        }
    }

    #[test]
    fn source_mutation_and_cancellation_reject_no_publication_success() {
        let root = tempfile::tempdir().expect("create synthetic trim root");
        let (image, _) = authenticated_xci(0);
        let source = root.path().join("source.xci");
        let destination = root.path().join("output.xci");
        let workspace = root.path().join("unused-workspace");
        fs::write(&source, &image).expect("write authenticated synthetic XCI");
        let plan = plan_xci_trim_with_key(
            XciTrimRequest::new(&source, &destination, &workspace, "unused-key-path"),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan already-trimmed XCI");
        let mut changed = fs::OpenOptions::new()
            .write(true)
            .open(&source)
            .expect("open source for mutation");
        changed.seek(SeekFrom::End(-1)).expect("seek to final byte");
        changed.write_all(&[0]).expect("mutate source evidence");
        let result = super::execute_operation(plan, &OperationSession::new());
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(super::OperationFailureCode::SourceChanged)
        );
        assert!(!destination.exists());
        assert!(!workspace.exists());

        let (image, _) = authenticated_xci(0);
        fs::write(&source, image).expect("restore synthetic source");
        let plan = plan_xci_trim_with_key(
            XciTrimRequest::new(&source, &destination, &workspace, "unused-key-path"),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("replan restored XCI");
        let cancelled = CancellationHandle::new();
        cancelled.cancel();
        let result =
            super::execute_operation_with_cancellation(plan, &OperationSession::new(), &cancelled);
        assert_eq!(result.state(), crate::JobState::Cancelled);
        assert!(!destination.exists());
        assert!(!workspace.exists());
    }

    #[test]
    fn replacement_at_the_source_path_rejects_already_trimmed_success() {
        let root = tempfile::tempdir().expect("create synthetic trim root");
        let (image, _) = authenticated_xci(0);
        let source = root.path().join("source.xci");
        let displaced = root.path().join("displaced.xci");
        let destination = root.path().join("unused-output.xci");
        let workspace = root.path().join("unused-workspace");
        fs::write(&source, &image).expect("write authenticated synthetic XCI");
        let plan = plan_xci_trim_with_key(
            XciTrimRequest::new(&source, &destination, &workspace, "unused-key-path"),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan already-trimmed XCI");
        fs::rename(&source, &displaced).expect("move planned source entry");
        fs::write(&source, &image).expect("replace source with same-content file");

        let result = super::execute_operation(plan, &OperationSession::new());
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(super::OperationFailureCode::SourceChanged)
        );
        assert!(!destination.exists());
        assert!(!workspace.exists());
    }

    #[test]
    fn non_ff_suffix_and_mutated_publishing_source_are_rejected() {
        let root = tempfile::tempdir().expect("create synthetic trim root");
        let (valid_image, endpoint) = authenticated_xci(0x800);
        let source = root.path().join("source.xci");
        let destination = root.path().join("output.xci");
        let workspace = root.path().join("workspace");
        fs::create_dir(&workspace).expect("create publication workspace");
        for suffix_index in [0, 0x400, 0x7ff] {
            let mut image = valid_image.clone();
            image[endpoint + suffix_index] = 0;
            fs::write(&source, image).expect("write invalid suffix fixture");
            let failure = plan_xci_trim_with_key(
                XciTrimRequest::new(&source, &destination, &workspace, "unused-key-path"),
                CancellationHandle::new(),
                test_key(),
            )
            .err()
            .expect("every non-ff discarded byte is invalid");
            assert_eq!(failure.code(), super::OperationFailureCode::InvalidXciImage);
            assert!(!destination.exists());
        }

        let (image, _) = authenticated_xci(0x800);
        fs::write(&source, image).expect("write valid suffix fixture");
        let plan = plan_xci_trim_with_key(
            XciTrimRequest::new(&source, &destination, &workspace, "unused-key-path"),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan publishing XCI");
        let mut changed = fs::OpenOptions::new()
            .write(true)
            .open(&source)
            .expect("open source for mutation");
        changed
            .seek(SeekFrom::Start(0x300))
            .expect("seek to source byte");
        changed.write_all(&[0x5a]).expect("mutate source header");
        let result = super::execute_operation(plan, &OperationSession::new());
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(super::OperationFailureCode::SourceChanged)
        );
        assert!(!destination.exists());
    }

    #[test]
    fn strict_profile_rejects_unsupported_fields_endpoint_mismatches_and_root_digest() {
        let mutations: &[(usize, u8)] = &[
            (0x100, 0),
            (0x108, 0),
            (0x10e, 1),
            (0x10f, 0x20),
            (0x11c, 1),
            (0x104, 1),
        ];
        for &(offset, value) in mutations {
            let root = tempfile::tempdir().expect("create profile test root");
            let (mut image, _) = authenticated_xci(0);
            image[offset] = value;
            resign_card_header(&mut image);
            let source = root.path().join("source.xci");
            fs::write(&source, image).expect("write invalid profile");
            let failure = plan_xci_trim_with_key(
                XciTrimRequest::new(
                    &source,
                    root.path().join("output.xci"),
                    root.path().join("workspace"),
                    "unused-key-path",
                ),
                CancellationHandle::new(),
                test_key(),
            )
            .err()
            .expect("invalid profile must be rejected");
            assert_eq!(
                failure.code(),
                super::OperationFailureCode::UnsupportedXciProfile
            );
        }

        let root = tempfile::tempdir().expect("create root digest test root");
        let (mut image, _) = authenticated_xci(0);
        image[0x140] ^= 1;
        resign_card_header(&mut image);
        let source = root.path().join("source.xci");
        fs::write(&source, image).expect("write wrong root digest");
        let failure = plan_xci_trim_with_key(
            XciTrimRequest::new(
                &source,
                root.path().join("output.xci"),
                root.path().join("workspace"),
                "unused-key-path",
            ),
            CancellationHandle::new(),
            test_key(),
        )
        .err()
        .expect("wrong root digest must be rejected");
        assert_eq!(failure.code(), super::OperationFailureCode::InvalidXciImage);

        for endpoint_delta in [-1_i64, 1_i64] {
            let root = tempfile::tempdir().expect("create endpoint test root");
            let (mut image, _) = authenticated_xci(0);
            if endpoint_delta > 0 {
                image.extend(std::iter::repeat_n(0xff, 0x200));
            }
            let pages = u32::try_from(image.len() / 0x200).expect("page count fits u32");
            let valid_end = if endpoint_delta < 0 {
                pages - 2
            } else {
                pages - 1
            };
            image[0x118..0x11c].copy_from_slice(&valid_end.to_le_bytes());
            resign_card_header(&mut image);
            let source = root.path().join("source.xci");
            fs::write(&source, image).expect("write endpoint mismatch");
            let failure = plan_xci_trim_with_key(
                XciTrimRequest::new(
                    &source,
                    root.path().join("output.xci"),
                    root.path().join("workspace"),
                    "unused-key-path",
                ),
                CancellationHandle::new(),
                test_key(),
            )
            .err()
            .expect("endpoint mismatch must be rejected");
            assert_eq!(failure.code(), super::OperationFailureCode::InvalidXciImage);
        }
    }

    #[test]
    fn strict_profile_accepts_declared_flags_and_rejects_unsupported_capacity() {
        for flags in [0x01_u8, 0x02, 0x04, 0x08, 0x10, 0x1f] {
            let root = tempfile::tempdir().expect("create allowed-flags test root");
            let (mut image, _) = authenticated_xci(0);
            image[0x10f] = flags;
            resign_card_header(&mut image);
            let source = root.path().join("source.xci");
            fs::write(&source, image).expect("write supported flags profile");
            assert!(
                plan_xci_trim_with_key(
                    XciTrimRequest::new(
                        &source,
                        root.path().join("unused-output"),
                        root.path().join("unused-workspace"),
                        "unused-key-path",
                    ),
                    CancellationHandle::new(),
                    test_key(),
                )
                .is_ok()
            );
        }

        for rom_size in [0xfa_u8, 0xf8, 0xf0, 0xe0, 0xe1, 0xe2] {
            let root = tempfile::tempdir().expect("create supported-capacity test root");
            let (mut image, _) = authenticated_xci(0);
            image[0x10d] = rom_size;
            resign_card_header(&mut image);
            let source = root.path().join("source.xci");
            fs::write(&source, image).expect("write supported capacity profile");
            assert!(
                plan_xci_trim_with_key(
                    XciTrimRequest::new(
                        &source,
                        root.path().join("unused-output"),
                        root.path().join("unused-workspace"),
                        "unused-key-path",
                    ),
                    CancellationHandle::new(),
                    test_key(),
                )
                .is_ok()
            );
        }

        let (mut unsupported_size, _) = authenticated_xci(0);
        unsupported_size[0x10d] = 0xff;
        resign_card_header(&mut unsupported_size);
        expect_trim_rejected(
            unsupported_size,
            super::OperationFailureCode::UnsupportedXciProfile,
        );

        let (mut capacity_overrun, _) = authenticated_xci(0);
        let capacity_pages = crate::recognition::rom_size_pages(u64::from(capacity_overrun[0x10d]))
            .expect("fixture declares a supported card size");
        let overrun_page = u32::try_from(capacity_pages).expect("supported page count fits u32");
        capacity_overrun[0x118..0x11c].copy_from_slice(&overrun_page.to_le_bytes());
        resign_card_header(&mut capacity_overrun);
        expect_trim_rejected(
            capacity_overrun,
            super::OperationFailureCode::UnsupportedXciProfile,
        );

        let (mut maximum_page, _) = authenticated_xci(0);
        maximum_page[0x118..0x11c].copy_from_slice(&u32::MAX.to_le_bytes());
        resign_card_header(&mut maximum_page);
        expect_trim_rejected(
            maximum_page,
            super::OperationFailureCode::UnsupportedXciProfile,
        );
    }

    #[test]
    fn strict_profile_rejects_ncz_compressed_partition_members() {
        expect_trim_rejected(
            authenticated_compressed_xci(),
            super::OperationFailureCode::UnsupportedXciProfile,
        );
    }

    #[test]
    fn strict_profile_checks_declared_root_padding_and_nested_hfs_hashes() {
        let (mut root_padding, _) = authenticated_xci(0);
        let root = usize::try_from(u64::from_le_bytes(
            root_padding[0x130..0x138]
                .try_into()
                .expect("root offset field"),
        ))
        .expect("synthetic root offset fits usize");
        let declared_length = usize::try_from(u64::from_le_bytes(
            root_padding[0x138..0x140]
                .try_into()
                .expect("root header length field"),
        ))
        .expect("synthetic root header fits usize");
        root_padding[root + declared_length - 2] = 1;
        resign_card_header(&mut root_padding);
        expect_trim_rejected(root_padding, super::OperationFailureCode::InvalidXciImage);

        let (mut overlapping_partitions, _) = authenticated_xci(0);
        let (normal_record, _) = root_member(&overlapping_partitions, "normal");
        overlapping_partitions[normal_record..normal_record + 8].fill(0);
        refresh_root_digest_and_signature(&mut overlapping_partitions);
        expect_trim_rejected(
            overlapping_partitions,
            super::OperationFailureCode::InvalidXciImage,
        );

        let (mut out_of_bounds_partition, _) = authenticated_xci(0);
        let (update_record, _) = root_member(&out_of_bounds_partition, "update");
        out_of_bounds_partition[update_record..update_record + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        refresh_root_digest_and_signature(&mut out_of_bounds_partition);
        expect_trim_rejected(
            out_of_bounds_partition,
            super::OperationFailureCode::InvalidXciImage,
        );

        let (mut root_hash, _) = authenticated_xci(0);
        let (update_record, _) = root_member(&root_hash, "update");
        root_hash[update_record + 20..update_record + 24].fill(0);
        refresh_root_digest_and_signature(&mut root_hash);
        expect_trim_rejected(root_hash, super::OperationFailureCode::InvalidXciImage);

        let (mut partition_hash, _) = authenticated_xci(0);
        let (secure_record, secure_start) = root_member(&partition_hash, "secure");
        let nested_record = secure_start + 16;
        partition_hash[nested_record + 32] ^= 1;
        let hashed_size = usize::try_from(u32::from_le_bytes(
            partition_hash[secure_record + 20..secure_record + 24]
                .try_into()
                .expect("secure partition hash size"),
        ))
        .expect("partition hash size fits usize");
        let secure_digest =
            Sha256::digest(&partition_hash[secure_start..secure_start + hashed_size]);
        partition_hash[secure_record + 32..secure_record + 64].copy_from_slice(&secure_digest);
        refresh_root_digest_and_signature(&mut partition_hash);
        expect_trim_rejected(partition_hash, super::OperationFailureCode::InvalidXciImage);
    }

    #[test]
    fn staged_xci_trim_validation_rejects_a_changed_retained_prefix() {
        let root = tempfile::tempdir().expect("create staged-output test root");
        let (image, endpoint) = authenticated_xci(0x800);
        let source = root.path().join("source.xci");
        let destination = root.path().join("output.xci");
        let workspace = root.path().join("workspace");
        fs::create_dir(&workspace).expect("create publication workspace");
        fs::write(&source, &image).expect("write authenticated synthetic XCI");
        let plan = plan_xci_trim_with_key(
            XciTrimRequest::new(&source, &destination, &workspace, "unused-key-path"),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan XCI trim");
        let stage_path = root.path().join("mutated-stage.xci");
        let mut staged_bytes = image[..endpoint].to_vec();
        staged_bytes[0x300] ^= 1;
        fs::write(&stage_path, staged_bytes).expect("write changed retained prefix");
        let mut staged = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&stage_path)
            .expect("open stage for validation");

        assert_eq!(
            super::validate_xci_trim_staged_output(
                &mut staged,
                plan.xci_trim.as_ref().expect("typed trim plan"),
                &OperationSession::new(),
            ),
            Err(super::OperationFailureCode::ValidationFailed)
        );
        assert!(!destination.exists());
    }

    #[test]
    fn both_execution_entry_points_complete_the_noop_and_publishing_dispositions() {
        let root = tempfile::tempdir().expect("create synthetic trim root");
        let (already_image, _) = authenticated_xci(0);
        let already_source = root.path().join("already.xci");
        fs::write(&already_source, already_image).expect("write already-trimmed XCI");
        let already_plan = plan_xci_trim_with_key(
            XciTrimRequest::new(
                &already_source,
                &already_source,
                &already_source,
                "unused-key-path",
            ),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan no-op disposition");
        let no_op = super::execute_operation_with_cancellation(
            already_plan,
            &OperationSession::new(),
            &CancellationHandle::new(),
        );
        assert_eq!(no_op.outcome(), Some(OperationOutcome::AlreadyTrimmed));

        let (trim_image, endpoint) = authenticated_xci(0x800);
        let trim_source = root.path().join("trim.xci");
        let destination = root.path().join("trimmed.xci");
        let workspace = root.path().join("trim-workspace");
        fs::create_dir(&workspace).expect("create trim workspace");
        fs::write(&trim_source, &trim_image).expect("write source requiring trim");
        let trim_plan = plan_xci_trim_with_key(
            XciTrimRequest::new(&trim_source, &destination, &workspace, "unused-key-path"),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan publishing disposition");
        let cancellation = CancellationHandle::new();
        let trimmed = super::execute_operation_with_cancellation(
            trim_plan,
            &OperationSession::new(),
            &cancellation,
        );
        assert_eq!(trimmed.state(), crate::JobState::Succeeded);
        assert_eq!(trimmed.outcome(), Some(OperationOutcome::Trimmed));
        assert_eq!(
            fs::read(destination).expect("read trimmed output"),
            trim_image[..endpoint]
        );
    }

    #[test]
    fn execution_rejects_a_disposition_that_conflicts_with_publication_authority() {
        let root = tempfile::tempdir().expect("create synthetic trim root");
        let (already_image, _) = authenticated_xci(0);
        let already_source = root.path().join("already.xci");
        fs::write(&already_source, already_image).expect("write already-trimmed XCI");
        let mut already_plan = plan_xci_trim_with_key(
            XciTrimRequest::new(
                &already_source,
                root.path().join("unused-output"),
                root.path().join("unused-workspace"),
                "unused-key-path",
            ),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan no-op disposition");
        already_plan.xci_trim.as_mut().unwrap().disposition = XciTrimDisposition::Trimmed;
        let no_op = super::execute_operation(already_plan, &OperationSession::new());
        assert_eq!(
            no_op.failure().map(|failure| failure.code()),
            Some(super::OperationFailureCode::StalePlan)
        );

        let (trim_image, _) = authenticated_xci(0x800);
        let trim_source = root.path().join("trim.xci");
        let destination = root.path().join("trimmed.xci");
        let workspace = root.path().join("trim-workspace");
        fs::create_dir(&workspace).expect("create publication workspace");
        fs::write(&trim_source, trim_image).expect("write source requiring trim");
        let mut trim_plan = plan_xci_trim_with_key(
            XciTrimRequest::new(&trim_source, &destination, &workspace, "unused-key-path"),
            CancellationHandle::new(),
            test_key(),
        )
        .expect("plan publishing disposition");
        trim_plan.xci_trim.as_mut().unwrap().disposition = XciTrimDisposition::AlreadyTrimmed;
        let cancelled = CancellationHandle::new();
        let publishing = super::execute_operation_with_cancellation(
            trim_plan,
            &OperationSession::new(),
            &cancelled,
        );
        assert_eq!(
            publishing.failure().map(|failure| failure.code()),
            Some(super::OperationFailureCode::StalePlan)
        );
        assert!(!destination.exists());
    }
}

/// Describes one byte-preserving regular-file copy operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyThroughRequest {
    source: PathBuf,
    destination: PathBuf,
    workspace: PathBuf,
    workspace_selection: WorkspaceSelection,
    conflict_policy: ConflictPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkspaceSelection {
    Explicit,
    HostDefault,
}

/// Identifies the staging location selected by an immutable copy-through plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum StagingStrategy {
    /// The operation uses the host-provided workspace on the qualified destination volume.
    HostWorkspace,
    /// The operation uses a workspace explicitly selected for this request.
    ExplicitWorkspace,
    /// The host workspace could not be qualified on the destination volume, so staging uses the
    /// selected destination's existing anchor on the same filesystem. When one safe final
    /// directory is missing, this anchor is its creation parent and execution creates that
    /// directory before staging begins.
    DestinationLocalFallback,
}

impl CopyThroughRequest {
    /// Creates a copy request with an explicit source, destination, and staging workspace.
    ///
    /// The workspace is an explicit staging location on the same filesystem
    /// as the destination directory. If its final directory is missing and its
    /// parent is stable, execution may create that directory; no fallback
    /// workspace is selected. The default policy refuses to replace a different file.
    pub fn new(
        source: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
    ) -> Self {
        Self {
            source: source.into(),
            destination: destination.into(),
            workspace: workspace.into(),
            workspace_selection: WorkspaceSelection::Explicit,
            conflict_policy: ConflictPolicy::Fail,
        }
    }

    /// Creates a request using the host's non-persistent default staging workspace.
    ///
    /// The host supplies its platform-appropriate cache or temporary directory.
    /// The path is carried only by this request and its plan; NSCB does not store
    /// it in global or application configuration. Use with_workspace_override
    /// to select a different workspace for one request.
    pub fn with_host_default_workspace(
        source: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
    ) -> Self {
        let mut request = Self::new(source, destination, workspace);
        request.workspace_selection = WorkspaceSelection::HostDefault;
        request
    }

    /// Selects an explicit workspace for this request instead of its host default.
    #[must_use]
    pub fn with_workspace_override(mut self, workspace: impl Into<PathBuf>) -> Self {
        self.workspace = workspace.into();
        self.workspace_selection = WorkspaceSelection::Explicit;
        self
    }

    /// Selects the destination behavior that the plan records and execution enforces.
    #[must_use]
    pub fn with_conflict_policy(mut self, policy: ConflictPolicy) -> Self {
        self.conflict_policy = policy;
        self
    }
}

/// Selects the validation rules used by multi-content Build and Split operations.
///
/// One profile applies to every source package and output group. Program-only
/// operations remain the default. The Application profile requires a key file.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MultiContentProfile {
    /// Accepts clear Program NCA members grouped by ProgramId.
    ProgramOnly,
    /// Accepts rights-free base Applications with one Meta and one Program NCA.
    /// One Control NCA may be included when its CNMT relationship and integrity qualify.
    RightsFreeBaseApplicationV1,
}

/// Describes a request to combine PFS0 members that match the selected profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultiContentBuildRequest {
    sources: Vec<PathBuf>,
    destination: PathBuf,
    workspace: PathBuf,
    conflict_policy: ConflictPolicy,
    profile: MultiContentProfile,
    key_file: Option<PathBuf>,
}

impl MultiContentBuildRequest {
    /// Creates a Build request from one or more source package paths.
    ///
    /// The request defaults to `ProgramOnly`. Use `with_profile` to select the
    /// rights-free Application profile and `with_key_file` to supply its keys.
    /// The output is a newly composed PFS0 package, not an NSP reconstruction.
    pub fn new(
        sources: impl IntoIterator<Item = impl Into<PathBuf>>,
        destination: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
    ) -> Self {
        Self {
            sources: sources.into_iter().map(Into::into).collect(),
            destination: destination.into(),
            workspace: workspace.into(),
            conflict_policy: ConflictPolicy::Fail,
            profile: MultiContentProfile::ProgramOnly,
            key_file: None,
        }
    }

    /// Selects the profile applied to every source package and content group.
    #[must_use]
    pub fn with_profile(mut self, profile: MultiContentProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Supplies the resolved key file required by the Application profile.
    #[must_use]
    pub fn with_key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.key_file = Some(path.into());
        self
    }

    /// Selects how an existing output is handled.
    #[must_use]
    pub fn with_conflict_policy(mut self, policy: ConflictPolicy) -> Self {
        self.conflict_policy = policy;
        self
    }
}

/// Rebuilds one Program NCA from a complete standalone extraction manifest
/// and writes it as the only member of a PFS0.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepackRequest {
    manifest: PathBuf,
    destination: PathBuf,
    workspace: PathBuf,
    key_file: PathBuf,
    conflict_policy: ConflictPolicy,
}

impl RepackRequest {
    /// Creates a request for a complete Program manifest and header-key file.
    pub fn new(
        manifest: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
        key_file: impl Into<PathBuf>,
    ) -> Self {
        Self {
            manifest: manifest.into(),
            destination: destination.into(),
            workspace: workspace.into(),
            key_file: key_file.into(),
            conflict_policy: ConflictPolicy::Fail,
        }
    }

    /// Sets the conflict policy for an existing PFS0 destination.
    #[must_use]
    pub fn with_conflict_policy(mut self, policy: ConflictPolicy) -> Self {
        self.conflict_policy = policy;
        self
    }
}

/// Describes a request to split supported PFS0 members into component packages.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultiContentSplitRequest {
    source: PathBuf,
    destination_directory: PathBuf,
    workspace: PathBuf,
    conflict_policy: ConflictPolicy,
    profile: MultiContentProfile,
    key_file: Option<PathBuf>,
}

impl MultiContentSplitRequest {
    /// Creates a Split request whose destination is one published directory.
    ///
    /// The request defaults to `ProgramOnly`. Use `with_profile` to select the
    /// rights-free Application profile and `with_key_file` to supply its keys.
    /// The directory is staged and published as one operation unit.
    pub fn new(
        source: impl Into<PathBuf>,
        destination_directory: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
    ) -> Self {
        Self {
            source: source.into(),
            destination_directory: destination_directory.into(),
            workspace: workspace.into(),
            conflict_policy: ConflictPolicy::Fail,
            profile: MultiContentProfile::ProgramOnly,
            key_file: None,
        }
    }

    /// Selects the profile used to validate and split every content group.
    #[must_use]
    pub fn with_profile(mut self, profile: MultiContentProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Supplies the resolved key file required by the Application profile.
    #[must_use]
    pub fn with_key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.key_file = Some(path.into());
        self
    }

    /// Selects how an existing output directory is handled.
    #[must_use]
    pub fn with_conflict_policy(mut self, policy: ConflictPolicy) -> Self {
        self.conflict_policy = policy;
        self
    }
}

/// The terminal state of a synchronous operation job.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JobState {
    /// The operation reached a validated publication outcome.
    Succeeded,
    /// The operation did not reach a validated publication outcome.
    Failed,
    /// Independent items completed with both authoritative successes and failures.
    CompletedWithIssues,
    /// The host cancelled the operation before promotion or result finalization began.
    Cancelled,
}

/// Describes the publication outcome reached by an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationOutcome {
    /// A destination was published or replaced with the planned source bytes.
    Copied,
    /// A canonical Split bundle and its source-backed receipt were committed.
    SplitCreated,
    /// The destination was already proven byte-identical to the planned source.
    AlreadyUpToDate,
    /// An existing destination was deliberately left unchanged by `skip`.
    Skipped,
    /// A structurally validated multi-content package was built and published.
    Built,
    /// Component packages were split and published as one directory.
    Split,
    /// A validated Program NCA tree and manifest were published as one directory.
    Extracted,
    /// One rebuilt Program NCA was published inside a PFS0 container.
    Repacked,
    /// A qualified secure-partition member set was published as an NSP.
    Converted,
    /// A qualified NSP was compressed into a standard NSZ artifact.
    Compressed,
    /// A standard NSZ artifact was reconstructed as a qualified NSP.
    Decompressed,
    /// The authenticated valid-data prefix was published as a trimmed XCI.
    Trimmed,
    /// The source already ended at its authenticated valid-data endpoint.
    AlreadyTrimmed,
}

/// Stable identity of the operation represented by an immutable plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationKind {
    /// Byte-preserving copy through.
    CopyThrough,
    /// Deterministic composition of supported PFS0 Program content.
    MultiContentBuild,
    /// Separation of a supported package by byte-derived ProgramId.
    MultiContentSplit,
    /// Extraction of a qualified native Program NCA into a bundle directory.
    Extract,
    /// Conversion of a qualified base Application XCI into an NSP.
    XciToNsp,
    /// Compression of a qualified base Application XCI into an XCZ.
    XciToXcz,
    /// Compression of a qualified base Application NSP into an NSZ.
    NspToNsz,
    /// Reconstruction of a qualified base Application NSP from an NSZ.
    NszToNsp,
    /// Reconstruction of a rights-free base Application XCZ as an XCI.
    XczToXci,
    /// Reconstruction of one complete standalone Program manifest as a PFS0.
    Repack,
    /// Removal of an authenticated all-0xFF XCI suffix.
    XciTrim,
}

/// A stable category for planning, execution, and publication failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationFailureCode {
    /// An independent batch contained no item selection.
    EmptyBatch,
    /// Input resolution found no usable files for a selected input.
    EmptySelection,
    /// Two independent items resolve the same logical input identity.
    DuplicateInput,
    /// A PFS0 package contains duplicate ProgramId/content-index identity.
    DuplicateContentMember,
    /// A package contains malformed or insufficiently validated content bytes.
    InvalidContentPackage,
    /// The standalone repack manifest is malformed.
    InvalidRepackManifest,
    /// The destination does not match the format required by the operation.
    InvalidDestination,
    /// The manifest does not select the supported standalone Program profile.
    UnsupportedRepackProfile,
    /// The manifest declares a selected rather than complete Program tree.
    IncompleteRepackManifest,
    /// A payload listed by the complete manifest is missing.
    MissingRepackPayload,
    /// A payload no longer matches the evidence captured by planning.
    RepackPayloadChanged,
    /// The requested NSP-to-NSZ compression level is outside the supported range.
    InvalidCompressionLevel,
    /// A package uses a content profile that this operation does not support.
    UnsupportedContentProfile,
    /// Package member ownership cannot be established from supported byte evidence.
    AmbiguousContentGrouping,
    /// The source is not a structurally valid XCI image.
    InvalidXciImage,
    /// The XCI or its members do not match the conversion profile.
    UnsupportedXciProfile,
    /// The key file could not be opened or read as a regular file.
    KeyFileUnavailable,
    /// The key file is malformed or contains conflicting recognized keys.
    KeyFileMalformed,
    /// A required key is missing from the key file.
    RequiredKeyMissing,
    /// The key file changed after the plan was created.
    KeyFileChanged,
    /// Key material and encrypted section data failed an integrity check.
    KeyOrSectionIntegrityFailure,
    /// The invocation's public XCI verification key could not be read.
    XciVerificationKeyUnavailable,
    /// The public XCI verification key is malformed or has unsupported parameters.
    XciVerificationKeyMalformed,
    /// The public key does not match the fixed production verification identity.
    XciVerificationKeyIdentityMismatch,
    /// The public verification key file changed while it was read.
    XciVerificationKeyChanged,
    /// The inputs do not establish at least two distinct logical ProgramId groups.
    InsufficientContentEvidence,
    /// A bounded parser or operation metadata limit was exceeded.
    ResourceLimitExceeded,
    /// Two independent items map to colliding destination identities.
    DestinationCollision,
    /// The source path is missing, unreadable, or not a regular file.
    SourceUnavailable,
    /// Copy-through does not accept physical members or directories resolved as Split inputs.
    SplitInputUnsupported,
    /// Source bytes do not qualify for the requested legacy Split layout.
    UnsupportedSplitLayout,
    /// A source changed after the immutable plan was made.
    SourceChanged,
    /// The source length cannot be represented by the qualified Split profile.
    SplitSourceSizeUnsupported,
    /// Split cannot replace a different existing bundle on the qualified profile.
    SplitReplacementUnsupported,
    /// The host-owned Split trust store could not confirm its durable state.
    #[serde(rename = "split_state_unavailable")]
    SplitTrustUnavailable,
    /// A requested path no longer resolves to the path captured by the plan.
    StalePlan,
    /// The workspace is unavailable, unsafe, or not a directory.
    WorkspaceUnavailable,
    /// The destination path or its parent is unavailable or unsafe.
    DestinationUnavailable,
    /// A destination exists and the selected policy does not permit replacing it.
    DestinationConflict,
    /// The destination changed from the baseline captured by the plan.
    DestinationChanged,
    /// A required path aliases another operation input or output unsafely.
    UnsafePath,
    /// The host platform cannot prove the filesystem guarantees required by this operation.
    UnsupportedCapability,
    /// The workspace volume cannot safely hold the planned staging and recovery data.
    InsufficientStorage,
    /// Another operation is already active in the same shared session.
    #[serde(rename = "operation_session_busy")]
    Busy,
    /// Another operation holds the coordination lock for this destination.
    DestinationBusy,
    /// The session already has a live semantic-event consumer, or a
    /// subscription was attempted while an execution was active.
    #[serde(rename = "event_consumer_unavailable")]
    EventConsumerUnavailable,
    /// The shared operation session could not be accessed safely.
    #[serde(rename = "operation_session_unavailable")]
    SessionUnavailable,
    /// The host explicitly cancelled this operation before promotion began.
    Cancelled,
    /// Staging could not be written or synchronized.
    WriteFailed,
    /// The staged file did not independently match the planned source.
    #[serde(rename = "staged_output_invalid")]
    ValidationFailed,
    /// The filesystem could not atomically promote the validated staging file.
    PublicationFailed,
    /// The destination state is uncertain; publication could not be confirmed.
    PublicationUncertain,
    /// Execution ended with an artifact retained because safe removal could not be proven.
    CleanupIncomplete,
    /// A host could not durably checkpoint an independent item.
    CheckpointFailed,
}

impl OperationFailureCode {
    /// Returns the canonical machine-readable name used by serialization and display.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyBatch => "empty_batch",
            Self::EmptySelection => "empty_selection",
            Self::DuplicateInput => "duplicate_input",
            Self::DuplicateContentMember => "duplicate_content_member",
            Self::InvalidContentPackage => "invalid_content_package",
            Self::InvalidRepackManifest => "invalid_repack_manifest",
            Self::InvalidDestination => "invalid_destination",
            Self::UnsupportedRepackProfile => "unsupported_repack_profile",
            Self::IncompleteRepackManifest => "incomplete_repack_manifest",
            Self::MissingRepackPayload => "missing_repack_payload",
            Self::RepackPayloadChanged => "repack_payload_changed",
            Self::InvalidCompressionLevel => "invalid_compression_level",
            Self::UnsupportedContentProfile => "unsupported_content_profile",
            Self::AmbiguousContentGrouping => "ambiguous_content_grouping",
            Self::InvalidXciImage => "invalid_xci_image",
            Self::UnsupportedXciProfile => "unsupported_xci_profile",
            Self::KeyFileUnavailable => "key_file_unavailable",
            Self::KeyFileMalformed => "key_file_malformed",
            Self::RequiredKeyMissing => "required_key_missing",
            Self::KeyFileChanged => "key_file_changed",
            Self::KeyOrSectionIntegrityFailure => "key_or_section_integrity_failure",
            Self::XciVerificationKeyUnavailable => "xci_verification_key_unavailable",
            Self::XciVerificationKeyMalformed => "xci_verification_key_malformed",
            Self::XciVerificationKeyIdentityMismatch => "xci_verification_key_identity_mismatch",
            Self::XciVerificationKeyChanged => "xci_verification_key_changed",
            Self::InsufficientContentEvidence => "insufficient_content_evidence",
            Self::ResourceLimitExceeded => "resource_limit_exceeded",
            Self::DestinationCollision => "destination_collision",
            Self::SourceUnavailable => "source_unavailable",
            Self::SplitInputUnsupported => "split_input_unsupported",
            Self::UnsupportedSplitLayout => "unsupported_split_layout",
            Self::SourceChanged => "source_changed",
            Self::SplitSourceSizeUnsupported => "split_source_size_unsupported",
            Self::SplitReplacementUnsupported => "split_replacement_unsupported",
            Self::SplitTrustUnavailable => "split_state_unavailable",
            Self::StalePlan => "stale_plan",
            Self::WorkspaceUnavailable => "workspace_unavailable",
            Self::DestinationUnavailable => "destination_unavailable",
            Self::DestinationConflict => "destination_conflict",
            Self::DestinationChanged => "destination_changed",
            Self::UnsafePath => "unsafe_path",
            Self::UnsupportedCapability => "unsupported_capability",
            Self::InsufficientStorage => "insufficient_storage",
            Self::Busy => "operation_session_busy",
            Self::DestinationBusy => "destination_busy",
            Self::EventConsumerUnavailable => "event_consumer_unavailable",
            Self::SessionUnavailable => "operation_session_unavailable",
            Self::Cancelled => "cancelled",
            Self::WriteFailed => "write_failed",
            Self::ValidationFailed => "staged_output_invalid",
            Self::PublicationFailed => "publication_failed",
            Self::PublicationUncertain => "publication_uncertain",
            Self::CleanupIncomplete => "cleanup_incomplete",
            Self::CheckpointFailed => "checkpoint_failed",
        }
    }
}

impl fmt::Display for OperationFailureCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A sanitized planning error that does not include host paths or OS diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationError {
    code: OperationFailureCode,
}

impl OperationError {
    pub(crate) fn new(code: OperationFailureCode) -> Self {
        Self { code }
    }

    /// Returns the stable category for this planning error.
    pub const fn code(&self) -> OperationFailureCode {
        self.code
    }
}

impl fmt::Display for OperationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.as_str())
    }
}

impl std::error::Error for OperationError {}

/// A sanitized diagnostic attached to an operation result.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct OperationFailure {
    code: OperationFailureCode,
}

impl OperationFailure {
    fn new(code: OperationFailureCode) -> Self {
        Self { code }
    }

    /// Returns the stable category for this operation failure.
    pub const fn code(&self) -> OperationFailureCode {
        self.code
    }
}

impl fmt::Display for OperationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.as_str())
    }
}

/// A recorded operation milestone, in the order it was reached.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationMilestone {
    /// The caller resolved and inspected an immutable plan.
    Planned,
    /// Execution acquired admission in its shared session.
    Executing,
    /// The staged output or existing destination matched independent plan evidence.
    Validated,
    /// Atomic promotion made the validated output visible at its destination.
    Published,
    /// An exclusively reserved FAT32 destination became visible before its
    /// contents were complete.
    ProvisionalOutputVisible,
    /// The host trust store confirmed the receipt for the published Split set.
    ReceiptCommitted,
    /// Execution stopped with a typed failure.
    Failed,
    /// Execution stopped after explicit host cancellation.
    Cancelled,
    /// One or more filesystem artifacts were retained because safe removal could not be proven.
    CleanupIncomplete,
}

/// Describes how far a direct FAT32 Split publication progressed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitPublicationState {
    /// The final bundle directory was not observed as created by this operation.
    NotVisible,
    /// The reserved bundle is visible and may contain incomplete files.
    VisibleIncomplete,
    /// The manifest and payload passed verification, but no receipt is confirmed.
    CompleteUnreceipted,
    /// Receipt commit or final output verification could not be confirmed.
    ReceiptUncertain,
    /// The exact output passed source-backed verification with an active receipt.
    SourceBackedQualified,
}

/// Describes what the operation can establish about the active receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitReceiptAttribution {
    /// Receipt lookup or issuance was not attempted.
    NotAttempted,
    /// An active matching receipt existed before this operation's issue call.
    ExistingActiveReceipt,
    /// A matching receipt was confirmed during the serialized issue callback.
    /// The trust-store API does not distinguish this writer from a concurrent writer.
    ConfirmedAfterIssueAttempt,
    /// The operation cannot determine whether a matching receipt is active.
    Uncertain,
}

/// The result of executing one immutable operation plan.
fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationResult {
    state: JobState,
    outcome: Option<OperationOutcome>,
    failure: Option<OperationFailure>,
    cleanup_warning: Option<OperationFailure>,
    milestones: Vec<OperationMilestone>,
    cleanup_artifact_retained: bool,
    #[serde(skip_serializing_if = "is_false")]
    retained_storage_unknown: bool,
    /// Retained bytes derived from this result's immutable artifact inventory.
    #[serde(skip_serializing_if = "Option::is_none")]
    retained_storage_bytes: Option<u64>,
    artifacts: Vec<OperationArtifact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    split_output: Option<SplitOutputPaths>,
    #[serde(skip_serializing_if = "Option::is_none")]
    split_receipt_commit: Option<SplitReceiptCommitState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    split_publication_state: Option<SplitPublicationState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    split_receipt_attribution: Option<SplitReceiptAttribution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    split_archive_attribute_status: Option<crate::split_finalization::SplitArchiveAttributeStatus>,
}

impl OperationResult {
    /// Returns the terminal job state.
    pub const fn state(&self) -> JobState {
        self.state
    }

    /// Returns the publication outcome, if one was reached.
    ///
    /// A publication outcome may accompany `CleanupIncomplete` when the
    /// destination was published but a staging artifact had to be preserved.
    pub const fn outcome(&self) -> Option<OperationOutcome> {
        self.outcome
    }

    /// Returns the typed failure, if execution did not succeed.
    pub const fn failure(&self) -> Option<&OperationFailure> {
        self.failure.as_ref()
    }

    /// Returns a cleanup warning when an artifact was retained after execution.
    ///
    /// A cleanup warning does not change a validated publication outcome from
    /// `Succeeded` to `Failed`.
    pub const fn cleanup_warning(&self) -> Option<&OperationFailure> {
        self.cleanup_warning.as_ref()
    }

    /// Returns the milestones recorded during execution.
    pub fn milestones(&self) -> &[OperationMilestone] {
        &self.milestones
    }

    /// Reports whether an artifact was retained or its state could not be proven safe to remove.
    pub const fn cleanup_artifact_retained(&self) -> bool {
        self.cleanup_artifact_retained
    }

    /// Returns paths and observed metadata for operation-owned artifacts.
    ///
    /// Retained artifacts must be reconciled using their reported role and
    /// identity. A path prefix alone does not establish ownership.
    /// An `UncertainEntry` may carry complete identity and content evidence
    /// even when it is not retained. Inspect the artifact fields and
    /// [`OperationArtifact::retained`] rather than assuming that the role means
    /// every field is unknown or that the operation owns the entry.
    /// An `UncertainEntry` can be either retained or unretained. A complete
    /// alias evidence record with `retained() == false` describes the object
    /// actually linked but does not claim that it matches the object observed
    /// before linking. Check both the retained flag and the evidence fields.
    pub fn artifacts(&self) -> &[OperationArtifact] {
        &self.artifacts
    }

    /// Returns true when the retained byte count cannot be established.
    pub const fn retained_storage_unknown(&self) -> bool {
        self.retained_storage_unknown
    }

    /// Returns the outer bundle and inner canonical Split paths for Split jobs.
    pub const fn split_output_paths(&self) -> Option<&SplitOutputPaths> {
        self.split_output.as_ref()
    }

    /// Returns the receipt-commit state for Split jobs.
    pub const fn split_receipt_commit_state(&self) -> Option<SplitReceiptCommitState> {
        self.split_receipt_commit
    }

    /// Returns the direct FAT32 publication state when the operation used that protocol.
    pub const fn split_publication_state(&self) -> Option<SplitPublicationState> {
        self.split_publication_state
    }

    /// Returns the receipt attribution when the operation used direct FAT32 publication.
    pub const fn split_receipt_attribution(&self) -> Option<SplitReceiptAttribution> {
        self.split_receipt_attribution
    }

    /// Returns the archive-attribute result recorded by direct FAT32 publication.
    pub const fn split_archive_attribute_status(
        &self,
    ) -> Option<crate::split_finalization::SplitArchiveAttributeStatus> {
        self.split_archive_attribute_status
    }

    /// Adds the direct FAT32 state that the transaction can establish at completion.
    pub(crate) fn with_direct_split_state(
        mut self,
        publication_state: SplitPublicationState,
        receipt_attribution: SplitReceiptAttribution,
    ) -> Self {
        self.split_publication_state = Some(publication_state);
        self.split_receipt_attribution = Some(receipt_attribution);
        self
    }

    pub(crate) fn with_split_archive_attribute_status(
        mut self,
        status: Option<crate::split_finalization::SplitArchiveAttributeStatus>,
    ) -> Self {
        self.split_archive_attribute_status = status;
        self
    }

    pub(crate) fn split_success(
        outcome: OperationOutcome,
        mut milestones: Vec<OperationMilestone>,
        output: SplitOutputPaths,
        receipt_commit: SplitReceiptCommitState,
        cleanup_artifact_retained: bool,
        retained_storage_unknown: bool,
        artifacts: Vec<OperationArtifact>,
    ) -> Self {
        if cleanup_artifact_retained {
            milestones.push(OperationMilestone::CleanupIncomplete);
        }
        let result = Self {
            state: JobState::Succeeded,
            outcome: Some(outcome),
            failure: None,
            cleanup_warning: cleanup_artifact_retained
                .then(|| OperationFailure::new(OperationFailureCode::CleanupIncomplete)),
            milestones,
            cleanup_artifact_retained,
            retained_storage_unknown,
            retained_storage_bytes: None,
            artifacts,
            split_output: Some(output),
            split_receipt_commit: Some(receipt_commit),
            split_publication_state: None,
            split_receipt_attribution: None,
            split_archive_attribute_status: None,
        };
        result.with_retained_storage_summary()
    }

    pub(crate) fn split_failure(
        code: OperationFailureCode,
        mut milestones: Vec<OperationMilestone>,
        output: SplitOutputPaths,
        receipt_commit: SplitReceiptCommitState,
        cleanup_artifact_retained: bool,
        retained_storage_unknown: bool,
        artifacts: Vec<OperationArtifact>,
    ) -> Self {
        let state = if code == OperationFailureCode::Cancelled {
            milestones.push(OperationMilestone::Cancelled);
            JobState::Cancelled
        } else {
            milestones.push(OperationMilestone::Failed);
            JobState::Failed
        };
        if cleanup_artifact_retained {
            milestones.push(OperationMilestone::CleanupIncomplete);
        }
        let result = Self {
            state,
            outcome: None,
            failure: Some(OperationFailure::new(code)),
            cleanup_warning: cleanup_artifact_retained
                .then(|| OperationFailure::new(OperationFailureCode::CleanupIncomplete)),
            milestones,
            cleanup_artifact_retained,
            retained_storage_unknown,
            retained_storage_bytes: None,
            artifacts,
            split_output: Some(output),
            split_receipt_commit: Some(receipt_commit),
            split_publication_state: None,
            split_receipt_attribution: None,
            split_archive_attribute_status: None,
        };
        result.with_retained_storage_summary()
    }

    /// Returns the known bytes retained beyond the published destination.
    ///
    /// File identities are deduplicated because a successfully published file
    /// may share an inode with its retained staging name. A published identity
    /// is excluded only when the destination path is positively verified to
    /// still identify that inode. `None` means a retained data file lacks
    /// enough identity or size evidence, retained storage has no per-file
    /// evidence, or Split artifact enumeration is incomplete.
    /// Incomplete enumeration returns `None` because unobserved entries could
    /// change the total.
    /// Unretained evidence records contribute no bytes. This includes a
    /// path-linked competitor alias that has a complete alias identity and
    /// digest but does not match the competitor observed before linking.
    pub fn retained_storage_bytes(&self) -> Option<u64> {
        self.retained_storage_bytes
    }

    fn with_retained_storage_summary(mut self) -> Self {
        let retained_storage_bytes = self.calculate_retained_storage_bytes();
        self.retained_storage_unknown |= retained_storage_bytes.is_none();
        self.retained_storage_bytes = retained_storage_bytes;
        self
    }

    fn calculate_retained_storage_bytes(&self) -> Option<u64> {
        if self.retained_storage_unknown
            || self.cleanup_artifact_retained && self.artifacts.is_empty()
        {
            return None;
        }
        let retained_child_parents = self
            .artifacts
            .iter()
            .filter(|artifact| artifact.retained)
            .filter_map(|artifact| artifact.parent_artifact_id)
            .collect::<std::collections::BTreeSet<_>>();
        if self.artifacts.iter().any(|artifact| {
            artifact.retained
                && matches!(
                    artifact.role,
                    OperationArtifactRole::WorkspaceDirectory
                        | OperationArtifactRole::PrivateStagingDirectory
                        | OperationArtifactRole::ProvisionalDestination
                )
                && !retained_child_parents.contains(&artifact.artifact_id)
        }) {
            return None;
        }
        let mut identities = std::collections::BTreeSet::new();
        let published_identities = self
            .artifacts
            .iter()
            .filter(|artifact| {
                artifact.role == OperationArtifactRole::PublishedDestination
                    && artifact.path_identity_matches == Some(true)
            })
            .filter_map(|artifact| {
                let recorded_identity = artifact.device.zip(artifact.inode)?;
                let current_path_identity = artifact.path_device.zip(artifact.path_inode)?;
                (recorded_identity == current_path_identity).then_some(recorded_identity)
            })
            .collect::<std::collections::BTreeSet<_>>();
        let mut total = 0_u64;
        for artifact in self.artifacts.iter().filter(|artifact| {
            artifact.retained
                && matches!(
                    artifact.role,
                    OperationArtifactRole::StagedOutput
                        | OperationArtifactRole::SplitTransactionJournal
                        | OperationArtifactRole::PrivateMemberSpool
                        | OperationArtifactRole::DestinationBackup
                        | OperationArtifactRole::DisplacedDestination
                        | OperationArtifactRole::UncertainEntry
                )
        }) {
            let length = artifact.length?;
            let identity = (artifact.device?, artifact.inode?);
            if !published_identities.contains(&identity) && identities.insert(identity) {
                total = total.checked_add(length)?;
            }
        }
        Some(total)
    }
}

#[cfg(test)]
mod incomplete_retained_storage_tests {
    use super::*;

    #[test]
    fn retained_storage_is_unknown_when_only_a_retained_staging_directory_is_inventoried() {
        let result = OperationResult {
            state: JobState::Failed,
            outcome: None,
            failure: Some(OperationFailure::new(
                OperationFailureCode::PublicationUncertain,
            )),
            cleanup_warning: Some(OperationFailure::new(
                OperationFailureCode::CleanupIncomplete,
            )),
            milestones: Vec::new(),
            cleanup_artifact_retained: true,
            retained_storage_unknown: false,
            retained_storage_bytes: None,
            artifacts: vec![OperationArtifact {
                artifact_id: 1,
                parent_artifact_id: None,
                relative_name: std::path::PathBuf::from("staging"),
                parent_device: Some(1),
                parent_inode: Some(2),
                parent_identity_matches: Some(true),
                role: OperationArtifactRole::PrivateStagingDirectory,
                path: std::path::PathBuf::from("/private/staging"),
                device: Some(1),
                inode: Some(3),
                length: None,
                sha256: None,
                recorded_length: None,
                recorded_sha256: None,
                path_identity_matches: Some(true),
                path_device: Some(1),
                path_inode: Some(3),
                path_length: None,
                retained: true,
            }],
            split_output: None,
            split_receipt_commit: None,
            split_publication_state: None,
            split_receipt_attribution: None,
            split_archive_attribute_status: None,
        }
        .with_retained_storage_summary();

        assert_eq!(result.retained_storage_bytes(), None);
        assert!(result.retained_storage_unknown());
        assert!(
            serde_json::to_value(&result)
                .unwrap()
                .get("retained_storage_bytes")
                .is_none()
        );
        assert_eq!(
            serde_json::to_value(result).unwrap()["retained_storage_unknown"],
            true
        );
    }

    #[test]
    fn retained_storage_is_unknown_when_cleanup_has_no_artifact_inventory() {
        let result =
            super::failed_result(Vec::new(), OperationFailureCode::PublicationUncertain, true);

        assert_eq!(result.retained_storage_bytes(), None);
        assert!(result.retained_storage_unknown());
        assert_eq!(
            serde_json::to_value(result).unwrap()["retained_storage_unknown"],
            true
        );
    }

    #[test]
    fn unknown_retained_storage_is_serialized_when_present() {
        let mut result = OperationResult {
            state: JobState::Failed,
            outcome: None,
            failure: Some(OperationFailure::new(
                OperationFailureCode::PublicationUncertain,
            )),
            cleanup_warning: None,
            milestones: Vec::new(),
            cleanup_artifact_retained: true,
            retained_storage_unknown: true,
            retained_storage_bytes: None,
            artifacts: Vec::new(),
            split_output: None,
            split_receipt_commit: None,
            split_publication_state: None,
            split_receipt_attribution: None,
            split_archive_attribute_status: Some(
                crate::split_finalization::SplitArchiveAttributeStatus::AttributeReadFailed,
            ),
        };

        let document = serde_json::to_value(&result).unwrap();
        assert_eq!(document["retained_storage_unknown"], true);
        assert_eq!(
            document["split_archive_attribute_status"],
            "attribute_read_failed"
        );
        assert!(result.retained_storage_unknown());

        result.retained_storage_unknown = false;
        assert!(
            serde_json::to_value(result)
                .unwrap()
                .get("retained_storage_unknown")
                .is_none()
        );
    }

    #[test]
    fn known_retained_storage_bytes_are_serialized_for_history() {
        let result = OperationResult {
            state: JobState::Failed,
            outcome: None,
            failure: Some(OperationFailure::new(
                OperationFailureCode::PublicationUncertain,
            )),
            cleanup_warning: Some(OperationFailure::new(
                OperationFailureCode::CleanupIncomplete,
            )),
            milestones: Vec::new(),
            cleanup_artifact_retained: true,
            retained_storage_unknown: false,
            retained_storage_bytes: None,
            artifacts: vec![
                OperationArtifact {
                    artifact_id: 1,
                    parent_artifact_id: None,
                    relative_name: std::path::PathBuf::from("staging"),
                    parent_device: Some(1),
                    parent_inode: Some(2),
                    parent_identity_matches: Some(true),
                    role: OperationArtifactRole::PrivateStagingDirectory,
                    path: std::path::PathBuf::from("/private/staging"),
                    device: Some(1),
                    inode: Some(3),
                    length: None,
                    sha256: None,
                    recorded_length: None,
                    recorded_sha256: None,
                    path_identity_matches: Some(true),
                    path_device: Some(1),
                    path_inode: Some(3),
                    path_length: None,
                    retained: true,
                },
                OperationArtifact {
                    artifact_id: 2,
                    parent_artifact_id: Some(1),
                    relative_name: std::path::PathBuf::from("segment"),
                    parent_device: Some(1),
                    parent_inode: Some(3),
                    parent_identity_matches: Some(true),
                    role: OperationArtifactRole::StagedOutput,
                    path: std::path::PathBuf::from("/private/staging/segment"),
                    device: Some(1),
                    inode: Some(4),
                    length: Some(41),
                    sha256: None,
                    recorded_length: Some(41),
                    recorded_sha256: None,
                    path_identity_matches: Some(true),
                    path_device: Some(1),
                    path_inode: Some(4),
                    path_length: Some(41),
                    retained: true,
                },
            ],
            split_output: None,
            split_receipt_commit: None,
            split_publication_state: None,
            split_receipt_attribution: None,
            split_archive_attribute_status: None,
        }
        .with_retained_storage_summary();

        assert_eq!(result.retained_storage_bytes(), Some(41));
        assert!(!result.retained_storage_unknown());
        assert_eq!(
            serde_json::to_value(result).unwrap()["retained_storage_bytes"],
            41
        );
    }
}

/// The purpose of an artifact path created or preserved by an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationArtifactRole {
    /// An explicitly requested workspace created for the operation.
    WorkspaceDirectory,
    /// A private directory containing the operation's temporary files.
    PrivateStagingDirectory,
    /// The file containing validated source bytes before or after publication.
    StagedOutput,
    /// Private file that holds a transformed member before packaging or validation.
    PrivateMemberSpool,
    /// The planned output name after publication.
    PublishedDestination,
    /// An exclusively reserved FAT32 output that remains visible while its
    /// complete manifest and receipt checks are pending.
    ProvisionalDestination,
    /// A durable Split transaction record kept for preservation-only recovery.
    SplitTransactionJournal,
    /// A copy of the destination baseline retained for recovery.
    DestinationBackup,
    /// An entry displaced from the destination during replacement.
    DisplacedDestination,
    /// An entry preserved for reconciliation but not classified as a planned
    /// output, destination, backup, or displaced destination.
    ///
    /// This role covers retained and unretained competitor hard-link aliases
    /// plus genuinely uncertain entries. The role alone does not mean that
    /// every identity or content field is unknown, retained, or attributable
    /// to an earlier observation. Check [`OperationArtifact::retained`] and the
    /// evidence fields to distinguish a retained match from an evidenced alias
    /// that could not be attributed to the object observed before linking.
    ///
    /// Complete evidence does not by itself mean that an entry is retained.
    /// [`OperationArtifact::retained`] distinguishes a retained match from an
    /// unretained alias record, and `retained_storage_bytes()` counts only the
    /// former.
    UncertainEntry,
}

/// A retained or uncertain artifact with evidence useful for reconciliation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationArtifact {
    artifact_id: u64,
    parent_artifact_id: Option<u64>,
    relative_name: PathBuf,
    parent_device: Option<u64>,
    parent_inode: Option<u64>,
    parent_identity_matches: Option<bool>,
    role: OperationArtifactRole,
    path: PathBuf,
    device: Option<u64>,
    inode: Option<u64>,
    length: Option<u64>,
    sha256: Option<Sha256Digest>,
    recorded_length: Option<u64>,
    recorded_sha256: Option<Sha256Digest>,
    path_identity_matches: Option<bool>,
    path_device: Option<u64>,
    path_inode: Option<u64>,
    path_length: Option<u64>,
    retained: bool,
}

impl OperationArtifact {
    /// Returns the stable identifier used to link this entry to its parent.
    pub const fn artifact_id(&self) -> u64 {
        self.artifact_id
    }

    /// Returns the identifier of the artifact containing this entry, if known.
    pub const fn parent_artifact_id(&self) -> Option<u64> {
        self.parent_artifact_id
    }

    /// Returns the entry name relative to its recorded parent directory.
    pub fn relative_name(&self) -> &Path {
        &self.relative_name
    }

    /// Returns the recorded parent directory's device identifier.
    pub const fn parent_device(&self) -> Option<u64> {
        self.parent_device
    }

    /// Returns the recorded parent directory's file identifier.
    pub const fn parent_inode(&self) -> Option<u64> {
        self.parent_inode
    }

    /// Reports whether the absolute parent path still resolves to the recorded directory.
    pub const fn parent_identity_matches(&self) -> Option<bool> {
        self.parent_identity_matches
    }

    /// Returns the artifact's role in the operation.
    pub const fn role(&self) -> OperationArtifactRole {
        self.role
    }

    /// Returns the planned absolute path; use the identity evidence to determine whether it is current.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the filesystem or volume identifier observed through an open handle.
    pub const fn device(&self) -> Option<u64> {
        self.device
    }

    /// Returns the file identifier observed through an open handle.
    pub const fn inode(&self) -> Option<u64> {
        self.inode
    }

    /// Returns the inventory-time byte length for the recorded identity when
    /// a current entry or known alias can be verified.
    pub const fn length(&self) -> Option<u64> {
        self.length
    }

    /// Returns inventory-time SHA-256 when the recorded file identity is present
    /// through a current entry or known alias and its contents can be read
    /// within the recorded length.
    pub const fn sha256(&self) -> Option<Sha256Digest> {
        self.sha256
    }

    /// Returns the content length recorded before the inventory-time refresh.
    pub const fn recorded_length(&self) -> Option<u64> {
        self.recorded_length
    }

    /// Returns the digest recorded before the inventory-time refresh.
    pub const fn recorded_sha256(&self) -> Option<Sha256Digest> {
        self.recorded_sha256
    }

    /// Reports whether the planned name still identifies the recorded artifact.
    pub const fn path_identity_matches(&self) -> Option<bool> {
        self.path_identity_matches
    }

    /// Returns the device or volume identifier currently observed at the path.
    pub const fn path_device(&self) -> Option<u64> {
        self.path_device
    }

    /// Returns the file identifier currently observed at the path.
    pub const fn path_inode(&self) -> Option<u64> {
        self.path_inode
    }

    /// Returns the current path entry length when it is a regular file.
    pub const fn path_length(&self) -> Option<u64> {
        self.path_length
    }

    /// Reports whether the artifact remains present or could not be safely removed.
    /// A `false` value can describe an evidenced alias that remains at its
    /// path but was linked after pathname substitution and is not attributed to
    /// the object observed before linking. Such an alias contributes no bytes
    /// to `OperationResult::retained_storage_bytes()`.
    pub const fn retained(&self) -> bool {
        self.retained
    }

    pub(crate) fn from_split_inventory(record: SplitArtifactInventoryRecord) -> Self {
        Self {
            artifact_id: record.artifact_id,
            parent_artifact_id: record.parent_artifact_id,
            relative_name: record.relative_name,
            parent_device: record.parent_identity.map(FileIdentity::device),
            parent_inode: record.parent_identity.map(FileIdentity::inode),
            parent_identity_matches: record.parent_identity_matches,
            role: record.role,
            path: record.path,
            device: record.identity.map(FileIdentity::device),
            inode: record.identity.map(FileIdentity::inode),
            length: record.length,
            sha256: record.sha256,
            recorded_length: record.recorded_length,
            recorded_sha256: record.recorded_sha256,
            path_identity_matches: record.path_identity_matches,
            path_device: record.path_identity.map(FileIdentity::device),
            path_inode: record.path_identity.map(FileIdentity::inode),
            path_length: record.path_length,
            retained: record.retained,
        }
    }
}

/// Inputs used to build one terminal Split artifact observation.
pub(crate) struct SplitArtifactInventoryRecord {
    pub artifact_id: u64,
    pub parent_artifact_id: Option<u64>,
    pub relative_name: PathBuf,
    pub parent_identity: Option<FileIdentity>,
    pub parent_identity_matches: Option<bool>,
    pub role: OperationArtifactRole,
    pub path: PathBuf,
    pub identity: Option<FileIdentity>,
    pub length: Option<u64>,
    pub sha256: Option<Sha256Digest>,
    pub recorded_length: Option<u64>,
    pub recorded_sha256: Option<Sha256Digest>,
    pub path_identity_matches: Option<bool>,
    pub path_identity: Option<FileIdentity>,
    pub path_length: Option<u64>,
    pub retained: bool,
}

/// The path and expected content evidence for a possible execution artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlannedArtifact {
    role: OperationArtifactRole,
    path: PathBuf,
    expected_length: Option<u64>,
    expected_sha256: Option<Sha256Digest>,
}

impl PlannedArtifact {
    /// Returns the role assigned to this planned artifact.
    pub const fn role(&self) -> OperationArtifactRole {
        self.role
    }

    /// Returns the absolute path reserved by the immutable plan.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the expected length if the artifact contains known file bytes.
    pub const fn expected_length(&self) -> Option<u64> {
        self.expected_length
    }

    /// Returns the expected content digest if it is known at planning time.
    pub const fn expected_sha256(&self) -> Option<Sha256Digest> {
        self.expected_sha256
    }
}

/// A resolved source file recorded in an inspectable operation-plan snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlannedSource {
    path: PathBuf,
    identity: Sha256Digest,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<Sha256Digest>,
}

impl PlannedSource {
    pub(crate) fn new(
        path: PathBuf,
        identity: Sha256Digest,
        size: u64,
        sha256: Sha256Digest,
    ) -> Self {
        Self {
            path,
            identity,
            size,
            sha256: Some(sha256),
        }
    }

    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "XCI source planning is restricted to macOS.")
    )]
    fn new_private_image(path: PathBuf, identity: Sha256Digest, size: u64) -> Self {
        Self {
            path,
            identity,
            size,
            sha256: None,
        }
    }

    /// Returns the canonical path that execution will open.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns an opaque digest of the filesystem identity observed during planning.
    pub const fn identity(&self) -> Sha256Digest {
        self.identity
    }

    /// Returns the source length in bytes observed during planning.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns the source digest or an all-zero placeholder when privacy rules
    /// redact private image evidence.
    pub const fn sha256(&self) -> Sha256Digest {
        match self.sha256 {
            Some(digest) => digest,
            None => Sha256Digest::from_bytes([0; 32]),
        }
    }

    /// Reports whether the source digest was omitted from this inspection view.
    pub const fn sha256_is_redacted(&self) -> bool {
        self.sha256.is_none()
    }
}

/// Plan evidence for the key file used to qualify an Application profile.
///
/// The snapshot records the file path, identity, and length. It never stores
/// key lines, parsed key values, or derived keys.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlannedQualificationKey {
    path: PathBuf,
    identity: Sha256Digest,
    size: u64,
}

impl PlannedQualificationKey {
    /// Returns the canonical path of the qualification key file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns an opaque digest of the file identity observed during planning.
    pub const fn identity(&self) -> Sha256Digest {
        self.identity
    }

    /// Returns the key-file length observed during planning.
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// One title-ID group resolved by a multi-content plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlannedContentGroup {
    program_id: u64,
    profile: MultiContentProfile,
    members: Vec<PlannedContentMember>,
}

impl PlannedContentGroup {
    /// Returns the profile used to qualify this group.
    pub const fn profile(&self) -> MultiContentProfile {
        self.profile
    }

    /// Returns the title ID parsed from each member's supported NCA header.
    pub const fn program_id(&self) -> u64 {
        self.program_id
    }

    /// Returns the number of qualified NCA members in this group.
    pub const fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Returns the byte-derived NCA member evidence assigned to this group.
    pub fn members(&self) -> &[PlannedContentMember] {
        &self.members
    }
}

/// One qualified NCA member captured by a multi-content plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlannedContentMember {
    source_path: PathBuf,
    content_index: u32,
    role: &'static str,
    size: u64,
    sha256: Sha256Digest,
}

impl PlannedContentMember {
    /// Returns the canonical source package path containing the member.
    pub fn source_path(&self) -> &Path {
        &self.source_path
    }

    /// Returns the content index parsed from the NCA header bytes.
    pub const fn content_index(&self) -> u32 {
        self.content_index
    }

    /// Returns the NCA role derived from its header and qualification evidence.
    pub const fn role(&self) -> &'static str {
        self.role
    }

    /// Returns the member size observed during planning.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns the SHA-256 digest observed from the complete member bytes.
    pub const fn sha256(&self) -> Sha256Digest {
        self.sha256
    }
}

/// The destination state that execution must revalidate before publication.
///
/// Downstream code should include a wildcard arm when matching this enum so
/// future baseline states remain compatible with the 1.x API.
///
/// ```compile_fail
/// use nscb::DestinationBaseline;
///
/// fn exhaustive_match(value: DestinationBaseline) {
///     match value {
///         DestinationBaseline::Absent => (),
///         DestinationBaseline::Existing { .. } => (),
///     }
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[non_exhaustive]
pub enum DestinationBaseline {
    /// No destination entry existed during planning.
    Absent,
    /// A regular destination file existed during planning.
    Existing {
        /// Opaque digest of the destination filesystem identity.
        identity: Sha256Digest,
        /// Destination length observed during planning.
        size: u64,
        /// SHA-256 digest of destination bytes observed during planning.
        sha256: Sha256Digest,
    },
    /// A multi-content Split destination directory existed during planning.
    ExistingDirectory {
        /// Opaque digest of the destination directory filesystem identity.
        identity: Sha256Digest,
        /// SHA-256 digest of its sorted direct-child names and file evidence.
        manifest_sha256: Sha256Digest,
    },
}

/// A declared filesystem effect of the planned operation.
///
/// Downstream code should include a wildcard arm when matching this enum so
/// future effects remain compatible with the 1.x API.
///
/// ```compile_fail
/// use nscb::PlannedEffect;
///
/// fn exhaustive_match(value: PlannedEffect) {
///     match value {
///         PlannedEffect::ReadSource => (),
///         PlannedEffect::CoordinateDestination => (),
///         PlannedEffect::CreateWorkspaceDirectory => (),
///         PlannedEffect::CreatePrivateStagingDirectory => (),
///         PlannedEffect::CreateStagingFile => (),
///         PlannedEffect::CreateDestinationParent => (),
///         PlannedEffect::CreateDestination => (),
///         PlannedEffect::CreateDestinationBackup => (),
///         PlannedEffect::ReplaceDestination => (),
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PlannedEffect {
    /// Read and revalidate the source without modifying it.
    ReadSource,
    /// Coordinate publication through persistent destination-scoped protocol state.
    CoordinateDestination,
    /// Create the explicitly requested workspace after execution revalidates its parent.
    CreateWorkspaceDirectory,
    /// Create the private directory that contains staging and recovery files.
    CreatePrivateStagingDirectory,
    /// Create an exclusive staging file inside the planned private staging directory.
    CreateStagingFile,
    /// Create the missing final destination-directory component after revalidating its existing anchor.
    CreateDestinationParent,
    /// Create a new destination entry after validation.
    CreateDestination,
    /// Preserve an existing destination with a recovery copy.
    CreateDestinationBackup,
    /// Atomically replace the planned existing destination after validation.
    ReplaceDestination,
}

/// A public, read-only view of the decisions captured by an operation plan.
///
/// Publication details appear only when the plan can create output.
/// This snapshot is serializable for inspection, but it cannot be deserialized
/// into an executable plan. Execution accepts only the in-memory plan returned
/// by an `Engine` planning method.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationPlanSnapshot {
    kind: &'static str,
    #[serde(skip_serializing_if = "is_copy_through")]
    operation_kind: OperationKind,
    nscb_version: &'static str,
    source: PlannedSource,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sources: Vec<PlannedSource>,
    /// Identity-only evidence for the key file used by semantic qualification.
    #[serde(skip_serializing_if = "Option::is_none")]
    qualification_key: Option<PlannedQualificationKey>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    content_groups: Vec<PlannedContentGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extraction_manifest: Option<crate::extraction::ExtractionManifest>,
    /// Verified identity of the package containing an extracted NSP Program.
    #[serde(skip_serializing_if = "Option::is_none")]
    extraction_container: Option<crate::extraction::ExtractionManifestContainer>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    publication: Option<OperationPublicationSnapshot>,
    required_providers: Vec<String>,
    required_keys: Vec<String>,
    effects: Vec<PlannedEffect>,
}

/// The read-only publication details captured by a publishing plan.
///
/// The Engine keeps execution authority separately. This type contains no
/// standalone-history selection or provenance data.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationPublicationSnapshot {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    output_paths: Vec<PathBuf>,
    destination: PathBuf,
    workspace: PathBuf,
    staging_strategy: StagingStrategy,
    staging_parent_identity: Sha256Digest,
    destination_lock_path: PathBuf,
    conflict_policy: ConflictPolicy,
    destination_baseline: DestinationBaseline,
    planned_artifacts: Vec<PlannedArtifact>,
}

fn is_copy_through(kind: &OperationKind) -> bool {
    *kind == OperationKind::CopyThrough
}

impl OperationPlanSnapshot {
    /// Returns the serialized kind identifying this inspection snapshot.
    pub const fn kind(&self) -> &'static str {
        self.kind
    }

    /// Returns the typed operation identity captured by the plan.
    pub const fn operation_kind(&self) -> OperationKind {
        self.operation_kind
    }

    /// Returns the NSCB package version that produced this snapshot.
    pub const fn nscb_version(&self) -> &'static str {
        self.nscb_version
    }

    /// Returns the complete source identity and content evidence captured by planning.
    pub const fn source(&self) -> &PlannedSource {
        &self.source
    }

    /// Returns the key-file identity used for rights-free Application checks.
    pub fn qualification_key(&self) -> Option<&PlannedQualificationKey> {
        self.qualification_key.as_ref()
    }

    /// Returns every input package captured by the plan in deterministic order.
    pub fn sources(&self) -> &[PlannedSource] {
        &self.sources
    }

    /// Returns the ProgramId groups and member counts resolved from input bytes.
    pub fn content_groups(&self) -> &[PlannedContentGroup] {
        &self.content_groups
    }

    /// Returns the manifest describing the selected extracted content tree, if any.
    pub fn extraction_manifest(&self) -> Option<&crate::extraction::ExtractionManifest> {
        self.extraction_manifest.as_ref()
    }

    /// Returns publication details when the plan can create an output.
    pub const fn publication(&self) -> Option<&OperationPublicationSnapshot> {
        self.publication.as_ref()
    }

    /// Returns required managed providers; copy-through requires none.
    pub fn required_providers(&self) -> &[String] {
        &self.required_providers
    }

    /// Returns required key resources; copy-through requires none.
    pub fn required_keys(&self) -> &[String] {
        &self.required_keys
    }

    /// Returns the filesystem effects execution may perform.
    pub fn effects(&self) -> &[PlannedEffect] {
        &self.effects
    }
}

impl OperationPublicationSnapshot {
    /// Returns the output package paths planned for publication.
    pub fn output_paths(&self) -> &[PathBuf] {
        &self.output_paths
    }

    /// Returns the canonical destination path that execution will publish to.
    pub fn destination(&self) -> &Path {
        &self.destination
    }

    /// Returns the canonical workspace selected for private staging.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// Returns how the plan selected its staging location.
    pub const fn staging_strategy(&self) -> StagingStrategy {
        self.staging_strategy
    }

    /// Returns an opaque fingerprint for the opened directory anchoring staging.
    pub const fn staging_parent_identity(&self) -> Sha256Digest {
        self.staging_parent_identity
    }

    /// Returns the destination-scoped coordination file path used during publication.
    pub fn destination_lock_path(&self) -> &Path {
        &self.destination_lock_path
    }

    /// Returns the conflict policy selected by the caller.
    pub const fn conflict_policy(&self) -> ConflictPolicy {
        self.conflict_policy
    }

    /// Returns the destination baseline that execution must still observe.
    pub const fn destination_baseline(&self) -> &DestinationBaseline {
        &self.destination_baseline
    }

    /// Returns every staging, recovery, or workspace path execution may create.
    pub fn planned_artifacts(&self) -> &[PlannedArtifact] {
        &self.planned_artifacts
    }
}

/// An immutable, non-replayable plan created by the Engine.
///
/// The plan has private state and is consumed by execution. Its snapshot is
/// inspection-only and does not contain enough authority to reconstruct a plan.
pub struct OperationPlan {
    snapshot: OperationPlanSnapshot,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    source: ResolvedFile,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    source_baseline: FileEvidence,
    publication: Option<OperationPublicationAuthority>,
    #[cfg(target_os = "macos")]
    multi_content: Option<MultiContentPlan>,
    #[cfg(target_os = "macos")]
    xci_to_nsp: Option<XciToNspPlan>,
    #[cfg(target_os = "macos")]
    xci_to_xcz: Option<XciToXczPlan>,
    #[cfg(target_os = "macos")]
    nsp_nsz: Option<NspNszPlan>,
    #[cfg(target_os = "macos")]
    xcz_to_xci: Option<XczToXciPlan>,
    #[cfg(target_os = "macos")]
    extraction: Option<extraction::ExtractionOperationPlan>,
    #[cfg(target_os = "macos")]
    program_repack: Option<Arc<program_repack_operation::ProgramRepackOperationPlan>>,
    xci_trim: Option<XciTrimPlan>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(
    not(target_os = "macos"),
    expect(
        dead_code,
        reason = "XCI trim dispositions are executed only by the macOS publisher."
    )
)]
enum XciTrimDisposition {
    Trimmed,
    AlreadyTrimmed,
}

#[cfg_attr(
    not(target_os = "macos"),
    expect(
        dead_code,
        reason = "XCI trim plans are executed only by the macOS publisher."
    )
)]
struct XciTrimPlan {
    disposition: XciTrimDisposition,
    endpoint: u64,
    expected_prefix_sha256: Sha256Digest,
    verification_key: crate::xci_trimming::XciVerificationKey,
    #[cfg(target_os = "macos")]
    source_lock: Option<SourceLockGuard>,
}

/// Private operands that authorize destination-side execution effects.
///
/// A plan without this value can complete through the shared Engine lifecycle
/// but has no destination, workspace, staging, or recovery authority.
pub(super) struct OperationPublicationAuthority {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    workspace: ResolvedDirectory,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    destination: ResolvedFile,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    destination_baseline: Option<FileEvidence>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    destination_lock_path: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    already_up_to_date: bool,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    skipped: bool,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    stage_directory_name: Option<OsString>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    stage_file_name: Option<OsString>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    backup_name: Option<OsString>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    published_recovery_name: Option<OsString>,
}

/// States whether an executable plan has authority to publish destination output.
///
/// This value carries planning authority into completion records without
/// exposing the Engine's private filesystem operands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PublicationApplicability {
    Publishing,
    NotApplicable,
}

impl OperationPlan {
    /// Returns the inspection-only view associated with this plan.
    pub const fn snapshot(&self) -> &OperationPlanSnapshot {
        &self.snapshot
    }

    pub const fn publication_applicability(&self) -> PublicationApplicability {
        if self.publication.is_some() {
            PublicationApplicability::Publishing
        } else {
            PublicationApplicability::NotApplicable
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn publication_authority(&self) -> &OperationPublicationAuthority {
        self.publication
            .as_ref()
            .expect("publishing execution requires publication authority")
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn publication_snapshot(&self) -> &OperationPublicationSnapshot {
        self.snapshot
            .publication()
            .expect("publishing plan has publication details")
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn publication_snapshot_mut(&mut self) -> &mut OperationPublicationSnapshot {
        self.snapshot
            .publication
            .as_mut()
            .expect("publishing plan has publication details")
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn push_planned_publication_artifact(&mut self, artifact: PlannedArtifact) {
        self.publication_snapshot_mut()
            .planned_artifacts
            .push(artifact);
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn try_reserve_planned_publication_artifacts(
        &mut self,
        additional: usize,
    ) -> Result<(), std::collections::TryReserveError> {
        self.publication_snapshot_mut()
            .planned_artifacts
            .try_reserve(additional)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn planned_publication_artifacts_mut(&mut self) -> &mut [PlannedArtifact] {
        &mut self.publication_snapshot_mut().planned_artifacts
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn extend_planned_publication_artifacts(
        &mut self,
        artifacts: impl IntoIterator<Item = PlannedArtifact>,
    ) {
        self.publication_snapshot_mut()
            .planned_artifacts
            .extend(artifacts);
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn set_publication_output_paths(&mut self, paths: Vec<PathBuf>) {
        self.publication_snapshot_mut().output_paths = paths;
    }
}

#[cfg(all(test, target_os = "macos"))]
mod no_publication_plan_tests {
    use super::*;
    use std::fs;

    fn no_publication_plan(root: &Path) -> (OperationPlan, PathBuf, PathBuf, PathBuf) {
        let source = root.join("source.nsp");
        let destination = root.join("destination.nsp");
        let workspace = root.join("workspace");
        fs::write(&source, b"private no-publication source").expect("write source fixture");

        let source_route = resolve_file(&source, OperationFailureCode::SourceUnavailable)
            .expect("resolve the source without resolving publication paths");
        let source_directory = open_directory(&source_route.parent).expect("open source parent");
        let mut source_file =
            open_file_at(&source_directory, &source_route.name).expect("open source fixture");
        let source_length = source_file.metadata().expect("read source metadata").len();
        let source_baseline = inspect_file_with_length_and_fallible_checkpoint(
            &mut source_file,
            source_length,
            || Ok(()),
        )
        .expect("capture source-only planning evidence");

        let snapshot = OperationPlanSnapshot {
            kind: "operation_plan",
            operation_kind: OperationKind::CopyThrough,
            nscb_version: env!("CARGO_PKG_VERSION"),
            source: PlannedSource::new(
                source_route.path.clone(),
                source_baseline.identity.fingerprint(),
                source_baseline.snapshot.len,
                source_baseline.sha256,
            ),
            sources: Vec::new(),
            qualification_key: None,
            content_groups: Vec::new(),
            extraction_manifest: None,
            extraction_container: None,
            publication: None,
            required_providers: Vec::new(),
            required_keys: Vec::new(),
            effects: vec![PlannedEffect::ReadSource],
        };
        let plan = OperationPlan {
            snapshot,
            source: source_route,
            source_baseline,
            publication: None,
            multi_content: None,
            xci_to_nsp: None,
            xci_to_xcz: None,
            nsp_nsz: None,
            xcz_to_xci: None,
            extraction: None,
            program_repack: None,
            xci_trim: None,
        };
        (plan, source, destination, workspace)
    }

    #[test]
    fn optional_engine_authority_completes_real_plan_without_publication() {
        let root = tempfile::tempdir().expect("create fixture");
        let (plan, source, destination, workspace) = no_publication_plan(root.path());
        let snapshot = serde_json::to_value(plan.snapshot()).expect("serialize plan snapshot");
        assert!(plan.publication.is_none());
        assert!(plan.snapshot.publication().is_none());
        assert_eq!(plan.snapshot.effects, vec![PlannedEffect::ReadSource]);
        for field in [
            "destination",
            "destination_selection",
            "workspace",
            "workspace_selection",
            "conflict_policy",
            "conflict_policy_provenance",
            "destination_lock_path",
            "planned_artifacts",
        ] {
            assert!(
                snapshot.get(field).is_none(),
                "unexpected {field}: {snapshot}"
            );
        }

        let session = OperationSession::new();
        let result = crate::Engine::new().execute_operation(plan, &session);

        assert_eq!(result.state(), JobState::Succeeded);
        assert_eq!(result.outcome(), None);
        assert!(result.artifacts().is_empty());
        assert!(!session.is_busy());
        assert_eq!(
            fs::read(&source).expect("read source"),
            b"private no-publication source"
        );
        assert!(
            !destination.exists(),
            "no-publication execution created a destination"
        );
        assert!(
            !workspace.exists(),
            "no-publication execution created a workspace"
        );
        let completion = session
            .last_completion()
            .expect("read completion")
            .expect("successful completion retained");
        assert_eq!(completion.result(), &result);
        assert_eq!(
            completion.publication_applicability(),
            PublicationApplicability::NotApplicable
        );
    }

    #[test]
    fn no_publication_cancellation_uses_the_shared_completion_lifecycle() {
        let root = tempfile::tempdir().expect("create fixture");
        let (plan, _source, destination, workspace) = no_publication_plan(root.path());
        let session = OperationSession::new();
        let cancellation = CancellationHandle::new();
        cancellation.cancel();

        let result = execute_operation_with_cancellation(plan, &session, &cancellation);

        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(result.outcome(), None);
        assert!(result.artifacts().is_empty());
        assert!(!destination.exists());
        assert!(!workspace.exists());
        let completion = session
            .last_completion()
            .expect("read completion")
            .expect("cancelled completion retained");
        assert_eq!(
            completion.publication_applicability(),
            PublicationApplicability::NotApplicable
        );
    }
}

/// Explicit host-owned admission and cancellation state for mutating operations.
///
/// Cloning a session shares its active-operation and cancellation state. Each
/// independently constructed session has independent admission, while
/// destinations in the same parent directory coordinate through a persistent
/// filesystem marker shared by those sessions.
///
/// The current-operation snapshot is ephemeral. It describes only this shared
/// session, contains no operation history, and is cleared when the next
/// operation is admitted.
#[derive(Clone, Debug, Default)]
pub struct OperationSession {
    state: Arc<Mutex<SessionState>>,
}

/// The current execution phase of one shared operation session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationSessionPhase {
    /// No operation is currently admitted.
    #[default]
    Idle,
    /// An admitted operation is checking inputs, staging output, or performing
    /// full final source, destination, and staged-file verification.
    /// Cancellation is accepted during this phase.
    Executing,
    /// The operation has passed its cancellation cutoff and is checking final
    /// workspace, staging-entry, and lock-marker operands before, or while
    /// executing, the atomic destination publication syscall. Cancellation is
    /// refused during this phase.
    Promoting,
    /// A provisional output has passed final verification and receipt commit
    /// is being admitted. Cancellation is refused during this phase.
    CommittingReceipt,
    /// Publication has returned, or an already-identical destination has
    /// completed its final comparison, and the operation is checking
    /// postconditions, inventorying retained evidence, or finalizing a result.
    /// Cancellation is refused during this phase. The execution wrapper enters
    /// this phase before cleanup, competitor capture, artifact inventory, and
    /// result assembly, including finalization after an earlier execution failure.
    Completing,
}

#[cfg(test)]
mod split_receipt_commit_admission_tests {
    use super::{CancellationHandle, OperationSession, OperationSessionPhase};

    #[test]
    fn cancellation_is_refused_after_receipt_commit_admission() {
        let session = OperationSession::new();
        let cancellation = CancellationHandle::new();
        let _admission = session
            .admit_with_cancellation(
                Some(&cancellation),
                None,
                super::PublicationApplicability::Publishing,
            )
            .unwrap();

        assert!(session.begin_receipt_commit().unwrap());
        assert_eq!(
            session.current_operation().unwrap().phase(),
            OperationSessionPhase::CommittingReceipt
        );
        assert!(!session.cancel());
        assert!(!cancellation.is_cancelled());
    }

    #[test]
    fn cancellation_before_receipt_commit_admission_is_accepted() {
        let session = OperationSession::new();
        let _admission = session
            .admit_with_cancellation(None, None, super::PublicationApplicability::Publishing)
            .unwrap();
        let cancellation = session.execution_cancellation_handle().unwrap();
        assert!(session.cancel());
        assert!(cancellation.is_cancelled());

        assert!(!session.begin_receipt_commit().unwrap());
        assert_eq!(
            session.current_operation().unwrap().phase(),
            OperationSessionPhase::Executing
        );
    }
}

/// The current or most recent terminal status in one shared operation session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationSessionStatus {
    /// No operation has run since the session was created or last reset by admission.
    #[default]
    Idle,
    /// An operation is executing.
    Running,
    /// The host requested cancellation and execution has not yet stopped.
    CancellationRequested,
    /// The latest admitted operation completed successfully.
    Succeeded,
    /// The latest admitted operation failed.
    Failed,
    /// The latest admitted operation was cancelled.
    Cancelled,
}

/// An ephemeral snapshot of the current or most recently completed session operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct OperationSessionSnapshot {
    phase: OperationSessionPhase,
    status: OperationSessionStatus,
    milestone: Option<OperationMilestone>,
    outcome: Option<OperationOutcome>,
    failure: Option<OperationFailureCode>,
    completed_bytes: u64,
    total_bytes: Option<u64>,
}

impl OperationSessionSnapshot {
    /// Returns the current execution phase.
    pub const fn phase(&self) -> OperationSessionPhase {
        self.phase
    }

    /// Returns the active or terminal status.
    pub const fn status(&self) -> OperationSessionStatus {
        self.status
    }

    /// Returns the most recently reached milestone, if execution has started.
    pub const fn milestone(&self) -> Option<OperationMilestone> {
        self.milestone
    }

    /// Returns the terminal publication outcome when the operation succeeded.
    pub const fn outcome(&self) -> Option<OperationOutcome> {
        self.outcome
    }

    /// Returns the terminal failure code when the operation failed or was cancelled.
    pub const fn failure(&self) -> Option<OperationFailureCode> {
        self.failure
    }

    /// Returns output bytes confirmed written into private staging.
    ///
    /// The count includes generated container metadata and payload bytes. A
    /// write call that fails is not counted, even if it leaves a partial prefix
    /// in staging. Reaching `total_bytes` does not imply that validation,
    /// promotion, or publication succeeded.
    pub const fn completed_bytes(&self) -> u64 {
        self.completed_bytes
    }

    /// Returns the planned source length for the most recently admitted execution.
    ///
    /// The value is `None` only before the first successful admission. Admission
    /// publishes the length in the same locked state transition that marks the
    /// session as executing. A refused busy admission leaves the previous snapshot,
    /// including any previous value, unchanged.
    pub const fn total_bytes(&self) -> Option<u64> {
        self.total_bytes
    }
}

/// One ordered semantic event observed during an operation execution.
///
/// The sequence number is local to a single admitted execution and starts at
/// zero. Progress is not an event: hosts read the authoritative latest value
/// from [`OperationSessionSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationEvent {
    sequence: u64,
    snapshot: OperationSessionSnapshot,
    #[serde(flatten)]
    event: OperationEventKind,
}

impl OperationEvent {
    /// Returns the execution-local sequence number assigned to this event.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the immutable session state captured with this transition.
    pub const fn snapshot(&self) -> OperationSessionSnapshot {
        self.snapshot
    }

    /// Returns the typed semantic payload.
    pub const fn event(&self) -> &OperationEventKind {
        &self.event
    }
}

/// The authoritative terminal event envelope retained by an operation session.
///
/// Hosts can recover this value after synchronous execution even when no event
/// consumer was subscribed or event delivery failed. It is the latest result,
/// not an event history; a successful later admission replaces it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationCompletion {
    sequence: u64,
    snapshot: OperationSessionSnapshot,
    result: OperationResult,
    publication_applicability: PublicationApplicability,
    operation_kind: OperationKind,
}

impl OperationCompletion {
    /// Returns the sequence number assigned to the logical `Completed` event.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the terminal state captured when the completion was emitted.
    pub const fn snapshot(&self) -> OperationSessionSnapshot {
        self.snapshot
    }

    /// Returns the complete authoritative filesystem operation result.
    pub const fn result(&self) -> &OperationResult {
        &self.result
    }

    pub const fn publication_applicability(&self) -> PublicationApplicability {
        self.publication_applicability
    }

    /// Returns the operation identity assigned by the immutable Engine plan.
    pub const fn operation_kind(&self) -> OperationKind {
        self.operation_kind
    }
}

/// A bounded semantic transition reported by an admitted operation execution.
///
/// Implementations emit at most one start, one event per recorded milestone,
/// at most one cancellation decision, one failure diagnostic, one cleanup
/// warning, and one terminal completion. The number of events therefore does
/// not depend on the input size.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the public event payload type stable for Rust callers."
)]
#[non_exhaustive]
pub enum OperationEventKind {
    /// Admission succeeded and the planned source length is known.
    Started {
        /// Planned source length in bytes.
        total_bytes: u64,
    },
    /// Execution reached the recorded milestone.
    Milestone {
        /// Milestone reached by the execution.
        milestone: OperationMilestone,
    },
    /// A cancellation request was accepted or refused.
    CancellationRequested {
        /// Whether the active execution accepted the request.
        accepted: bool,
    },
    /// Execution failed with a stable diagnostic after its Failed milestone.
    Failure {
        /// Sanitized failure category; no filesystem paths or OS diagnostics.
        code: OperationFailureCode,
    },
    /// Cleanup retained artifacts after its CleanupIncomplete milestone.
    Warning {
        /// Sanitized warning category; reconciliation data is in the result.
        code: OperationFailureCode,
    },
    /// Execution produced its authoritative terminal result.
    Completed {
        /// Complete result, including any retained-artifact reconciliation data.
        result: OperationResult,
    },
}

/// The single logical semantic-event consumer associated with a session execution.
///
/// Dropping the consumer never blocks or fails execution. The authoritative
/// terminal result remains available through [`OperationSession::last_result`].
#[derive(Debug)]
pub struct OperationEventConsumer {
    receiver: std::sync::mpsc::Receiver<OperationEvent>,
    state: Arc<Mutex<SessionState>>,
    subscription: u64,
}

impl OperationEventConsumer {
    /// Blocks until the next event arrives or the producer disconnects.
    pub fn recv(&self) -> Result<OperationEvent, std::sync::mpsc::RecvError> {
        self.receiver.recv()
    }

    /// Waits up to `timeout` for the next event.
    pub fn recv_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<OperationEvent, std::sync::mpsc::RecvTimeoutError> {
        self.receiver.recv_timeout(timeout)
    }

    /// Returns the next queued event without blocking.
    pub fn try_recv(&self) -> Result<OperationEvent, std::sync::mpsc::TryRecvError> {
        self.receiver.try_recv()
    }
}

impl Drop for OperationEventConsumer {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock()
            && state.phase == OperationSessionPhase::Idle
            && state.event_subscription == Some(self.subscription)
        {
            state.event_subscription = None;
            state.event_sender = None;
        }
    }
}

#[derive(Debug, Default)]
struct SessionState {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    generation: u64,
    phase: OperationSessionPhase,
    status: OperationSessionStatus,
    cancel_requested: bool,
    milestone: Option<OperationMilestone>,
    outcome: Option<OperationOutcome>,
    failure: Option<OperationFailureCode>,
    completed_bytes: u64,
    total_bytes: Option<u64>,
    terminal_result: Option<OperationResult>,
    terminal_completion: Option<OperationCompletion>,
    execution_cancellation: Option<CancellationHandle>,
    event_sender: Option<std::sync::mpsc::Sender<OperationEvent>>,
    event_subscription: Option<u64>,
    next_subscription: u64,
    event_sequence: u64,
    cancellation_event_emitted: bool,
    emitted_milestone: Option<OperationMilestone>,
    progress_observer: Option<ProgressObserver>,
}

#[derive(Clone)]
struct ProgressObserver(std::sync::Arc<dyn Fn(u64) + Send + Sync>);

impl ProgressObserver {
    fn report(&self, completed_bytes: u64) {
        (self.0)(completed_bytes);
    }
}

impl std::fmt::Debug for ProgressObserver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ProgressObserver(..)")
    }
}

impl SessionState {
    fn cancellation_flag(&self) -> bool {
        self.cancel_requested
            || self
                .execution_cancellation
                .as_ref()
                .is_some_and(CancellationHandle::is_cancelled)
    }

    fn snapshot(&self) -> OperationSessionSnapshot {
        OperationSessionSnapshot {
            phase: self.phase,
            status: self.status,
            milestone: self.milestone,
            outcome: self.outcome,
            failure: self.failure,
            completed_bytes: self.completed_bytes,
            total_bytes: self.total_bytes,
        }
    }
}

fn emit_session_event(state: &mut SessionState, event: OperationEventKind) -> OperationEvent {
    let sequence = state.event_sequence;
    state.event_sequence = state.event_sequence.saturating_add(1);
    let event = OperationEvent {
        sequence,
        snapshot: state.snapshot(),
        event,
    };
    if let Some(sender) = state.event_sender.as_ref() {
        let _ = sender.send(event.clone());
    }
    event
}

fn record_session_milestone(state: &mut SessionState, milestone: OperationMilestone) {
    state.milestone = Some(milestone);
    if state.emitted_milestone != Some(milestone) {
        state.emitted_milestone = Some(milestone);
        emit_session_event(state, OperationEventKind::Milestone { milestone });
    }
}

fn record_accepted_cancellation(state: &mut SessionState) {
    state.status = OperationSessionStatus::CancellationRequested;
    if !state.cancellation_event_emitted {
        state.cancellation_event_emitted = true;
        emit_session_event(
            state,
            OperationEventKind::CancellationRequested { accepted: true },
        );
    }
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecutionCheckpoint {
    SourceLockWait,
    SourceLockAcquired,
    DestinationLockWait,
    DestinationLockAcquired,
    AlreadyUpToDateComparisonChunk,
    AlreadyUpToDateCompared,
    SourceEvidenceReadChunk,
    BeforeCompletion,
    BeforePromotion,
    XciToNspSemanticVerification,
    #[cfg_attr(
        not(all(target_os = "macos", target_arch = "aarch64")),
        allow(dead_code)
    )]
    NspNszSemanticVerification,
    FinalValidationHashChunk,
    XciTrimFinalStagedHashChunk,
    XciTrimFinalSourceHashChunk,
    AfterFinalDestinationValidation,
    AfterFinalSourceValidation,
    BeforeFinalization,
    #[cfg(test)]
    DestinationCompetitorFirstRead,
    BeforeAtomicPromotion,
    AtomicPromotionStarted,
    AfterPromotion,
    AfterNoClobberLinkBeforeEvidence,
    AfterDisplacedEntryValidation,
    BeforeArtifactInventory,
    AfterPublishedDestinationContentInspection,
    BeforeCompetitorLink,
    AfterCompetitorLink,
    AfterCompetitorRetention,
    #[cfg(test)]
    DestinationCompetitorBeforeOpen,
}

impl OperationSession {
    /// Creates an idle operation session without a runtime or global registration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an operation session that reports copied source bytes while a
    /// copy is still active. This is an execution hook for the batch runner.
    #[cfg(target_os = "macos")]
    pub(crate) fn with_progress_observer(observer: impl Fn(u64) + Send + Sync + 'static) -> Self {
        let session = Self::new();
        if let Ok(mut state) = session.state.lock() {
            state.progress_observer = Some(ProgressObserver(std::sync::Arc::new(observer)));
        }
        session
    }

    /// Returns the current-operation state shared by this session's clones.
    ///
    /// A completed snapshot remains available until another operation is
    /// admitted. Independently created sessions do not share this state.
    pub fn current_operation(&self) -> Result<OperationSessionSnapshot, OperationFailureCode> {
        self.state
            .lock()
            .map(|state| OperationSessionSnapshot {
                phase: state.phase,
                status: state.status,
                milestone: state.milestone,
                outcome: state.outcome,
                failure: state.failure,
                completed_bytes: state.completed_bytes,
                total_bytes: state.total_bytes,
            })
            .map_err(|_| OperationFailureCode::SessionUnavailable)
    }

    /// Requests cancellation while an operation is executing.
    ///
    /// Returns `true` when cancellation was recorded. Cancellation is refused
    /// once the operation enters `Promoting`, `CommittingReceipt`, or
    /// `Completing`. The finalization
    /// wrapper observes cancellation accepted before that handoff and returns
    /// `Cancelled` unless publication evidence is uncertain, in which case
    /// `PublicationUncertain` takes precedence. It enters `Completing` before
    /// non-cancellable cleanup,
    /// inventory, and result construction.
    pub fn cancel(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state.phase == OperationSessionPhase::Executing {
            if !state.cancel_requested {
                state.cancel_requested = true;
                if let Some(cancellation) = state.execution_cancellation.as_ref() {
                    cancellation.cancel();
                }
                record_accepted_cancellation(&mut state);
            }
            return true;
        }
        if matches!(
            state.phase,
            OperationSessionPhase::Promoting
                | OperationSessionPhase::CommittingReceipt
                | OperationSessionPhase::Completing
        ) && !state.cancellation_event_emitted
            && matches!(
                state.status,
                OperationSessionStatus::Running | OperationSessionStatus::CancellationRequested
            )
        {
            state.cancellation_event_emitted = true;
            emit_session_event(
                &mut state,
                OperationEventKind::CancellationRequested { accepted: false },
            );
        }
        false
    }

    /// Reports whether this shared session currently owns an executing operation.
    pub fn is_busy(&self) -> bool {
        self.state
            .lock()
            .map(|state| state.phase != OperationSessionPhase::Idle)
            .unwrap_or(true)
    }

    #[cfg(all(test, target_os = "macos"))]
    fn admit(&self) -> Result<AdmissionGuard, OperationFailureCode> {
        self.admit_with_cancellation(None, None, PublicationApplicability::Publishing)
    }

    pub(crate) fn admit_with_cancellation(
        &self,
        cancellation: Option<&CancellationHandle>,
        total_bytes: Option<u64>,
        publication_applicability: PublicationApplicability,
    ) -> Result<AdmissionGuard, OperationFailureCode> {
        self.admit_for_operation(
            cancellation,
            total_bytes,
            publication_applicability,
            OperationKind::CopyThrough,
        )
    }

    pub(crate) fn admit_for_operation(
        &self,
        cancellation: Option<&CancellationHandle>,
        total_bytes: Option<u64>,
        publication_applicability: PublicationApplicability,
        operation_kind: OperationKind,
    ) -> Result<AdmissionGuard, OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        if state.phase != OperationSessionPhase::Idle {
            return Err(OperationFailureCode::Busy);
        }
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or(OperationFailureCode::SessionUnavailable)?;
        let generation = state.generation;
        state.phase = OperationSessionPhase::Executing;
        state.status = OperationSessionStatus::Running;
        state.cancel_requested = cancellation.is_some_and(CancellationHandle::is_cancelled);
        state.milestone = Some(OperationMilestone::Executing);
        state.outcome = None;
        state.failure = None;
        state.completed_bytes = 0;
        state.total_bytes = total_bytes;
        state.terminal_result = None;
        state.terminal_completion = None;
        state.execution_cancellation = cancellation.cloned();
        state.event_sequence = 0;
        state.cancellation_event_emitted = false;
        state.emitted_milestone = None;
        if let Some(total_bytes) = total_bytes {
            emit_session_event(&mut state, OperationEventKind::Started { total_bytes });
        }
        if state.cancellation_flag() {
            record_accepted_cancellation(&mut state);
        }
        Ok(AdmissionGuard {
            state: Arc::clone(&self.state),
            generation,
            publication_applicability,
            operation_kind,
            active: true,
        })
    }

    pub(crate) fn cancellation_requested(&self) -> Result<bool, OperationFailureCode> {
        self.state
            .lock()
            .map(|state| state.cancellation_flag())
            .map_err(|_| OperationFailureCode::SessionUnavailable)
    }

    pub(crate) fn execution_cancellation_handle(
        &self,
    ) -> Result<CancellationHandle, OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        let handle = state
            .execution_cancellation
            .get_or_insert_with(CancellationHandle::new)
            .clone();
        if state.cancel_requested {
            handle.cancel();
        }
        Ok(handle)
    }

    pub(crate) fn record_observed_cancellation(&self) {
        if let Ok(mut state) = self.state.lock()
            && state.cancellation_flag()
        {
            record_accepted_cancellation(&mut state);
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn begin_promotion(&self) -> Result<bool, OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        if state.cancellation_flag() {
            record_accepted_cancellation(&mut state);
            return Ok(false);
        }
        if state.phase != OperationSessionPhase::Executing {
            return Err(OperationFailureCode::SessionUnavailable);
        }
        state.phase = OperationSessionPhase::Promoting;
        Ok(true)
    }

    /// Applies the cancellation cutoff after output verification and lock acquisition.
    /// Once admitted, the receipt commit no longer follows the caller's cancellation handle.
    pub(crate) fn begin_receipt_commit(&self) -> Result<bool, OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        if state.cancellation_flag() {
            record_accepted_cancellation(&mut state);
            return Ok(false);
        }
        if state.phase != OperationSessionPhase::Executing {
            return Err(OperationFailureCode::SessionUnavailable);
        }
        state.phase = OperationSessionPhase::CommittingReceipt;
        state.execution_cancellation = None;
        Ok(true)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn finish_promotion(&self) -> Result<(), OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        if state.phase != OperationSessionPhase::Promoting {
            return Err(OperationFailureCode::SessionUnavailable);
        }
        state.phase = OperationSessionPhase::Completing;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn begin_finalization(&self) -> Result<bool, OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        let cancellation_accepted = match state.phase {
            OperationSessionPhase::Executing => state.cancellation_flag(),
            OperationSessionPhase::Promoting
            | OperationSessionPhase::CommittingReceipt
            | OperationSessionPhase::Completing => false,
            OperationSessionPhase::Idle => return Err(OperationFailureCode::SessionUnavailable),
        };
        if cancellation_accepted {
            record_accepted_cancellation(&mut state);
        }
        state.phase = OperationSessionPhase::Completing;
        Ok(!cancellation_accepted)
    }

    pub(crate) fn begin_completion(&self) -> Result<bool, OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        if state.cancellation_flag() {
            record_accepted_cancellation(&mut state);
            return Ok(false);
        }
        if state.phase != OperationSessionPhase::Executing {
            return Err(OperationFailureCode::SessionUnavailable);
        }
        state.phase = OperationSessionPhase::Completing;
        Ok(true)
    }

    pub(crate) fn record_milestone(&self, milestone: OperationMilestone) {
        if let Ok(mut state) = self.state.lock() {
            record_session_milestone(&mut state, milestone);
        }
    }

    pub(crate) fn record_progress(&self, completed_bytes: u64) {
        let observer = if let Ok(mut state) = self.state.lock() {
            state.completed_bytes = completed_bytes;
            state.progress_observer.clone()
        } else {
            None
        };
        if let Some(observer) = observer {
            observer.report(completed_bytes);
        }
    }

    /// Returns the authoritative terminal result of the most recent execution.
    ///
    /// The result remains available until the next operation is admitted, even
    /// when no event consumer exists or the consumer was dropped. An admission
    /// refused as busy does not replace the active or previous result.
    pub fn last_result(&self) -> Result<Option<OperationResult>, OperationFailureCode> {
        self.state
            .lock()
            .map(|state| state.terminal_result.clone())
            .map_err(|_| OperationFailureCode::SessionUnavailable)
    }

    /// Returns the latest complete terminal event and result, if an operation
    /// has completed since the most recent successful admission.
    ///
    /// This recovery value is independent of event subscription and delivery.
    /// A successful admission clears the previous completion; the new terminal
    /// envelope is stored when that execution completes. A busy or failed
    /// admission leaves the previous completion intact.
    pub fn last_completion(&self) -> Result<Option<OperationCompletion>, OperationFailureCode> {
        self.state
            .lock()
            .map(|state| state.terminal_completion.clone())
            .map_err(|_| OperationFailureCode::SessionUnavailable)
    }

    /// Claims the single semantic-event consumer for the next execution.
    ///
    /// The subscription must be created while the session is idle. A second
    /// live consumer, or a claim attempted during execution, is refused with
    /// [`OperationFailureCode::EventConsumerUnavailable`]. Dropping the consumer
    /// before execution releases the claim.
    pub fn subscribe_events(&self) -> Result<OperationEventConsumer, OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        if state.phase != OperationSessionPhase::Idle || state.event_subscription.is_some() {
            return Err(OperationFailureCode::EventConsumerUnavailable);
        }
        state.next_subscription = state
            .next_subscription
            .checked_add(1)
            .ok_or(OperationFailureCode::SessionUnavailable)?;
        let subscription = state.next_subscription;
        let (sender, receiver) = std::sync::mpsc::channel();
        state.event_subscription = Some(subscription);
        state.event_sender = Some(sender);
        state.event_sequence = 0;
        Ok(OperationEventConsumer {
            receiver,
            state: Arc::clone(&self.state),
            subscription,
        })
    }
}

pub(crate) struct AdmissionGuard {
    state: Arc<Mutex<SessionState>>,
    generation: u64,
    publication_applicability: PublicationApplicability,
    operation_kind: OperationKind,
    active: bool,
}

impl AdmissionGuard {
    pub(crate) fn finish(&mut self, result: &OperationResult) {
        if let Ok(mut state) = self.state.lock()
            && state.generation == self.generation
        {
            let cancellation_observed = state.cancellation_flag();
            state.phase = OperationSessionPhase::Idle;
            state.cancel_requested = false;
            state.execution_cancellation = None;
            state.status = match result.state() {
                JobState::Succeeded => OperationSessionStatus::Succeeded,
                JobState::CompletedWithIssues => OperationSessionStatus::Failed,
                JobState::Failed => OperationSessionStatus::Failed,
                JobState::Cancelled => OperationSessionStatus::Cancelled,
            };
            state.milestone = result.milestones().last().copied();
            state.outcome = result.outcome();
            state.failure = result.failure().map(OperationFailure::code);
            if cancellation_observed && !state.cancellation_event_emitted {
                state.cancellation_event_emitted = true;
                emit_session_event(
                    &mut state,
                    OperationEventKind::CancellationRequested {
                        accepted: result.state() == JobState::Cancelled,
                    },
                );
            }
            // The authoritative result is recorded before the terminal event is
            // published, so a failed or absent delivery cannot lose completion.
            state.terminal_result = Some(result.clone());
            // Final inventory can change a failure into PublicationUncertain.
            // Emit finalization transitions from that authoritative result,
            // in its milestone order, without replaying execution milestones.
            for &milestone in result.milestones() {
                let diagnostic = match milestone {
                    OperationMilestone::Failed => {
                        result.failure().map(|failure| OperationEventKind::Failure {
                            code: failure.code(),
                        })
                    }
                    OperationMilestone::Cancelled => None,
                    OperationMilestone::CleanupIncomplete => {
                        result
                            .cleanup_warning()
                            .map(|warning| OperationEventKind::Warning {
                                code: warning.code(),
                            })
                    }
                    _ => continue,
                };
                record_session_milestone(&mut state, milestone);
                if let Some(event) = diagnostic {
                    emit_session_event(&mut state, event);
                }
            }
            let completed = emit_session_event(
                &mut state,
                OperationEventKind::Completed {
                    result: result.clone(),
                },
            );
            state.terminal_completion = Some(OperationCompletion {
                sequence: completed.sequence,
                snapshot: completed.snapshot,
                result: result.clone(),
                publication_applicability: self.publication_applicability,
                operation_kind: self.operation_kind,
            });
            state.event_sender = None;
            state.event_subscription = None;
        }
        self.active = false;
    }
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            if state.generation != self.generation {
                return;
            }
            state.phase = OperationSessionPhase::Idle;
            state.cancel_requested = false;
            state.execution_cancellation = None;
            state.event_sender = None;
            state.event_subscription = None;
            if matches!(
                state.status,
                OperationSessionStatus::Running | OperationSessionStatus::CancellationRequested
            ) {
                state.status = OperationSessionStatus::Idle;
                state.milestone = None;
                state.outcome = None;
                state.failure = None;
            }
        }
        self.active = false;
    }
}

#[derive(Clone, Debug)]
struct ResolvedFile {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    requested_parent: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    parent: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    name: OsString,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    path: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    parent_identity: FileIdentity,
    /// Existing directory anchoring a missing destination parent. The identity
    /// above belongs to this directory when present.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    creation_parent: Option<PathBuf>,
}

#[cfg(target_os = "macos")]
impl ResolvedFile {
    fn anchor(&self) -> &Path {
        self.creation_parent.as_deref().unwrap_or(&self.parent)
    }
}

#[derive(Clone, Debug)]
struct ResolvedDirectory {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    requested: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    path: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    identity: Option<FileIdentity>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    creation_parent: Option<PathBuf>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    creation_parent_identity: Option<FileIdentity>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileEvidence {
    snapshot: FileSnapshot,
    identity: FileIdentity,
    sha256: Sha256Digest,
}

#[derive(Clone, Debug)]
#[cfg(target_os = "macos")]
struct ContentSourceSet {
    files: Vec<ResolvedFile>,
    evidence: Vec<FileEvidence>,
    profile: MultiContentProfile,
    key_file: Option<ResolvedFile>,
    key_evidence: Option<FileEvidence>,
    groups: Vec<ContentGroup>,
    members: Vec<ContentMember>,
    outputs: Vec<ContentOutputEvidence>,
    total_member_bytes: u64,
}

#[derive(Clone, Debug)]
#[cfg(target_os = "macos")]
struct ContentOutputEvidence {
    name: Option<OsString>,
    program_id: Option<u64>,
    members: Vec<ContentMember>,
    length: u64,
    sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(target_os = "macos")]
struct OutputDirectoryEvidence {
    identity: FileIdentity,
    manifest_sha256: Sha256Digest,
}

#[derive(Clone, Debug)]
#[cfg(target_os = "macos")]
enum MultiContentPlan {
    Build(ContentSourceSet),
    Split {
        source: ContentSourceSet,
        destination_baseline: Option<OutputDirectoryEvidence>,
        staged_directory_name: Option<OsString>,
    },
}

#[cfg(target_os = "macos")]
struct XciToNspPlan {
    package: crate::xci_to_nsp::XciToNspPackagePlan,
    key_file: ResolvedFile,
    key_baseline: FileEvidence,
    output_length: u64,
    output_sha256: Sha256Digest,
}

#[cfg(target_os = "macos")]
#[cfg_attr(
    not(all(target_os = "macos", target_arch = "aarch64")),
    allow(dead_code)
)]
struct XciToXczPlan {
    package: crate::xci_to_xcz::XciToXczPackagePlan,
    key_file: ResolvedFile,
    key_baseline: FileEvidence,
    compression_settings: Option<crate::ncz::NczCompressionSettings>,
    output_upper_bound: u64,
    spool_bytes: u64,
}

#[cfg(target_os = "macos")]
#[cfg_attr(
    not(all(target_os = "macos", target_arch = "aarch64")),
    allow(dead_code)
)]
struct XczToXciPlan {
    package: crate::xcz_to_xci::XczToXciPackagePlan,
    key_file: ResolvedFile,
    key_baseline: FileEvidence,
    output_length: u64,
    output_sha256: Sha256Digest,
    spool_bytes: u64,
}

#[cfg(target_os = "macos")]
#[cfg_attr(
    not(all(target_os = "macos", target_arch = "aarch64")),
    allow(dead_code)
)]
struct NspNszPlan {
    package: crate::nsp_nsz::NspNszPackage,
    key_file: ResolvedFile,
    key_baseline: FileEvidence,
    source_facts: Option<crate::nsp_semantic_qualification::NspSemanticQualificationFacts>,
    compression_settings: Option<crate::nsp_nsz::NczCompressionSettings>,
    output_upper_bound: u64,
    known_output_length: Option<u64>,
    spool_bytes: u64,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl NspNszPlan {
    fn compression_settings(
        &self,
    ) -> Result<&crate::nsp_nsz::NczCompressionSettings, OperationFailureCode> {
        self.compression_settings
            .as_ref()
            .ok_or(OperationFailureCode::StalePlan)
    }
}

#[cfg(target_os = "macos")]
const MAX_MULTI_CONTENT_SOURCES: usize = 65_536;
#[cfg(target_os = "macos")]
const MAX_MULTI_CONTENT_MEMBERS: usize = 65_536;

#[cfg(target_os = "macos")]
struct ContentDigestWriter {
    digest: Sha256,
    length: u64,
}

#[cfg(target_os = "macos")]
impl ContentDigestWriter {
    fn new() -> Self {
        Self {
            digest: Sha256::new(),
            length: 0,
        }
    }

    fn finish(self) -> ContentOutputEvidence {
        ContentOutputEvidence {
            name: None,
            program_id: None,
            members: Vec::new(),
            length: self.length,
            sha256: Sha256Digest::from_bytes(self.digest.finalize().into()),
        }
    }
}

#[cfg(target_os = "macos")]
impl Write for ContentDigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = u64::try_from(bytes.len())
            .map_err(|_| io::Error::other("PFS0 output length exceeds the supported range"))?;
        self.length = self
            .length
            .checked_add(length)
            .ok_or_else(|| io::Error::other("PFS0 output length exceeds the supported range"))?;
        self.digest.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Plans one deterministic PFS0 from packages grouped by their NCA Program IDs.
pub(crate) fn plan_multi_content_build(
    request: MultiContentBuildRequest,
) -> Result<OperationPlan, OperationError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }

    #[cfg(target_os = "macos")]
    {
        plan_multi_content_build_unix(request)
    }
}

/// Plans one package per Program ID and publishes the packages as one directory.
pub(crate) fn plan_multi_content_split(
    request: MultiContentSplitRequest,
) -> Result<OperationPlan, OperationError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }

    #[cfg(target_os = "macos")]
    {
        plan_multi_content_split_unix(request)
    }
}

/// Plans a selected standalone Program or qualified Control NCA extraction.
pub(crate) fn plan_extraction(
    request: crate::extraction::ExtractionRequest,
    cancellation: CancellationHandle,
) -> Result<OperationPlan, OperationError> {
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let _ = (request, cancellation);
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        extraction::plan(request, cancellation)
    }
}

/// Plans reconstruction of one complete standalone Program bundle as a PFS0.
pub(crate) fn plan_repack(request: RepackRequest) -> Result<OperationPlan, OperationError> {
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        program_repack_operation::plan(request)
    }
}

/// Plans compression of a qualified base Application NSP into a standard NSZ.
pub(crate) fn plan_nsp_to_nsz(
    request: crate::nsp_nsz::NspToNszRequest,
) -> Result<OperationPlan, OperationError> {
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        plan_nsp_nsz_unix(
            request.into_parts(),
            crate::nsp_nsz::NspNszDirection::NspToNsz,
        )
    }
}

/// Plans reconstruction of a qualified base Application NSP from an NSZ.
pub(crate) fn plan_nsz_to_nsp(
    request: crate::nsp_nsz::NszToNspRequest,
) -> Result<OperationPlan, OperationError> {
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        plan_nsp_nsz_unix(
            request.into_parts(),
            crate::nsp_nsz::NspNszDirection::NszToNsp,
        )
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn plan_nsp_nsz_unix(
    request: crate::nsp_nsz::NspNszRequestParts,
    direction: crate::nsp_nsz::NspNszDirection,
) -> Result<OperationPlan, OperationError> {
    use std::io::{Seek, SeekFrom};

    let compression_level = match direction {
        crate::nsp_nsz::NspNszDirection::NspToNsz => Some(
            request
                .compression
                .and_then(crate::nsp_nsz::NszCompression::compression_level)
                .ok_or_else(|| {
                    OperationError::new(OperationFailureCode::InvalidCompressionLevel)
                })?,
        ),
        crate::nsp_nsz::NspNszDirection::NszToNsp => None,
    };

    let source = resolve_file(&request.source, OperationFailureCode::SourceUnavailable)?;
    let key_file = resolve_file(&request.key_file, OperationFailureCode::KeyFileUnavailable)?;
    if source.path == key_file.path {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    validate_file_route(&source, None).map_err(OperationError::new)?;
    validate_file_route(&key_file, None).map_err(OperationError::new)?;

    let source_directory = open_directory(&source.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let key_directory = open_directory(&key_file.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let mut source_file = open_file_at(&source_directory, &source.name)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let source_baseline = inspect_file(&mut source_file)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let mut key_handle = open_file_at(&key_directory, &key_file.name)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let key_baseline = inspect_file(&mut key_handle)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    if key_baseline.snapshot.len > crate::key_file::MAX_KEY_FILE_BYTES {
        return Err(OperationError::new(
            OperationFailureCode::ResourceLimitExceeded,
        ));
    }
    if key_baseline.identity == source_baseline.identity {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }

    let keys = read_nsp_nsz_keys(&mut key_handle, &key_baseline)?;
    let source_facts = if direction == crate::nsp_nsz::NspNszDirection::NspToNsz {
        let qualification = crate::nsp_semantic_qualification::qualify(
            crate::nsp_semantic_qualification::NspSemanticQualificationRequest::new(
                source.path.clone(),
                key_file.path.clone(),
            )
            .with_expected_key_snapshot(key_baseline.snapshot.clone()),
        )
        .map_err(|error| OperationError::new(map_nsp_semantic_error(error.code())))?;
        if qualification.source_sha256 != source_baseline.sha256 {
            return Err(OperationError::new(OperationFailureCode::SourceChanged));
        }
        match qualification.outcome {
            crate::nsp_semantic_qualification::NspSemanticQualificationOutcome::Qualified(
                facts,
            ) => Some(facts),
            crate::nsp_semantic_qualification::NspSemanticQualificationOutcome::NotQualified(_) => {
                return Err(OperationError::new(
                    OperationFailureCode::UnsupportedContentProfile,
                ));
            }
        }
    } else {
        None
    };

    let package = crate::nsp_nsz::inspect_package(
        &mut source_file,
        source_baseline.snapshot.len,
        direction,
        &keys,
    )
    .map_err(|error| OperationError::new(map_nsp_nsz_format_error(error)))?;
    if let Some(facts) = &source_facts {
        let meta = facts
            .members
            .first()
            .ok_or_else(|| OperationError::new(OperationFailureCode::ValidationFailed))?;
        let program = facts
            .members
            .get(1)
            .ok_or_else(|| OperationError::new(OperationFailureCode::ValidationFailed))?;
        let source_meta = &package.members[package.meta_index];
        let source_program = &package.members[package.program_index];
        if meta.size != source_meta.source_size
            || meta.sha256 != source_meta.source_sha256
            || program.size != source_program.source_size
            || program.sha256 != source_program.source_sha256
            || source_program.nca_size != program.size
        {
            return Err(OperationError::new(OperationFailureCode::ValidationFailed));
        }
    }
    source_file
        .seek(SeekFrom::Start(0))
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    verify_file_evidence(&mut source_file, &source_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    verify_file_evidence(&mut key_handle, &key_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileChanged))?;

    let program_spool_bound = match direction {
        crate::nsp_nsz::NspNszDirection::NspToNsz => {
            crate::nsp_nsz::ncz_member_bound(package.program_nca_size)
                .map_err(|error| OperationError::new(map_nsp_nsz_format_error(error)))?
        }
        crate::nsp_nsz::NspNszDirection::NszToNsp => package.program_nca_size,
    };
    let output_member_sizes = package
        .members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let size = if index == package.program_index {
                match direction {
                    crate::nsp_nsz::NspNszDirection::NspToNsz => program_spool_bound,
                    crate::nsp_nsz::NspNszDirection::NszToNsp => package.program_nca_size,
                }
            } else {
                member.source_size
            };
            (member.output_name.clone(), size)
        })
        .collect::<Vec<_>>();
    let output_upper_bound = crate::multi_content_format::build_pfs0_layout(&output_member_sizes)
        .map_err(|error| OperationError::new(map_content_format_error(error)))?
        .length;
    if output_upper_bound > crate::nsp_nsz::MAX_PACKAGE_BYTES {
        return Err(OperationError::new(
            OperationFailureCode::ResourceLimitExceeded,
        ));
    }
    let spool_bytes = match direction {
        crate::nsp_nsz::NspNszDirection::NspToNsz => program_spool_bound
            .checked_add(package.program_nca_size)
            .ok_or_else(|| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?,
        crate::nsp_nsz::NspNszDirection::NszToNsp => package.program_nca_size,
    };
    let known_output_length =
        (direction == crate::nsp_nsz::NspNszDirection::NszToNsp).then_some(output_upper_bound);

    let copy_request =
        CopyThroughRequest::new(request.source, request.destination, request.workspace)
            .with_conflict_policy(request.conflict_policy);
    let mut plan = plan_copy_through_unix_for_deferred_output(copy_request, known_output_length)?;
    if plan.source_baseline != source_baseline
        || plan.publication_authority().destination.path == key_file.path
        || plan.publication_authority().destination_lock_path == key_file.path
        || plan
            .publication_authority()
            .destination_baseline
            .as_ref()
            .is_some_and(|baseline| baseline.identity == key_baseline.identity)
    {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    verify_file_evidence(&mut key_handle, &key_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileChanged))?;

    let stage_directory_name = plan
        .publication_authority()
        .stage_directory_name
        .as_deref()
        .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
    let stage_directory_path = plan
        .publication_authority()
        .workspace
        .path
        .join(stage_directory_name);
    let spool_names: &[&str] = match direction {
        crate::nsp_nsz::NspNszDirection::NspToNsz => {
            &["program-ncz.spool", "program-nca-verify.spool"]
        }
        crate::nsp_nsz::NspNszDirection::NszToNsp => &["program-nca.spool"],
    };
    for name in spool_names {
        plan.push_planned_publication_artifact(PlannedArtifact {
            role: OperationArtifactRole::PrivateMemberSpool,
            path: stage_directory_path.join(name),
            expected_length: None,
            expected_sha256: None,
        });
    }
    plan.snapshot.operation_kind = match direction {
        crate::nsp_nsz::NspNszDirection::NspToNsz => OperationKind::NspToNsz,
        crate::nsp_nsz::NspNszDirection::NszToNsp => OperationKind::NszToNsp,
    };
    plan.snapshot.required_keys = vec![
        String::from("nca_header_key"),
        String::from("key_area_key_application_00"),
    ];
    let compression_settings = match direction {
        crate::nsp_nsz::NspNszDirection::NspToNsz => {
            let suffix_size = package
                .program_nca_size
                .checked_sub(crate::nsp_nsz::NCZ_PREFIX_SIZE)
                .filter(|size| *size > 0)
                .ok_or_else(|| {
                    OperationError::new(OperationFailureCode::UnsupportedContentProfile)
                })?;
            Some(
                crate::nsp_nsz::NczCompressionSettings::for_plan(
                    compression_level.ok_or_else(|| {
                        OperationError::new(OperationFailureCode::UnsupportedCapability)
                    })?,
                    suffix_size,
                )
                .ok_or_else(|| OperationError::new(OperationFailureCode::UnsupportedCapability))?,
            )
        }
        crate::nsp_nsz::NspNszDirection::NszToNsp => None,
    };
    plan.nsp_nsz = Some(NspNszPlan {
        package,
        key_file,
        key_baseline,
        source_facts,
        compression_settings,
        output_upper_bound,
        known_output_length,
        spool_bytes,
    });
    Ok(plan)
}

pub(crate) fn plan_xci_to_xcz(
    request: crate::xci_to_xcz::XciToXczRequestParts,
) -> Result<OperationPlan, OperationError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }
    #[cfg(target_os = "macos")]
    {
        #[cfg(target_arch = "aarch64")]
        {
            plan_xci_to_xcz_unix(request)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = request;
            Err(OperationError::new(
                OperationFailureCode::UnsupportedCapability,
            ))
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn plan_xci_to_xcz_unix(
    request: crate::xci_to_xcz::XciToXczRequestParts,
) -> Result<OperationPlan, OperationError> {
    let compression_level = request
        .compression
        .compression_level()
        .ok_or_else(|| OperationError::new(OperationFailureCode::InvalidCompressionLevel))?;
    let source = resolve_file(&request.source, OperationFailureCode::SourceUnavailable)?;
    let key_file = resolve_file(&request.key_file, OperationFailureCode::KeyFileUnavailable)?;
    if source.path == key_file.path {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    validate_file_route(&source, None).map_err(OperationError::new)?;
    validate_file_route(&key_file, None).map_err(OperationError::new)?;

    let source_directory = open_directory(&source.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let key_directory = open_directory(&key_file.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let mut source_file = open_file_at(&source_directory, &source.name)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let source_baseline = inspect_file(&mut source_file)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let mut key_handle = open_file_at(&key_directory, &key_file.name)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let key_baseline = inspect_file(&mut key_handle)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    if key_baseline.snapshot.len > crate::key_file::MAX_KEY_FILE_BYTES {
        return Err(OperationError::new(
            OperationFailureCode::ResourceLimitExceeded,
        ));
    }
    if key_baseline.identity == source_baseline.identity {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    let keys = read_nsp_nsz_keys(&mut key_handle, &key_baseline)?;

    let input = crate::recognition::inspect_xci_for_conversion(
        &mut source_file,
        source_baseline.snapshot.len,
    )
    .map_err(crate::xci_to_nsp::map_recognition_error)
    .map_err(OperationError::new)?;
    if input.secure_members.len() != 2 {
        return Err(OperationError::new(
            OperationFailureCode::UnsupportedContentProfile,
        ));
    }
    crate::xci_to_xcz::validate_empty_auxiliary_partitions(
        &mut source_file,
        source_baseline.snapshot.len,
        &input,
    )
    .map_err(OperationError::new)?;
    let mut qualification_source = open_file_at(&source_directory, &source.name)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    verify_file_evidence(&mut qualification_source, &source_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    let qualified = crate::xci_to_nsp::qualify_xci_from_conversion_source(
        qualification_source,
        &source.path,
        &key_file.path,
        &input,
        source_baseline.snapshot.clone(),
        key_baseline.snapshot.clone(),
        || false,
    )
    .map_err(OperationError::new)?;
    let semantic_facts = match qualified.facts {
        crate::xci_to_nsp::XciToNspQualificationFacts::MetaProgram(facts) => facts,
        crate::xci_to_nsp::XciToNspQualificationFacts::MetaProgramControl { .. } => {
            return Err(OperationError::new(
                OperationFailureCode::UnsupportedContentProfile,
            ));
        }
    };
    if qualified.members.len() != 2
        || semantic_facts.profile
            != crate::nsp_semantic_qualification::NspSemanticQualificationProfile::RightsFreeBaseApplicationV1
    {
        return Err(OperationError::new(
            OperationFailureCode::UnsupportedContentProfile,
        ));
    }

    let original_name = |member: &crate::multi_content_format::Pfs0SourceMember| {
        let mut matches = input.secure_members.iter().filter(|source_member| {
            source_member.offset == member.source_offset && source_member.length == member.size
        });
        let name = matches
            .next()
            .map(|source_member| source_member.name.clone())
            .ok_or_else(|| OperationError::new(OperationFailureCode::ValidationFailed))?;
        if matches.next().is_some() {
            return Err(OperationError::new(
                OperationFailureCode::UnsupportedContentProfile,
            ));
        }
        Ok(name)
    };
    let meta_source = qualified
        .members
        .first()
        .ok_or_else(|| OperationError::new(OperationFailureCode::ValidationFailed))?;
    let program_source = qualified
        .members
        .get(1)
        .ok_or_else(|| OperationError::new(OperationFailureCode::ValidationFailed))?;
    let meta_name = original_name(meta_source)?;
    let program_input_name = original_name(program_source)?;
    let program_stem = program_input_name
        .strip_suffix(".nca")
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsupportedContentProfile))?;
    let program_output_name = format!("{program_stem}.ncz");
    if meta_name == program_output_name {
        return Err(OperationError::new(
            OperationFailureCode::UnsupportedContentProfile,
        ));
    }

    let meta = crate::nsp_nsz::NspNszMember {
        input_name: meta_name.clone(),
        output_name: meta_name,
        source_offset: meta_source.source_offset,
        source_size: meta_source.size,
        source_sha256: meta_source.sha256,
        role: crate::nsp_nsz::NspNszMemberRole::Meta,
        nca_size: meta_source.size,
        section_offset: None,
        section_size: None,
    };
    let mut program = crate::nsp_nsz::NspNszMember {
        input_name: program_input_name,
        output_name: program_output_name,
        source_offset: program_source.source_offset,
        source_size: program_source.size,
        source_sha256: program_source.sha256,
        role: crate::nsp_nsz::NspNszMemberRole::Program,
        nca_size: program_source.size,
        section_offset: None,
        section_size: None,
    };
    let (section_offset, section_size) =
        crate::nsp_nsz::inspect_program_section(&mut source_file, &program, &keys)
            .map_err(|error| OperationError::new(map_nsp_nsz_format_error(error)))?;
    program.section_offset = Some(section_offset);
    program.section_size = Some(section_size);
    let suffix_size = program
        .nca_size
        .checked_sub(crate::ncz::NCZ_PREFIX_SIZE)
        .filter(|size| *size > 0)
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsupportedContentProfile))?;
    let compression_settings =
        crate::ncz::NczCompressionSettings::for_plan(compression_level, suffix_size)
            .ok_or_else(|| OperationError::new(OperationFailureCode::UnsupportedCapability))?;
    let ncz_bound = crate::ncz::member_bound(program.nca_size)
        .map_err(|error| OperationError::new(map_nsp_nsz_format_error(error)))?;
    let output_upper_bound = crate::xci_format::output_length_bound(
        meta.source_size,
        ncz_bound,
        input.has_logo_partition,
    )
    .map_err(OperationError::new)?;
    let spool_bytes = ncz_bound
        .checked_add(program.nca_size)
        .ok_or_else(|| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    verify_file_evidence(&mut source_file, &source_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    verify_file_evidence(&mut key_handle, &key_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileChanged))?;

    let copy_request = CopyThroughRequest::new(
        request.source.clone(),
        request.destination.clone(),
        request.workspace.clone(),
    )
    .with_conflict_policy(request.conflict_policy);
    let mut plan = plan_copy_through_unix_for_deferred_output(copy_request, None)?;
    if plan.source_baseline != source_baseline
        || plan.publication_authority().destination.path == key_file.path
        || plan.publication_authority().destination_lock_path == key_file.path
        || plan
            .publication_authority()
            .destination_baseline
            .as_ref()
            .is_some_and(|baseline| baseline.identity == key_baseline.identity)
    {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    let stage_directory_name = plan
        .publication_authority()
        .stage_directory_name
        .as_deref()
        .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
    let stage_directory_path = plan
        .publication_authority()
        .workspace
        .path
        .join(stage_directory_name);
    plan.extend_planned_publication_artifacts([
        PlannedArtifact {
            role: OperationArtifactRole::PrivateMemberSpool,
            path: stage_directory_path.join("program-ncz.spool"),
            expected_length: None,
            expected_sha256: None,
        },
        PlannedArtifact {
            role: OperationArtifactRole::PrivateMemberSpool,
            path: stage_directory_path.join("program-nca-verify.spool"),
            expected_length: Some(program.nca_size),
            expected_sha256: Some(program.source_sha256),
        },
    ]);
    plan.snapshot.operation_kind = OperationKind::XciToXcz;
    plan.snapshot.required_keys = vec![
        String::from("nca_header_key"),
        String::from("key_area_key_application_00"),
    ];
    plan.xci_to_xcz = Some(XciToXczPlan {
        package: crate::xci_to_xcz::XciToXczPackagePlan {
            input,
            meta,
            program,
            semantic_facts,
        },
        key_file,
        key_baseline,
        compression_settings: Some(compression_settings),
        output_upper_bound,
        spool_bytes,
    });
    Ok(plan)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn read_nsp_nsz_keys(
    file: &mut File,
    evidence: &FileEvidence,
) -> Result<crate::key_file::NspQualificationKeys, OperationError> {
    use std::io::{Seek, SeekFrom};

    verify_file_evidence(file, evidence)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileChanged))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let keys = crate::key_file::read_nsp_qualification_keys(file, evidence.snapshot.len).map_err(
        |error| {
            OperationError::new(match error {
                crate::key_file::NspKeyFileError::Unavailable => {
                    OperationFailureCode::KeyFileUnavailable
                }
                crate::key_file::NspKeyFileError::LimitExceeded
                | crate::key_file::NspKeyFileError::AllocationFailed => {
                    OperationFailureCode::ResourceLimitExceeded
                }
                crate::key_file::NspKeyFileError::Malformed => {
                    OperationFailureCode::KeyFileMalformed
                }
                crate::key_file::NspKeyFileError::MissingHeaderKey
                | crate::key_file::NspKeyFileError::MissingApplicationKeyAreaKey => {
                    OperationFailureCode::RequiredKeyMissing
                }
            })
        },
    )?;
    verify_file_evidence(file, evidence)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileChanged))?;
    Ok(keys)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn map_nsp_semantic_error(
    code: crate::nsp_semantic_qualification::NspSemanticQualificationErrorCode,
) -> OperationFailureCode {
    use crate::nsp_semantic_qualification::NspSemanticQualificationErrorCode as Code;
    match code {
        Code::InputUnavailable => OperationFailureCode::SourceUnavailable,
        Code::InputChangedDuringQualification => OperationFailureCode::SourceChanged,
        Code::KeyFileUnavailable => OperationFailureCode::KeyFileUnavailable,
        Code::KeyFileChangedDuringQualification => OperationFailureCode::KeyFileChanged,
        Code::KeyFileMalformed => OperationFailureCode::KeyFileMalformed,
        Code::MissingHeaderKey | Code::MissingApplicationKeyAreaKey => {
            OperationFailureCode::RequiredKeyMissing
        }
        Code::KeyFileLimitExceeded
        | Code::InputLimitExceeded
        | Code::Pfs0ResourceLimitExceeded
        | Code::AllocationFailed => OperationFailureCode::ResourceLimitExceeded,
        Code::KeyOrSectionIntegrityFailure => OperationFailureCode::KeyOrSectionIntegrityFailure,
        Code::Cancelled => OperationFailureCode::Cancelled,
        Code::InternalIo => OperationFailureCode::ValidationFailed,
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn map_nsp_semantic_reason(
    reason: crate::nsp_semantic_qualification::NspSemanticQualificationReason,
) -> OperationFailureCode {
    use crate::nsp_semantic_qualification::NspSemanticQualificationReason as Reason;
    match reason {
        Reason::InvalidContainerStructure
        | Reason::UnaccountedPfs0Payload
        | Reason::InvalidNcaHeader
        | Reason::InvalidSectionStructure
        | Reason::ProgramRelationshipMismatch => OperationFailureCode::InvalidContentPackage,
        Reason::UnsupportedMemberSet
        | Reason::UnsupportedNcaProfile
        | Reason::RightsBearingContent
        | Reason::UnsupportedCnmtProfile => OperationFailureCode::UnsupportedContentProfile,
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn map_nsp_semantic_qualification_result(
    result: &crate::nsp_semantic_qualification::NspSemanticQualificationResult,
) -> OperationFailureCode {
    match &result.outcome {
        crate::nsp_semantic_qualification::NspSemanticQualificationOutcome::NotQualified(
            reason,
        ) => map_nsp_semantic_reason(*reason),
        crate::nsp_semantic_qualification::NspSemanticQualificationOutcome::Qualified(_) => {
            OperationFailureCode::InvalidContentPackage
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn map_nsp_nsz_format_error(
    error: crate::nsp_nsz::NspNszFormatError,
) -> OperationFailureCode {
    match error {
        crate::nsp_nsz::NspNszFormatError::InvalidPackage => {
            OperationFailureCode::InvalidContentPackage
        }
        crate::nsp_nsz::NspNszFormatError::UnsupportedProfile => {
            OperationFailureCode::UnsupportedContentProfile
        }
        crate::nsp_nsz::NspNszFormatError::ResourceLimit => {
            OperationFailureCode::ResourceLimitExceeded
        }
        crate::nsp_nsz::NspNszFormatError::KeyOrSectionIntegrityFailure => {
            OperationFailureCode::KeyOrSectionIntegrityFailure
        }
        crate::nsp_nsz::NspNszFormatError::Cancelled => OperationFailureCode::Cancelled,
        crate::nsp_nsz::NspNszFormatError::SourceIo => OperationFailureCode::SourceUnavailable,
        crate::nsp_nsz::NspNszFormatError::OutputIo => OperationFailureCode::WriteFailed,
    }
}

/// Plans reconstruction of one qualified base Application XCZ as an XCI.
pub(crate) fn plan_xcz_to_xci(
    request: crate::xcz_to_xci::XczToXciRequestParts,
) -> Result<OperationPlan, OperationError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }
    #[cfg(target_os = "macos")]
    {
        #[cfg(target_arch = "aarch64")]
        {
            plan_xcz_to_xci_unix(request)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = request;
            Err(OperationError::new(
                OperationFailureCode::UnsupportedCapability,
            ))
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn plan_xcz_to_xci_unix(
    request: crate::xcz_to_xci::XczToXciRequestParts,
) -> Result<OperationPlan, OperationError> {
    let source = resolve_file(&request.source, OperationFailureCode::SourceUnavailable)?;
    let key_file = resolve_file(&request.key_file, OperationFailureCode::KeyFileUnavailable)?;
    if source.path == key_file.path {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    validate_file_route(&source, None).map_err(OperationError::new)?;
    validate_file_route(&key_file, None).map_err(OperationError::new)?;

    let source_directory = open_directory(&source.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let key_directory = open_directory(&key_file.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let mut source_file = open_file_at(&source_directory, &source.name)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let source_baseline = inspect_file(&mut source_file)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let mut key_handle = open_file_at(&key_directory, &key_file.name)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let key_baseline = inspect_file(&mut key_handle)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    if key_baseline.snapshot.len > crate::key_file::MAX_KEY_FILE_BYTES {
        return Err(OperationError::new(
            OperationFailureCode::ResourceLimitExceeded,
        ));
    }
    if key_baseline.identity == source_baseline.identity {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    let keys = read_nsp_nsz_keys(&mut key_handle, &key_baseline)?;
    let mut program_spool = tempfile::tempfile()
        .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    let mut no_cancellation = |_| Ok(());
    let package = crate::xcz_to_xci::qualify_source(crate::xcz_to_xci::XczQualificationContext {
        source_file: &mut source_file,
        source_path: &source.path,
        source_length: source_baseline.snapshot.len,
        source_identity: source_baseline.identity,
        source_snapshot: source_baseline.snapshot.clone(),
        key_path: &key_file.path,
        key_snapshot: key_baseline.snapshot.clone(),
        keys: &keys,
        program_spool: &mut program_spool,
        on_decode_chunk: &mut no_cancellation,
    })
    .map_err(OperationError::new)?;

    let mut digest_writer = ContentDigestWriter::new();
    let rendered_length = crate::xcz_to_xci::write_xci(
        &mut source_file,
        &mut program_spool,
        &package,
        &mut digest_writer,
        |_| Ok(()),
    )
    .map_err(OperationError::new)?;
    verify_file_evidence(&mut source_file, &source_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    verify_file_evidence(&mut key_handle, &key_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileChanged))?;
    let output = digest_writer.finish();
    if output.length != rendered_length {
        return Err(OperationError::new(OperationFailureCode::ValidationFailed));
    }

    let copy_request = CopyThroughRequest::new(
        request.source.clone(),
        request.destination.clone(),
        request.workspace.clone(),
    )
    .with_conflict_policy(request.conflict_policy);
    let mut plan =
        plan_copy_through_unix_for_output(copy_request, Some((output.length, output.sha256)))?;
    if plan.source_baseline != source_baseline
        || plan.publication_authority().destination.path == key_file.path
        || plan.publication_authority().destination_lock_path == key_file.path
        || plan
            .publication_authority()
            .destination_baseline
            .as_ref()
            .is_some_and(|baseline| baseline.identity == key_baseline.identity)
    {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    verify_file_evidence(&mut key_handle, &key_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileChanged))?;

    let program_fact = package
        .semantic_facts
        .members
        .iter()
        .find(|member| {
            member.role == crate::nsp_semantic_qualification::NspSemanticQualificationRole::Program
        })
        .ok_or_else(|| OperationError::new(OperationFailureCode::ValidationFailed))?;
    let program_sha256 = program_fact.sha256;
    let program_size = program_fact.size;
    let stage_directory_name = plan
        .publication_authority()
        .stage_directory_name
        .as_deref()
        .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
    let spool_path = plan
        .publication_authority()
        .workspace
        .path
        .join(stage_directory_name)
        .join("program-nca.spool");
    plan.push_planned_publication_artifact(PlannedArtifact {
        role: OperationArtifactRole::PrivateMemberSpool,
        path: spool_path,
        expected_length: Some(package.program_nca_size),
        expected_sha256: Some(program_sha256),
    });
    plan.snapshot.operation_kind = OperationKind::XczToXci;
    plan.snapshot.required_keys = vec![
        String::from("nca_header_key"),
        String::from("key_area_key_application_00"),
    ];
    plan.xcz_to_xci = Some(XczToXciPlan {
        package,
        key_file,
        key_baseline,
        output_length: output.length,
        output_sha256: output.sha256,
        spool_bytes: program_size,
    });
    Ok(plan)
}

pub(crate) fn plan_xci_to_nsp(
    request: crate::xci_to_nsp::XciToNspRequest,
) -> Result<OperationPlan, OperationError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }

    #[cfg(target_os = "macos")]
    {
        plan_xci_to_nsp_unix(request)
    }
}

#[cfg(target_os = "macos")]
fn plan_xci_to_nsp_unix(
    request: crate::xci_to_nsp::XciToNspRequest,
) -> Result<OperationPlan, OperationError> {
    let source = resolve_file(&request.source, OperationFailureCode::SourceUnavailable)?;
    let key_file = resolve_file(&request.key_file, OperationFailureCode::KeyFileUnavailable)?;
    if source.path == key_file.path {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }

    validate_file_route(&source, None).map_err(OperationError::new)?;
    validate_file_route(&key_file, None).map_err(OperationError::new)?;
    let source_directory = open_directory(&source.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let key_directory = open_directory(&key_file.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let mut source_evidence_file = open_file_at(&source_directory, &source.name)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let source_baseline = inspect_file(&mut source_evidence_file)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let mut key_handle = open_file_at(&key_directory, &key_file.name)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let key_baseline = inspect_file(&mut key_handle)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    if key_baseline.snapshot.len > crate::key_file::MAX_KEY_FILE_BYTES {
        return Err(OperationError::new(
            OperationFailureCode::ResourceLimitExceeded,
        ));
    }
    if key_baseline.identity == source_baseline.identity {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }

    let mut qualification_source = open_file_at(&source_directory, &source.name)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    verify_file_evidence(&mut qualification_source, &source_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    let package = crate::xci_to_nsp::qualify_xci(
        qualification_source,
        &source.path,
        source_baseline.snapshot.len,
        &key_file.path,
        source_baseline.snapshot.clone(),
        key_baseline.snapshot.clone(),
    )
    .map_err(OperationError::new)?;

    let mut digest_source = open_file_at(&source_directory, &source.name)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    verify_file_evidence(&mut digest_source, &source_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    let mut digest_writer = ContentDigestWriter::new();
    crate::multi_content_format::write_pfs0_from_source(
        &mut digest_writer,
        &mut digest_source,
        &package.layout,
        &package.members,
        |_| Ok(()),
    )
    .map_err(|error| {
        OperationError::new(match error {
            FormatError::ResourceLimit => OperationFailureCode::ResourceLimitExceeded,
            FormatError::SourceUnavailable => OperationFailureCode::SourceChanged,
            FormatError::OutputUnavailable => OperationFailureCode::WriteFailed,
            FormatError::InvalidPackage
            | FormatError::UnsupportedProfile
            | FormatError::DuplicateMember
            | FormatError::AmbiguousGrouping => OperationFailureCode::ValidationFailed,
        })
    })?;
    verify_file_evidence(&mut digest_source, &source_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    verify_file_evidence(&mut key_handle, &key_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileChanged))?;
    let output = digest_writer.finish();
    if output.length != package.layout.length {
        return Err(OperationError::new(OperationFailureCode::ValidationFailed));
    }

    let copy_request = CopyThroughRequest::new(
        request.source.clone(),
        request.destination.clone(),
        request.workspace.clone(),
    )
    .with_conflict_policy(request.conflict_policy);
    let mut plan =
        plan_copy_through_unix_for_output(copy_request, Some((output.length, output.sha256)))?;
    if plan.source_baseline != source_baseline {
        return Err(OperationError::new(OperationFailureCode::SourceChanged));
    }
    if plan.publication_authority().destination.path == key_file.path
        || plan.publication_authority().destination_lock_path == key_file.path
        || plan
            .publication_authority()
            .destination_baseline
            .as_ref()
            .is_some_and(|baseline| baseline.identity == key_baseline.identity)
    {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    verify_file_evidence(&mut key_handle, &key_baseline)
        .map_err(|_| OperationError::new(OperationFailureCode::KeyFileChanged))?;

    plan.snapshot.operation_kind = OperationKind::XciToNsp;
    plan.xci_to_nsp = Some(XciToNspPlan {
        package,
        key_file,
        key_baseline,
        output_length: output.length,
        output_sha256: output.sha256,
    });
    Ok(plan)
}

#[cfg(target_os = "macos")]
pub(crate) fn map_content_format_error(error: FormatError) -> OperationFailureCode {
    match error {
        FormatError::SourceUnavailable => OperationFailureCode::SourceUnavailable,
        FormatError::InvalidPackage => OperationFailureCode::InvalidContentPackage,
        FormatError::UnsupportedProfile => OperationFailureCode::UnsupportedContentProfile,
        FormatError::DuplicateMember => OperationFailureCode::DuplicateContentMember,
        FormatError::AmbiguousGrouping => OperationFailureCode::AmbiguousContentGrouping,
        FormatError::ResourceLimit => OperationFailureCode::ResourceLimitExceeded,
        FormatError::OutputUnavailable => OperationFailureCode::WriteFailed,
    }
}

#[cfg(target_os = "macos")]
fn resolve_content_sources(
    paths: &[PathBuf],
    profile: MultiContentProfile,
    requested_key_file: Option<&Path>,
) -> Result<ContentSourceSet, OperationError> {
    resolve_content_sources_with_cancellation_probe(paths, profile, requested_key_file, || false)
}

#[cfg(target_os = "macos")]
fn resolve_content_sources_with_cancellation_probe(
    paths: &[PathBuf],
    profile: MultiContentProfile,
    requested_key_file: Option<&Path>,
    mut cancellation_probe: impl FnMut() -> bool,
) -> Result<ContentSourceSet, OperationError> {
    if paths.is_empty() {
        return Err(OperationError::new(OperationFailureCode::EmptySelection));
    }
    if paths.len() > MAX_MULTI_CONTENT_SOURCES {
        return Err(OperationError::new(
            OperationFailureCode::ResourceLimitExceeded,
        ));
    }

    let (key_file, key_evidence) = match (profile, requested_key_file) {
        (MultiContentProfile::ProgramOnly, None) => (None, None),
        (MultiContentProfile::ProgramOnly, Some(_)) => {
            return Err(OperationError::new(
                OperationFailureCode::UnsupportedContentProfile,
            ));
        }
        (MultiContentProfile::RightsFreeBaseApplicationV1, Some(path)) => {
            let mut resolved = resolve_file(path, OperationFailureCode::KeyFileUnavailable)?;
            let parent = open_directory(&resolved.parent)
                .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
            let mut key = open_file_at(&parent, &resolved.name)
                .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
            let evidence = inspect_file(&mut key)
                .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
            let canonical_path = fs::canonicalize(&resolved.path)
                .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
            let canonical_parent = canonical_path
                .parent()
                .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?;
            let canonical_name = canonical_path
                .file_name()
                .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?
                .to_os_string();
            if canonical_parent != resolved.parent {
                return Err(OperationError::new(OperationFailureCode::StalePlan));
            }
            resolved.path = canonical_path;
            resolved.name = canonical_name;
            validate_file_route(&resolved, None)
                .map_err(|_| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
            (Some(resolved), Some(evidence))
        }
        (MultiContentProfile::RightsFreeBaseApplicationV1, None) => {
            return Err(OperationError::new(
                OperationFailureCode::KeyFileUnavailable,
            ));
        }
    };

    let mut files = Vec::new();
    files
        .try_reserve_exact(paths.len())
        .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    let mut evidence = Vec::new();
    evidence
        .try_reserve_exact(paths.len())
        .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    let mut members = Vec::new();
    let mut identities = Vec::new();
    identities
        .try_reserve_exact(paths.len())
        .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    let mut member_identities = HashSet::new();

    for path in paths {
        let mut resolved = resolve_file(path, OperationFailureCode::SourceUnavailable)?;
        let parent = open_directory(&resolved.parent)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
        let mut source = open_file_at(&parent, &resolved.name)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
        let baseline = inspect_file(&mut source)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
        if identities.contains(&baseline.identity) {
            return Err(OperationError::new(OperationFailureCode::DuplicateInput));
        }

        let canonical_path = fs::canonicalize(&resolved.path)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
        let canonical_parent = canonical_path
            .parent()
            .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?;
        let canonical_name = canonical_path
            .file_name()
            .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?;
        let canonical_name = canonical_name.to_os_string();
        if canonical_parent != resolved.parent {
            return Err(OperationError::new(OperationFailureCode::StalePlan));
        }
        resolved.path = canonical_path;
        resolved.name = canonical_name;

        if key_evidence
            .as_ref()
            .is_some_and(|key| key.identity == baseline.identity)
        {
            return Err(OperationError::new(OperationFailureCode::UnsafePath));
        }
        let source_index = files.len();
        let package_members = match profile {
            MultiContentProfile::ProgramOnly => {
                let package = crate::multi_content_format::inspect_package(&resolved.path)
                    .map_err(|error| OperationError::new(map_content_format_error(error)))?;
                package.members
            }
            MultiContentProfile::RightsFreeBaseApplicationV1 => {
                let key_path = key_file
                    .as_ref()
                    .map(|file| file.path.as_path())
                    .ok_or_else(|| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
                let key_snapshot = key_evidence
                    .as_ref()
                    .map(|evidence| evidence.snapshot.clone())
                    .ok_or_else(|| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
                let request =
                    crate::nsp_semantic_qualification::NspSemanticQualificationRequest::new(
                        resolved.path.clone(),
                        key_path.to_path_buf(),
                    )
                    .with_expected_key_snapshot(key_snapshot);
                let inventory = crate::nsp_semantic_qualification::
                    inspect_application_members_with_cancellation_probe(
                        request,
                        &mut cancellation_probe,
                    )
                    .map_err(|error| OperationError::new(map_nsp_semantic_error(error.code())))?;
                match inventory {
                    crate::nsp_semantic_qualification::NspApplicationMemberInspectionOutcome::
                        Inspected(members) => members
                            .into_iter()
                            .map(|member| ContentMember {
                                source_path: resolved.path.clone(),
                                source_file_offset: member.offset,
                                source_index,
                                size: member.size,
                                program_id: member.title_id,
                                content_index: member.content_index,
                                role: match member.role {
                                    crate::nsp_semantic_qualification::
                                        NspApplicationMemberRole::Meta => {
                                        crate::multi_content_format::ContentMemberRole::Meta
                                    }
                                    crate::nsp_semantic_qualification::
                                        NspApplicationMemberRole::Program => {
                                        crate::multi_content_format::ContentMemberRole::Program
                                    }
                                    crate::nsp_semantic_qualification::
                                        NspApplicationMemberRole::Control => {
                                        crate::multi_content_format::ContentMemberRole::Control
                                    }
                                },
                                sha256: member.sha256,
                            })
                            .collect(),
                    crate::nsp_semantic_qualification::NspApplicationMemberInspectionOutcome::
                        NotQualified(_) => {
                        return Err(OperationError::new(
                            OperationFailureCode::UnsupportedContentProfile,
                        ));
                    }
                }
            }
        };
        verify_file_evidence(&mut source, &baseline)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
        validate_file_route(&resolved, None).map_err(OperationError::new)?;
        if package_members.len() > MAX_MULTI_CONTENT_MEMBERS.saturating_sub(members.len()) {
            return Err(OperationError::new(
                OperationFailureCode::ResourceLimitExceeded,
            ));
        }
        member_identities
            .try_reserve(package_members.len())
            .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
        members
            .try_reserve(package_members.len())
            .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
        for mut member in package_members {
            member.source_index = source_index;
            if !member_identities.insert((member.program_id, member.role, member.content_index)) {
                return Err(OperationError::new(
                    OperationFailureCode::DuplicateContentMember,
                ));
            }
            members.push(member);
        }
        identities.push(baseline.identity);
        evidence.push(baseline);
        files.push(resolved);
    }

    let mut order = (0..files.len()).collect::<Vec<_>>();
    order.sort_by(|left, right| files[*left].path.cmp(&files[*right].path));
    let files = order
        .iter()
        .map(|index| files[*index].clone())
        .collect::<Vec<_>>();
    let evidence = order
        .iter()
        .map(|index| evidence[*index].clone())
        .collect::<Vec<_>>();
    if files.windows(2).any(|pair| pair[0].path == pair[1].path) {
        return Err(OperationError::new(OperationFailureCode::DuplicateInput));
    }
    let mut source_remap = vec![0; order.len()];
    for (sorted_index, original_index) in order.iter().copied().enumerate() {
        source_remap[original_index] = sorted_index;
    }
    for member in &mut members {
        member.source_index = *source_remap
            .get(member.source_index)
            .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
    }
    members.sort_by_key(|member| {
        (
            member.program_id,
            member.role.sort_order(),
            member.content_index,
        )
    });

    let mut groups: Vec<ContentGroup> = Vec::new();
    groups
        .try_reserve_exact(members.len())
        .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    for member in &members {
        if let Some(group) = groups
            .last_mut()
            .filter(|group| group.program_id == member.program_id)
        {
            group
                .members
                .try_reserve(1)
                .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
            group.members.push(member.clone());
        } else {
            let mut group_members = Vec::new();
            group_members
                .try_reserve_exact(1)
                .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
            group_members.push(member.clone());
            groups.push(ContentGroup {
                program_id: member.program_id,
                members: group_members,
            });
        }
    }
    if profile == MultiContentProfile::ProgramOnly && groups.len() < 2 {
        return Err(OperationError::new(
            OperationFailureCode::InsufficientContentEvidence,
        ));
    }
    if profile == MultiContentProfile::RightsFreeBaseApplicationV1 {
        if groups.is_empty() {
            return Err(OperationError::new(
                OperationFailureCode::InsufficientContentEvidence,
            ));
        }
        for group in &groups {
            validate_application_group(group)?;
        }
    }

    let total_member_bytes = members
        .iter()
        .try_fold(0_u64, |total, member| total.checked_add(member.size));
    let total_member_bytes = total_member_bytes
        .ok_or_else(|| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    let source = ContentSourceSet {
        files,
        evidence,
        profile,
        key_file,
        key_evidence,
        groups,
        members,
        outputs: Vec::new(),
        total_member_bytes,
    };
    if profile == MultiContentProfile::RightsFreeBaseApplicationV1 {
        for group in &source.groups {
            if cancellation_probe() {
                return Err(OperationError::new(OperationFailureCode::Cancelled));
            }
            qualify_application_content_group(&source, group, &mut cancellation_probe)?;
        }
    }
    Ok(source)
}

#[cfg(target_os = "macos")]
/// One source file opened against the evidence captured for an Application group.
struct ContentGroupInputSource {
    source_index: usize,
    path: PathBuf,
    file: std::fs::File,
    identity: FileIdentity,
    snapshot: FileSnapshot,
}

#[cfg(target_os = "macos")]
/// A random-access PFS0 view over member spans in one or more source packages.
struct ContentGroupPfs0Input {
    layout: crate::multi_content_format::Pfs0WriteLayout,
    members: Vec<crate::multi_content_format::Pfs0SourceMember>,
    sources: Vec<ContentGroupInputSource>,
    position: u64,
}

#[cfg(target_os = "macos")]
impl ContentGroupPfs0Input {
    fn new(source: &ContentSourceSet, group: &ContentGroup) -> Result<Self, OperationError> {
        let mut layout_members = Vec::new();
        layout_members
            .try_reserve_exact(group.members.len())
            .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
        let mut members = Vec::new();
        members
            .try_reserve_exact(group.members.len())
            .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
        let mut source_indices = Vec::new();
        source_indices
            .try_reserve_exact(group.members.len())
            .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;

        for (index, member) in group.members.iter().enumerate() {
            let mut name = String::new();
            name.try_reserve_exact(20)
                .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
            use std::fmt::Write as _;
            write!(&mut name, "member-{index:04}.nca")
                .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
            layout_members.push((name.clone(), member.size));
            members.push(crate::multi_content_format::Pfs0SourceMember {
                source_index: member.source_index,
                name,
                source_offset: member.source_file_offset,
                size: member.size,
                sha256: member.sha256,
            });
            source_indices.push(member.source_index);
        }
        source_indices.sort_unstable();
        source_indices.dedup();

        let mut sources = Vec::new();
        sources
            .try_reserve_exact(source_indices.len())
            .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
        for source_index in source_indices {
            let resolved = source
                .files
                .get(source_index)
                .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
            let evidence = source
                .evidence
                .get(source_index)
                .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
            validate_file_route(resolved, None).map_err(OperationError::new)?;
            let directory = open_directory(&resolved.parent)
                .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
            let file = open_file_at(&directory, &resolved.name)
                .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
            let metadata = file
                .metadata()
                .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
            let identity = crate::file_identity::handle_identity(&file)
                .ok_or_else(|| OperationError::new(OperationFailureCode::UnsupportedCapability))?;
            let snapshot = crate::file_identity::file_snapshot(&metadata, Some(identity));
            if !metadata.file_type().is_file()
                || identity != evidence.identity
                || snapshot != evidence.snapshot
                || crate::file_identity::path_identity(&resolved.path) != Some(identity)
                || crate::file_identity::followed_path_identity(&resolved.path) != Some(identity)
            {
                return Err(OperationError::new(OperationFailureCode::SourceChanged));
            }
            sources.push(ContentGroupInputSource {
                source_index,
                path: resolved.path.clone(),
                file,
                identity,
                snapshot,
            });
        }

        let layout = crate::multi_content_format::build_pfs0_layout(&layout_members)
            .map_err(|error| OperationError::new(map_content_format_error(error)))?;
        Ok(Self {
            layout,
            members,
            sources,
            position: 0,
        })
    }
}

#[cfg(target_os = "macos")]
impl std::io::Read for ContentGroupPfs0Input {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        use std::io::{Seek, SeekFrom};

        if buffer.is_empty() || self.position >= self.layout.length {
            return Ok(0);
        }
        if self.position < self.layout.payload_offset {
            let start = usize::try_from(self.position)
                .map_err(|_| io::Error::other("virtual offset is too large"))?;
            let count = buffer
                .len()
                .min(self.layout.metadata.len().saturating_sub(start));
            buffer[..count].copy_from_slice(&self.layout.metadata[start..start + count]);
            self.position = self
                .position
                .checked_add(
                    u64::try_from(count)
                        .map_err(|_| io::Error::other("virtual read length is too large"))?,
                )
                .ok_or_else(|| io::Error::other("virtual position overflow"))?;
            return Ok(count);
        }

        let payload_position = self.position - self.layout.payload_offset;
        let Some((layout_member, source_member)) = self
            .layout
            .members
            .iter()
            .zip(&self.members)
            .find(|(layout_member, _)| {
                layout_member.data_offset <= payload_position
                    && layout_member
                        .data_offset
                        .checked_add(layout_member.size)
                        .is_some_and(|end| payload_position < end)
            })
        else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "virtual package has an unaccounted payload range",
            ));
        };
        let member_offset = payload_position - layout_member.data_offset;
        let count = usize::try_from((layout_member.size - member_offset).min(buffer.len() as u64))
            .map_err(|_| io::Error::other("virtual read length is too large"))?;
        let source_offset = source_member
            .source_offset
            .checked_add(member_offset)
            .ok_or_else(|| io::Error::other("source member offset overflow"))?;
        let source = self
            .sources
            .iter_mut()
            .find(|source| source.source_index == source_member.source_index)
            .ok_or_else(|| io::Error::other("source member is unavailable"))?;
        source.file.seek(SeekFrom::Start(source_offset))?;
        let read = source.file.read(&mut buffer[..count])?;
        if read == 0 && count > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "source member ended before its recorded span",
            ));
        }
        self.position = self
            .position
            .checked_add(
                u64::try_from(read)
                    .map_err(|_| io::Error::other("virtual read length is too large"))?,
            )
            .ok_or_else(|| io::Error::other("virtual position overflow"))?;
        Ok(read)
    }
}

#[cfg(target_os = "macos")]
impl std::io::Seek for ContentGroupPfs0Input {
    fn seek(&mut self, position: std::io::SeekFrom) -> io::Result<u64> {
        let requested = match position {
            std::io::SeekFrom::Start(offset) => i128::from(offset),
            std::io::SeekFrom::Current(delta) => i128::from(self.position) + i128::from(delta),
            std::io::SeekFrom::End(delta) => i128::from(self.layout.length) + i128::from(delta),
        };
        if requested < 0 || requested > i128::from(self.layout.length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek is outside the virtual package",
            ));
        }
        self.position = u64::try_from(requested)
            .map_err(|_| io::Error::other("virtual offset is too large"))?;
        Ok(self.position)
    }
}

#[cfg(target_os = "macos")]
impl crate::nsp_semantic_qualification::NspSemanticInput for ContentGroupPfs0Input {
    fn input_size(&self) -> u64 {
        self.layout.length
    }

    fn revalidate(
        &self,
        code: crate::nsp_semantic_qualification::NspSemanticQualificationErrorCode,
    ) -> Result<(), crate::nsp_semantic_qualification::NspSemanticQualificationError> {
        use crate::nsp_semantic_qualification::NspSemanticQualificationError;

        for source in &self.sources {
            let metadata = source
                .file
                .metadata()
                .map_err(|_| NspSemanticQualificationError::new(code))?;
            if !metadata.file_type().is_file()
                || crate::file_identity::handle_identity(&source.file) != Some(source.identity)
                || crate::file_identity::path_identity(&source.path) != Some(source.identity)
                || crate::file_identity::followed_path_identity(&source.path)
                    != Some(source.identity)
                || crate::file_identity::file_snapshot(&metadata, Some(source.identity))
                    != source.snapshot
            {
                return Err(NspSemanticQualificationError::new(code));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
/// Accepts only the supported Meta+Program and Meta+Program+Control role sets.
fn validate_application_group(group: &ContentGroup) -> Result<(), OperationError> {
    let roles = group
        .members
        .iter()
        .map(|member| member.role)
        .collect::<Vec<_>>();
    let supported = matches!(
        roles.as_slice(),
        [
            crate::multi_content_format::ContentMemberRole::Meta,
            crate::multi_content_format::ContentMemberRole::Program
        ] | [
            crate::multi_content_format::ContentMemberRole::Meta,
            crate::multi_content_format::ContentMemberRole::Program,
            crate::multi_content_format::ContentMemberRole::Control
        ]
    );
    if supported {
        Ok(())
    } else {
        Err(OperationError::new(
            OperationFailureCode::AmbiguousContentGrouping,
        ))
    }
}

#[cfg(target_os = "macos")]
/// Rechecks CNMT relationships and Control integrity for one grouped Application.
fn qualify_application_content_group(
    source: &ContentSourceSet,
    group: &ContentGroup,
    cancellation_probe: &mut impl FnMut() -> bool,
) -> Result<(), OperationError> {
    let key_file = source
        .key_file
        .as_ref()
        .ok_or_else(|| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let key_evidence = source
        .key_evidence
        .as_ref()
        .ok_or_else(|| OperationError::new(OperationFailureCode::KeyFileUnavailable))?;
    let input = ContentGroupPfs0Input::new(source, group)?;
    let request = crate::nsp_semantic_qualification::NspSemanticQualificationRequest::new(
        source
            .files
            .first()
            .map(|file| file.path.clone())
            .ok_or_else(|| OperationError::new(OperationFailureCode::EmptySelection))?,
        key_file.path.clone(),
    )
    .with_expected_key_snapshot(key_evidence.snapshot.clone());

    match group.members.len() {
        2 => {
            let result =
                crate::nsp_semantic_qualification::qualify_with_input_and_cancellation_probe(
                    request,
                    input,
                    &mut *cancellation_probe,
                )
                .map_err(|error| OperationError::new(map_nsp_semantic_error(error.code())))?;
            let facts = match result.outcome {
                crate::nsp_semantic_qualification::NspSemanticQualificationOutcome::Qualified(
                    facts,
                ) => facts,
                crate::nsp_semantic_qualification::NspSemanticQualificationOutcome::NotQualified(
                    _,
                ) => {
                    return Err(OperationError::new(
                        OperationFailureCode::UnsupportedContentProfile,
                    ));
                }
            };
            if facts.title_id != group.program_id
                || facts.members.len() != group.members.len()
                || !group.members.iter().all(|expected| {
                    facts.members.iter().any(|observed| {
                        let role_matches = matches!(
                            (expected.role, observed.role),
                            (
                                crate::multi_content_format::ContentMemberRole::Meta,
                                crate::nsp_semantic_qualification::NspSemanticQualificationRole::Meta
                            ) | (
                                crate::multi_content_format::ContentMemberRole::Program,
                                crate::nsp_semantic_qualification::NspSemanticQualificationRole::Program
                            )
                        );
                        role_matches && observed.size == expected.size && observed.sha256 == expected.sha256
                    })
                })
            {
                return Err(OperationError::new(
                    OperationFailureCode::UnsupportedContentProfile,
                ));
            }
        }
        3 => {
            let result = crate::nsp_semantic_qualification::
                qualify_application_with_control_input_and_probe(request, input, || {
                    cancellation_probe()
                })
                    .map_err(|error| OperationError::new(map_nsp_semantic_error(error.code())))?;
            let candidate = match result.outcome {
                crate::nsp_semantic_qualification::NspApplicationControlOutcome::Qualified(
                    candidate,
                ) => candidate,
                crate::nsp_semantic_qualification::NspApplicationControlOutcome::NotQualified(
                    _,
                ) => {
                    return Err(OperationError::new(
                        OperationFailureCode::UnsupportedContentProfile,
                    ));
                }
            };
            let meta = group
                .members
                .iter()
                .find(|member| member.role == crate::multi_content_format::ContentMemberRole::Meta)
                .ok_or_else(|| {
                    OperationError::new(OperationFailureCode::AmbiguousContentGrouping)
                })?;
            let program = group
                .members
                .iter()
                .find(|member| {
                    member.role == crate::multi_content_format::ContentMemberRole::Program
                })
                .ok_or_else(|| {
                    OperationError::new(OperationFailureCode::AmbiguousContentGrouping)
                })?;
            let control = group
                .members
                .iter()
                .find(|member| {
                    member.role == crate::multi_content_format::ContentMemberRole::Control
                })
                .ok_or_else(|| {
                    OperationError::new(OperationFailureCode::AmbiguousContentGrouping)
                })?;
            if candidate.facts.title_id != group.program_id
                || candidate.facts.meta.size != meta.size
                || candidate.facts.meta.sha256 != meta.sha256
                || candidate.facts.program.size != program.size
                || candidate.facts.program.sha256 != program.sha256
                || candidate.facts.control_size != control.size
                || candidate.facts.control_sha256 != control.sha256
            {
                return Err(OperationError::new(
                    OperationFailureCode::UnsupportedContentProfile,
                ));
            }
            let control_source = source
                .evidence
                .get(control.source_index)
                .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
            let control_request =
                crate::control_nca_qualification::ControlNcaQualificationRequest::new(
                    control.source_path.clone(),
                    key_file.path.clone(),
                )
                .with_expected_key_snapshot(key_evidence.snapshot.clone());
            let control_result =
                crate::control_nca_qualification::qualify_bounded_path_with_cancellation_probe(
                    control_request,
                    control.source_file_offset,
                    control.size,
                    Some(control_source.snapshot.clone()),
                    cancellation_probe,
                )
                .map_err(|error| {
                    OperationError::new(crate::xci_to_nsp::map_control_qualification_error(
                        error.code(),
                    ))
                })?;
            match control_result {
                crate::control_nca_qualification::ControlNcaQualificationOutcome::Qualified(
                    facts,
                ) if facts.program_id == group.program_id => {}
                crate::control_nca_qualification::ControlNcaQualificationOutcome::NotQualified(
                    _,
                ) => {
                    return Err(OperationError::new(
                        OperationFailureCode::UnsupportedContentProfile,
                    ));
                }
                _ => {
                    return Err(OperationError::new(
                        OperationFailureCode::UnsupportedContentProfile,
                    ));
                }
            }
        }
        _ => {
            return Err(OperationError::new(
                OperationFailureCode::AmbiguousContentGrouping,
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn plan_content_output(
    members: &[ContentMember],
    name: Option<OsString>,
    program_id: Option<u64>,
) -> Result<ContentOutputEvidence, OperationError> {
    let mut writer = ContentDigestWriter::new();
    crate::multi_content_format::write_pfs0(&mut writer, members, |_| Ok(()))
        .map_err(|error| OperationError::new(map_content_format_error(error)))?;
    let mut output = writer.finish();
    output.name = name;
    output.program_id = program_id;
    output.members = members.to_vec();
    output.members.sort_by_key(|member| {
        (
            member.program_id,
            member.role.sort_order(),
            member.content_index,
        )
    });
    Ok(output)
}

#[cfg(target_os = "macos")]
fn snapshot_content_groups(source: &ContentSourceSet) -> Vec<PlannedContentGroup> {
    source
        .groups
        .iter()
        .map(|group| PlannedContentGroup {
            program_id: group.program_id,
            profile: source.profile,
            members: group
                .members
                .iter()
                .map(|member| PlannedContentMember {
                    source_path: member.source_path.clone(),
                    role: member.role.as_str(),
                    content_index: member.content_index,
                    size: member.size,
                    sha256: member.sha256,
                })
                .collect(),
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn snapshot_content_sources(source: &ContentSourceSet) -> Vec<PlannedSource> {
    source
        .files
        .iter()
        .zip(&source.evidence)
        .map(|(file, evidence)| PlannedSource {
            path: file.path.clone(),
            identity: evidence.identity.fingerprint(),
            size: evidence.snapshot.len,
            sha256: Some(evidence.sha256),
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn snapshot_content_key(source: &ContentSourceSet) -> Option<PlannedQualificationKey> {
    Some(PlannedQualificationKey {
        path: source.key_file.as_ref()?.path.clone(),
        identity: source.key_evidence.as_ref()?.identity.fingerprint(),
        size: source.key_evidence.as_ref()?.snapshot.len,
    })
}

#[cfg(target_os = "macos")]
struct MultiContentPlanEnvironment {
    destination: ResolvedFile,
    workspace: ResolvedDirectory,
    workspace_identity: FileIdentity,
    staging_strategy: StagingStrategy,
    destination_lock_path: PathBuf,
}

#[cfg(target_os = "macos")]
fn resolve_multi_content_environment(
    destination_path: &Path,
    workspace_path: &Path,
) -> Result<MultiContentPlanEnvironment, OperationError> {
    let destination = resolve_destination_file(destination_path)?;
    let requested_workspace = resolve_directory(workspace_path)?;
    if is_filesystem_root(destination.anchor()) || is_filesystem_root(&requested_workspace.path) {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    let destination_directory = open_directory(destination.anchor())
        .map_err(|_| OperationError::new(OperationFailureCode::DestinationUnavailable))?;
    let destination_identity = required_identity(&destination_directory)
        .map_err(|_| OperationError::new(OperationFailureCode::UnsupportedCapability))?;
    if !qualified_local_apfs_volume(&destination_directory) {
        return Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ));
    }

    let workspace_anchor = requested_workspace
        .identity
        .map(|_| requested_workspace.path.as_path())
        .or(requested_workspace.creation_parent.as_deref())
        .ok_or_else(|| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
    let workspace_directory = open_directory(workspace_anchor)
        .map_err(|_| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
    let workspace_identity = required_identity(&workspace_directory)
        .map_err(|_| OperationError::new(OperationFailureCode::UnsupportedCapability))?;
    if !qualified_local_apfs_volume(&workspace_directory)
        || !workspace_identity.same_filesystem_as(destination_identity)
    {
        return Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ));
    }
    require_directory_writable(&workspace_directory).map_err(OperationError::new)?;

    let (workspace, staging_strategy) = select_staging_workspace(
        WorkspaceSelection::Explicit,
        requested_workspace,
        true,
        destination.anchor(),
        destination_identity,
    )
    .map_err(OperationError::new)?;
    let expected_workspace_identity = workspace
        .identity
        .or(workspace.creation_parent_identity)
        .ok_or_else(|| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
    if expected_workspace_identity != workspace_identity
        || destination.parent_identity != destination_identity
    {
        return Err(OperationError::new(OperationFailureCode::StalePlan));
    }
    validate_file_route(&destination, None).map_err(OperationError::new)?;
    validate_directory_route(&workspace, None).map_err(OperationError::new)?;

    let lock_name = destination_lock_name(&destination.path);
    if lock_name == destination.name {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    Ok(MultiContentPlanEnvironment {
        destination_lock_path: destination.parent.join(lock_name),
        destination,
        workspace,
        workspace_identity,
        staging_strategy,
    })
}

#[cfg(target_os = "macos")]
fn verify_content_sources_for_plan(source: &ContentSourceSet) -> Result<(), OperationError> {
    for (resolved, expected) in source.files.iter().zip(&source.evidence) {
        validate_file_route(resolved, None).map_err(OperationError::new)?;
        let directory = open_directory(&resolved.parent)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
        let mut file = open_file_at(&directory, &resolved.name)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
        verify_file_evidence(&mut file, expected)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    }
    verify_content_key_evidence(source, || Ok(())).map_err(OperationError::new)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_content_sources_with_checkpoint(
    source: &ContentSourceSet,
    session: &OperationSession,
    mut checkpoint: impl FnMut(),
) -> Result<(), OperationFailureCode> {
    for (resolved, expected) in source.files.iter().zip(&source.evidence) {
        check_cancelled(session)?;
        validate_file_route(resolved, None).map_err(|_| OperationFailureCode::StalePlan)?;
        let directory =
            open_directory(&resolved.parent).map_err(|_| OperationFailureCode::SourceChanged)?;
        let mut file = open_file_at(&directory, &resolved.name)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        verify_file_evidence_with_fallible_checkpoint(&mut file, expected, || {
            checkpoint();
            check_cancelled(session)
        })
        .map_err(|error| match error {
            OperationFailureCode::Cancelled => OperationFailureCode::Cancelled,
            _ => OperationFailureCode::SourceChanged,
        })?;
        validate_file_route(resolved, None).map_err(|_| OperationFailureCode::StalePlan)?;
    }
    verify_content_key_evidence(source, || {
        checkpoint();
        check_cancelled(session)
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_content_sources_for_execution(
    source: &ContentSourceSet,
    mut checkpoint: impl FnMut(),
) -> Result<(), OperationFailureCode> {
    for (resolved, expected) in source.files.iter().zip(&source.evidence) {
        validate_file_route(resolved, None).map_err(|_| OperationFailureCode::StalePlan)?;
        let directory =
            open_directory(&resolved.parent).map_err(|_| OperationFailureCode::SourceChanged)?;
        let mut file = open_file_at(&directory, &resolved.name)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        verify_file_evidence_with_checkpoint(&mut file, expected, &mut checkpoint)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        validate_file_route(resolved, None).map_err(|_| OperationFailureCode::StalePlan)?;
    }
    verify_content_key_evidence(source, || {
        checkpoint();
        Ok(())
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
/// Revalidates the plan-bound key file without retaining key contents.
fn verify_content_key_evidence(
    source: &ContentSourceSet,
    mut checkpoint: impl FnMut() -> Result<(), OperationFailureCode>,
) -> Result<(), OperationFailureCode> {
    let (key_file, expected) = match (
        source.profile,
        source.key_file.as_ref(),
        source.key_evidence.as_ref(),
    ) {
        (MultiContentProfile::ProgramOnly, None, None) => return Ok(()),
        (MultiContentProfile::RightsFreeBaseApplicationV1, Some(key_file), Some(expected)) => {
            (key_file, expected)
        }
        _ => return Err(OperationFailureCode::KeyFileChanged),
    };
    checkpoint()?;
    validate_file_route(key_file, None).map_err(|_| OperationFailureCode::KeyFileChanged)?;
    let directory =
        open_directory(&key_file.parent).map_err(|_| OperationFailureCode::KeyFileChanged)?;
    if crate::file_identity::handle_identity(&directory) != Some(key_file.parent_identity) {
        return Err(OperationFailureCode::KeyFileChanged);
    }
    let mut file = open_file_at(&directory, &key_file.name)
        .map_err(|_| OperationFailureCode::KeyFileChanged)?;
    verify_file_evidence_with_fallible_checkpoint(&mut file, expected, &mut checkpoint).map_err(
        |error| {
            if error == OperationFailureCode::Cancelled {
                error
            } else {
                OperationFailureCode::KeyFileChanged
            }
        },
    )?;
    validate_file_route(key_file, None).map_err(|_| OperationFailureCode::KeyFileChanged)?;
    checkpoint()?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn inspect_output_directory(
    parent_path: &Path,
    name: &OsStr,
    output_path: &Path,
) -> Result<Option<OutputDirectoryEvidence>, OperationFailureCode> {
    let parent =
        open_directory(parent_path).map_err(|_| OperationFailureCode::DestinationUnavailable)?;
    inspect_output_directory_at(&parent, name, output_path)
}

#[cfg(target_os = "macos")]
fn inspect_output_directory_at(
    parent: &File,
    name: &OsStr,
    output_path: &Path,
) -> Result<Option<OutputDirectoryEvidence>, OperationFailureCode> {
    let directory = match open_directory_at(parent, name) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match fs::symlink_metadata(output_path) {
                Err(path_error) if path_error.kind() == io::ErrorKind::NotFound => return Ok(None),
                _ => return Err(OperationFailureCode::DestinationChanged),
            }
        }
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(OperationFailureCode::UnsafePath);
        }
        Err(_) => return Err(OperationFailureCode::DestinationUnavailable),
    };
    let identity =
        handle_identity(&directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let manifest_sha256 = directory_manifest(output_path, &directory)?;
    let current =
        open_directory_at(parent, name).map_err(|_| OperationFailureCode::DestinationChanged)?;
    if handle_identity(&current) != Some(identity) {
        return Err(OperationFailureCode::DestinationChanged);
    }
    Ok(Some(OutputDirectoryEvidence {
        identity,
        manifest_sha256,
    }))
}

#[cfg(target_os = "macos")]
fn ensure_multi_content_directory_baseline(
    plan: &OperationPlan,
    destination_directory: &File,
) -> Result<(), OperationFailureCode> {
    let expected = match plan.multi_content.as_ref() {
        Some(MultiContentPlan::Split {
            destination_baseline,
            ..
        }) => destination_baseline,
        _ => return Err(OperationFailureCode::StalePlan),
    };
    let observed = inspect_output_directory_at(
        destination_directory,
        &plan.publication_authority().destination.name,
        &plan.publication_authority().destination.path,
    )?;
    if &observed == expected {
        Ok(())
    } else {
        Err(OperationFailureCode::DestinationChanged)
    }
}

#[cfg(target_os = "macos")]
fn directory_manifest(path: &Path, directory: &File) -> Result<Sha256Digest, OperationFailureCode> {
    let identity = handle_identity(directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let mut digest = Sha256::new();
    let mut count = 0_usize;
    hash_directory_contents(directory, 0, &mut count, &mut digest)?;
    if path_identity(path) != Some(identity) {
        return Err(OperationFailureCode::DestinationChanged);
    }
    Ok(Sha256Digest::from_bytes(digest.finalize().into()))
}

#[cfg(target_os = "macos")]
fn hash_directory_contents(
    directory: &File,
    depth: usize,
    count: &mut usize,
    digest: &mut Sha256,
) -> Result<(), OperationFailureCode> {
    const MAX_DIRECTORY_ENTRIES: usize = 65_536;
    const MAX_DIRECTORY_DEPTH: usize = 64;
    if depth > MAX_DIRECTORY_DEPTH {
        return Err(OperationFailureCode::ResourceLimitExceeded);
    }
    let identity = handle_identity(directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let mut entries = Vec::new();
    extraction::visit_directory_entries(
        directory,
        OperationFailureCode::UnsafePath,
        |name, is_directory| {
            entries
                .try_reserve(1)
                .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
            entries.push((name.to_os_string(), is_directory));
            *count = count
                .checked_add(1)
                .ok_or(OperationFailureCode::ResourceLimitExceeded)?;
            if *count > MAX_DIRECTORY_ENTRIES {
                return Err(OperationFailureCode::ResourceLimitExceeded);
            }
            Ok(())
        },
    )?;
    entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    for (name, is_directory) in entries {
        let name_bytes = name.as_bytes();
        let name_length = u64::try_from(name_bytes.len())
            .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
        digest.update(name_length.to_le_bytes());
        digest.update(name_bytes);
        if is_directory {
            digest.update(*b"D");
            let child = open_directory_at(directory, &name)
                .map_err(|_| OperationFailureCode::DestinationChanged)?;
            let child_identity =
                handle_identity(&child).ok_or(OperationFailureCode::UnsupportedCapability)?;
            digest.update(child_identity.device().to_le_bytes());
            digest.update(child_identity.inode().to_le_bytes());
            hash_directory_contents(&child, depth + 1, count, digest)?;
            if open_directory_at(directory, &name)
                .ok()
                .and_then(|observed| handle_identity(&observed))
                != Some(child_identity)
            {
                return Err(OperationFailureCode::DestinationChanged);
            }
        } else {
            digest.update(*b"F");
            let mut file = open_file_at(directory, &name)
                .map_err(|_| OperationFailureCode::DestinationChanged)?;
            let evidence =
                inspect_file(&mut file).map_err(|_| OperationFailureCode::DestinationChanged)?;
            digest.update(evidence.identity.device().to_le_bytes());
            digest.update(evidence.identity.inode().to_le_bytes());
            digest.update(evidence.snapshot.len.to_le_bytes());
            digest.update(evidence.sha256.as_bytes());
            if open_file_at(directory, &name)
                .ok()
                .and_then(|observed| handle_identity(&observed))
                != Some(evidence.identity)
            {
                return Err(OperationFailureCode::DestinationChanged);
            }
        }
    }
    if handle_identity(directory) != Some(identity) {
        return Err(OperationFailureCode::DestinationChanged);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn directory_matches_content_outputs(
    path: &Path,
    baseline: &OutputDirectoryEvidence,
    outputs: &[ContentOutputEvidence],
) -> Result<bool, OperationError> {
    let directory = open_directory(path)
        .map_err(|_| OperationError::new(OperationFailureCode::DestinationChanged))?;
    if handle_identity(&directory) != Some(baseline.identity)
        || directory_manifest(path, &directory).map_err(OperationError::new)?
            != baseline.manifest_sha256
    {
        return Err(OperationError::new(
            OperationFailureCode::DestinationChanged,
        ));
    }
    let mut names = HashSet::new();
    names
        .try_reserve(outputs.len())
        .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    for output in outputs {
        let name = output
            .name
            .as_ref()
            .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
        names.insert(name.clone());
        let mut file = match open_file_at(&directory, name) {
            Ok(file) => file,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::IsADirectory
                ) =>
            {
                return Ok(false);
            }
            Err(_) => {
                return Err(OperationError::new(
                    OperationFailureCode::DestinationChanged,
                ));
            }
        };
        let evidence = inspect_file(&mut file)
            .map_err(|_| OperationError::new(OperationFailureCode::DestinationChanged))?;
        if evidence.snapshot.len != output.length || evidence.sha256 != output.sha256 {
            return Ok(false);
        }
    }
    let entries = fs::read_dir(path)
        .map_err(|_| OperationError::new(OperationFailureCode::DestinationChanged))?;
    for entry in entries {
        let entry =
            entry.map_err(|_| OperationError::new(OperationFailureCode::DestinationChanged))?;
        if !names.remove(&entry.file_name()) {
            return Ok(false);
        }
    }
    Ok(names.is_empty())
}

#[cfg(target_os = "macos")]
fn plan_multi_content_build_unix(
    request: MultiContentBuildRequest,
) -> Result<OperationPlan, OperationError> {
    let mut source = resolve_content_sources(
        &request.sources,
        request.profile,
        request.key_file.as_deref(),
    )?;
    if source.groups.len() < 2 {
        return Err(OperationError::new(
            OperationFailureCode::InsufficientContentEvidence,
        ));
    }
    source
        .outputs
        .push(plan_content_output(&source.members, None, None)?);
    verify_content_sources_for_plan(&source)?;
    let output = source
        .outputs
        .first()
        .ok_or_else(|| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    let environment = resolve_multi_content_environment(&request.destination, &request.workspace)?;
    let destination = environment.destination;

    match fs::symlink_metadata(&destination.path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(OperationError::new(OperationFailureCode::UnsafePath));
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(OperationError::new(
                OperationFailureCode::DestinationUnavailable,
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(OperationError::new(
                OperationFailureCode::DestinationUnavailable,
            ));
        }
        _ => {}
    }
    let destination_directory = open_directory(destination.anchor())
        .map_err(|_| OperationError::new(OperationFailureCode::DestinationUnavailable))?;
    let destination_baseline = if destination.creation_parent.is_some() {
        None
    } else {
        inspect_destination(&destination_directory, &destination.name)
            .map_err(OperationError::new)?
    };
    if source
        .files
        .iter()
        .zip(&source.evidence)
        .any(|(file, evidence)| {
            file.path == destination.path
                || destination_baseline
                    .as_ref()
                    .is_some_and(|baseline| baseline.identity == evidence.identity)
        })
        || source.key_file.as_ref().is_some_and(|file| {
            file.path == destination.path
                || destination_baseline.as_ref().is_some_and(|baseline| {
                    source
                        .key_evidence
                        .as_ref()
                        .is_some_and(|evidence| baseline.identity == evidence.identity)
                })
        })
    {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }

    let already_up_to_date = destination_baseline.as_ref().is_some_and(|baseline| {
        baseline.snapshot.len == output.length && baseline.sha256 == output.sha256
    });
    let destination_state = match &destination_baseline {
        Some(baseline) => DestinationBaseline::Existing {
            identity: baseline.identity.fingerprint(),
            size: baseline.snapshot.len,
            sha256: baseline.sha256,
        },
        None => DestinationBaseline::Absent,
    };
    let known_conflict = destination_baseline.is_some()
        && request.conflict_policy == ConflictPolicy::Fail
        && !already_up_to_date;
    let skipped = destination_baseline.is_some()
        && request.conflict_policy == ConflictPolicy::Skip
        && !already_up_to_date;
    let mut effects = vec![PlannedEffect::ReadSource];
    let mut planned_artifacts = Vec::new();
    let mut stage_directory_name = None;
    let mut stage_file_name = None;
    let mut backup_name = None;
    let mut published_recovery_name = None;
    let lock_name = environment
        .destination_lock_path
        .file_name()
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?;
    if source.files.iter().any(|file| {
        file.path == environment.destination_lock_path
            || (file.parent == destination.parent && file.name == lock_name)
    }) || source.key_file.as_ref().is_some_and(|file| {
        file.path == environment.destination_lock_path
            || (file.parent == destination.parent && file.name == lock_name)
    }) {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }

    if !known_conflict && !skipped && !already_up_to_date {
        effects.push(PlannedEffect::CoordinateDestination);
        if environment.workspace.identity.is_none() {
            effects.push(PlannedEffect::CreateWorkspaceDirectory);
            planned_artifacts.push(PlannedArtifact {
                role: OperationArtifactRole::WorkspaceDirectory,
                path: environment.workspace.path.clone(),
                expected_length: None,
                expected_sha256: None,
            });
        }
        let planned_stage_directory = planned_artifact_name(
            &environment.workspace.path,
            "stage-area",
            environment.workspace.identity.is_some(),
        )
        .map_err(OperationError::new)?;
        let stage_directory_path = environment.workspace.path.join(&planned_stage_directory);
        let planned_stage_file = planned_artifact_name(&stage_directory_path, "stage", false)
            .map_err(OperationError::new)?;
        planned_artifacts.push(PlannedArtifact {
            role: OperationArtifactRole::PrivateStagingDirectory,
            path: stage_directory_path.clone(),
            expected_length: None,
            expected_sha256: None,
        });
        planned_artifacts.push(PlannedArtifact {
            role: OperationArtifactRole::StagedOutput,
            path: stage_directory_path.join(&planned_stage_file),
            expected_length: Some(output.length),
            expected_sha256: Some(output.sha256),
        });
        planned_artifacts.push(PlannedArtifact {
            role: OperationArtifactRole::PublishedDestination,
            path: destination.path.clone(),
            expected_length: Some(output.length),
            expected_sha256: Some(output.sha256),
        });
        stage_directory_name = Some(planned_stage_directory);
        stage_file_name = Some(planned_stage_file);
        effects.push(PlannedEffect::CreatePrivateStagingDirectory);
        effects.push(PlannedEffect::CreateStagingFile);
        match (&destination_baseline, request.conflict_policy) {
            (Some(existing), ConflictPolicy::Replace) => {
                let recovery_name =
                    planned_artifact_name(&stage_directory_path, "published-output", false)
                        .map_err(OperationError::new)?;
                planned_artifacts.push(PlannedArtifact {
                    role: OperationArtifactRole::StagedOutput,
                    path: stage_directory_path.join(&recovery_name),
                    expected_length: Some(output.length),
                    expected_sha256: Some(output.sha256),
                });
                published_recovery_name = Some(recovery_name);
                let planned_backup = planned_artifact_name(&stage_directory_path, "backup", false)
                    .map_err(OperationError::new)?;
                planned_artifacts.push(PlannedArtifact {
                    role: OperationArtifactRole::DestinationBackup,
                    path: stage_directory_path.join(&planned_backup),
                    expected_length: Some(existing.snapshot.len),
                    expected_sha256: Some(existing.sha256),
                });
                backup_name = Some(planned_backup);
                effects.push(PlannedEffect::CreateDestinationBackup);
                effects.push(PlannedEffect::ReplaceDestination);
            }
            (None, _) => {
                if destination.creation_parent.is_some() {
                    effects.push(PlannedEffect::CreateDestinationParent);
                }
                effects.push(PlannedEffect::CreateDestination);
            }
            _ => {}
        }
    }

    let sources = snapshot_content_sources(&source);
    let planned_source = sources
        .first()
        .cloned()
        .ok_or_else(|| OperationError::new(OperationFailureCode::EmptySelection))?;
    let snapshot = OperationPlanSnapshot {
        kind: "operation_plan",
        operation_kind: OperationKind::MultiContentBuild,
        nscb_version: env!("CARGO_PKG_VERSION"),
        source: planned_source,
        sources,
        qualification_key: snapshot_content_key(&source),
        content_groups: snapshot_content_groups(&source),
        extraction_manifest: None,
        extraction_container: None,
        publication: Some(OperationPublicationSnapshot {
            output_paths: vec![destination.path.clone()],
            destination: destination.path.clone(),
            workspace: environment.workspace.path.clone(),
            staging_strategy: environment.staging_strategy,
            staging_parent_identity: environment.workspace_identity.fingerprint(),
            destination_lock_path: environment.destination_lock_path.clone(),
            conflict_policy: request.conflict_policy,
            destination_baseline: destination_state,
            planned_artifacts,
        }),
        required_providers: Vec::new(),
        required_keys: Vec::new(),
        effects,
    };
    Ok(OperationPlan {
        snapshot,
        source: source.files[0].clone(),
        source_baseline: source.evidence[0].clone(),
        publication: Some(OperationPublicationAuthority {
            workspace: environment.workspace,
            destination,
            destination_baseline,
            destination_lock_path: environment.destination_lock_path,
            already_up_to_date,
            skipped,
            stage_directory_name,
            stage_file_name,
            backup_name,
            published_recovery_name,
        }),
        multi_content: Some(MultiContentPlan::Build(source)),
        xci_to_nsp: None,
        xci_to_xcz: None,
        nsp_nsz: None,
        xcz_to_xci: None,
        extraction: None,
        program_repack: None,
        xci_trim: None,
    })
}

#[cfg(target_os = "macos")]
fn plan_multi_content_split_unix(
    request: MultiContentSplitRequest,
) -> Result<OperationPlan, OperationError> {
    let mut source = resolve_content_sources(
        std::slice::from_ref(&request.source),
        request.profile,
        request.key_file.as_deref(),
    )?;
    let mut outputs = Vec::new();
    outputs
        .try_reserve_exact(source.groups.len())
        .map_err(|_| OperationError::new(OperationFailureCode::ResourceLimitExceeded))?;
    for group in &source.groups {
        let name = OsString::from(format!("{:016X}.pfs0", group.program_id));
        outputs.push(plan_content_output(
            &group.members,
            Some(name),
            Some(group.program_id),
        )?);
    }
    source.outputs = outputs;
    verify_content_sources_for_plan(&source)?;
    let environment =
        resolve_multi_content_environment(&request.destination_directory, &request.workspace)?;
    let destination = environment.destination;

    let destination_baseline = if destination.creation_parent.is_some() {
        None
    } else {
        inspect_output_directory(&destination.parent, &destination.name, &destination.path)
            .map_err(OperationError::new)?
    };
    if destination_baseline.as_ref().is_some_and(|baseline| {
        source
            .files
            .iter()
            .any(|file| file.path.starts_with(&destination.path))
            || source
                .key_file
                .as_ref()
                .is_some_and(|file| file.path.starts_with(&destination.path))
            || environment.workspace.path.starts_with(&destination.path)
            || source
                .evidence
                .iter()
                .any(|evidence| evidence.identity == baseline.identity)
    }) {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    let already_up_to_date = match &destination_baseline {
        Some(baseline) => {
            directory_matches_content_outputs(&destination.path, baseline, &source.outputs)?
        }
        None => false,
    };
    let destination_state = match &destination_baseline {
        Some(baseline) => DestinationBaseline::ExistingDirectory {
            identity: baseline.identity.fingerprint(),
            manifest_sha256: baseline.manifest_sha256,
        },
        None => DestinationBaseline::Absent,
    };
    let known_conflict = destination_baseline.is_some()
        && request.conflict_policy == ConflictPolicy::Fail
        && !already_up_to_date;
    let skipped = destination_baseline.is_some()
        && request.conflict_policy == ConflictPolicy::Skip
        && !already_up_to_date;
    let mut effects = vec![PlannedEffect::ReadSource];
    let mut planned_artifacts = Vec::new();
    let mut stage_directory_name = None;
    let mut staged_directory_name = None;
    let lock_name = environment
        .destination_lock_path
        .file_name()
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?;
    if source.files.iter().any(|file| {
        file.path == environment.destination_lock_path
            || (file.parent == destination.parent && file.name == lock_name)
    }) || source.key_file.as_ref().is_some_and(|file| {
        file.path == environment.destination_lock_path
            || (file.parent == destination.parent && file.name == lock_name)
    }) {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }

    if !known_conflict && !skipped && !already_up_to_date {
        effects.push(PlannedEffect::CoordinateDestination);
        if environment.workspace.identity.is_none() {
            effects.push(PlannedEffect::CreateWorkspaceDirectory);
            planned_artifacts.push(PlannedArtifact {
                role: OperationArtifactRole::WorkspaceDirectory,
                path: environment.workspace.path.clone(),
                expected_length: None,
                expected_sha256: None,
            });
        }
        let planned_stage_directory = planned_artifact_name(
            &environment.workspace.path,
            "stage-area",
            environment.workspace.identity.is_some(),
        )
        .map_err(OperationError::new)?;
        let stage_directory_path = environment.workspace.path.join(&planned_stage_directory);
        let planned_output_directory =
            planned_artifact_name(&stage_directory_path, "split-output", false)
                .map_err(OperationError::new)?;
        let output_directory_path = stage_directory_path.join(&planned_output_directory);
        planned_artifacts.push(PlannedArtifact {
            role: OperationArtifactRole::PrivateStagingDirectory,
            path: stage_directory_path,
            expected_length: None,
            expected_sha256: None,
        });
        planned_artifacts.push(PlannedArtifact {
            role: OperationArtifactRole::StagedOutput,
            path: output_directory_path.clone(),
            expected_length: None,
            expected_sha256: None,
        });
        for output in &source.outputs {
            let name = output
                .name
                .as_ref()
                .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
            planned_artifacts.push(PlannedArtifact {
                role: OperationArtifactRole::StagedOutput,
                path: output_directory_path.join(name),
                expected_length: Some(output.length),
                expected_sha256: Some(output.sha256),
            });
            planned_artifacts.push(PlannedArtifact {
                role: OperationArtifactRole::PublishedDestination,
                path: destination.path.join(name),
                expected_length: Some(output.length),
                expected_sha256: Some(output.sha256),
            });
        }
        planned_artifacts.push(PlannedArtifact {
            role: OperationArtifactRole::PublishedDestination,
            path: destination.path.clone(),
            expected_length: None,
            expected_sha256: None,
        });
        stage_directory_name = Some(planned_stage_directory);
        staged_directory_name = Some(planned_output_directory.clone());
        effects.push(PlannedEffect::CreatePrivateStagingDirectory);
        effects.push(PlannedEffect::CreateStagingFile);
        match (&destination_baseline, request.conflict_policy) {
            (Some(existing), ConflictPolicy::Replace) => {
                planned_artifacts.push(PlannedArtifact {
                    role: OperationArtifactRole::DisplacedDestination,
                    path: output_directory_path,
                    expected_length: None,
                    expected_sha256: Some(existing.manifest_sha256),
                });
                effects.push(PlannedEffect::ReplaceDestination);
            }
            (None, _) => {
                if destination.creation_parent.is_some() {
                    effects.push(PlannedEffect::CreateDestinationParent);
                }
                effects.push(PlannedEffect::CreateDestination);
            }
            _ => {}
        }
    }

    let sources = snapshot_content_sources(&source);
    let planned_source = sources
        .first()
        .cloned()
        .ok_or_else(|| OperationError::new(OperationFailureCode::EmptySelection))?;
    let output_paths = source
        .outputs
        .iter()
        .map(|output| {
            output
                .name
                .as_ref()
                .map(|name| destination.path.join(name))
                .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let snapshot = OperationPlanSnapshot {
        kind: "operation_plan",
        operation_kind: OperationKind::MultiContentSplit,
        nscb_version: env!("CARGO_PKG_VERSION"),
        source: planned_source,
        sources,
        qualification_key: snapshot_content_key(&source),
        content_groups: snapshot_content_groups(&source),
        extraction_manifest: None,
        extraction_container: None,
        publication: Some(OperationPublicationSnapshot {
            output_paths,
            destination: destination.path.clone(),
            workspace: environment.workspace.path.clone(),
            staging_strategy: environment.staging_strategy,
            staging_parent_identity: environment.workspace_identity.fingerprint(),
            destination_lock_path: environment.destination_lock_path.clone(),
            conflict_policy: request.conflict_policy,
            destination_baseline: destination_state,
            planned_artifacts,
        }),
        required_providers: Vec::new(),
        required_keys: Vec::new(),
        effects,
    };
    Ok(OperationPlan {
        snapshot,
        source: source.files[0].clone(),
        source_baseline: source.evidence[0].clone(),
        publication: Some(OperationPublicationAuthority {
            workspace: environment.workspace,
            destination,
            destination_baseline: None,
            destination_lock_path: environment.destination_lock_path,
            already_up_to_date,
            skipped,
            stage_directory_name,
            stage_file_name: None,
            backup_name: None,
            published_recovery_name: None,
        }),
        multi_content: Some(MultiContentPlan::Split {
            source,
            destination_baseline,
            staged_directory_name,
        }),
        xci_to_nsp: None,
        xci_to_xcz: None,
        nsp_nsz: None,
        xcz_to_xci: None,
        extraction: None,
        program_repack: None,
        xci_trim: None,
    })
}

/// Resolves a copy-through request into an immutable, inspectable plan.
pub(crate) fn plan_copy_through(
    request: CopyThroughRequest,
) -> Result<OperationPlan, OperationError> {
    #[cfg(all(test, target_os = "macos"))]
    run_copy_planning_checkpoint();

    #[cfg(not(target_os = "macos"))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }

    #[cfg(target_os = "macos")]
    {
        plan_copy_through_unix(request)
    }
}

/// Plans a strict XCI trim. The no-op decision is complete before destination
/// or workspace paths are resolved, so those required CLI operands remain
/// inert when the authenticated source is already trimmed.
pub(crate) fn plan_xci_trim(
    request: crate::xci_trimming::XciTrimRequest,
    cancellation: CancellationHandle,
) -> Result<OperationPlan, OperationError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (request, cancellation);
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }

    #[cfg(target_os = "macos")]
    {
        if cancellation.is_cancelled() {
            return Err(OperationError::new(OperationFailureCode::Cancelled));
        }
        let key = crate::xci_trimming::load_fixed_verification_key(request.verification_key())
            .map_err(OperationError::new)?;
        plan_xci_trim_with_key(request, cancellation, key)
    }
}

#[cfg(target_os = "macos")]
fn plan_xci_trim_with_key(
    request: crate::xci_trimming::XciTrimRequest,
    cancellation: CancellationHandle,
    verification_key: crate::xci_trimming::XciVerificationKey,
) -> Result<OperationPlan, OperationError> {
    check_planning_cancellation(Some(&cancellation)).map_err(OperationError::new)?;
    let source = resolve_file(request.source(), OperationFailureCode::SourceUnavailable)?;
    validate_file_route(&source, None).map_err(OperationError::new)?;
    let source_directory = open_directory(&source.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let source_file = open_file_at(&source_directory, &source.name)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let metadata = source_file
        .metadata()
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    if !metadata.file_type().is_file() {
        return Err(OperationError::new(OperationFailureCode::SourceUnavailable));
    }
    let length = metadata.len();
    let identity = handle_identity(&source_file)
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsupportedCapability))?;
    let mut source_lock = SourceLockGuard { file: source_file };
    acquire_xci_trim_planning_lock(
        &mut source_lock,
        &source_directory,
        &source,
        identity,
        &cancellation,
    )
    .map_err(OperationError::new)?;

    let source_baseline =
        inspect_file_with_length_and_fallible_checkpoint(&mut source_lock.file, length, || {
            check_planning_cancellation(Some(&cancellation))
        })
        .map_err(OperationError::new)?;
    crate::xci_trimming::verify_card_signature(
        &mut source_lock.file,
        length,
        &verification_key,
        &cancellation,
    )
    .map_err(OperationError::new)?;
    let endpoint =
        crate::xci_trimming::validate_profile(&mut source_lock.file, length, &cancellation)
            .map_err(OperationError::new)?;
    if endpoint > length {
        return Err(OperationError::new(OperationFailureCode::InvalidXciImage));
    }
    crate::xci_trimming::scan_discarded_suffix(
        &mut source_lock.file,
        endpoint,
        length,
        &cancellation,
    )
    .map_err(OperationError::new)?;
    let expected_prefix_sha256 = if endpoint == length {
        source_baseline.sha256
    } else {
        crate::xci_trimming::hash_prefix(&mut source_lock.file, endpoint, &cancellation)
            .map_err(OperationError::new)?
    };
    verify_file_evidence_with_fallible_checkpoint(&mut source_lock.file, &source_baseline, || {
        check_planning_cancellation(Some(&cancellation))
    })
    .map_err(OperationError::new)?;
    validate_file_route(&source, None)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceChanged))?;
    if path_identity(&source.path) != Some(source_baseline.identity) {
        return Err(OperationError::new(OperationFailureCode::SourceChanged));
    }

    let disposition = if endpoint == length {
        XciTrimDisposition::AlreadyTrimmed
    } else {
        XciTrimDisposition::Trimmed
    };
    let plan = match disposition {
        XciTrimDisposition::AlreadyTrimmed => {
            let snapshot = OperationPlanSnapshot {
                kind: "operation_plan",
                operation_kind: OperationKind::XciTrim,
                nscb_version: env!("CARGO_PKG_VERSION"),
                source: PlannedSource::new_private_image(
                    source.path.clone(),
                    source_baseline.identity.fingerprint(),
                    source_baseline.snapshot.len,
                ),
                sources: Vec::new(),
                qualification_key: None,
                content_groups: Vec::new(),
                extraction_manifest: None,
                extraction_container: None,
                publication: None,
                required_providers: Vec::new(),
                required_keys: Vec::new(),
                effects: vec![PlannedEffect::ReadSource],
            };
            OperationPlan {
                snapshot,
                source,
                source_baseline,
                publication: None,
                multi_content: None,
                xci_to_nsp: None,
                xci_to_xcz: None,
                nsp_nsz: None,
                xcz_to_xci: None,
                extraction: None,
                program_repack: None,
                xci_trim: Some(XciTrimPlan {
                    disposition,
                    endpoint,
                    expected_prefix_sha256,
                    verification_key,
                    source_lock: Some(source_lock),
                }),
            }
        }
        XciTrimDisposition::Trimmed => {
            let mut copy_plan = plan_copy_through_unix_for_output_inner_with_cancellation(
                CopyThroughRequest::new(
                    request.source(),
                    request.destination(),
                    request.workspace(),
                ),
                None,
                false,
                None,
                Some(&cancellation),
            )
            .map_err(|error| OperationError::new(error.code()))?;
            if copy_plan.source_baseline != source_baseline {
                return Err(OperationError::new(OperationFailureCode::SourceChanged));
            }
            let authority = copy_plan
                .publication
                .as_ref()
                .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?;
            if authority.destination_baseline.is_some()
                || authority.already_up_to_date
                || authority.skipped
            {
                return Err(OperationError::new(
                    OperationFailureCode::DestinationConflict,
                ));
            }
            copy_plan.snapshot.operation_kind = OperationKind::XciTrim;
            copy_plan.snapshot.source = PlannedSource::new_private_image(
                source.path.clone(),
                source_baseline.identity.fingerprint(),
                source_baseline.snapshot.len,
            );
            for artifact in &mut copy_plan
                .snapshot
                .publication
                .as_mut()
                .ok_or_else(|| OperationError::new(OperationFailureCode::StalePlan))?
                .planned_artifacts
            {
                if matches!(
                    artifact.role,
                    OperationArtifactRole::StagedOutput
                        | OperationArtifactRole::PublishedDestination
                ) {
                    artifact.expected_length = Some(endpoint);
                    artifact.expected_sha256 = None;
                }
            }
            verify_file_evidence_with_fallible_checkpoint(
                &mut source_lock.file,
                &source_baseline,
                || check_planning_cancellation(Some(&cancellation)),
            )
            .map_err(OperationError::new)?;
            copy_plan.xci_trim = Some(XciTrimPlan {
                disposition,
                endpoint,
                expected_prefix_sha256,
                verification_key,
                source_lock: Some(source_lock),
            });
            copy_plan
        }
    };
    if let Some(trim) = plan.xci_trim.as_ref()
        && trim.disposition != disposition
    {
        return Err(OperationError::new(OperationFailureCode::StalePlan));
    }
    Ok(plan)
}

#[cfg(target_os = "macos")]
fn acquire_xci_trim_planning_lock(
    source_lock: &mut SourceLockGuard,
    source_directory: &File,
    source: &ResolvedFile,
    expected_identity: FileIdentity,
    cancellation: &CancellationHandle,
) -> Result<(), OperationFailureCode> {
    if handle_identity(&source_lock.file) != Some(expected_identity) {
        return Err(OperationFailureCode::SourceChanged);
    }
    loop {
        check_planning_cancellation(Some(cancellation))?;
        match fs2::FileExt::try_lock_shared(&source_lock.file) {
            Ok(()) => break,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) if is_unsupported_capability_error(&error) => {
                return Err(OperationFailureCode::UnsupportedCapability);
            }
            Err(_) => return Err(OperationFailureCode::SourceUnavailable),
        }
    }
    let current = open_file_at(source_directory, &source.name)
        .map_err(|_| OperationFailureCode::SourceChanged)?;
    if handle_identity(&current) != Some(expected_identity)
        || path_identity(&source.path) != Some(expected_identity)
    {
        return Err(OperationFailureCode::SourceChanged);
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
fn run_copy_planning_checkpoint() {
    COPY_PLANNING_CHECKPOINT.with(|slot| {
        if let Some(checkpoint) = slot.take() {
            checkpoint();
        }
    });
}

#[cfg(target_os = "macos")]
fn plan_copy_through_unix(request: CopyThroughRequest) -> Result<OperationPlan, OperationError> {
    plan_copy_through_unix_for_output(request, None)
}

#[cfg(target_os = "macos")]
fn plan_copy_through_unix_for_output(
    request: CopyThroughRequest,
    expected_output: Option<(u64, Sha256Digest)>,
) -> Result<OperationPlan, OperationError> {
    plan_copy_through_unix_for_output_inner(request, expected_output, false, None)
}

#[cfg(target_os = "macos")]
#[cfg_attr(
    not(all(target_os = "macos", target_arch = "aarch64")),
    allow(dead_code)
)]
fn plan_copy_through_unix_for_deferred_output(
    request: CopyThroughRequest,
    known_output_length: Option<u64>,
) -> Result<OperationPlan, OperationError> {
    plan_copy_through_unix_for_output_inner(request, None, true, known_output_length)
}

#[cfg(target_os = "macos")]
fn plan_copy_through_unix_for_output_inner(
    request: CopyThroughRequest,
    expected_output: Option<(u64, Sha256Digest)>,
    deferred_output_evidence: bool,
    known_deferred_output_length: Option<u64>,
) -> Result<OperationPlan, OperationError> {
    plan_copy_through_unix_for_output_inner_with_cancellation(
        request,
        expected_output,
        deferred_output_evidence,
        known_deferred_output_length,
        None,
    )
}

#[cfg(target_os = "macos")]
fn plan_copy_through_unix_for_output_inner_with_cancellation(
    request: CopyThroughRequest,
    expected_output: Option<(u64, Sha256Digest)>,
    deferred_output_evidence: bool,
    known_deferred_output_length: Option<u64>,
    cancellation: Option<&CancellationHandle>,
) -> Result<OperationPlan, OperationError> {
    reject_split_input(&request.source)?;
    let source = resolve_file(&request.source, OperationFailureCode::SourceUnavailable)?;
    let destination = resolve_destination_file(&request.destination)?;
    let requested_workspace = resolve_directory(&request.workspace)?;

    if is_filesystem_root(destination.anchor()) || is_filesystem_root(&requested_workspace.path) {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }

    let source_directory = open_directory(&source.parent)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let destination_directory = open_directory(destination.anchor())
        .map_err(|_| OperationError::new(OperationFailureCode::DestinationUnavailable))?;
    let workspace_anchor = requested_workspace
        .identity
        .map(|_| requested_workspace.path.as_path())
        .or(requested_workspace.creation_parent.as_deref())
        .ok_or_else(|| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
    let requested_workspace_directory = open_directory(workspace_anchor)
        .map_err(|_| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
    let source_parent_identity = required_identity(&source_directory)?;
    let destination_parent_identity = required_identity(&destination_directory)
        .map_err(|_| OperationError::new(OperationFailureCode::UnsupportedCapability))?;
    let requested_workspace_identity = required_identity(&requested_workspace_directory)
        .map_err(|_| OperationError::new(OperationFailureCode::UnsupportedCapability))?;
    if !qualified_local_apfs_volume(&destination_directory) {
        return Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ));
    }

    let workspace_on_qualified_destination_volume =
        qualified_local_apfs_volume(&requested_workspace_directory)
            && requested_workspace_identity.same_filesystem_as(destination_parent_identity);
    // Destination-local fallback stages beside the destination. When the final
    // output directory is safely missing, that anchor is the creation parent
    // that execution creates before staging begins.
    let (workspace, staging_strategy) = select_staging_workspace(
        request.workspace_selection,
        requested_workspace,
        workspace_on_qualified_destination_volume,
        destination.anchor(),
        destination_parent_identity,
    )
    .map_err(OperationError::new)?;
    let (workspace_directory, workspace_identity) =
        if staging_strategy == StagingStrategy::DestinationLocalFallback {
            (
                destination_directory
                    .try_clone()
                    .map_err(|_| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?,
                destination_parent_identity,
            )
        } else {
            (requested_workspace_directory, requested_workspace_identity)
        };
    require_directory_writable(&workspace_directory).map_err(OperationError::new)?;
    let expected_workspace_identity = workspace
        .identity
        .or(workspace.creation_parent_identity)
        .ok_or_else(|| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;

    if source_parent_identity != source.parent_identity
        || destination_parent_identity != destination.parent_identity
        || workspace_identity != expected_workspace_identity
    {
        return Err(OperationError::new(OperationFailureCode::StalePlan));
    }
    let mut source_file = open_file_at(&source_directory, &source.name)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let source_length = source_file
        .metadata()
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?
        .len();
    let source_baseline =
        inspect_file_with_length_and_fallible_checkpoint(&mut source_file, source_length, || {
            check_planning_cancellation(cancellation)
        })
        .map_err(OperationError::new)?;

    let destination_baseline = if destination.creation_parent.is_some() {
        None
    } else {
        match inspect_destination_with_fallible_checkpoint(
            &destination_directory,
            &destination.name,
            || check_planning_cancellation(cancellation),
        ) {
            Ok(baseline) => baseline,
            Err(code) => return Err(OperationError::new(code)),
        }
    };

    if destination_baseline
        .as_ref()
        .is_some_and(|baseline| baseline.identity == source_baseline.identity)
        || source.path == destination.path
    {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }

    let (expected_output_length, expected_output_sha256) =
        expected_output.unwrap_or((source_baseline.snapshot.len, source_baseline.sha256));
    let already_up_to_date = if deferred_output_evidence {
        false
    } else if let Some(existing) = &destination_baseline {
        if existing.snapshot.len == expected_output_length
            && existing.sha256 == expected_output_sha256
        {
            if expected_output.is_some() {
                true
            } else {
                let mut destination_file = open_file_at(&destination_directory, &destination.name)
                    .map_err(|_| OperationError::new(OperationFailureCode::DestinationChanged))?;
                let identical = files_equal_with_checkpoint(
                    &mut source_file,
                    &mut destination_file,
                    source_baseline.snapshot.len,
                    OperationFailureCode::SourceChanged,
                    OperationFailureCode::DestinationChanged,
                    || check_planning_cancellation(cancellation),
                )
                .map_err(OperationError::new)?;
                verify_file_evidence_with_fallible_checkpoint(
                    &mut source_file,
                    &source_baseline,
                    || check_planning_cancellation(cancellation),
                )
                .map_err(OperationError::new)?;
                verify_destination_evidence(&mut destination_file, existing)
                    .map_err(OperationError::new)?;
                identical
            }
        } else {
            false
        }
    } else {
        false
    };

    validate_file_route(&source, None).map_err(OperationError::new)?;
    validate_file_route(&destination, None).map_err(OperationError::new)?;
    validate_directory_route(&workspace, None).map_err(OperationError::new)?;
    verify_file_evidence_with_fallible_checkpoint(&mut source_file, &source_baseline, || {
        check_planning_cancellation(cancellation)
    })
    .map_err(OperationError::new)?;

    let lock_name = destination_lock_name(&destination.path);
    if lock_name == destination.name
        || (source.parent == destination.parent && lock_name == source.name)
    {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    let destination_lock_path = destination.parent.join(&lock_name);
    let destination_state = match &destination_baseline {
        None => DestinationBaseline::Absent,
        Some(evidence) => DestinationBaseline::Existing {
            identity: evidence.identity.fingerprint(),
            size: evidence.snapshot.len,
            sha256: evidence.sha256,
        },
    };
    let mut effects = vec![PlannedEffect::ReadSource];
    let known_conflict = !deferred_output_evidence
        && destination_baseline.is_some()
        && request.conflict_policy == ConflictPolicy::Fail
        && !already_up_to_date;
    let skipped = !deferred_output_evidence
        && destination_baseline.is_some()
        && request.conflict_policy == ConflictPolicy::Skip
        && !already_up_to_date;
    let (planned_output_length, planned_output_sha256) = if deferred_output_evidence {
        (known_deferred_output_length, None)
    } else {
        (Some(expected_output_length), Some(expected_output_sha256))
    };
    let mut planned_artifacts = Vec::new();
    let mut stage_directory_name = None;
    let mut stage_file_name = None;
    let mut backup_name = None;
    let mut published_recovery_name = None;
    if !known_conflict && !skipped {
        effects.push(PlannedEffect::CoordinateDestination);
        if !already_up_to_date {
            if workspace.identity.is_none() {
                effects.push(PlannedEffect::CreateWorkspaceDirectory);
                planned_artifacts.push(PlannedArtifact {
                    role: OperationArtifactRole::WorkspaceDirectory,
                    path: workspace.path.clone(),
                    expected_length: None,
                    expected_sha256: None,
                });
            }
            let planned_stage_directory =
                planned_artifact_name(&workspace.path, "stage-area", workspace.identity.is_some())
                    .map_err(OperationError::new)?;
            let stage_directory_path = workspace.path.join(&planned_stage_directory);
            let planned_stage_file = planned_artifact_name(&stage_directory_path, "stage", false)
                .map_err(OperationError::new)?;
            planned_artifacts.push(PlannedArtifact {
                role: OperationArtifactRole::PrivateStagingDirectory,
                path: stage_directory_path.clone(),
                expected_length: None,
                expected_sha256: None,
            });
            planned_artifacts.push(PlannedArtifact {
                role: OperationArtifactRole::StagedOutput,
                path: stage_directory_path.join(&planned_stage_file),
                expected_length: planned_output_length,
                expected_sha256: planned_output_sha256,
            });
            planned_artifacts.push(PlannedArtifact {
                role: OperationArtifactRole::PublishedDestination,
                path: destination.path.clone(),
                expected_length: planned_output_length,
                expected_sha256: planned_output_sha256,
            });
            stage_directory_name = Some(planned_stage_directory);
            stage_file_name = Some(planned_stage_file);
            effects.push(PlannedEffect::CreatePrivateStagingDirectory);
            effects.push(PlannedEffect::CreateStagingFile);
            match (&destination_baseline, request.conflict_policy) {
                (Some(existing), ConflictPolicy::Replace) => {
                    let planned_recovery =
                        planned_artifact_name(&stage_directory_path, "published-output", false)
                            .map_err(OperationError::new)?;
                    planned_artifacts.push(PlannedArtifact {
                        role: OperationArtifactRole::StagedOutput,
                        path: stage_directory_path.join(&planned_recovery),
                        expected_length: planned_output_length,
                        expected_sha256: planned_output_sha256,
                    });
                    published_recovery_name = Some(planned_recovery);
                    let planned_backup =
                        planned_artifact_name(&stage_directory_path, "backup", false)
                            .map_err(OperationError::new)?;
                    planned_artifacts.push(PlannedArtifact {
                        role: OperationArtifactRole::DestinationBackup,
                        path: stage_directory_path.join(&planned_backup),
                        expected_length: Some(existing.snapshot.len),
                        expected_sha256: Some(existing.sha256),
                    });
                    backup_name = Some(planned_backup);
                    effects.push(PlannedEffect::CreateDestinationBackup);
                    effects.push(PlannedEffect::ReplaceDestination);
                }
                (None, _) => {
                    if destination.creation_parent.is_some() {
                        effects.push(PlannedEffect::CreateDestinationParent);
                    }
                    effects.push(PlannedEffect::CreateDestination);
                }
                _ => {}
            }
        }
    }

    let snapshot = OperationPlanSnapshot {
        kind: "operation_plan",
        operation_kind: OperationKind::CopyThrough,
        nscb_version: env!("CARGO_PKG_VERSION"),
        source: PlannedSource {
            path: source.path.clone(),
            identity: source_baseline.identity.fingerprint(),
            size: source_baseline.snapshot.len,
            sha256: Some(source_baseline.sha256),
        },
        sources: Vec::new(),
        qualification_key: None,
        content_groups: Vec::new(),
        extraction_manifest: None,
        extraction_container: None,
        publication: Some(OperationPublicationSnapshot {
            output_paths: Vec::new(),
            destination: destination.path.clone(),
            workspace: workspace.path.clone(),
            staging_strategy,
            staging_parent_identity: workspace_identity.fingerprint(),
            destination_lock_path: destination_lock_path.clone(),
            conflict_policy: request.conflict_policy,
            destination_baseline: destination_state,
            planned_artifacts,
        }),
        required_providers: Vec::new(),
        required_keys: Vec::new(),
        effects,
    };

    Ok(OperationPlan {
        snapshot,
        source,
        source_baseline,
        publication: Some(OperationPublicationAuthority {
            workspace,
            destination,
            destination_baseline,
            destination_lock_path,
            already_up_to_date,
            skipped,
            stage_directory_name,
            stage_file_name,
            backup_name,
            published_recovery_name,
        }),
        #[cfg(target_os = "macos")]
        multi_content: None,
        #[cfg(target_os = "macos")]
        xci_to_nsp: None,
        #[cfg(target_os = "macos")]
        xci_to_xcz: None,
        nsp_nsz: None,
        xcz_to_xci: None,
        #[cfg(target_os = "macos")]
        extraction: None,
        #[cfg(target_os = "macos")]
        program_repack: None,
        xci_trim: None,
    })
}

#[cfg(target_os = "macos")]
fn planned_artifact_name(
    parent: &Path,
    role: &str,
    inspect_parent: bool,
) -> Result<OsString, OperationFailureCode> {
    for _ in 0..MAX_STAGE_NAME_ATTEMPTS {
        let name = next_artifact_name(role)?;
        if !inspect_parent {
            return Ok(name);
        }
        match fs::symlink_metadata(parent.join(&name)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(name),
            Ok(_) => continue,
            Err(_) => return Err(OperationFailureCode::WorkspaceUnavailable),
        }
    }
    Err(OperationFailureCode::WriteFailed)
}

#[cfg(target_os = "macos")]
fn reject_split_input(path: &Path) -> Result<(), OperationError> {
    let requested = absolute_path(path)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    let metadata = fs::metadata(&requested)
        .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;

    let is_split_candidate = if metadata.is_file() {
        requested
            .file_name()
            .is_some_and(|name| looks_like_split_segment(Path::new(name)))
    } else if metadata.is_dir() {
        let canonical = fs::canonicalize(&requested)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
        has_adjacent_sidecar(&canonical)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?
            || directory_has_canonical_member(&canonical)
                .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?
    } else {
        false
    };

    if !is_split_candidate {
        return Ok(());
    }

    let base = requested
        .parent()
        .ok_or_else(|| OperationError::new(OperationFailureCode::SourceUnavailable))?;
    match crate::Engine::new()
        .resolve_inputs(InputResolutionRequest::new(base).with_path(&requested))
    {
        Ok(resolved)
            if resolved
                .inputs
                .iter()
                .any(|input| input.qualification.is_some() || input.segments.len() != 1) =>
        {
            Err(OperationError::new(
                OperationFailureCode::SplitInputUnsupported,
            ))
        }
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.code(),
                InputResolutionErrorCode::UnsupportedSplitLayout
                    | InputResolutionErrorCode::SplitManifestMissing
                    | InputResolutionErrorCode::SplitEvidenceUntrusted
                    | InputResolutionErrorCode::SplitManifestInvalid
                    | InputResolutionErrorCode::SplitManifestVersionUnsupported
                    | InputResolutionErrorCode::SplitSetIncomplete
                    | InputResolutionErrorCode::SplitIntegrityMismatch
                    | InputResolutionErrorCode::SplitInputChanged
            ) =>
        {
            Err(OperationError::new(
                OperationFailureCode::SplitInputUnsupported,
            ))
        }
        Err(_) => Err(OperationError::new(OperationFailureCode::SourceUnavailable)),
    }
}

#[cfg(target_os = "macos")]
fn resolve_file(
    path: &Path,
    unavailable: OperationFailureCode,
) -> Result<ResolvedFile, OperationError> {
    let requested = absolute_path(path).map_err(|_| OperationError::new(unavailable))?;
    let name = requested
        .file_name()
        .filter(|name| *name != OsStr::new(".") && *name != OsStr::new(".."))
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?
        .to_os_string();
    let requested_parent = requested
        .parent()
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?
        .to_path_buf();
    let parent =
        fs::canonicalize(&requested_parent).map_err(|_| OperationError::new(unavailable))?;
    let directory = open_directory(&parent).map_err(|_| OperationError::new(unavailable))?;
    let parent_identity = required_identity(&directory)?;
    let resolved = parent.join(&name);
    Ok(ResolvedFile {
        requested_parent,
        parent,
        name,
        path: resolved,
        parent_identity,
        creation_parent: None,
    })
}

#[cfg(target_os = "macos")]
fn resolve_destination_file(path: &Path) -> Result<ResolvedFile, OperationError> {
    let unavailable = OperationFailureCode::DestinationUnavailable;
    let requested = absolute_path(path).map_err(|_| OperationError::new(unavailable))?;
    let name = requested
        .file_name()
        .filter(|name| *name != OsStr::new(".") && *name != OsStr::new(".."))
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?
        .to_os_string();
    let requested_parent = requested
        .parent()
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?
        .to_path_buf();
    match fs::canonicalize(&requested_parent) {
        Ok(parent) => {
            let directory =
                open_directory(&parent).map_err(|_| OperationError::new(unavailable))?;
            let parent_identity = required_identity(&directory)?;
            Ok(ResolvedFile {
                requested_parent,
                path: parent.join(&name),
                parent,
                name,
                parent_identity,
                creation_parent: None,
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let missing_name = requested_parent
                .file_name()
                .filter(|name| *name != OsStr::new(".") && *name != OsStr::new(".."))
                .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?;
            let anchor_requested = requested_parent
                .parent()
                .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?;
            let anchor =
                fs::canonicalize(anchor_requested).map_err(|_| OperationError::new(unavailable))?;
            let anchor_directory =
                open_directory(&anchor).map_err(|_| OperationError::new(unavailable))?;
            let parent_identity = required_identity(&anchor_directory)?;
            match fs::symlink_metadata(&requested_parent) {
                Err(entry_error) if entry_error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(OperationError::new(OperationFailureCode::StalePlan)),
            }
            let parent = anchor.join(missing_name);
            Ok(ResolvedFile {
                requested_parent,
                path: parent.join(&name),
                parent,
                name,
                parent_identity,
                creation_parent: Some(anchor),
            })
        }
        Err(_) => Err(OperationError::new(unavailable)),
    }
}

#[cfg(target_os = "macos")]
fn resolve_directory(path: &Path) -> Result<ResolvedDirectory, OperationError> {
    let requested = absolute_path(path)
        .map_err(|_| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
    match fs::symlink_metadata(&requested) {
        Ok(entry) => {
            if entry.file_type().is_symlink() || !entry.is_dir() {
                return Err(OperationError::new(
                    OperationFailureCode::WorkspaceUnavailable,
                ));
            }
            let resolved = fs::canonicalize(&requested)
                .map_err(|_| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
            if is_filesystem_root(&resolved) {
                return Err(OperationError::new(OperationFailureCode::UnsafePath));
            }
            let directory = open_directory(&resolved)
                .map_err(|_| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
            let identity = required_identity(&directory)?;
            Ok(ResolvedDirectory {
                requested,
                path: resolved,
                identity: Some(identity),
                creation_parent: None,
                creation_parent_identity: None,
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let name = requested
                .file_name()
                .filter(|name| *name != OsStr::new(".") && *name != OsStr::new(".."))
                .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?
                .to_os_string();
            let requested_parent = requested
                .parent()
                .ok_or_else(|| OperationError::new(OperationFailureCode::UnsafePath))?;
            let parent = fs::canonicalize(requested_parent)
                .map_err(|_| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
            let parent_directory = open_directory(&parent)
                .map_err(|_| OperationError::new(OperationFailureCode::WorkspaceUnavailable))?;
            let parent_identity = required_identity(&parent_directory)?;
            let resolved = parent.join(name);
            match fs::symlink_metadata(&resolved) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(OperationError::new(OperationFailureCode::StalePlan)),
            }
            Ok(ResolvedDirectory {
                requested,
                path: resolved,
                identity: None,
                creation_parent: Some(parent),
                creation_parent_identity: Some(parent_identity),
            })
        }
        Err(_) => Err(OperationError::new(
            OperationFailureCode::WorkspaceUnavailable,
        )),
    }
}

#[cfg(target_os = "macos")]
fn select_staging_strategy(
    selection: WorkspaceSelection,
    same_qualified_filesystem: bool,
) -> Result<StagingStrategy, OperationFailureCode> {
    match (selection, same_qualified_filesystem) {
        (WorkspaceSelection::HostDefault, true) => Ok(StagingStrategy::HostWorkspace),
        (WorkspaceSelection::HostDefault, false) => Ok(StagingStrategy::DestinationLocalFallback),
        (WorkspaceSelection::Explicit, true) => Ok(StagingStrategy::ExplicitWorkspace),
        (WorkspaceSelection::Explicit, false) => Err(OperationFailureCode::UnsupportedCapability),
    }
}

#[cfg(target_os = "macos")]
fn destination_local_workspace(
    destination_anchor: &Path,
    destination_anchor_identity: FileIdentity,
) -> ResolvedDirectory {
    ResolvedDirectory {
        requested: destination_anchor.to_path_buf(),
        path: destination_anchor.to_path_buf(),
        identity: Some(destination_anchor_identity),
        creation_parent: None,
        creation_parent_identity: None,
    }
}

#[cfg(target_os = "macos")]
fn select_staging_workspace(
    selection: WorkspaceSelection,
    requested_workspace: ResolvedDirectory,
    same_qualified_filesystem: bool,
    destination_anchor: &Path,
    destination_anchor_identity: FileIdentity,
) -> Result<(ResolvedDirectory, StagingStrategy), OperationFailureCode> {
    let strategy = select_staging_strategy(selection, same_qualified_filesystem)?;
    let workspace = if strategy == StagingStrategy::DestinationLocalFallback {
        destination_local_workspace(destination_anchor, destination_anchor_identity)
    } else {
        requested_workspace
    };
    Ok((workspace, strategy))
}

#[cfg(target_os = "macos")]
pub(crate) fn qualified_local_apfs_volume(directory: &File) -> bool {
    let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the open directory remains valid for the call and status points to a full statfs
    // output structure.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), status.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: fstatfs returned success and initialized the complete structure.
    let status = unsafe { status.assume_init() };
    let filesystem_type = status
        .f_fstypename
        .iter()
        .map(|byte| *byte as u8)
        .take_while(|byte| *byte != 0)
        .collect::<Vec<_>>();
    filesystem_type == b"apfs"
        && status.f_flags & libc::MNT_LOCAL as u32 != 0
        && status.f_flags & libc::MNT_RDONLY as u32 == 0
}

#[cfg(target_os = "macos")]
fn require_directory_writable(directory: &File) -> Result<(), OperationFailureCode> {
    let dot = c_name(OsStr::new(".")).map_err(|_| OperationFailureCode::UnsafePath)?;
    // SAFETY: directory is an open directory descriptor and dot is one NUL-terminated component.
    let result = unsafe {
        libc::faccessat(
            directory.as_raw_fd(),
            dot.as_ptr(),
            libc::W_OK,
            libc::AT_EACCESS,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if matches!(error.raw_os_error(), Some(libc::EACCES) | Some(libc::EROFS)) {
        Err(OperationFailureCode::WorkspaceUnavailable)
    } else {
        Err(OperationFailureCode::UnsupportedCapability)
    }
}

#[cfg(target_os = "macos")]
fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

#[cfg(target_os = "macos")]
fn is_filesystem_root(path: &Path) -> bool {
    path.parent().is_none()
}

#[cfg(target_os = "macos")]
fn required_identity(file: &File) -> Result<FileIdentity, OperationError> {
    handle_identity(file)
        .ok_or_else(|| OperationError::new(OperationFailureCode::UnsupportedCapability))
}

#[cfg(target_os = "macos")]
fn open_directory(path: &Path) -> io::Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    if !directory.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a directory",
        ));
    }
    Ok(directory)
}

#[cfg(target_os = "macos")]
fn open_file_at(directory: &File, name: &OsStr) -> io::Result<File> {
    let name = c_name(name)?;
    // SAFETY: `directory` is an open directory handle and `name` is a
    // NUL-terminated single path component. The returned descriptor is owned
    // by the `File` constructed below.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a new descriptor that has not been adopted by
    // another owner.
    let file = unsafe { File::from_raw_fd(descriptor) };
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(target_os = "macos")]
fn create_file_at(directory: &File, name: &OsStr) -> io::Result<File> {
    let name = c_name(name)?;
    // SAFETY: `directory` is an open directory handle and `name` is a
    // NUL-terminated single path component. `O_EXCL` prevents replacing an
    // existing entry, and the returned descriptor is owned below.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a new descriptor that has not been adopted by
    // another owner.
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

#[cfg(target_os = "macos")]
fn open_lock_file_at(directory: &File, name: &OsStr) -> io::Result<File> {
    let name = c_name(name)?;
    let mut last_error = None;
    // Cooperating operations may create the same marker at the same time. A
    // short bounded retry handles a transient missing-entry result while the
    // directory entry is being established; persistent failures still fail closed.
    for _ in 0..LOCK_FILE_OPEN_ATTEMPTS {
        // SAFETY: `directory` is an open directory handle and `name` is a
        // NUL-terminated single path component. `O_NOFOLLOW` rejects a symlink
        // and the returned descriptor is owned below.
        let descriptor = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0o600,
            )
        };
        if descriptor >= 0 {
            // SAFETY: `openat` returned a new descriptor that has not been
            // adopted by another owner.
            let file = unsafe { File::from_raw_fd(descriptor) };
            if !file.metadata()?.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error);
        }
        last_error = Some(error);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    Err(last_error.unwrap_or_else(|| io::Error::from(io::ErrorKind::NotFound)))
}

#[cfg(target_os = "macos")]
fn hard_link_at(
    from_directory: &File,
    from: &OsStr,
    to_directory: &File,
    to: &OsStr,
) -> io::Result<()> {
    let from = c_name(from)?;
    let to = c_name(to)?;
    // SAFETY: both descriptors refer to open directories and both C strings
    // contain one path component. `linkat` creates the destination entry
    // atomically and fails if that entry already exists.
    let result = unsafe {
        libc::linkat(
            from_directory.as_raw_fd(),
            from.as_ptr(),
            to_directory.as_raw_fd(),
            to.as_ptr(),
            0,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn rename_exclusive_at(
    from_directory: &File,
    from: &OsStr,
    to_directory: &File,
    to: &OsStr,
) -> io::Result<()> {
    let from = c_name(from)?;
    let to = c_name(to)?;
    // SAFETY: both descriptors refer to open directories and both names are
    // single path components. RENAME_EXCL moves the staged entry only when the
    // destination name is still absent.
    let result = unsafe {
        libc::renameatx_np(
            from_directory.as_raw_fd(),
            from.as_ptr(),
            to_directory.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn rename_swap_at(
    from_directory: &File,
    from: &OsStr,
    to_directory: &File,
    to: &OsStr,
) -> io::Result<()> {
    let from = c_name(from)?;
    let to = c_name(to)?;
    // SAFETY: both descriptors refer to open directories and both names are
    // single path components. RENAME_SWAP atomically exchanges the entries
    // currently named by those paths; it does not condition the exchange on
    // either entry having a previously observed identity.
    let result = unsafe {
        libc::renameatx_np(
            from_directory.as_raw_fd(),
            from.as_ptr(),
            to_directory.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_SWAP,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn qualify_rename_swap(directory: &File) -> Result<(), OperationFailureCode> {
    if volume_supports_rename_swap(directory) {
        Ok(())
    } else {
        Err(OperationFailureCode::UnsupportedCapability)
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn volume_supports_rename_swap(directory: &File) -> bool {
    #[repr(C)]
    struct CapabilityOutput {
        length: u32,
        capabilities: libc::vol_capabilities_attr_t,
    }

    let mut attributes = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: 0,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_CAPABILITIES,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut output = std::mem::MaybeUninit::<CapabilityOutput>::zeroed();
    // SAFETY: the attribute list requests a fixed-size volume capability
    // structure after the required four-byte attribute-buffer length prefix.
    let result = unsafe {
        libc::fgetattrlist(
            directory.as_raw_fd(),
            (&mut attributes as *mut libc::attrlist).cast(),
            output.as_mut_ptr().cast(),
            std::mem::size_of::<CapabilityOutput>(),
            0,
        )
    };
    if result != 0 {
        return false;
    }
    // SAFETY: fgetattrlist returned success into the initialized-sized buffer.
    let capabilities = unsafe { output.assume_init() }.capabilities;
    let interface = libc::VOL_CAPABILITIES_INTERFACES;
    let bit = libc::VOL_CAP_INT_RENAME_SWAP;
    capabilities.valid[interface] & bit != 0 && capabilities.capabilities[interface] & bit != 0
}

#[cfg(target_os = "macos")]
fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

#[cfg(target_os = "macos")]
fn inspect_destination(
    directory: &File,
    name: &OsStr,
) -> Result<Option<FileEvidence>, OperationFailureCode> {
    inspect_destination_with_checkpoint(directory, name, || {})
}

#[cfg(target_os = "macos")]
fn inspect_destination_with_checkpoint(
    directory: &File,
    name: &OsStr,
    mut checkpoint: impl FnMut(),
) -> Result<Option<FileEvidence>, OperationFailureCode> {
    inspect_destination_with_fallible_checkpoint(directory, name, || {
        checkpoint();
        Ok(())
    })
}

#[cfg(target_os = "macos")]
fn inspect_destination_with_fallible_checkpoint(
    directory: &File,
    name: &OsStr,
    checkpoint: impl FnMut() -> Result<(), OperationFailureCode>,
) -> Result<Option<FileEvidence>, OperationFailureCode> {
    match open_file_at(directory, name) {
        Ok(mut file) => {
            let length = file
                .metadata()
                .map_err(|_| OperationFailureCode::DestinationUnavailable)?
                .len();
            inspect_file_with_length_and_fallible_checkpoint(&mut file, length, checkpoint)
                .map(Some)
                .map_err(|code| match code {
                    OperationFailureCode::SourceChanged => OperationFailureCode::DestinationChanged,
                    OperationFailureCode::UnsupportedCapability => {
                        OperationFailureCode::UnsupportedCapability
                    }
                    OperationFailureCode::Cancelled => OperationFailureCode::Cancelled,
                    _ => OperationFailureCode::DestinationUnavailable,
                })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            Err(OperationFailureCode::UnsafePath)
        }
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
            Err(OperationFailureCode::UnsafePath)
        }
        Err(_) => Err(OperationFailureCode::DestinationUnavailable),
    }
}

#[cfg(target_os = "macos")]
fn check_planning_cancellation(
    cancellation: Option<&CancellationHandle>,
) -> Result<(), OperationFailureCode> {
    if cancellation.is_some_and(CancellationHandle::is_cancelled) {
        Err(OperationFailureCode::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn inspect_file(file: &mut File) -> Result<FileEvidence, OperationFailureCode> {
    inspect_file_with_checkpoint(file, || {})
}

#[cfg(target_os = "macos")]
fn inspect_file_with_checkpoint(
    file: &mut File,
    checkpoint: impl FnMut(),
) -> Result<FileEvidence, OperationFailureCode> {
    let metadata = file
        .metadata()
        .map_err(|_| OperationFailureCode::SourceUnavailable)?;
    if !metadata.file_type().is_file() {
        return Err(OperationFailureCode::SourceUnavailable);
    }
    inspect_file_with_length_and_checkpoint(file, metadata.len(), checkpoint)
}

#[cfg(target_os = "macos")]
fn inspect_file_with_length_and_checkpoint(
    file: &mut File,
    planned_length: u64,
    mut checkpoint: impl FnMut(),
) -> Result<FileEvidence, OperationFailureCode> {
    inspect_file_with_length_and_fallible_checkpoint(file, planned_length, || {
        checkpoint();
        Ok(())
    })
}

#[cfg(target_os = "macos")]
fn inspect_file_with_length_and_fallible_checkpoint(
    file: &mut File,
    planned_length: u64,
    checkpoint: impl FnMut() -> Result<(), OperationFailureCode>,
) -> Result<FileEvidence, OperationFailureCode> {
    let metadata = file
        .metadata()
        .map_err(|_| OperationFailureCode::SourceUnavailable)?;
    if !metadata.file_type().is_file() {
        return Err(OperationFailureCode::SourceUnavailable);
    }
    if metadata.len() != planned_length {
        return Err(OperationFailureCode::SourceChanged);
    }
    let identity = handle_identity(file).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let before = file_snapshot(&metadata, Some(identity));
    let (read_size, sha256) =
        hash_open_file_with_length_and_fallible_checkpoint(file, planned_length, checkpoint)?;
    let metadata_after = file
        .metadata()
        .map_err(|_| OperationFailureCode::SourceChanged)?;
    let identity_after =
        handle_identity(file).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let after = file_snapshot(&metadata_after, Some(identity_after));
    if before != after || read_size != before.len {
        return Err(OperationFailureCode::SourceChanged);
    }
    Ok(FileEvidence {
        snapshot: before,
        identity,
        sha256,
    })
}

#[cfg(target_os = "macos")]
fn hash_open_file_with_length_and_fallible_checkpoint(
    file: &mut File,
    planned_length: u64,
    mut checkpoint: impl FnMut() -> Result<(), OperationFailureCode>,
) -> Result<(u64, Sha256Digest), OperationFailureCode> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::SourceUnavailable)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; IO_BUFFER_SIZE];
    let mut remaining = planned_length;
    while remaining > 0 {
        let chunk = remaining.min(IO_BUFFER_SIZE as u64) as usize;
        if let Err(error) = file.read_exact(&mut buffer[..chunk]) {
            return Err(if error.kind() == io::ErrorKind::UnexpectedEof {
                OperationFailureCode::SourceChanged
            } else {
                OperationFailureCode::SourceUnavailable
            });
        }
        hasher.update(&buffer[..chunk]);
        remaining -= chunk as u64;
        checkpoint()?;
    }
    let mut probe = [0_u8; 1];
    match file.read(&mut probe) {
        Ok(0) => {}
        Ok(_) => return Err(OperationFailureCode::SourceChanged),
        Err(_) => return Err(OperationFailureCode::SourceUnavailable),
    }
    Ok((
        planned_length,
        Sha256Digest::from_bytes(hasher.finalize().into()),
    ))
}

#[cfg(target_os = "macos")]
fn files_equal(left: &mut File, right: &mut File, planned_length: u64) -> io::Result<bool> {
    left.seek(SeekFrom::Start(0))?;
    right.seek(SeekFrom::Start(0))?;
    let mut left_buffer = [0_u8; IO_BUFFER_SIZE];
    let mut right_buffer = [0_u8; IO_BUFFER_SIZE];
    let mut remaining = planned_length;
    while remaining > 0 {
        let chunk = remaining.min(IO_BUFFER_SIZE as u64) as usize;
        if left.read_exact(&mut left_buffer[..chunk]).is_err()
            || right.read_exact(&mut right_buffer[..chunk]).is_err()
        {
            return Ok(false);
        }
        if left_buffer[..chunk] != right_buffer[..chunk] {
            return Ok(false);
        }
        remaining -= chunk as u64;
    }
    let mut probe = [0_u8; 1];
    Ok(left.read(&mut probe)? == 0 && right.read(&mut probe)? == 0)
}

#[cfg(target_os = "macos")]
fn files_equal_with_checkpoint(
    left: &mut File,
    right: &mut File,
    planned_length: u64,
    left_failure: OperationFailureCode,
    right_failure: OperationFailureCode,
    mut checkpoint: impl FnMut() -> Result<(), OperationFailureCode>,
) -> Result<bool, OperationFailureCode> {
    left.seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    right
        .seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    let mut left_buffer = [0_u8; IO_BUFFER_SIZE];
    let mut right_buffer = [0_u8; IO_BUFFER_SIZE];
    let mut remaining = planned_length;
    while remaining > 0 {
        let chunk = remaining.min(IO_BUFFER_SIZE as u64) as usize;
        left.read_exact(&mut left_buffer[..chunk])
            .map_err(|_| left_failure)?;
        right
            .read_exact(&mut right_buffer[..chunk])
            .map_err(|_| right_failure)?;
        checkpoint()?;
        if left_buffer[..chunk] != right_buffer[..chunk] {
            return Ok(false);
        }
        remaining -= chunk as u64;
    }
    let mut probe = [0_u8; 1];
    if left.read(&mut probe).map_err(|_| left_failure)? != 0 {
        return Err(left_failure);
    }
    if right.read(&mut probe).map_err(|_| right_failure)? != 0 {
        return Err(right_failure);
    }
    Ok(true)
}

#[cfg(target_os = "macos")]
fn files_prefix_equal_with_checkpoint(
    source: &mut File,
    staged: &mut File,
    prefix_length: u64,
    source_failure: OperationFailureCode,
    staged_failure: OperationFailureCode,
    mut checkpoint: impl FnMut() -> Result<(), OperationFailureCode>,
) -> Result<bool, OperationFailureCode> {
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| source_failure)?;
    staged
        .seek(SeekFrom::Start(0))
        .map_err(|_| staged_failure)?;
    let mut source_buffer = [0_u8; IO_BUFFER_SIZE];
    let mut staged_buffer = [0_u8; IO_BUFFER_SIZE];
    let mut remaining = prefix_length;
    while remaining > 0 {
        let chunk = remaining.min(IO_BUFFER_SIZE as u64) as usize;
        source
            .read_exact(&mut source_buffer[..chunk])
            .map_err(|_| source_failure)?;
        staged
            .read_exact(&mut staged_buffer[..chunk])
            .map_err(|_| staged_failure)?;
        checkpoint()?;
        if source_buffer[..chunk] != staged_buffer[..chunk] {
            return Ok(false);
        }
        remaining -= chunk as u64;
    }
    let mut probe = [0_u8; 1];
    match staged.read(&mut probe) {
        Ok(0) => Ok(true),
        Ok(_) => Ok(false),
        Err(_) => Err(staged_failure),
    }
}

#[cfg(target_os = "macos")]
fn verify_file_evidence_with_checkpoint(
    file: &mut File,
    expected: &FileEvidence,
    mut checkpoint: impl FnMut(),
) -> Result<(), OperationFailureCode> {
    verify_file_evidence_with_fallible_checkpoint(file, expected, || {
        checkpoint();
        Ok(())
    })
}

#[cfg(target_os = "macos")]
fn verify_file_evidence_with_fallible_checkpoint(
    file: &mut File,
    expected: &FileEvidence,
    checkpoint: impl FnMut() -> Result<(), OperationFailureCode>,
) -> Result<(), OperationFailureCode> {
    let observed =
        inspect_file_with_length_and_fallible_checkpoint(file, expected.snapshot.len, checkpoint)?;
    if observed == *expected {
        Ok(())
    } else {
        Err(OperationFailureCode::SourceChanged)
    }
}

#[cfg(target_os = "macos")]
fn verify_file_evidence(
    file: &mut File,
    expected: &FileEvidence,
) -> Result<(), OperationFailureCode> {
    let observed = inspect_file_with_length_and_checkpoint(file, expected.snapshot.len, || {})?;
    if observed == *expected {
        Ok(())
    } else {
        Err(OperationFailureCode::SourceChanged)
    }
}

#[cfg(target_os = "macos")]
fn verify_file_evidence_for_execution(
    plan: &OperationPlan,
    file: &mut File,
    expected: &FileEvidence,
    session: Option<&OperationSession>,
    failure: OperationFailureCode,
    mut checkpoint: impl FnMut(),
) -> Result<(), OperationFailureCode> {
    if plan.xci_trim.is_some() {
        verify_file_evidence_with_fallible_checkpoint(file, expected, || {
            checkpoint();
            session.map_or(Ok(()), check_cancelled)
        })
        .map_err(|error| {
            if error == OperationFailureCode::Cancelled {
                error
            } else {
                failure
            }
        })
    } else {
        verify_file_evidence_with_checkpoint(file, expected, checkpoint).map_err(|_| failure)
    }
}

#[cfg(target_os = "macos")]
fn inspect_file_for_execution(
    plan: &OperationPlan,
    file: &mut File,
    session: &OperationSession,
    failure: OperationFailureCode,
    mut checkpoint: impl FnMut(),
) -> Result<FileEvidence, OperationFailureCode> {
    if let Some(trim) = plan.xci_trim.as_ref() {
        inspect_file_with_length_and_fallible_checkpoint(file, trim.endpoint, || {
            checkpoint();
            check_cancelled(session)
        })
        .map_err(|error| {
            if error == OperationFailureCode::Cancelled {
                error
            } else {
                failure
            }
        })
    } else {
        inspect_file_with_checkpoint(file, checkpoint).map_err(|_| failure)
    }
}

#[cfg(target_os = "macos")]
fn validate_file_route(
    file: &ResolvedFile,
    runtime_parent_identity: Option<FileIdentity>,
) -> Result<(), OperationFailureCode> {
    if let Some(anchor) = file.creation_parent.as_deref() {
        return match runtime_parent_identity {
            None => {
                if fs::canonicalize(&file.requested_parent).is_ok() {
                    return Err(OperationFailureCode::StalePlan);
                }
                let requested_anchor = file
                    .requested_parent
                    .parent()
                    .ok_or(OperationFailureCode::StalePlan)?;
                if fs::canonicalize(requested_anchor)
                    .map_err(|_| OperationFailureCode::StalePlan)?
                    != anchor
                {
                    return Err(OperationFailureCode::StalePlan);
                }
                let directory =
                    open_directory(anchor).map_err(|_| OperationFailureCode::StalePlan)?;
                if handle_identity(&directory) != Some(file.parent_identity) {
                    Err(OperationFailureCode::StalePlan)
                } else {
                    Ok(())
                }
            }
            Some(identity) => {
                let current = fs::canonicalize(&file.requested_parent)
                    .map_err(|_| OperationFailureCode::StalePlan)?;
                if current != file.parent {
                    return Err(OperationFailureCode::StalePlan);
                }
                let directory =
                    open_directory(&file.parent).map_err(|_| OperationFailureCode::StalePlan)?;
                if handle_identity(&directory) == Some(identity) {
                    Ok(())
                } else {
                    Err(OperationFailureCode::StalePlan)
                }
            }
        };
    }

    let current_parent =
        fs::canonicalize(&file.requested_parent).map_err(|_| OperationFailureCode::StalePlan)?;
    if current_parent != file.parent {
        return Err(OperationFailureCode::StalePlan);
    }
    let directory = open_directory(&file.parent).map_err(|_| OperationFailureCode::StalePlan)?;
    if handle_identity(&directory) != Some(file.parent_identity) {
        return Err(OperationFailureCode::StalePlan);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn validate_directory_route(
    directory: &ResolvedDirectory,
    runtime_identity: Option<FileIdentity>,
) -> Result<(), OperationFailureCode> {
    if let Some(identity) = directory.identity {
        if runtime_identity.is_some_and(|runtime| runtime != identity) {
            return Err(OperationFailureCode::StalePlan);
        }
        let current =
            fs::canonicalize(&directory.requested).map_err(|_| OperationFailureCode::StalePlan)?;
        if current != directory.path {
            return Err(OperationFailureCode::StalePlan);
        }
        let opened =
            open_directory(&directory.path).map_err(|_| OperationFailureCode::StalePlan)?;
        if handle_identity(&opened) != Some(identity) {
            return Err(OperationFailureCode::StalePlan);
        }
        return Ok(());
    }

    let parent = directory
        .creation_parent
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let expected_parent_identity = directory
        .creation_parent_identity
        .ok_or(OperationFailureCode::StalePlan)?;
    let requested_parent = directory
        .requested
        .parent()
        .ok_or(OperationFailureCode::StalePlan)?;
    if fs::canonicalize(requested_parent).map_err(|_| OperationFailureCode::StalePlan)? != parent {
        return Err(OperationFailureCode::StalePlan);
    }
    let parent_handle = open_directory(parent).map_err(|_| OperationFailureCode::StalePlan)?;
    if handle_identity(&parent_handle) != Some(expected_parent_identity) {
        return Err(OperationFailureCode::StalePlan);
    }

    match runtime_identity {
        None => match fs::symlink_metadata(&directory.requested) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(OperationFailureCode::StalePlan),
        },
        Some(expected_identity) => {
            if fs::canonicalize(&directory.requested)
                .map_err(|_| OperationFailureCode::StalePlan)?
                != directory.path
            {
                return Err(OperationFailureCode::StalePlan);
            }
            let opened =
                open_directory(&directory.path).map_err(|_| OperationFailureCode::StalePlan)?;
            if handle_identity(&opened) == Some(expected_identity) {
                Ok(())
            } else {
                Err(OperationFailureCode::StalePlan)
            }
        }
    }
}

/// Returns the shared coordination marker name for one destination parent.
///
/// The marker is opened relative to the already validated parent directory
/// descriptor. Every destination in that directory therefore uses the same
/// entry, including final path spellings that the filesystem treats as aliases.
#[cfg(target_os = "macos")]
fn destination_lock_name(_path: &Path) -> OsString {
    ".nscb-operation-directory.lock".into()
}

/// Executes a consumed plan in an explicitly supplied host session.
pub(crate) fn execute_operation(
    plan: OperationPlan,
    session: &OperationSession,
) -> OperationResult {
    if plan.xci_trim.is_some() {
        #[cfg(not(target_os = "macos"))]
        return failed_result(
            vec![OperationMilestone::Planned],
            OperationFailureCode::UnsupportedCapability,
            false,
        );
        #[cfg(target_os = "macos")]
        if !xci_trim_plan_shape_is_valid(&plan) {
            return failed_result(
                vec![OperationMilestone::Planned],
                OperationFailureCode::StalePlan,
                false,
            );
        }
        #[cfg(target_os = "macos")]
        if plan.publication.is_none() {
            return execute_xci_trim_no_publication_plan(plan, session, None);
        }
    }
    if plan.publication.is_none() {
        return execute_no_publication_plan(plan, session, None);
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (plan, session);
        failed_result(
            vec![OperationMilestone::Planned],
            OperationFailureCode::UnsupportedCapability,
            false,
        )
    }

    #[cfg(target_os = "macos")]
    {
        let fallback_length = plan
            .xci_trim
            .as_ref()
            .map(|trim| trim.endpoint)
            .unwrap_or(plan.source_baseline.snapshot.len);
        let trim_endpoint = plan.xci_trim.as_ref().map(|trim| trim.endpoint);
        let build_members = match &plan.multi_content {
            Some(MultiContentPlan::Build(source)) => Some(source.members.clone()),
            _ => None,
        };
        execute_with_producer(plan, session, move |source, stage, session| {
            if let Some(members) = &build_members {
                write_multi_content_package(members, stage, session)
            } else if let Some(endpoint) = trim_endpoint {
                copy_source_prefix_to_stage(source, stage, endpoint, session)
            } else {
                copy_source_to_stage_with_length(source, stage, fallback_length, session)
            }
        })
    }
}

/// Executes a consumed plan with cancellation bound to this invocation.
///
/// The handle is attached only while this execution holds admission. A request
/// made before admission is observed before any workspace or staging entry is
/// created. The existing OperationSession::cancel path is unchanged.
pub(crate) fn execute_operation_with_cancellation(
    plan: OperationPlan,
    session: &OperationSession,
    cancellation: &CancellationHandle,
) -> OperationResult {
    if plan.xci_trim.is_some() {
        #[cfg(not(target_os = "macos"))]
        return failed_result(
            vec![OperationMilestone::Planned],
            OperationFailureCode::UnsupportedCapability,
            false,
        );
        #[cfg(target_os = "macos")]
        if !xci_trim_plan_shape_is_valid(&plan) {
            return failed_result(
                vec![OperationMilestone::Planned],
                OperationFailureCode::StalePlan,
                false,
            );
        }
        #[cfg(target_os = "macos")]
        if plan.publication.is_none() {
            return execute_xci_trim_no_publication_plan(plan, session, Some(cancellation));
        }
    }
    if plan.publication.is_none() {
        return execute_no_publication_plan(plan, session, Some(cancellation));
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (plan, session, cancellation);
        failed_result(
            vec![OperationMilestone::Planned],
            OperationFailureCode::UnsupportedCapability,
            false,
        )
    }
    #[cfg(target_os = "macos")]
    {
        let fallback_length = plan
            .xci_trim
            .as_ref()
            .map(|trim| trim.endpoint)
            .unwrap_or(plan.source_baseline.snapshot.len);
        let trim_endpoint = plan.xci_trim.as_ref().map(|trim| trim.endpoint);
        let build_members = match &plan.multi_content {
            Some(MultiContentPlan::Build(source)) => Some(source.members.clone()),
            _ => None,
        };
        execute_with_producer_with_cancellation(
            plan,
            session,
            move |source, stage, session| {
                if let Some(members) = &build_members {
                    write_multi_content_package(members, stage, session)
                } else if let Some(endpoint) = trim_endpoint {
                    copy_source_prefix_to_stage(source, stage, endpoint, session)
                } else {
                    copy_source_to_stage_with_length(source, stage, fallback_length, session)
                }
            },
            Some(cancellation),
        )
    }
}

fn execute_no_publication_plan(
    plan: OperationPlan,
    session: &OperationSession,
    cancellation: Option<&CancellationHandle>,
) -> OperationResult {
    let mut milestones = vec![OperationMilestone::Planned];
    if plan.publication_applicability() != PublicationApplicability::NotApplicable
        || plan.snapshot.publication().is_some()
    {
        return failed_result(milestones, OperationFailureCode::StalePlan, false);
    }

    let mut admission = match session.admit_with_cancellation(
        cancellation,
        None,
        PublicationApplicability::NotApplicable,
    ) {
        Ok(admission) => admission,
        Err(code) => return failed_result(milestones, code, false),
    };
    milestones.push(OperationMilestone::Executing);
    session.record_milestone(OperationMilestone::Executing);

    let result = match session.begin_completion() {
        Ok(true) => OperationResult {
            state: JobState::Succeeded,
            outcome: None,
            failure: None,
            cleanup_warning: None,
            milestones,
            cleanup_artifact_retained: false,
            retained_storage_unknown: false,
            retained_storage_bytes: None,
            artifacts: Vec::new(),
            split_output: None,
            split_receipt_commit: None,
            split_publication_state: None,
            split_receipt_attribution: None,
            split_archive_attribute_status: None,
        }
        .with_retained_storage_summary(),
        Ok(false) => failed_result(milestones, OperationFailureCode::Cancelled, false),
        Err(code) => failed_result(milestones, code, false),
    };
    admission.finish(&result);
    result
}

#[cfg(target_os = "macos")]
fn xci_trim_plan_shape_is_valid(plan: &OperationPlan) -> bool {
    let Some(trim) = plan.xci_trim.as_ref() else {
        return true;
    };
    let should_publish = trim.disposition == XciTrimDisposition::Trimmed;
    plan.snapshot.operation_kind() == OperationKind::XciTrim
        && plan.publication.is_some() == should_publish
        && plan.snapshot.publication().is_some() == should_publish
}

#[cfg(target_os = "macos")]
fn execute_xci_trim_no_publication_plan(
    mut plan: OperationPlan,
    session: &OperationSession,
    cancellation: Option<&CancellationHandle>,
) -> OperationResult {
    let milestones = vec![OperationMilestone::Planned];
    let valid_shape = plan.publication.is_none()
        && plan.snapshot.publication().is_none()
        && plan.snapshot.operation_kind() == OperationKind::XciTrim
        && plan
            .xci_trim
            .as_ref()
            .is_some_and(|trim| trim.disposition == XciTrimDisposition::AlreadyTrimmed);
    if !valid_shape {
        return failed_result(milestones, OperationFailureCode::StalePlan, false);
    }
    let mut admission = match session.admit_for_operation(
        cancellation,
        Some(plan.source_baseline.snapshot.len),
        PublicationApplicability::NotApplicable,
        OperationKind::XciTrim,
    ) {
        Ok(admission) => admission,
        Err(code) => return failed_result(milestones, code, false),
    };
    let mut milestones = vec![OperationMilestone::Planned, OperationMilestone::Executing];
    session.record_milestone(OperationMilestone::Executing);

    let validation = (|| {
        check_cancelled_with_handle(session, cancellation)?;
        let trim = plan
            .xci_trim
            .as_mut()
            .ok_or(OperationFailureCode::StalePlan)?;
        let source_lock = trim
            .source_lock
            .as_mut()
            .ok_or(OperationFailureCode::SourceChanged)?;
        validate_file_route(&plan.source, None).map_err(|_| OperationFailureCode::SourceChanged)?;
        let source_directory = open_directory(&plan.source.parent)
            .map_err(|_| OperationFailureCode::SourceUnavailable)?;
        verify_directory_identity(&source_directory, plan.source.parent_identity)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        let current_path = open_file_at(&source_directory, &plan.source.name)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        if handle_identity(&current_path) != Some(plan.source_baseline.identity)
            || handle_identity(&source_lock.file) != Some(plan.source_baseline.identity)
            || path_identity(&plan.source.path) != Some(plan.source_baseline.identity)
        {
            return Err(OperationFailureCode::SourceChanged);
        }
        verify_file_evidence_with_fallible_checkpoint(
            &mut source_lock.file,
            &plan.source_baseline,
            || check_cancelled_with_handle(session, cancellation),
        )?;
        crate::xci_trimming::verify_card_signature(
            &mut source_lock.file,
            plan.source_baseline.snapshot.len,
            &trim.verification_key,
            &execution_cancellation(session, cancellation)?,
        )?;
        let observed_endpoint = crate::xci_trimming::validate_profile(
            &mut source_lock.file,
            plan.source_baseline.snapshot.len,
            &execution_cancellation(session, cancellation)?,
        )?;
        if observed_endpoint != trim.endpoint
            || observed_endpoint != plan.source_baseline.snapshot.len
        {
            return Err(OperationFailureCode::SourceChanged);
        }
        crate::xci_trimming::scan_discarded_suffix(
            &mut source_lock.file,
            observed_endpoint,
            plan.source_baseline.snapshot.len,
            &execution_cancellation(session, cancellation)?,
        )?;
        let observed_prefix = crate::xci_trimming::hash_prefix(
            &mut source_lock.file,
            observed_endpoint,
            &execution_cancellation(session, cancellation)?,
        )?;
        if observed_prefix != trim.expected_prefix_sha256 {
            return Err(OperationFailureCode::SourceChanged);
        }
        verify_file_evidence_with_fallible_checkpoint(
            &mut source_lock.file,
            &plan.source_baseline,
            || check_cancelled_with_handle(session, cancellation),
        )?;
        let final_path = open_file_at(&source_directory, &plan.source.name)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        if handle_identity(&final_path) != Some(plan.source_baseline.identity)
            || path_identity(&plan.source.path) != Some(plan.source_baseline.identity)
        {
            return Err(OperationFailureCode::SourceChanged);
        }
        check_cancelled_with_handle(session, cancellation)?;
        if !session
            .begin_completion()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?
        {
            return Err(OperationFailureCode::Cancelled);
        }
        Ok(())
    })();

    let result = match validation {
        Ok(()) => {
            milestones.push(OperationMilestone::Validated);
            session.record_milestone(OperationMilestone::Validated);
            OperationResult {
                state: JobState::Succeeded,
                outcome: Some(OperationOutcome::AlreadyTrimmed),
                failure: None,
                cleanup_warning: None,
                milestones,
                cleanup_artifact_retained: false,
                retained_storage_unknown: false,
                retained_storage_bytes: None,
                artifacts: Vec::new(),
                split_output: None,
                split_receipt_commit: None,
                split_publication_state: None,
                split_receipt_attribution: None,
                split_archive_attribute_status: None,
            }
            .with_retained_storage_summary()
        }
        Err(code) => failed_result(milestones, code, false),
    };
    admission.finish(&result);
    drop(plan.xci_trim.take());
    result
}

#[cfg(target_os = "macos")]
fn execution_cancellation(
    session: &OperationSession,
    supplied: Option<&CancellationHandle>,
) -> Result<CancellationHandle, OperationFailureCode> {
    if let Some(supplied) = supplied {
        Ok(supplied.clone())
    } else {
        session.execution_cancellation_handle()
    }
}

#[cfg(target_os = "macos")]
fn check_cancelled_with_handle(
    session: &OperationSession,
    supplied: Option<&CancellationHandle>,
) -> Result<(), OperationFailureCode> {
    if supplied.is_some_and(CancellationHandle::is_cancelled) {
        return Err(OperationFailureCode::Cancelled);
    }
    check_cancelled(session)
}

#[cfg(target_os = "macos")]
fn execute_with_producer<P>(
    plan: OperationPlan,
    session: &OperationSession,
    producer: P,
) -> OperationResult
where
    P: FnOnce(&mut File, &mut File, &OperationSession) -> Result<(), OperationFailureCode>,
{
    execute_with_producer_with_cancellation(plan, session, producer, None)
}

#[cfg(target_os = "macos")]
fn execute_with_producer_with_cancellation<P>(
    plan: OperationPlan,
    session: &OperationSession,
    producer: P,
    cancellation: Option<&CancellationHandle>,
) -> OperationResult
where
    P: FnOnce(&mut File, &mut File, &OperationSession) -> Result<(), OperationFailureCode>,
{
    execute_with_producer_and_checkpoint_with_cancellation(
        plan,
        session,
        producer,
        |_| {},
        cancellation,
    )
}

#[cfg(target_os = "macos")]
#[cfg(test)]
fn execute_with_producer_and_checkpoint<P, H>(
    plan: OperationPlan,
    session: &OperationSession,
    producer: P,
    checkpoint: H,
) -> OperationResult
where
    P: FnOnce(&mut File, &mut File, &OperationSession) -> Result<(), OperationFailureCode>,
    H: FnMut(ExecutionCheckpoint),
{
    execute_with_producer_and_checkpoint_with_cancellation(
        plan, session, producer, checkpoint, None,
    )
}

#[cfg(target_os = "macos")]
#[cfg(test)]
fn execute_with_producer_and_checkpoint_and_cancellation<P, H>(
    plan: OperationPlan,
    session: &OperationSession,
    producer: P,
    checkpoint: H,
    cancellation: &CancellationHandle,
) -> OperationResult
where
    P: FnOnce(&mut File, &mut File, &OperationSession) -> Result<(), OperationFailureCode>,
    H: FnMut(ExecutionCheckpoint),
{
    execute_with_producer_and_checkpoint_with_cancellation(
        plan,
        session,
        producer,
        checkpoint,
        Some(cancellation),
    )
}

#[cfg(target_os = "macos")]
fn execute_with_producer_and_checkpoint_with_cancellation<P, H>(
    mut plan: OperationPlan,
    session: &OperationSession,
    producer: P,
    mut checkpoint: H,
    cancellation: Option<&CancellationHandle>,
) -> OperationResult
where
    P: FnOnce(&mut File, &mut File, &OperationSession) -> Result<(), OperationFailureCode>,
    H: FnMut(ExecutionCheckpoint),
{
    let mut milestones = vec![OperationMilestone::Planned];
    let total_bytes = plan
        .program_repack
        .as_ref()
        .map(|repack| repack.progress_total)
        .or_else(|| {
            plan.xci_to_nsp
                .as_ref()
                .map(|conversion| conversion.output_length)
                .or_else(|| {
                    plan.multi_content
                        .as_ref()
                        .map(|multi_content| match multi_content {
                            MultiContentPlan::Build(source)
                            | MultiContentPlan::Split { source, .. } => source.total_member_bytes,
                        })
                })
        })
        .or_else(|| plan.xci_trim.as_ref().map(|trim| trim.endpoint))
        .unwrap_or(plan.source_baseline.snapshot.len);
    let admission = session.admit_for_operation(
        cancellation,
        Some(total_bytes),
        plan.publication_applicability(),
        plan.snapshot.operation_kind(),
    );
    let mut admission = match admission {
        Ok(admission) => admission,
        Err(code) => return failed_result(milestones, code, false),
    };
    milestones.push(OperationMilestone::Executing);
    session.record_milestone(OperationMilestone::Executing);

    let mut artifacts = Vec::new();
    let mut cleanup_artifact_retained = false;
    let mut additional_source_locks = Vec::new();
    let mut destination_parent_identity = plan
        .publication_authority()
        .destination
        .creation_parent
        .is_none()
        .then_some(plan.publication_authority().destination.parent_identity);
    // This guard outlives `execute_unix` so the cooperative source lock covers
    // every source-derived result postcondition and the final result assembly.
    let mut source_lock = plan
        .xci_trim
        .as_mut()
        .and_then(|trim| trim.source_lock.take());
    let mut execution = {
        let mut outputs = ExecutionOutputs {
            milestones: &mut milestones,
            artifacts: &mut artifacts,
            cleanup_artifact_retained: &mut cleanup_artifact_retained,
            source_lock: &mut source_lock,
            additional_source_locks: &mut additional_source_locks,
            destination_parent_identity: &mut destination_parent_identity,
        };
        execute_unix(&plan, session, producer, &mut outputs, &mut checkpoint)
    };
    checkpoint(ExecutionCheckpoint::BeforeFinalization);
    let finalization = session.begin_finalization();
    if matches!(execution, Err(OperationFailureCode::DestinationChanged))
        && !artifacts
            .iter()
            .any(|artifact| artifact.role == OperationArtifactRole::PublishedDestination)
        && !matches!(
            plan.multi_content.as_ref(),
            Some(MultiContentPlan::Split { .. })
        )
    {
        match capture_current_destination_competitor(
            &plan,
            destination_parent_identity,
            &artifacts,
            &mut checkpoint,
        ) {
            Ok(Some(captured)) => {
                if !captured.evidence_verified {
                    execution = Err(OperationFailureCode::PublicationUncertain);
                }
                artifacts.push(captured.artifact);
            }
            Ok(None) => execution = Err(OperationFailureCode::PublicationUncertain),
            Err(_) => execution = Err(OperationFailureCode::PublicationUncertain),
        }
    }
    match finalization {
        Ok(true) => {}
        Ok(false) => {
            // A cancellation decision cannot turn uncertain publication evidence into a
            // clean cancellation. Inventorying the competitor below usually discovers the
            // same condition, but terminal-result precedence must not depend on that later
            // inventory step succeeding.
            if !matches!(execution, Err(OperationFailureCode::PublicationUncertain)) {
                execution = Err(OperationFailureCode::Cancelled);
            }
        }
        Err(_) => execution = Err(OperationFailureCode::SessionUnavailable),
    }
    cleanup_artifact_retained |= cleanup_artifacts(&mut artifacts);
    checkpoint(ExecutionCheckpoint::BeforeArtifactInventory);
    if retain_late_destination_competitors(
        &plan,
        &mut artifacts,
        &mut cleanup_artifact_retained,
        &mut checkpoint,
    )
    .is_err()
    {
        execution = Err(OperationFailureCode::PublicationUncertain);
    }
    let (operation_artifacts, inventory_failure) =
        artifact_inventory_with_checkpoint(Some(&plan), &artifacts, &mut checkpoint);
    match inventory_failure {
        Some(OperationFailureCode::PublicationUncertain) => {
            execution = Err(OperationFailureCode::PublicationUncertain);
        }
        Some(OperationFailureCode::DestinationChanged)
            if matches!(
                execution,
                Ok(_) | Err(OperationFailureCode::DestinationChanged)
            ) =>
        {
            execution = Err(OperationFailureCode::DestinationChanged);
        }
        _ => {}
    }

    let mut result = match execution {
        Ok(outcome) => {
            if cleanup_artifact_retained {
                milestones.push(OperationMilestone::CleanupIncomplete);
            }
            OperationResult {
                state: JobState::Succeeded,
                outcome: Some(outcome),
                failure: None,
                cleanup_warning: cleanup_artifact_retained
                    .then(|| OperationFailure::new(OperationFailureCode::CleanupIncomplete)),
                milestones,
                cleanup_artifact_retained,
                retained_storage_unknown: false,
                retained_storage_bytes: None,
                artifacts: operation_artifacts,
                split_output: None,
                split_receipt_commit: None,
                split_publication_state: None,
                split_receipt_attribution: None,
                split_archive_attribute_status: None,
            }
        }
        Err(code) => {
            let state = if code == OperationFailureCode::Cancelled {
                milestones.push(OperationMilestone::Cancelled);
                JobState::Cancelled
            } else {
                milestones.push(OperationMilestone::Failed);
                JobState::Failed
            };
            if cleanup_artifact_retained {
                milestones.push(OperationMilestone::CleanupIncomplete);
            }
            OperationResult {
                state,
                outcome: None,
                failure: Some(OperationFailure::new(code)),
                cleanup_warning: cleanup_artifact_retained
                    .then(|| OperationFailure::new(OperationFailureCode::CleanupIncomplete)),
                milestones,
                cleanup_artifact_retained,
                retained_storage_unknown: false,
                retained_storage_bytes: None,
                artifacts: operation_artifacts,
                split_output: None,
                split_receipt_commit: None,
                split_publication_state: None,
                split_receipt_attribution: None,
                split_archive_attribute_status: None,
            }
        }
    }
    .with_retained_storage_summary();
    if plan.snapshot.operation_kind() == OperationKind::XciTrim {
        for artifact in &mut result.artifacts {
            artifact.sha256 = None;
            artifact.recorded_sha256 = None;
        }
    }
    admission.finish(&result);
    drop(source_lock);
    drop(additional_source_locks);
    result
}

fn failed_result(
    mut milestones: Vec<OperationMilestone>,
    code: OperationFailureCode,
    cleanup_artifact_retained: bool,
) -> OperationResult {
    let state = if code == OperationFailureCode::Cancelled {
        milestones.push(OperationMilestone::Cancelled);
        JobState::Cancelled
    } else {
        milestones.push(OperationMilestone::Failed);
        JobState::Failed
    };
    OperationResult {
        state,
        outcome: None,
        failure: Some(OperationFailure::new(code)),
        cleanup_warning: cleanup_artifact_retained
            .then(|| OperationFailure::new(OperationFailureCode::CleanupIncomplete)),
        milestones,
        cleanup_artifact_retained,
        retained_storage_unknown: false,
        retained_storage_bytes: None,
        artifacts: Vec::new(),
        split_output: None,
        split_receipt_commit: None,
        split_publication_state: None,
        split_receipt_attribution: None,
        split_archive_attribute_status: None,
    }
    .with_retained_storage_summary()
}

#[cfg(target_os = "macos")]
fn required_storage_bytes(
    source_length: u64,
    destination_backup_length: Option<u64>,
    safety_reserve: u64,
) -> Result<u64, OperationFailureCode> {
    source_length
        .checked_add(destination_backup_length.unwrap_or(0))
        .and_then(|required| required.checked_add(safety_reserve))
        .ok_or(OperationFailureCode::InsufficientStorage)
}

#[cfg(target_os = "macos")]
fn ensure_storage_capacity(
    available: u64,
    source_length: u64,
    destination_backup_length: Option<u64>,
    safety_reserve: u64,
) -> Result<(), OperationFailureCode> {
    let required =
        required_storage_bytes(source_length, destination_backup_length, safety_reserve)?;
    if available < required {
        Err(OperationFailureCode::InsufficientStorage)
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn check_storage_capacity(
    workspace_directory: &File,
    plan: &OperationPlan,
) -> Result<(), OperationFailureCode> {
    let backup_length = if plan.publication_snapshot().conflict_policy() == ConflictPolicy::Replace
    {
        plan.publication_authority()
            .destination_baseline
            .as_ref()
            .map(|baseline| baseline.snapshot.len)
    } else {
        None
    };
    let (staged_length, private_spool_length) = if let Some(repack) = &plan.program_repack {
        (repack.output_length, repack.nca_length)
    } else if let Some(conversion) = &plan.xci_to_nsp {
        (conversion.output_length, 0)
    } else if let Some(conversion) = xcz_to_xci(plan) {
        (conversion.output_length, conversion.spool_bytes)
    } else if let Some(conversion) = xci_to_xcz(plan) {
        (conversion.output_upper_bound, conversion.spool_bytes)
    } else if let Some(conversion) = nsp_nsz(plan) {
        (conversion.output_upper_bound, conversion.spool_bytes)
    } else {
        (
            match plan.multi_content.as_ref() {
                Some(MultiContentPlan::Build(source) | MultiContentPlan::Split { source, .. }) => {
                    source
                        .outputs
                        .iter()
                        .try_fold(0_u64, |total, output| total.checked_add(output.length))
                        .ok_or(OperationFailureCode::ResourceLimitExceeded)?
                }
                None => plan.source_baseline.snapshot.len,
            },
            0,
        )
    };
    let staged_length = staged_length
        .checked_add(private_spool_length)
        .ok_or(OperationFailureCode::ResourceLimitExceeded)?;
    let available = available_space_on_open_directory(workspace_directory)?;
    ensure_storage_capacity(
        available,
        staged_length,
        backup_length,
        MINIMUM_FREE_SPACE_RESERVE,
    )
}

#[cfg(target_os = "macos")]
fn available_space_on_open_directory(directory: &File) -> Result<u64, OperationFailureCode> {
    let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `directory` remains open for the call, and `status` points to
    // writable storage for the statfs structure expected by fstatfs.
    let result = unsafe { libc::fstatfs(directory.as_raw_fd(), status.as_mut_ptr()) };
    if result != 0 {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    // SAFETY: fstatfs returned success and initialized the complete structure.
    let status = unsafe { status.assume_init() };
    let (available_blocks, block_size) = (status.f_bavail, u64::from(status.f_bsize));
    if block_size == 0 {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    available_blocks
        .checked_mul(block_size)
        .ok_or(OperationFailureCode::UnsupportedCapability)
}

#[cfg(target_os = "macos")]
struct ExecutionOutputs<'a> {
    milestones: &'a mut Vec<OperationMilestone>,
    artifacts: &'a mut Vec<OwnedArtifact>,
    cleanup_artifact_retained: &'a mut bool,
    source_lock: &'a mut Option<SourceLockGuard>,
    additional_source_locks: &'a mut Vec<SourceLockGuard>,
    destination_parent_identity: &'a mut Option<FileIdentity>,
}

#[cfg(target_os = "macos")]
fn multi_content_build_output(plan: &OperationPlan) -> Option<&ContentOutputEvidence> {
    match plan.multi_content.as_ref()? {
        MultiContentPlan::Build(source) => source.outputs.first(),
        MultiContentPlan::Split { .. } => None,
    }
}

#[cfg(target_os = "macos")]
fn xci_to_nsp(plan: &OperationPlan) -> Option<&XciToNspPlan> {
    plan.xci_to_nsp.as_ref()
}

#[cfg(target_os = "macos")]
fn xci_to_xcz(plan: &OperationPlan) -> Option<&XciToXczPlan> {
    plan.xci_to_xcz.as_ref()
}

#[cfg(target_os = "macos")]
fn nsp_nsz(plan: &OperationPlan) -> Option<&NspNszPlan> {
    plan.nsp_nsz.as_ref()
}

#[cfg(target_os = "macos")]
fn xcz_to_xci(plan: &OperationPlan) -> Option<&XczToXciPlan> {
    plan.xcz_to_xci.as_ref()
}

#[cfg(target_os = "macos")]
fn planned_staged_output(plan: &OperationPlan) -> (u64, Sha256Digest) {
    if let Some(trim) = plan.xci_trim.as_ref() {
        (trim.endpoint, trim.expected_prefix_sha256)
    } else if let Some(repack) = plan.program_repack.as_ref() {
        (repack.output_length, repack.output_sha256)
    } else if let Some(conversion) = xci_to_nsp(plan) {
        (conversion.output_length, conversion.output_sha256)
    } else if let Some(conversion) = xcz_to_xci(plan) {
        (conversion.output_length, conversion.output_sha256)
    } else {
        multi_content_build_output(plan)
            .map(|output| (output.length, output.sha256))
            .unwrap_or((
                plan.source_baseline.snapshot.len,
                plan.source_baseline.sha256,
            ))
    }
}

#[cfg(target_os = "macos")]
fn validate_xci_trim_staged_output(
    staged: &mut File,
    trim: &XciTrimPlan,
    session: &OperationSession,
) -> Result<(), OperationFailureCode> {
    let cancellation = session.execution_cancellation_handle()?;
    let metadata = staged
        .metadata()
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    if !metadata.file_type().is_file() || metadata.len() != trim.endpoint {
        return Err(OperationFailureCode::ValidationFailed);
    }
    crate::xci_trimming::verify_card_signature(
        staged,
        trim.endpoint,
        &trim.verification_key,
        &cancellation,
    )?;
    let endpoint = crate::xci_trimming::validate_profile(staged, trim.endpoint, &cancellation)?;
    if endpoint != trim.endpoint {
        return Err(OperationFailureCode::ValidationFailed);
    }
    let observed_prefix = crate::xci_trimming::hash_prefix(staged, trim.endpoint, &cancellation)?;
    if observed_prefix != trim.expected_prefix_sha256 {
        return Err(OperationFailureCode::ValidationFailed);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn content_members_match(expected: &[ContentMember], observed: &[ContentMember]) -> bool {
    expected.len() == observed.len()
        && expected.iter().zip(observed).all(|(expected, observed)| {
            expected.program_id == observed.program_id
                && expected.role == observed.role
                && expected.content_index == observed.content_index
                && expected.size == observed.size
                && expected.sha256 == observed.sha256
        })
}

#[cfg(target_os = "macos")]
fn validate_staged_content_package(
    path: &Path,
    expected: &ContentOutputEvidence,
    source: &ContentSourceSet,
    session: &OperationSession,
) -> Result<(), OperationFailureCode> {
    check_cancelled(session)?;
    match source.profile {
        MultiContentProfile::ProgramOnly => {
            let package = crate::multi_content_format::inspect_package(path)
                .map_err(|_| OperationFailureCode::ValidationFailed)?;
            if content_members_match(&expected.members, &package.members) {
                Ok(())
            } else {
                Err(OperationFailureCode::ValidationFailed)
            }
        }
        MultiContentProfile::RightsFreeBaseApplicationV1 => {
            verify_content_key_evidence(source, || Ok(()))?;
            let key_path = source
                .key_file
                .as_ref()
                .map(|file| file.path.as_path())
                .ok_or(OperationFailureCode::KeyFileChanged)?;
            let staged = path.to_path_buf();
            let observed = resolve_content_sources_with_cancellation_probe(
                std::slice::from_ref(&staged),
                source.profile,
                Some(key_path),
                || check_cancelled(session).is_err(),
            )
            .map_err(|error| {
                if error.code() == OperationFailureCode::Cancelled {
                    OperationFailureCode::Cancelled
                } else {
                    OperationFailureCode::ValidationFailed
                }
            })?;
            check_cancelled(session)?;
            if observed.key_evidence != source.key_evidence {
                return Err(OperationFailureCode::KeyFileChanged);
            }
            verify_content_key_evidence(source, || Ok(()))?;
            if content_members_match(&expected.members, &observed.members) {
                Ok(())
            } else {
                Err(OperationFailureCode::ValidationFailed)
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn verify_conversion_key_identity(plan: &OperationPlan) -> Result<(), OperationFailureCode> {
    if let Some(MultiContentPlan::Build(source) | MultiContentPlan::Split { source, .. }) =
        plan.multi_content.as_ref()
    {
        return verify_content_key_evidence(source, || Ok(()));
    }
    if let Some(extraction) = plan.extraction.as_ref() {
        return extraction::verify_key_identity(extraction);
    }
    if let Some(repack) = plan.program_repack.as_ref() {
        return program_repack_operation::verify_key_identity(repack);
    }
    if let Some(conversion) = xci_to_xcz(plan) {
        validate_file_route(&conversion.key_file, None)
            .map_err(|_| OperationFailureCode::KeyFileChanged)?;
        let directory = open_directory(&conversion.key_file.parent)
            .map_err(|_| OperationFailureCode::KeyFileChanged)?;
        if handle_identity(&directory) != Some(conversion.key_file.parent_identity) {
            return Err(OperationFailureCode::KeyFileChanged);
        }
        let mut key_file = open_file_at(&directory, &conversion.key_file.name)
            .map_err(|_| OperationFailureCode::KeyFileChanged)?;
        verify_file_evidence(&mut key_file, &conversion.key_baseline)
            .map_err(|_| OperationFailureCode::KeyFileChanged)?;
        return Ok(());
    }
    let Some(conversion) = xci_to_nsp(plan) else {
        if let Some(conversion) = xcz_to_xci(plan) {
            validate_file_route(&conversion.key_file, None)
                .map_err(|_| OperationFailureCode::KeyFileChanged)?;
            let directory = open_directory(&conversion.key_file.parent)
                .map_err(|_| OperationFailureCode::KeyFileChanged)?;
            if handle_identity(&directory) != Some(conversion.key_file.parent_identity) {
                return Err(OperationFailureCode::KeyFileChanged);
            }
            let mut key_file = open_file_at(&directory, &conversion.key_file.name)
                .map_err(|_| OperationFailureCode::KeyFileChanged)?;
            verify_file_evidence(&mut key_file, &conversion.key_baseline)
                .map_err(|_| OperationFailureCode::KeyFileChanged)?;
            return verify_nsp_nsz_key(plan);
        }
        return verify_nsp_nsz_key(plan);
    };
    validate_file_route(&conversion.key_file, None)
        .map_err(|_| OperationFailureCode::KeyFileChanged)?;
    let directory = open_directory(&conversion.key_file.parent)
        .map_err(|_| OperationFailureCode::KeyFileChanged)?;
    if handle_identity(&directory) != Some(conversion.key_file.parent_identity) {
        return Err(OperationFailureCode::KeyFileChanged);
    }
    let mut key_file = open_file_at(&directory, &conversion.key_file.name)
        .map_err(|_| OperationFailureCode::KeyFileChanged)?;
    verify_file_evidence(&mut key_file, &conversion.key_baseline)
        .map_err(|_| OperationFailureCode::KeyFileChanged)?;
    verify_nsp_nsz_key(plan)
}

#[cfg(target_os = "macos")]
fn verify_nsp_nsz_key(plan: &OperationPlan) -> Result<(), OperationFailureCode> {
    let Some(conversion) = nsp_nsz(plan) else {
        return Ok(());
    };
    validate_file_route(&conversion.key_file, None)
        .map_err(|_| OperationFailureCode::KeyFileChanged)?;
    let directory = open_directory(&conversion.key_file.parent)
        .map_err(|_| OperationFailureCode::KeyFileChanged)?;
    if handle_identity(&directory) != Some(conversion.key_file.parent_identity) {
        return Err(OperationFailureCode::KeyFileChanged);
    }
    let mut key_file = open_file_at(&directory, &conversion.key_file.name)
        .map_err(|_| OperationFailureCode::KeyFileChanged)?;
    verify_file_evidence(&mut key_file, &conversion.key_baseline)
        .map_err(|_| OperationFailureCode::KeyFileChanged)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn read_nsp_nsz_execution_keys(
    plan: &OperationPlan,
) -> Result<crate::key_file::NspQualificationKeys, OperationFailureCode> {
    let (key_file, key_baseline) = if let Some(conversion) = xci_to_xcz(plan) {
        (&conversion.key_file, &conversion.key_baseline)
    } else if let Some(conversion) = nsp_nsz(plan) {
        (&conversion.key_file, &conversion.key_baseline)
    } else if let Some(conversion) = xcz_to_xci(plan) {
        (&conversion.key_file, &conversion.key_baseline)
    } else {
        return Err(OperationFailureCode::StalePlan);
    };
    verify_conversion_key_identity(plan)?;
    let directory =
        open_directory(&key_file.parent).map_err(|_| OperationFailureCode::KeyFileChanged)?;
    let mut key_handle = open_file_at(&directory, &key_file.name)
        .map_err(|_| OperationFailureCode::KeyFileChanged)?;
    read_nsp_nsz_keys(&mut key_handle, key_baseline).map_err(|error| error.code())
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn validate_xcz_to_xci_package(
    source_file: &mut File,
    stage_file: &mut File,
    path: &Path,
    plan: &OperationPlan,
    session: &OperationSession,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    check_cancelled(session)?;
    let conversion = xcz_to_xci(plan).ok_or(OperationFailureCode::StalePlan)?;
    verify_conversion_key_identity(plan)?;
    let stage_evidence =
        inspect_file(stage_file).map_err(|_| OperationFailureCode::ValidationFailed)?;
    if stage_evidence.snapshot.len != conversion.output_length
        || stage_evidence.sha256 != conversion.output_sha256
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    crate::xcz_to_xci::verify_staged_output(
        source_file,
        stage_file,
        stage_evidence.snapshot.len,
        &conversion.package,
        |amount| {
            checkpoint(ExecutionCheckpoint::XciToNspSemanticVerification);
            session.record_progress(amount);
            check_cancelled(session)
        },
    )?;
    check_cancelled(session)?;

    let qualified = crate::xci_to_nsp::qualify_xci_with_cancellation_probe(
        stage_file
            .try_clone()
            .map_err(|_| OperationFailureCode::ValidationFailed)?,
        path,
        stage_evidence.snapshot.len,
        &conversion.key_file.path,
        stage_evidence.snapshot.clone(),
        conversion.key_baseline.snapshot.clone(),
        || {
            checkpoint(ExecutionCheckpoint::XciToNspSemanticVerification);
            session.cancellation_requested().unwrap_or(true)
        },
    )?;
    verify_conversion_key_identity(plan)?;
    match qualified.facts {
        crate::xci_to_nsp::XciToNspQualificationFacts::MetaProgram(facts)
            if facts == conversion.package.semantic_facts => {}
        _ => return Err(OperationFailureCode::ValidationFailed),
    }
    verify_file_evidence(stage_file, &stage_evidence)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    check_cancelled(session)
}

#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
fn validate_xcz_to_xci_package(
    _source_file: &mut File,
    _stage_file: &mut File,
    _path: &Path,
    _plan: &OperationPlan,
    _session: &OperationSession,
    _checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    Err(OperationFailureCode::UnsupportedCapability)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn validate_xci_to_xcz_package(
    source_file: &mut File,
    stage_file: &mut File,
    path: &Path,
    plan: &OperationPlan,
    session: &OperationSession,
    stage: &mut ConversionStageContext<'_>,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    check_cancelled(session)?;
    let conversion = xci_to_xcz(plan).ok_or(OperationFailureCode::StalePlan)?;
    verify_conversion_key_identity(plan)?;
    let stage_evidence =
        inspect_file(stage_file).map_err(|_| OperationFailureCode::ValidationFailed)?;
    if stage_evidence.snapshot.len > conversion.output_upper_bound {
        return Err(OperationFailureCode::ValidationFailed);
    }
    crate::xci_to_xcz::verify_staged_output(
        source_file,
        stage_file,
        stage_evidence.snapshot.len,
        &conversion.package,
        |amount| {
            checkpoint(ExecutionCheckpoint::XciToNspSemanticVerification);
            session.record_progress(amount);
            check_cancelled(session)
        },
    )?;
    check_cancelled(session)?;

    let keys = read_nsp_nsz_execution_keys(plan)?;
    let spool_name = OsStr::new("program-nca-verify.spool");
    let (mut program_spool, spool_identity) = create_artifact(
        stage.directory,
        stage.directory_path,
        spool_name,
        OperationArtifactRole::PrivateMemberSpool,
        stage.artifacts,
        stage.cleanup_artifact_retained,
    )?;
    let mut decoded_bytes = 0_u64;
    let mut on_decode_chunk = |amount: u64| {
        decoded_bytes = decoded_bytes
            .checked_add(amount)
            .ok_or(crate::nsp_nsz::NspNszFormatError::ResourceLimit)?;
        checkpoint(ExecutionCheckpoint::XciToNspSemanticVerification);
        session.record_progress(decoded_bytes);
        check_cancelled(session).map_err(|_| crate::nsp_nsz::NspNszFormatError::Cancelled)
    };
    let decoded = crate::xcz_to_xci::qualify_source(crate::xcz_to_xci::XczQualificationContext {
        source_file: stage_file,
        source_path: path,
        source_length: stage_evidence.snapshot.len,
        source_identity: stage_evidence.identity,
        source_snapshot: stage_evidence.snapshot.clone(),
        key_path: &conversion.key_file.path,
        key_snapshot: conversion.key_baseline.snapshot.clone(),
        keys: &keys,
        program_spool: &mut program_spool,
        on_decode_chunk: &mut on_decode_chunk,
    })?;
    program_spool
        .sync_all()
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    let spool_evidence = record_private_spool_evidence(
        &mut program_spool,
        spool_identity,
        spool_name,
        stage.artifacts,
    )?;
    let expected_program = &conversion.package.program;
    if decoded.semantic_facts != conversion.package.semantic_facts
        || decoded.program_nca_size != expected_program.nca_size
        || decoded.program_section_offset != expected_program.section_offset.unwrap_or(u64::MAX)
        || decoded.program_section_size != expected_program.section_size.unwrap_or(u64::MAX)
        || decoded.meta.name != conversion.package.meta.output_name
        || decoded.program.name != expected_program.output_name
        || spool_evidence.identity != spool_identity
        || spool_evidence.snapshot.len != expected_program.nca_size
        || spool_evidence.sha256 != expected_program.source_sha256
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    verify_conversion_key_identity(plan)?;
    verify_file_evidence(stage_file, &stage_evidence)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    check_cancelled(session)
}

#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
fn validate_xci_to_xcz_package(
    _source_file: &mut File,
    _stage_file: &mut File,
    _path: &Path,
    _plan: &OperationPlan,
    _session: &OperationSession,
    _stage: &mut ConversionStageContext<'_>,
    _checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    Err(OperationFailureCode::UnsupportedCapability)
}

#[cfg(target_os = "macos")]
fn validate_xci_to_nsp_package(
    path: &Path,
    plan: &OperationPlan,
    session: &OperationSession,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    check_cancelled(session)?;
    let conversion = xci_to_nsp(plan).ok_or(OperationFailureCode::StalePlan)?;
    verify_conversion_key_identity(plan)?;
    match &conversion.package.facts {
        crate::xci_to_nsp::XciToNspQualificationFacts::MetaProgram(expected) => {
            let qualification = crate::nsp_semantic_qualification::qualify_with_cancellation_probe(
                crate::nsp_semantic_qualification::NspSemanticQualificationRequest::new(
                    path,
                    &conversion.key_file.path,
                ),
                || {
                    checkpoint(ExecutionCheckpoint::XciToNspSemanticVerification);
                    session.cancellation_requested().unwrap_or(true)
                },
            );
            check_cancelled(session)?;
            let result = qualification
                .map_err(|error| crate::xci_to_nsp::map_qualification_error(error.code()))?;
            verify_conversion_key_identity(plan)?;
            if result.source_sha256 != conversion.output_sha256 {
                return Err(OperationFailureCode::ValidationFailed);
            }
            match result.outcome {
                crate::nsp_semantic_qualification::NspSemanticQualificationOutcome::Qualified(
                    facts,
                ) if &facts == expected => Ok(()),
                _ => Err(OperationFailureCode::ValidationFailed),
            }
        }
        crate::xci_to_nsp::XciToNspQualificationFacts::MetaProgramControl {
            semantic: expected_semantic,
            control: expected_control,
        } => {
            let expected_key_snapshot = conversion.key_baseline.snapshot.clone();
            let qualification =
                crate::nsp_semantic_qualification::qualify_application_with_control_path_and_probe(
                    crate::nsp_semantic_qualification::NspSemanticQualificationRequest::new(
                        path,
                        &conversion.key_file.path,
                    )
                    .with_expected_key_snapshot(expected_key_snapshot.clone()),
                    || {
                        checkpoint(ExecutionCheckpoint::XciToNspSemanticVerification);
                        session.cancellation_requested().unwrap_or(true)
                    },
                );
            check_cancelled(session)?;
            let result = qualification
                .map_err(|error| crate::xci_to_nsp::map_qualification_error(error.code()))?;
            verify_conversion_key_identity(plan)?;
            if result.source_sha256 != conversion.output_sha256 {
                return Err(OperationFailureCode::ValidationFailed);
            }
            let candidate = match result.outcome {
                crate::nsp_semantic_qualification::NspApplicationControlOutcome::Qualified(
                    candidate,
                ) if &candidate.facts == expected_semantic => candidate,
                _ => return Err(OperationFailureCode::ValidationFailed),
            };
            let control_request =
                crate::control_nca_qualification::ControlNcaQualificationRequest::new(
                    path,
                    &conversion.key_file.path,
                )
                .with_expected_key_snapshot(expected_key_snapshot);
            let control =
                crate::control_nca_qualification::qualify_bounded_path_with_cancellation_probe(
                    control_request,
                    candidate.control_span.offset,
                    candidate.control_span.length,
                    None,
                    || {
                        checkpoint(ExecutionCheckpoint::XciToNspSemanticVerification);
                        session.cancellation_requested().unwrap_or(true)
                    },
                );
            check_cancelled(session)?;
            let control = control.map_err(|error| {
                crate::xci_to_nsp::map_control_qualification_error(error.code())
            })?;
            verify_conversion_key_identity(plan)?;
            match control {
                crate::control_nca_qualification::ControlNcaQualificationOutcome::Qualified(
                    facts,
                ) if &facts == expected_control
                    && facts.program_id == expected_semantic.title_id =>
                {
                    Ok(())
                }
                _ => Err(OperationFailureCode::ValidationFailed),
            }
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct NspNszSpanEvidence {
    offset: u64,
    length: u64,
    sha256: Sha256Digest,
    source_failure: OperationFailureCode,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn write_nsp_nsz_span(
    source: &mut File,
    span: NspNszSpanEvidence,
    writer: &mut File,
    session: &OperationSession,
    progress: &mut u64,
) -> Result<(), OperationFailureCode> {
    source
        .seek(SeekFrom::Start(span.offset))
        .map_err(|_| span.source_failure)?;
    let mut remaining = span.length;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; IO_BUFFER_SIZE];
    while remaining > 0 {
        check_cancelled(session)?;
        let wanted = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
        let read = source
            .read(&mut buffer[..wanted])
            .map_err(|_| span.source_failure)?;
        if read == 0 {
            return Err(span.source_failure);
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|_| OperationFailureCode::WriteFailed)?;
        hasher.update(&buffer[..read]);
        remaining -=
            u64::try_from(read).map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
        *progress = progress
            .checked_add(
                u64::try_from(read).map_err(|_| OperationFailureCode::ResourceLimitExceeded)?,
            )
            .ok_or(OperationFailureCode::ResourceLimitExceeded)?;
        session.record_progress(*progress);
    }
    let observed = Sha256Digest::from_bytes(hasher.finalize().into());
    if observed != span.sha256 {
        return Err(span.source_failure);
    }
    Ok(())
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn write_nsp_nsz_package(
    source_file: &mut File,
    program_spool: &mut File,
    output: &mut File,
    conversion: &NspNszPlan,
    session: &OperationSession,
    progress: &mut u64,
) -> Result<u64, OperationFailureCode> {
    let spool_evidence =
        inspect_file(program_spool).map_err(|_| OperationFailureCode::ValidationFailed)?;
    let mut member_sizes = Vec::new();
    member_sizes
        .try_reserve_exact(conversion.package.members.len())
        .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
    for (index, member) in conversion.package.members.iter().enumerate() {
        member_sizes.push((
            member.output_name.clone(),
            if index == conversion.package.program_index {
                spool_evidence.snapshot.len
            } else {
                member.source_size
            },
        ));
    }
    let layout = crate::multi_content_format::build_pfs0_layout(&member_sizes).map_err(
        |error| match error {
            FormatError::ResourceLimit => OperationFailureCode::ResourceLimitExceeded,
            _ => OperationFailureCode::ValidationFailed,
        },
    )?;
    if layout.length > conversion.output_upper_bound
        || (conversion.package.direction == crate::nsp_nsz::NspNszDirection::NszToNsp
            && layout.length != conversion.output_upper_bound)
    {
        return Err(OperationFailureCode::ValidationFailed);
    }

    output
        .seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    output
        .write_all(&layout.metadata)
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    *progress = progress
        .checked_add(
            u64::try_from(layout.metadata.len())
                .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?,
        )
        .ok_or(OperationFailureCode::ResourceLimitExceeded)?;
    session.record_progress(*progress);

    for (index, member) in conversion.package.members.iter().enumerate() {
        if index == conversion.package.program_index {
            write_nsp_nsz_span(
                program_spool,
                NspNszSpanEvidence {
                    offset: 0,
                    length: spool_evidence.snapshot.len,
                    sha256: spool_evidence.sha256,
                    source_failure: OperationFailureCode::ValidationFailed,
                },
                output,
                session,
                progress,
            )?;
        } else {
            write_nsp_nsz_span(
                source_file,
                NspNszSpanEvidence {
                    offset: member.source_offset,
                    length: member.source_size,
                    sha256: member.source_sha256,
                    source_failure: OperationFailureCode::SourceChanged,
                },
                output,
                session,
                progress,
            )?;
        }
    }
    Ok(layout.length)
}

#[cfg(target_os = "macos")]
fn record_private_spool_evidence(
    file: &mut File,
    identity: FileIdentity,
    name: &OsStr,
    artifacts: &mut [OwnedArtifact],
) -> Result<FileEvidence, OperationFailureCode> {
    let evidence = inspect_file(file).map_err(|_| OperationFailureCode::ValidationFailed)?;
    if evidence.identity != identity {
        return Err(OperationFailureCode::ValidationFailed);
    }
    update_artifact_evidence(
        artifacts,
        name,
        Some(identity),
        OperationArtifactRole::PrivateMemberSpool,
        Some(evidence.snapshot.len),
        Some(evidence.sha256),
    );
    Ok(evidence)
}

#[cfg(target_os = "macos")]
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
struct ConversionStageContext<'a> {
    directory: &'a File,
    directory_path: &'a Path,
    artifacts: &'a mut Vec<OwnedArtifact>,
    cleanup_artifact_retained: &'a mut bool,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn produce_xci_to_xcz(
    plan: &OperationPlan,
    source_file: &mut File,
    stage_file: &mut File,
    session: &OperationSession,
    stage: &mut ConversionStageContext<'_>,
) -> Result<(), OperationFailureCode> {
    let conversion = xci_to_xcz(plan).ok_or(OperationFailureCode::StalePlan)?;
    let keys = read_nsp_nsz_execution_keys(plan)?;
    let crypto =
        crate::nsp_nsz::read_program_crypto(source_file, &conversion.package.program, &keys)
            .map_err(map_nsp_nsz_format_error)?;
    let settings = conversion
        .compression_settings
        .as_ref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let stage_directory = stage.directory;
    let stage_directory_path = stage.directory_path;
    let artifacts = &mut *stage.artifacts;
    let cleanup_artifact_retained = &mut *stage.cleanup_artifact_retained;
    let spool_name = OsStr::new("program-ncz.spool");
    let (mut program_spool, spool_identity) = create_artifact(
        stage_directory,
        stage_directory_path,
        spool_name,
        OperationArtifactRole::PrivateMemberSpool,
        artifacts,
        cleanup_artifact_retained,
    )?;
    check_cancelled(session)?;

    let mut completed = 0_u64;
    crate::ncz::encode_member(
        source_file,
        crate::ncz::NczEncodeSpec {
            source_offset: conversion.package.program.source_offset,
            nca_size: conversion.package.program.nca_size,
            section_offset: conversion
                .package
                .program
                .section_offset
                .ok_or(OperationFailureCode::StalePlan)?,
            section_size: conversion
                .package
                .program
                .section_size
                .ok_or(OperationFailureCode::StalePlan)?,
        },
        &crypto,
        settings,
        &mut program_spool,
        |amount| {
            completed = completed
                .checked_add(amount)
                .ok_or(crate::nsp_nsz::NspNszFormatError::ResourceLimit)?;
            session.record_progress(completed);
            check_cancelled(session).map_err(|_| crate::nsp_nsz::NspNszFormatError::Cancelled)
        },
    )
    .map_err(map_nsp_nsz_runtime_error)?;
    program_spool
        .sync_all()
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    let spool_evidence =
        record_private_spool_evidence(&mut program_spool, spool_identity, spool_name, artifacts)?;
    let ncz_bound = crate::ncz::member_bound(conversion.package.program.nca_size)
        .map_err(map_nsp_nsz_format_error)?;
    if spool_evidence.identity != spool_identity
        || spool_evidence.snapshot.len > ncz_bound
        || spool_evidence.snapshot.len <= crate::ncz::NCZ_FRAME_OFFSET
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    update_artifact_evidence(
        artifacts,
        spool_name,
        Some(spool_identity),
        OperationArtifactRole::PrivateMemberSpool,
        Some(spool_evidence.snapshot.len),
        Some(spool_evidence.sha256),
    );

    let output_length = crate::xci_to_xcz::write_xcz(
        source_file,
        &mut program_spool,
        &conversion.package,
        stage_file,
        |amount| {
            completed = completed
                .checked_add(amount)
                .ok_or(OperationFailureCode::ResourceLimitExceeded)?;
            session.record_progress(completed);
            check_cancelled(session)
        },
    )?;
    if output_length > conversion.output_upper_bound {
        return Err(OperationFailureCode::ValidationFailed);
    }
    verify_conversion_key_identity(plan)?;
    check_cancelled(session)
}

#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
fn produce_xci_to_xcz(
    _plan: &OperationPlan,
    _source_file: &mut File,
    _stage_file: &mut File,
    _session: &OperationSession,
    _stage: &mut ConversionStageContext<'_>,
) -> Result<(), OperationFailureCode> {
    Err(OperationFailureCode::UnsupportedCapability)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn produce_xcz_to_xci(
    plan: &OperationPlan,
    source_file: &mut File,
    stage_file: &mut File,
    session: &OperationSession,
    stage: &mut ConversionStageContext<'_>,
) -> Result<(), OperationFailureCode> {
    let conversion = xcz_to_xci(plan).ok_or(OperationFailureCode::StalePlan)?;
    let stage_directory = stage.directory;
    let stage_directory_path = stage.directory_path;
    let artifacts = &mut *stage.artifacts;
    let cleanup_artifact_retained = &mut *stage.cleanup_artifact_retained;
    let spool_name = OsStr::new("program-nca.spool");
    let (mut program_spool, spool_identity) = create_artifact(
        stage_directory,
        stage_directory_path,
        spool_name,
        OperationArtifactRole::PrivateMemberSpool,
        artifacts,
        cleanup_artifact_retained,
    )?;
    check_cancelled(session)?;

    let mut completed = 0_u64;
    let decode_result = crate::ncz::decode_member(
        source_file,
        crate::ncz::NczDecodeSpec {
            source_offset: conversion.package.program.offset,
            source_size: conversion.package.program.length,
            expected_nca_size: conversion.package.program_nca_size,
            section_offset: conversion.package.program_section_offset,
            section_size: conversion.package.program_section_size,
        },
        &mut program_spool,
        |written| {
            completed = completed
                .checked_add(written)
                .ok_or(crate::nsp_nsz::NspNszFormatError::ResourceLimit)?;
            session.record_progress(completed);
            check_cancelled(session).map_err(|_| crate::nsp_nsz::NspNszFormatError::Cancelled)
        },
    )
    .map_err(map_nsp_nsz_runtime_error);
    let sync_result = program_spool
        .sync_all()
        .map_err(|_| OperationFailureCode::WriteFailed);
    let spool_evidence_result =
        record_private_spool_evidence(&mut program_spool, spool_identity, spool_name, artifacts);
    if let Err(error) = decode_result {
        let _ = spool_evidence_result;
        return Err(error);
    }
    sync_result?;
    let spool_evidence = spool_evidence_result?;
    let expected_program = conversion
        .package
        .semantic_facts
        .members
        .iter()
        .find(|member| {
            member.role == crate::nsp_semantic_qualification::NspSemanticQualificationRole::Program
        })
        .ok_or(OperationFailureCode::StalePlan)?;
    if spool_evidence.identity != spool_identity
        || spool_evidence.snapshot.len != conversion.package.program_nca_size
        || expected_program.size != spool_evidence.snapshot.len
        || expected_program.sha256 != spool_evidence.sha256
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    update_artifact_evidence(
        artifacts,
        spool_name,
        Some(spool_identity),
        OperationArtifactRole::PrivateMemberSpool,
        Some(spool_evidence.snapshot.len),
        Some(spool_evidence.sha256),
    );

    let output_length = crate::xcz_to_xci::write_xci(
        source_file,
        &mut program_spool,
        &conversion.package,
        stage_file,
        |written| {
            completed = completed
                .checked_add(written)
                .ok_or(OperationFailureCode::ResourceLimitExceeded)?;
            session.record_progress(completed);
            check_cancelled(session)
        },
    )?;
    if output_length != conversion.output_length {
        return Err(OperationFailureCode::ValidationFailed);
    }
    verify_conversion_key_identity(plan)?;
    check_cancelled(session)
}

#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
fn produce_xcz_to_xci(
    _plan: &OperationPlan,
    _source_file: &mut File,
    _stage_file: &mut File,
    _session: &OperationSession,
    _stage: &mut ConversionStageContext<'_>,
) -> Result<(), OperationFailureCode> {
    Err(OperationFailureCode::UnsupportedCapability)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn produce_nsp_nsz(
    plan: &OperationPlan,
    source_file: &mut File,
    stage_file: &mut File,
    session: &OperationSession,
    stage: &mut ConversionStageContext<'_>,
) -> Result<(), OperationFailureCode> {
    let stage_directory = stage.directory;
    let stage_directory_path = stage.directory_path;
    let artifacts = &mut *stage.artifacts;
    let cleanup_artifact_retained = &mut *stage.cleanup_artifact_retained;
    let conversion = nsp_nsz(plan).ok_or(OperationFailureCode::StalePlan)?;
    let keys = read_nsp_nsz_execution_keys(plan)?;
    let program = conversion
        .package
        .members
        .get(conversion.package.program_index)
        .ok_or(OperationFailureCode::StalePlan)?;
    let spool_name = match conversion.package.direction {
        crate::nsp_nsz::NspNszDirection::NspToNsz => "program-ncz.spool",
        crate::nsp_nsz::NspNszDirection::NszToNsp => "program-nca.spool",
    };
    let (mut program_spool, spool_identity) = create_artifact(
        stage_directory,
        stage_directory_path,
        OsStr::new(spool_name),
        OperationArtifactRole::PrivateMemberSpool,
        artifacts,
        cleanup_artifact_retained,
    )?;
    check_cancelled(session)?;
    let mut completed = 0_u64;
    let transform_result = (|| {
        match conversion.package.direction {
            crate::nsp_nsz::NspNszDirection::NspToNsz => {
                let crypto = crate::nsp_nsz::read_program_crypto(source_file, program, &keys)
                    .map_err(map_nsp_nsz_runtime_error)?;
                crate::nsp_nsz::encode_ncz_member(
                    source_file,
                    program,
                    &crypto,
                    conversion.compression_settings()?,
                    &mut program_spool,
                    |written| {
                        completed = completed
                            .checked_add(written)
                            .ok_or(crate::nsp_nsz::NspNszFormatError::ResourceLimit)?;
                        session.record_progress(completed);
                        check_cancelled(session)
                            .map_err(|_| crate::nsp_nsz::NspNszFormatError::Cancelled)
                    },
                )
                .map_err(map_nsp_nsz_runtime_error)?;
            }
            crate::nsp_nsz::NspNszDirection::NszToNsp => {
                crate::nsp_nsz::decode_ncz_member(
                    source_file,
                    program,
                    &mut program_spool,
                    |written| {
                        completed = completed
                            .checked_add(written)
                            .ok_or(crate::nsp_nsz::NspNszFormatError::ResourceLimit)?;
                        session.record_progress(completed);
                        check_cancelled(session)
                            .map_err(|_| crate::nsp_nsz::NspNszFormatError::Cancelled)
                    },
                )
                .map_err(map_nsp_nsz_runtime_error)?;
            }
        }
        Ok::<(), OperationFailureCode>(())
    })();
    let sync_result = program_spool
        .sync_all()
        .map_err(|_| OperationFailureCode::WriteFailed);
    let spool_evidence_result = record_private_spool_evidence(
        &mut program_spool,
        spool_identity,
        OsStr::new(spool_name),
        artifacts,
    );
    if let Err(error) = transform_result {
        let _ = spool_evidence_result;
        return Err(error);
    }
    sync_result?;
    let spool_evidence = spool_evidence_result?;
    if conversion.package.direction == crate::nsp_nsz::NspNszDirection::NszToNsp
        && spool_evidence.snapshot.len != conversion.package.program_nca_size
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    update_artifact_evidence(
        artifacts,
        OsStr::new(spool_name),
        Some(spool_identity),
        OperationArtifactRole::PrivateMemberSpool,
        Some(spool_evidence.snapshot.len),
        Some(spool_evidence.sha256),
    );
    let output_length = write_nsp_nsz_package(
        source_file,
        &mut program_spool,
        stage_file,
        conversion,
        session,
        &mut completed,
    )?;
    if output_length > conversion.output_upper_bound {
        return Err(OperationFailureCode::ValidationFailed);
    }
    verify_nsp_nsz_key(plan)?;
    check_cancelled(session)?;
    Ok(())
}

#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
fn produce_nsp_nsz(
    _plan: &OperationPlan,
    _source_file: &mut File,
    _stage_file: &mut File,
    _session: &OperationSession,
    _stage: &mut ConversionStageContext<'_>,
) -> Result<(), OperationFailureCode> {
    Err(OperationFailureCode::UnsupportedCapability)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn map_nsp_nsz_runtime_error(
    error: crate::nsp_nsz::NspNszFormatError,
) -> OperationFailureCode {
    match error {
        crate::nsp_nsz::NspNszFormatError::Cancelled => OperationFailureCode::Cancelled,
        crate::nsp_nsz::NspNszFormatError::ResourceLimit => {
            OperationFailureCode::ResourceLimitExceeded
        }
        crate::nsp_nsz::NspNszFormatError::KeyOrSectionIntegrityFailure => {
            OperationFailureCode::KeyOrSectionIntegrityFailure
        }
        crate::nsp_nsz::NspNszFormatError::InvalidPackage
        | crate::nsp_nsz::NspNszFormatError::UnsupportedProfile => {
            OperationFailureCode::ValidationFailed
        }
        crate::nsp_nsz::NspNszFormatError::SourceIo => OperationFailureCode::SourceUnavailable,
        crate::nsp_nsz::NspNszFormatError::OutputIo => OperationFailureCode::WriteFailed,
    }
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod nsp_nsz_io_error_mapping_tests {
    use super::{map_nsp_nsz_format_error, map_nsp_nsz_runtime_error};
    use crate::nsp_nsz::NspNszFormatError;
    use crate::operation::OperationFailureCode;

    #[test]
    fn source_and_output_io_keep_distinct_failure_codes() {
        assert_eq!(
            map_nsp_nsz_format_error(NspNszFormatError::SourceIo),
            OperationFailureCode::SourceUnavailable
        );
        assert_eq!(
            map_nsp_nsz_runtime_error(NspNszFormatError::SourceIo),
            OperationFailureCode::SourceUnavailable
        );
        assert_eq!(
            map_nsp_nsz_format_error(NspNszFormatError::OutputIo),
            OperationFailureCode::WriteFailed
        );
        assert_eq!(
            map_nsp_nsz_runtime_error(NspNszFormatError::OutputIo),
            OperationFailureCode::WriteFailed
        );
    }
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod nsp_nsz_publication_tests {
    use super::*;

    fn fixture_files(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let fixture = crate::synthetic_nsp_qualification::build_with_program_payload(
            &vec![0xa5; 0x9000],
            |_| {},
        );
        let source = root.join("source.nsp");
        let key_file = root.join("keys.dat");
        let compressed = root.join("source.nsz");
        fs::write(&source, fixture.package).expect("write synthetic NSP");
        fs::write(&key_file, fixture.key_file).expect("write synthetic qualification keys");
        let workspace = root.join("workspace-bootstrap");
        fs::create_dir(&workspace).expect("create bootstrap workspace");
        let plan = crate::Engine::new()
            .plan_nsp_to_nsz(crate::NspToNszRequest::new(
                &source,
                &compressed,
                &workspace,
                &key_file,
            ))
            .expect("plan bootstrap compression");
        let result = crate::Engine::new().execute_operation(plan, &OperationSession::new());
        assert_eq!(result.outcome(), Some(OperationOutcome::Compressed));
        (source, key_file, compressed)
    }

    fn conversion_plan(
        decompress: bool,
        source: &Path,
        destination: &Path,
        key_file: &Path,
        workspace: &Path,
    ) -> OperationPlan {
        fs::create_dir(workspace).expect("create conversion workspace");
        let engine = crate::Engine::new();
        if decompress {
            engine
                .plan_nsz_to_nsp(crate::NszToNspRequest::new(
                    source,
                    destination,
                    workspace,
                    key_file,
                ))
                .expect("plan decompression")
        } else {
            engine
                .plan_nsp_to_nsz(crate::NspToNszRequest::new(
                    source,
                    destination,
                    workspace,
                    key_file,
                ))
                .expect("plan compression")
        }
    }

    #[test]
    fn compression_execution_uses_settings_frozen_in_plan() {
        let root = tempfile::tempdir().expect("create conversion fixture");
        let fixture = crate::synthetic_nsp_qualification::build_with_program_payload(
            &vec![0xa5; 0x9000],
            |_| {},
        );
        let source = root.path().join("codec-settings.nsp");
        let key_file = root.path().join("codec-settings-keys.dat");
        let destination = root.path().join("codec-settings.nsz");
        let workspace = root.path().join("codec-settings-workspace");
        fs::write(&source, fixture.package).expect("write synthetic NSP");
        fs::write(&key_file, fixture.key_file).expect("write synthetic keys");

        fs::create_dir(&workspace).expect("create conversion workspace");
        let plan = crate::Engine::new()
            .plan_nsp_to_nsz(
                crate::NspToNszRequest::new(&source, &destination, &workspace, &key_file)
                    .with_compression(crate::NszCompression::Maximum),
            )
            .expect("plan maximum compression");
        let conversion = plan.nsp_nsz.as_ref().expect("planned conversion");
        let frozen = conversion
            .compression_settings
            .as_ref()
            .expect("compression settings captured during planning");
        assert_eq!(
            frozen,
            &crate::nsp_nsz::NczCompressionSettings::for_plan(
                19,
                conversion.package.program_nca_size - crate::nsp_nsz::NCZ_PREFIX_SIZE,
            )
            .expect("qualified settings")
        );
        let execution_settings = conversion
            .compression_settings()
            .expect("execution settings available");
        assert!(std::ptr::eq(frozen, execution_settings));

        let result = crate::Engine::new().execute_operation(plan, &OperationSession::new());
        assert_eq!(result.outcome(), Some(OperationOutcome::Compressed));
    }

    #[test]
    fn all_compression_selections_produce_plans_with_frozen_provider_settings() {
        let root = tempfile::tempdir().expect("create conversion fixture");
        let fixture = crate::synthetic_nsp_qualification::build_with_program_payload(
            &vec![0xa5; 0x9000],
            |_| {},
        );
        let source = root.path().join("compression-selections.nsp");
        let key_file = root.path().join("compression-selections-keys.dat");
        fs::write(&source, fixture.package).expect("write synthetic NSP");
        fs::write(&key_file, fixture.key_file).expect("write synthetic keys");

        let mut selections = vec![
            crate::NszCompression::Fast,
            crate::NszCompression::Balanced,
            crate::NszCompression::Maximum,
        ];
        selections.extend((1..=19).map(crate::NszCompression::Level));

        for (index, selection) in selections.into_iter().enumerate() {
            let level = selection.compression_level().expect("supported selection");
            let destination = root.path().join(format!("selection-{index}.nsz"));
            let workspace = root.path().join(format!("workspace-selection-{index}"));
            fs::create_dir(&workspace).expect("create conversion workspace");
            let plan = crate::Engine::new()
                .plan_nsp_to_nsz(
                    crate::NspToNszRequest::new(&source, &destination, &workspace, &key_file)
                        .with_compression(selection),
                )
                .expect("plan supported compression selection");
            let conversion = plan.nsp_nsz.as_ref().expect("planned conversion");
            let suffix_size = conversion.package.program_nca_size - crate::nsp_nsz::NCZ_PREFIX_SIZE;
            assert_eq!(
                conversion.compression_settings.as_ref(),
                crate::nsp_nsz::NczCompressionSettings::for_plan(level, suffix_size).as_ref(),
                "selection {selection:?} must freeze its resolved settings"
            );
        }
    }

    #[test]
    fn frozen_codec_mismatches_preserve_existing_destinations() {
        let root = tempfile::tempdir().expect("create conversion fixture");
        let fixture = crate::synthetic_nsp_qualification::build_with_program_payload(
            &vec![0xa5; 0x9000],
            |_| {},
        );
        let source = root.path().join("frozen-settings.nsp");
        let key_file = root.path().join("frozen-settings-keys.dat");
        fs::write(&source, fixture.package).expect("write synthetic NSP");
        fs::write(&key_file, fixture.key_file).expect("write synthetic keys");

        for mismatch in ["codec-version", "pledged-size"] {
            let destination = root.path().join(format!("{mismatch}.nsz"));
            let previous_output = b"preexisting destination";
            fs::write(&destination, previous_output).expect("write preexisting destination");
            let workspace = root.path().join(format!("workspace-{mismatch}"));
            fs::create_dir(&workspace).expect("create conversion workspace");
            let mut plan = crate::Engine::new()
                .plan_nsp_to_nsz(
                    crate::NspToNszRequest::new(&source, &destination, &workspace, &key_file)
                        .with_conflict_policy(crate::ConflictPolicy::Replace)
                        .with_compression(crate::NszCompression::Maximum),
                )
                .expect("plan maximum compression");
            let pledged_src_size = plan
                .nsp_nsz
                .as_ref()
                .expect("planned conversion")
                .package
                .program_nca_size
                - crate::nsp_nsz::NCZ_PREFIX_SIZE
                + 1;
            let settings = plan
                .nsp_nsz
                .as_mut()
                .expect("planned conversion")
                .compression_settings
                .as_mut()
                .expect("frozen compression settings");
            match mismatch {
                "codec-version" => settings.set_codec_version_for_test("1.5.6"),
                "pledged-size" => settings.set_pledged_src_size_for_test(pledged_src_size),
                _ => unreachable!("mismatch cases are enumerated above"),
            }

            let result = crate::Engine::new().execute_operation(plan, &OperationSession::new());
            assert_eq!(
                result.state(),
                JobState::Failed,
                "{mismatch} must fail the planned conversion"
            );
            assert_eq!(
                result.failure().map(|failure| failure.code()),
                Some(OperationFailureCode::ValidationFailed),
                "{mismatch} must remain a typed validation failure"
            );
            assert_eq!(
                fs::read(&destination).expect("preserved destination"),
                previous_output,
                "{mismatch} must not publish output over the existing destination"
            );
        }
    }

    #[test]
    fn cancellation_during_member_streaming_reports_private_spools() {
        use std::sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
            mpsc,
        };
        use std::time::Duration;

        let root = tempfile::tempdir().expect("create conversion fixture");
        let fixture = crate::synthetic_nsp_qualification::build_with_program_payload(
            &vec![0x5a; 8 * 1024 * 1024],
            |_| {},
        );
        let source = root.path().join("cancel-stream.nsp");
        let key_file = root.path().join("cancel-stream-keys.dat");
        let destination = root.path().join("cancel-stream.nsz");
        let workspace = root.path().join("cancel-stream-workspace");
        fs::write(&source, fixture.package).expect("write synthetic NSP");
        fs::write(&key_file, fixture.key_file).expect("write synthetic keys");
        fs::create_dir(&workspace).expect("create conversion workspace");

        let plan = crate::Engine::new()
            .plan_nsp_to_nsz(
                crate::NspToNszRequest::new(&source, &destination, &workspace, &key_file)
                    .with_conflict_policy(crate::ConflictPolicy::Fail)
                    .with_compression(crate::NszCompression::Maximum),
            )
            .expect("plan maximum compression");
        let (streamed_sender, streamed_receiver) = mpsc::sync_channel(1);
        let (resume_sender, resume_receiver) = mpsc::channel();
        let resume_receiver = Mutex::new(resume_receiver);
        let session = OperationSession::with_progress_observer(move |completed_bytes| {
            static FIRST_PROGRESS: AtomicBool = AtomicBool::new(true);
            if completed_bytes > 0 && FIRST_PROGRESS.swap(false, Ordering::SeqCst) {
                let _ = streamed_sender.send(completed_bytes);
                let _ = resume_receiver
                    .lock()
                    .expect("lock stream synchronization gate")
                    .recv();
            }
        });
        let execution_session = session.clone();
        let execution = std::thread::spawn(move || {
            crate::Engine::new().execute_operation(plan, &execution_session)
        });

        let streamed_bytes = streamed_receiver.recv_timeout(Duration::from_secs(5));
        let cancellation_accepted = session.cancel();
        let _ = resume_sender.send(());
        let result = execution.join().expect("operation thread");

        let streamed_bytes =
            streamed_bytes.expect("operation must reach the member stream before the deadline");
        assert!(streamed_bytes > 0);
        assert!(
            cancellation_accepted,
            "streaming operation must accept cancellation"
        );
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert!(!destination.exists());
        assert!(result.cleanup_artifact_retained());
        assert_eq!(
            result.cleanup_warning().map(|warning| warning.code()),
            Some(OperationFailureCode::CleanupIncomplete)
        );
        let spool = result
            .artifacts()
            .iter()
            .find(|artifact| artifact.role() == OperationArtifactRole::PrivateMemberSpool)
            .expect("reported compression spool");
        assert!(spool.retained());
        let spool_length = spool.length().expect("retained spool length");
        assert!(spool_length > 0);
        assert!(spool.sha256().is_some());
        assert_eq!(result.retained_storage_bytes(), Some(spool_length));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let spool_mode = fs::metadata(spool.path()).unwrap().permissions().mode() & 0o777;
            let directory_mode = fs::metadata(spool.path().parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(spool_mode, 0o600);
            assert_eq!(directory_mode, 0o700);
        }
        let result_json = serde_json::to_string(&result).expect("safe result serialization");
        assert!(!result_json.contains("33333333333333333333333333333333"));
    }

    #[test]
    fn invalid_compression_level_fails_before_resolving_input_paths() {
        let root = tempfile::tempdir().expect("create temporary root");
        for level in [i32::MIN, -1, 0, 20, 22, i32::MAX] {
            let error = match crate::Engine::new().plan_nsp_to_nsz(
                crate::NspToNszRequest::new(
                    root.path().join("missing.nsp"),
                    root.path().join("output.nsz"),
                    root.path().join("workspace"),
                    root.path().join("missing-keys.dat"),
                )
                .with_compression(crate::NszCompression::Level(level)),
            ) {
                Err(error) => error,
                Ok(_) => panic!("invalid compression level {level} unexpectedly produced a plan"),
            };
            assert_eq!(
                error.code(),
                OperationFailureCode::InvalidCompressionLevel,
                "level {level} must fail before resolving input paths"
            );
        }
    }

    #[test]
    fn destination_races_after_validation_are_rejected_in_both_directions() {
        let root = tempfile::tempdir().expect("create conversion fixture");
        let (nsp_source, key_file, nsz_source) = fixture_files(root.path());

        for (label, decompress, source) in [
            ("compress", false, nsp_source.as_path()),
            ("decompress", true, nsz_source.as_path()),
        ] {
            let destination = root.path().join(format!("raced-{label}.out"));
            let workspace = root.path().join(format!("workspace-race-{label}"));
            let plan = conversion_plan(decompress, source, &destination, &key_file, &workspace);
            let session = OperationSession::new();
            let mut inserted = false;
            let result = execute_with_producer_and_checkpoint(
                plan,
                &session,
                copy_source_to_stage,
                |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::BeforePromotion && !inserted {
                        inserted = true;
                        fs::write(&destination, b"racing destination")
                            .expect("install destination competitor");
                    }
                },
            );

            assert!(inserted, "destination race hook did not run for {label}");
            assert_eq!(result.state(), JobState::Failed);
            assert_eq!(
                result.failure().map(|failure| failure.code()),
                Some(OperationFailureCode::DestinationChanged)
            );
            assert_eq!(
                fs::read(&destination).expect("preserved destination competitor"),
                b"racing destination"
            );
        }
    }

    #[test]
    fn staged_output_corruption_after_validation_prevents_publication_in_both_directions() {
        let root = tempfile::tempdir().expect("create conversion fixture");
        let (nsp_source, key_file, nsz_source) = fixture_files(root.path());

        for (label, decompress, source) in [
            ("compress", false, nsp_source.as_path()),
            ("decompress", true, nsz_source.as_path()),
        ] {
            let destination = root.path().join(format!("corrupt-{label}.out"));
            let workspace = root.path().join(format!("workspace-corrupt-{label}"));
            let plan = conversion_plan(decompress, source, &destination, &key_file, &workspace);
            let stage_path = workspace
                .join(
                    plan.publication_authority()
                        .stage_directory_name
                        .as_ref()
                        .expect("planned stage directory"),
                )
                .join(
                    plan.publication_authority()
                        .stage_file_name
                        .as_ref()
                        .expect("planned stage file"),
                );
            let session = OperationSession::new();
            let mut corrupted = false;
            let result = execute_with_producer_and_checkpoint(
                plan,
                &session,
                copy_source_to_stage,
                |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::BeforePromotion && !corrupted {
                        corrupted = true;
                        let mut stage = OpenOptions::new()
                            .write(true)
                            .open(&stage_path)
                            .expect("open validated stage for injected corruption");
                        stage
                            .write_all(b"staged output corruption")
                            .expect("corrupt staged output");
                        stage.sync_all().expect("sync corrupted staged output");
                    }
                },
            );

            assert!(corrupted, "stage corruption hook did not run for {label}");
            assert_eq!(result.state(), JobState::Failed);
            assert_eq!(
                result.failure().map(|failure| failure.code()),
                Some(OperationFailureCode::ValidationFailed)
            );
            assert!(!destination.exists());
        }
    }

    #[test]
    fn decompression_cancellation_at_semantic_gate_prevents_publication() {
        let root = tempfile::tempdir().expect("create conversion fixture");
        let (_nsp_source, key_file, nsz_source) = fixture_files(root.path());
        let destination = root.path().join("cancelled-decompression.nsp");
        let workspace = root.path().join("workspace-cancelled-decompression");
        let plan = conversion_plan(true, &nsz_source, &destination, &key_file, &workspace);
        let session = OperationSession::new();
        let mut cancellation_accepted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::NspNszSemanticVerification
                    && !cancellation_accepted
                {
                    cancellation_accepted = session.cancel();
                }
            },
        );

        assert!(
            cancellation_accepted,
            "semantic cancellation hook did not run"
        );
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert!(!destination.exists());
    }
}

#[cfg(target_os = "macos")]
fn nsp_nsz_spans_equal(
    left: &mut File,
    left_offset: u64,
    right: &mut File,
    right_offset: u64,
    length: u64,
    session: &OperationSession,
) -> Result<bool, OperationFailureCode> {
    left.seek(SeekFrom::Start(left_offset))
        .map_err(|_| OperationFailureCode::SourceChanged)?;
    right
        .seek(SeekFrom::Start(right_offset))
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    let mut remaining = length;
    let mut left_buffer = [0_u8; IO_BUFFER_SIZE];
    let mut right_buffer = [0_u8; IO_BUFFER_SIZE];
    while remaining > 0 {
        check_cancelled(session)?;
        let wanted = usize::try_from(remaining.min(left_buffer.len() as u64))
            .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
        left.read_exact(&mut left_buffer[..wanted])
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        right
            .read_exact(&mut right_buffer[..wanted])
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        if left_buffer[..wanted] != right_buffer[..wanted] {
            return Ok(false);
        }
        remaining -=
            u64::try_from(wanted).map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
    }
    Ok(true)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn validate_nsp_nsz_output(
    source_file: &mut File,
    stage_file: &mut File,
    plan: &OperationPlan,
    session: &OperationSession,
    stage: &mut ConversionStageContext<'_>,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    let stage_directory = stage.directory;
    let stage_directory_path = stage.directory_path;
    let artifacts = &mut *stage.artifacts;
    let cleanup_artifact_retained = &mut *stage.cleanup_artifact_retained;
    let stage_file_name = plan
        .publication_authority()
        .stage_file_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let path = stage_directory_path.join(stage_file_name);
    let conversion = nsp_nsz(plan).ok_or(OperationFailureCode::StalePlan)?;
    let keys = read_nsp_nsz_execution_keys(plan)?;
    let stage_evidence =
        inspect_file(stage_file).map_err(|_| OperationFailureCode::ValidationFailed)?;
    let output_direction = match conversion.package.direction {
        crate::nsp_nsz::NspNszDirection::NspToNsz => crate::nsp_nsz::NspNszDirection::NszToNsp,
        crate::nsp_nsz::NspNszDirection::NszToNsp => crate::nsp_nsz::NspNszDirection::NspToNsz,
    };
    let output_package = crate::nsp_nsz::inspect_package(
        stage_file,
        stage_evidence.snapshot.len,
        output_direction,
        &keys,
    )
    .map_err(map_nsp_nsz_runtime_error)?;
    if output_package.members.len() != conversion.package.members.len()
        || output_package.meta_index >= output_package.members.len()
        || output_package.program_index >= output_package.members.len()
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    for (input, output) in conversion
        .package
        .members
        .iter()
        .zip(&output_package.members)
    {
        if output.role != input.role
            || output.input_name != input.output_name
            || output.output_name != input.input_name
            || output.nca_size != input.nca_size
        {
            return Err(OperationFailureCode::ValidationFailed);
        }
    }

    let input_meta = conversion
        .package
        .members
        .get(conversion.package.meta_index)
        .ok_or(OperationFailureCode::StalePlan)?;
    let output_meta = output_package
        .members
        .get(output_package.meta_index)
        .ok_or(OperationFailureCode::ValidationFailed)?;
    if output_meta.source_size != input_meta.source_size
        || output_meta.source_sha256 != input_meta.source_sha256
        || !nsp_nsz_spans_equal(
            source_file,
            input_meta.source_offset,
            stage_file,
            output_meta.source_offset,
            input_meta.source_size,
            session,
        )?
    {
        return Err(OperationFailureCode::ValidationFailed);
    }

    match conversion.package.direction {
        crate::nsp_nsz::NspNszDirection::NspToNsz => {
            let expected_facts = conversion
                .source_facts
                .as_ref()
                .ok_or(OperationFailureCode::StalePlan)?;
            let qualification = crate::nsp_semantic_qualification::qualify_with_cancellation_probe(
                crate::nsp_semantic_qualification::NspSemanticQualificationRequest::new(
                    &plan.source.path,
                    &conversion.key_file.path,
                )
                .with_expected_key_snapshot(conversion.key_baseline.snapshot.clone()),
                || {
                    checkpoint(ExecutionCheckpoint::NspNszSemanticVerification);
                    session.cancellation_requested().unwrap_or(true)
                },
            );
            check_cancelled(session)?;
            let qualification =
                qualification.map_err(|error| map_nsp_semantic_error(error.code()))?;
            if qualification.source_sha256 != plan.source_baseline.sha256 {
                return Err(OperationFailureCode::SourceChanged);
            }
            let source_facts = match qualification.outcome {
                crate::nsp_semantic_qualification::NspSemanticQualificationOutcome::Qualified(
                    facts,
                ) if &facts == expected_facts => facts,
                _ => return Err(OperationFailureCode::ValidationFailed),
            };
            let source_program = source_facts
                .members
                .iter()
                .find(|member| {
                    member.role
                        == crate::nsp_semantic_qualification::NspSemanticQualificationRole::Program
                })
                .ok_or(OperationFailureCode::ValidationFailed)?;
            let output_program = output_package
                .members
                .get(output_package.program_index)
                .ok_or(OperationFailureCode::ValidationFailed)?;
            if source_program.size != output_program.nca_size {
                return Err(OperationFailureCode::ValidationFailed);
            }

            let verify_name = OsStr::new("program-nca-verify.spool");
            let (mut verify_spool, verify_identity) = create_artifact(
                stage_directory,
                stage_directory_path,
                verify_name,
                OperationArtifactRole::PrivateMemberSpool,
                artifacts,
                cleanup_artifact_retained,
            )?;
            let decode_result = crate::nsp_nsz::decode_ncz_member(
                stage_file,
                output_program,
                &mut verify_spool,
                |_| {
                    check_cancelled(session)
                        .map_err(|_| crate::nsp_nsz::NspNszFormatError::Cancelled)
                },
            )
            .map_err(map_nsp_nsz_runtime_error);
            let sync_result = verify_spool
                .sync_all()
                .map_err(|_| OperationFailureCode::WriteFailed);
            let verify_evidence_result = record_private_spool_evidence(
                &mut verify_spool,
                verify_identity,
                verify_name,
                artifacts,
            );
            if let Err(error) = decode_result {
                let _ = verify_evidence_result;
                return Err(error);
            }
            sync_result?;
            let verify_evidence = verify_evidence_result?;
            let input_program = conversion
                .package
                .members
                .get(conversion.package.program_index)
                .ok_or(OperationFailureCode::StalePlan)?;
            if verify_evidence.identity != verify_identity
                || verify_evidence.snapshot.len != input_program.source_size
                || verify_evidence.sha256 != input_program.source_sha256
                || verify_evidence.sha256 != source_program.sha256
                || !nsp_nsz_spans_equal(
                    source_file,
                    input_program.source_offset,
                    &mut verify_spool,
                    0,
                    input_program.source_size,
                    session,
                )?
            {
                return Err(OperationFailureCode::ValidationFailed);
            }
        }
        crate::nsp_nsz::NspNszDirection::NszToNsp => {
            let qualification = crate::nsp_semantic_qualification::qualify_with_cancellation_probe(
                crate::nsp_semantic_qualification::NspSemanticQualificationRequest::new(
                    &path,
                    &conversion.key_file.path,
                )
                .with_expected_key_snapshot(conversion.key_baseline.snapshot.clone()),
                || {
                    checkpoint(ExecutionCheckpoint::NspNszSemanticVerification);
                    session.cancellation_requested().unwrap_or(true)
                },
            );
            check_cancelled(session)?;
            let qualification =
                qualification.map_err(|error| map_nsp_semantic_error(error.code()))?;
            if qualification.source_sha256 != stage_evidence.sha256 {
                return Err(OperationFailureCode::ValidationFailed);
            }
            let facts = match qualification.outcome {
                crate::nsp_semantic_qualification::NspSemanticQualificationOutcome::Qualified(
                    facts,
                ) => facts,
                _ => return Err(OperationFailureCode::ValidationFailed),
            };
            let output_program = output_package
                .members
                .get(output_package.program_index)
                .ok_or(OperationFailureCode::ValidationFailed)?;
            let output_meta = output_package
                .members
                .get(output_package.meta_index)
                .ok_or(OperationFailureCode::ValidationFailed)?;
            let fact_meta = facts
                .members
                .iter()
                .find(|member| {
                    member.role
                        == crate::nsp_semantic_qualification::NspSemanticQualificationRole::Meta
                })
                .ok_or(OperationFailureCode::ValidationFailed)?;
            let fact_program = facts
                .members
                .iter()
                .find(|member| {
                    member.role
                        == crate::nsp_semantic_qualification::NspSemanticQualificationRole::Program
                })
                .ok_or(OperationFailureCode::ValidationFailed)?;
            let source_program = conversion
                .package
                .members
                .get(conversion.package.program_index)
                .ok_or(OperationFailureCode::StalePlan)?;
            if fact_meta.size != input_meta.source_size
                || fact_meta.sha256 != input_meta.source_sha256
                || fact_meta.size != output_meta.source_size
                || fact_meta.sha256 != output_meta.source_sha256
                || fact_program.size != output_program.source_size
                || fact_program.sha256 != output_program.source_sha256
                || output_program.source_size != source_program.nca_size
            {
                return Err(OperationFailureCode::ValidationFailed);
            }
        }
    }
    verify_nsp_nsz_key(plan)?;
    verify_file_evidence(stage_file, &stage_evidence)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    Ok(())
}

#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
fn validate_nsp_nsz_output(
    _source_file: &mut File,
    _stage_file: &mut File,
    _plan: &OperationPlan,
    _session: &OperationSession,
    _stage: &mut ConversionStageContext<'_>,
    _checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    Err(OperationFailureCode::UnsupportedCapability)
}

#[cfg(target_os = "macos")]
fn validate_content_output_directory(
    path: &Path,
    directory: &File,
    outputs: &[ContentOutputEvidence],
    source: &ContentSourceSet,
    session: &OperationSession,
) -> Result<OutputDirectoryEvidence, OperationFailureCode> {
    let identity = handle_identity(directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if path_identity(path) != Some(identity) {
        return Err(OperationFailureCode::ValidationFailed);
    }
    let mut expected_names = HashSet::new();
    expected_names
        .try_reserve(outputs.len())
        .map_err(|_| OperationFailureCode::ResourceLimitExceeded)?;
    for output in outputs {
        check_cancelled(session)?;
        let name = output
            .name
            .as_ref()
            .ok_or(OperationFailureCode::StalePlan)?;
        if !expected_names.insert(name.clone()) {
            return Err(OperationFailureCode::DestinationCollision);
        }
        let mut file =
            open_file_at(directory, name).map_err(|_| OperationFailureCode::ValidationFailed)?;
        let evidence =
            inspect_file(&mut file).map_err(|_| OperationFailureCode::ValidationFailed)?;
        if evidence.snapshot.len != output.length || evidence.sha256 != output.sha256 {
            return Err(OperationFailureCode::ValidationFailed);
        }
        validate_staged_content_package(&path.join(name), output, source, session)?;
        verify_file_evidence(&mut file, &evidence)
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
    }
    for entry in fs::read_dir(path).map_err(|_| OperationFailureCode::ValidationFailed)? {
        let entry = entry.map_err(|_| OperationFailureCode::ValidationFailed)?;
        if !expected_names.remove(&entry.file_name()) {
            return Err(OperationFailureCode::ValidationFailed);
        }
    }
    if !expected_names.is_empty() || path_identity(path) != Some(identity) {
        return Err(OperationFailureCode::ValidationFailed);
    }
    let manifest_sha256 =
        directory_manifest(path, directory).map_err(|_| OperationFailureCode::ValidationFailed)?;
    Ok(OutputDirectoryEvidence {
        identity,
        manifest_sha256,
    })
}

#[cfg(target_os = "macos")]
fn execute_unix<P>(
    plan: &OperationPlan,
    session: &OperationSession,
    producer: P,
    outputs: &mut ExecutionOutputs<'_>,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<OperationOutcome, OperationFailureCode>
where
    P: FnOnce(&mut File, &mut File, &OperationSession) -> Result<(), OperationFailureCode>,
{
    if plan.extraction.is_some() {
        return extraction::execute_unix(plan, session, outputs, checkpoint);
    }
    if matches!(&plan.multi_content, Some(MultiContentPlan::Split { .. })) {
        return execute_multi_content_split_unix(plan, session, outputs, checkpoint);
    }
    let milestones = &mut *outputs.milestones;
    let artifacts = &mut *outputs.artifacts;
    let cleanup_artifact_retained = &mut *outputs.cleanup_artifact_retained;
    let source_lock = &mut *outputs.source_lock;
    let additional_source_locks = &mut *outputs.additional_source_locks;
    let destination_parent_identity = &mut *outputs.destination_parent_identity;
    check_cancelled(session)?;
    validate_file_route(&plan.source, None).map_err(|_| OperationFailureCode::StalePlan)?;
    validate_file_route(&plan.publication_authority().destination, None)
        .map_err(|_| OperationFailureCode::StalePlan)?;
    validate_directory_route(&plan.publication_authority().workspace, None)
        .map_err(|_| OperationFailureCode::StalePlan)?;

    let source_directory =
        open_directory(&plan.source.parent).map_err(|_| OperationFailureCode::SourceUnavailable)?;
    let destination_anchor_directory =
        open_directory(plan.publication_authority().destination.anchor())
            .map_err(|_| OperationFailureCode::DestinationUnavailable)?;
    let workspace_anchor = plan
        .publication_authority()
        .workspace
        .identity
        .map(|_| plan.publication_authority().workspace.path.as_path())
        .or(plan
            .publication_authority()
            .workspace
            .creation_parent
            .as_deref())
        .ok_or(OperationFailureCode::WorkspaceUnavailable)?;
    let mut workspace_directory =
        open_directory(workspace_anchor).map_err(|_| OperationFailureCode::WorkspaceUnavailable)?;
    verify_directory_identity(&source_directory, plan.source.parent_identity)?;
    verify_directory_identity(
        &destination_anchor_directory,
        plan.publication_authority().destination.parent_identity,
    )?;
    let workspace_anchor_identity = plan
        .publication_authority()
        .workspace
        .identity
        .or(plan
            .publication_authority()
            .workspace
            .creation_parent_identity)
        .ok_or(OperationFailureCode::WorkspaceUnavailable)?;
    verify_directory_identity(&workspace_directory, workspace_anchor_identity)?;
    if !qualified_local_apfs_volume(&destination_anchor_directory)
        || !qualified_local_apfs_volume(&workspace_directory)
        || !handle_identity(&workspace_directory)
            .zip(handle_identity(&destination_anchor_directory))
            .is_some_and(|(workspace, destination)| workspace.same_filesystem_as(destination))
    {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    require_directory_writable(&workspace_directory)?;
    let mut workspace_runtime_identity = plan.publication_authority().workspace.identity;
    let replacing_existing_destination =
        plan.publication_authority().destination_baseline.is_some()
            && plan.publication_snapshot().conflict_policy() == ConflictPolicy::Replace;
    let source_guard = if let Some(guard) = source_lock.as_mut() {
        if handle_identity(&guard.file) != Some(plan.source_baseline.identity) {
            return Err(OperationFailureCode::SourceChanged);
        }
        verify_file_evidence_for_execution(
            plan,
            &mut guard.file,
            &plan.source_baseline,
            Some(session),
            OperationFailureCode::SourceChanged,
            || {},
        )?;
        let current = open_file_at(&source_directory, &plan.source.name)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        if handle_identity(&current) != Some(plan.source_baseline.identity)
            || path_identity(&plan.source.path) != Some(plan.source_baseline.identity)
        {
            return Err(OperationFailureCode::SourceChanged);
        }
        guard
    } else {
        let mut source_file = open_file_at(&source_directory, &plan.source.name)
            .map_err(|_| OperationFailureCode::SourceUnavailable)?;
        verify_file_evidence_for_execution(
            plan,
            &mut source_file,
            &plan.source_baseline,
            Some(session),
            OperationFailureCode::SourceChanged,
            || {},
        )?;
        let guard = source_lock.insert(SourceLockGuard { file: source_file });
        acquire_source_lock(&guard.file, &source_directory, plan, session, checkpoint)?;
        guard
    };
    if let Some(MultiContentPlan::Build(source_set)) = plan.multi_content.as_ref() {
        for (resolved, evidence) in source_set.files.iter().zip(&source_set.evidence).skip(1) {
            additional_source_locks.push(acquire_content_source_lock(
                resolved, evidence, session, checkpoint,
            )?);
        }
    }
    let source_file = &mut source_guard.file;
    verify_file_evidence_for_execution(
        plan,
        source_file,
        &plan.source_baseline,
        Some(session),
        OperationFailureCode::SourceChanged,
        || {},
    )?;
    verify_conversion_key_identity(plan)?;
    let mut destination_directory = destination_anchor_directory;
    if plan
        .publication_authority()
        .destination
        .creation_parent
        .is_some()
    {
        validate_file_route(&plan.publication_authority().destination, None)
            .map_err(|_| OperationFailureCode::StalePlan)?;
        let parent_name = plan
            .publication_authority()
            .destination
            .parent
            .file_name()
            .ok_or(OperationFailureCode::UnsafePath)?;
        match make_directory_at(&destination_directory, parent_name) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(OperationFailureCode::StalePlan);
            }
            Err(_) => return Err(OperationFailureCode::DestinationUnavailable),
        }
        destination_directory = open_directory_at(&destination_directory, parent_name)
            .map_err(|_| OperationFailureCode::DestinationUnavailable)?;
        let created_identity = handle_identity(&destination_directory)
            .ok_or(OperationFailureCode::UnsupportedCapability)?;
        if !qualified_local_apfs_volume(&destination_directory)
            || !handle_identity(&workspace_directory)
                .is_some_and(|workspace| workspace.same_filesystem_as(created_identity))
        {
            return Err(OperationFailureCode::UnsupportedCapability);
        }
        if require_directory_writable(&destination_directory).is_err() {
            return Err(OperationFailureCode::DestinationUnavailable);
        }
        *destination_parent_identity = Some(created_identity);
    }
    let destination_parent_identity =
        destination_parent_identity.ok_or(OperationFailureCode::DestinationUnavailable)?;
    validate_file_route(
        &plan.publication_authority().destination,
        Some(destination_parent_identity),
    )
    .map_err(|_| OperationFailureCode::StalePlan)?;
    ensure_destination_baseline(plan, &destination_directory)?;
    if nsp_nsz(plan).is_none()
        && xci_to_xcz(plan).is_none()
        && plan.publication_snapshot().conflict_policy() == ConflictPolicy::Fail
        && plan.publication_authority().destination_baseline.is_some()
        && !plan.publication_authority().already_up_to_date
    {
        return Err(OperationFailureCode::DestinationConflict);
    }
    if plan.publication_authority().skipped && nsp_nsz(plan).is_none() && xci_to_xcz(plan).is_none()
    {
        verify_source_entry_for_execution(plan, &source_directory, session)?;
        verify_conversion_key_identity(plan)?;
        validate_plan_routes(
            plan,
            workspace_runtime_identity,
            Some(destination_parent_identity),
        )?;
        return Ok(OperationOutcome::Skipped);
    }
    let lock_name = plan
        .publication_authority()
        .destination_lock_path
        .file_name()
        .ok_or(OperationFailureCode::UnsafePath)?
        .to_os_string();
    if lock_name == plan.publication_authority().destination.name
        || (plan.source.parent == plan.publication_authority().destination.parent
            && lock_name == plan.source.name)
    {
        return Err(OperationFailureCode::UnsafePath);
    }

    let destination_lock = acquire_destination_lock(
        &destination_directory,
        &lock_name,
        &plan.publication_authority().destination.parent,
        &plan.source_baseline,
        plan.publication_authority().destination_baseline.as_ref(),
        session,
        checkpoint,
    )?;
    validate_destination_lock(
        &destination_lock,
        &destination_directory,
        plan,
        destination_parent_identity,
    )?;
    validate_plan_routes(
        plan,
        workspace_runtime_identity,
        Some(destination_parent_identity),
    )?;
    verify_source_entry_for_execution(plan, &source_directory, session)?;
    ensure_destination_baseline(plan, &destination_directory)?;
    verify_conversion_key_identity(plan)?;
    if nsp_nsz(plan).is_none()
        && xci_to_xcz(plan).is_none()
        && plan.publication_snapshot().conflict_policy() == ConflictPolicy::Fail
        && plan.publication_authority().destination_baseline.is_some()
        && !plan.publication_authority().already_up_to_date
    {
        return Err(OperationFailureCode::DestinationConflict);
    }

    if plan.publication_authority().already_up_to_date
        && nsp_nsz(plan).is_none()
        && (multi_content_build_output(plan).is_some()
            || xci_to_nsp(plan).is_some()
            || xcz_to_xci(plan).is_some()
            || plan.program_repack.is_some())
    {
        verify_source_entry_for_execution(plan, &source_directory, session)?;
        validate_plan_routes(
            plan,
            workspace_runtime_identity,
            Some(destination_parent_identity),
        )?;
        let mut current_destination = open_file_at(
            &destination_directory,
            &plan.publication_authority().destination.name,
        )
        .map_err(|_| OperationFailureCode::DestinationChanged)?;
        let expected_destination = plan
            .publication_authority()
            .destination_baseline
            .as_ref()
            .ok_or(OperationFailureCode::DestinationChanged)?;
        verify_destination_evidence(&mut current_destination, expected_destination)?;
        let (expected_length, expected_sha256) = planned_staged_output(plan);
        if expected_destination.snapshot.len != expected_length
            || expected_destination.sha256 != expected_sha256
        {
            return Err(OperationFailureCode::DestinationChanged);
        }
        if xci_to_nsp(plan).is_some() {
            validate_xci_to_nsp_package(
                &plan.publication_authority().destination.path,
                plan,
                session,
                checkpoint,
            )?;
            verify_source_entry_for_execution(plan, &source_directory, session)?;
            verify_destination_entry(
                &destination_directory,
                &plan.publication_authority().destination.name,
                expected_destination,
            )?;
        }
        if xcz_to_xci(plan).is_some() {
            validate_xcz_to_xci_package(
                source_file,
                &mut current_destination,
                &plan.publication_authority().destination.path,
                plan,
                session,
                checkpoint,
            )?;
            verify_source_entry_for_execution(plan, &source_directory, session)?;
            verify_destination_entry(
                &destination_directory,
                &plan.publication_authority().destination.name,
                expected_destination,
            )?;
        }
        if let Some(repack) = plan.program_repack.as_ref() {
            program_repack_operation::validate_existing_package(
                &mut current_destination,
                repack,
                session,
            )?;
            verify_source_entry_for_execution(plan, &source_directory, session)?;
            verify_destination_entry(
                &destination_directory,
                &plan.publication_authority().destination.name,
                expected_destination,
            )?;
        }
        verify_conversion_key_identity(plan)?;
        check_cancelled(session)?;
        checkpoint(ExecutionCheckpoint::BeforeCompletion);
        if !session
            .begin_completion()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?
        {
            return Err(OperationFailureCode::Cancelled);
        }
        milestones.push(OperationMilestone::Validated);
        session.record_milestone(OperationMilestone::Validated);
        return Ok(OperationOutcome::AlreadyUpToDate);
    }

    if plan.publication_authority().already_up_to_date
        && nsp_nsz(plan).is_none()
        && xci_to_xcz(plan).is_none()
    {
        validate_plan_routes(
            plan,
            workspace_runtime_identity,
            Some(destination_parent_identity),
        )?;
        let mut current_source = open_file_at(&source_directory, &plan.source.name)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        verify_file_evidence_for_execution(
            plan,
            &mut current_source,
            &plan.source_baseline,
            Some(session),
            OperationFailureCode::SourceChanged,
            || {},
        )?;
        let mut current_destination = open_file_at(
            &destination_directory,
            &plan.publication_authority().destination.name,
        )
        .map_err(|_| OperationFailureCode::DestinationChanged)?;
        let expected_destination = plan
            .publication_authority()
            .destination_baseline
            .as_ref()
            .ok_or(OperationFailureCode::DestinationChanged)?;
        verify_destination_evidence(&mut current_destination, expected_destination)?;
        let identical = files_equal_with_checkpoint(
            &mut current_source,
            &mut current_destination,
            plan.source_baseline.snapshot.len,
            OperationFailureCode::SourceChanged,
            OperationFailureCode::DestinationChanged,
            || {
                checkpoint(ExecutionCheckpoint::AlreadyUpToDateComparisonChunk);
                check_cancelled(session)
            },
        )?;
        checkpoint(ExecutionCheckpoint::AlreadyUpToDateCompared);
        if !identical {
            return Err(OperationFailureCode::DestinationChanged);
        }

        check_cancelled(session)?;
        let mut final_source = open_file_at(&source_directory, &plan.source.name)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        verify_file_evidence_for_execution(
            plan,
            &mut final_source,
            &plan.source_baseline,
            Some(session),
            OperationFailureCode::SourceChanged,
            || {},
        )?;
        verify_destination_entry(
            &destination_directory,
            &plan.publication_authority().destination.name,
            expected_destination,
        )?;
        checkpoint(ExecutionCheckpoint::BeforeCompletion);
        verify_destination_on_current_route(
            plan,
            destination_parent_identity,
            expected_destination,
        )?;
        if !session
            .begin_completion()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?
        {
            return Err(OperationFailureCode::Cancelled);
        }
        milestones.push(OperationMilestone::Validated);
        session.record_milestone(OperationMilestone::Validated);
        return Ok(OperationOutcome::AlreadyUpToDate);
    }

    // Cancellation can be accepted while the destination lock and read-only
    // pre-staging checks are active. This is the last checkpoint before the
    // first operation-owned workspace or staging entry can be created.
    check_cancelled(session)?;
    require_directory_writable(&workspace_directory)?;
    check_storage_capacity(&workspace_directory, plan)?;

    if workspace_runtime_identity.is_none() {
        let workspace_name = plan
            .publication_authority()
            .workspace
            .path
            .file_name()
            .ok_or(OperationFailureCode::UnsafePath)?;
        // Reserve the inventory descriptor before creating an owned directory.
        // A later open/identity failure must still leave a reportable artifact.
        let parent_handle = workspace_directory
            .try_clone()
            .map_err(|_| OperationFailureCode::WriteFailed)?;
        match make_directory_at(&workspace_directory, workspace_name) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(OperationFailureCode::StalePlan);
            }
            Err(_) => return Err(OperationFailureCode::WorkspaceUnavailable),
        }
        let created_directory = open_directory_at(&workspace_directory, workspace_name).ok();
        let created_identity = created_directory.as_ref().and_then(handle_identity);
        let parent_identity = handle_identity(&workspace_directory);
        let id = next_artifact_id(artifacts);
        let parent_artifact_id =
            parent_artifact_id_for_path(artifacts, workspace_anchor, parent_identity);
        artifacts.push(OwnedArtifact {
            id,
            parent_artifact_id,
            relative_name: PathBuf::from(workspace_name),
            parent_identity,
            directory: parent_handle,
            name: workspace_name.to_os_string(),
            path: plan.publication_authority().workspace.path.clone(),
            identity: created_identity,
            kind: OwnedArtifactKind::Directory,
            role: OperationArtifactRole::WorkspaceDirectory,
            length: None,
            sha256: None,
            path_identity: created_identity,
            path_length: None,
            keep: true,
        });
        *cleanup_artifact_retained = true;
        workspace_directory =
            created_directory.ok_or(OperationFailureCode::UnsupportedCapability)?;
        workspace_runtime_identity =
            Some(created_identity.ok_or(OperationFailureCode::UnsupportedCapability)?);
        validate_directory_route(
            &plan.publication_authority().workspace,
            workspace_runtime_identity,
        )?;
    }

    let stage_directory_name = plan
        .publication_authority()
        .stage_directory_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let stage_file_name = plan
        .publication_authority()
        .stage_file_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let stage_directory_path = plan
        .publication_authority()
        .workspace
        .path
        .join(stage_directory_name);
    let (stage_directory, stage_directory_identity) = create_private_stage_directory(
        &workspace_directory,
        &plan.publication_authority().workspace.path,
        stage_directory_name,
        artifacts,
        cleanup_artifact_retained,
    )?;
    let (mut stage_file, stage_identity) = create_artifact(
        &stage_directory,
        &stage_directory_path,
        stage_file_name,
        OperationArtifactRole::StagedOutput,
        artifacts,
        cleanup_artifact_retained,
    )?;
    let stage_name = stage_file_name.to_os_string();
    let produced = if let Some(repack) = plan.program_repack.as_ref() {
        program_repack_operation::execute(
            repack,
            &stage_directory,
            stage_directory_identity,
            &mut stage_file,
            session,
            artifacts,
            cleanup_artifact_retained,
        )
    } else if let Some(conversion) = xci_to_nsp(plan) {
        verify_conversion_key_identity(plan)?;
        check_cancelled(session)?;
        let mut completed = 0_u64;
        let mut callback_failure = None;
        match crate::multi_content_format::write_pfs0_from_source(
            &mut stage_file,
            source_file,
            &conversion.package.layout,
            &conversion.package.members,
            |written| {
                completed = completed
                    .checked_add(written)
                    .ok_or(FormatError::ResourceLimit)?;
                session.record_progress(completed);
                if let Err(code) = check_cancelled(session) {
                    callback_failure = Some(code);
                    return Err(FormatError::OutputUnavailable);
                }
                Ok(())
            },
        ) {
            Ok(()) => Ok(()),
            Err(_) if callback_failure.is_some() => {
                Err(callback_failure.unwrap_or(OperationFailureCode::Cancelled))
            }
            Err(FormatError::SourceUnavailable) => Err(OperationFailureCode::SourceChanged),
            Err(FormatError::ResourceLimit) => Err(OperationFailureCode::ResourceLimitExceeded),
            Err(FormatError::OutputUnavailable) => Err(OperationFailureCode::WriteFailed),
            Err(
                FormatError::InvalidPackage
                | FormatError::UnsupportedProfile
                | FormatError::DuplicateMember
                | FormatError::AmbiguousGrouping,
            ) => Err(OperationFailureCode::ValidationFailed),
        }
    } else if xci_to_xcz(plan).is_some() {
        verify_conversion_key_identity(plan)?;
        check_cancelled(session)?;
        let mut conversion_stage = ConversionStageContext {
            directory: &stage_directory,
            directory_path: &stage_directory_path,
            artifacts: &mut *artifacts,
            cleanup_artifact_retained: &mut *cleanup_artifact_retained,
        };
        produce_xci_to_xcz(
            plan,
            source_file,
            &mut stage_file,
            session,
            &mut conversion_stage,
        )
    } else if nsp_nsz(plan).is_some() {
        verify_conversion_key_identity(plan)?;
        check_cancelled(session)?;
        let mut nsp_nsz_stage = ConversionStageContext {
            directory: &stage_directory,
            directory_path: &stage_directory_path,
            artifacts: &mut *artifacts,
            cleanup_artifact_retained: &mut *cleanup_artifact_retained,
        };
        produce_nsp_nsz(
            plan,
            source_file,
            &mut stage_file,
            session,
            &mut nsp_nsz_stage,
        )
    } else if xcz_to_xci(plan).is_some() {
        verify_conversion_key_identity(plan)?;
        check_cancelled(session)?;
        let mut conversion_stage = ConversionStageContext {
            directory: &stage_directory,
            directory_path: &stage_directory_path,
            artifacts: &mut *artifacts,
            cleanup_artifact_retained: &mut *cleanup_artifact_retained,
        };
        produce_xcz_to_xci(
            plan,
            source_file,
            &mut stage_file,
            session,
            &mut conversion_stage,
        )
    } else {
        producer(source_file, &mut stage_file, session)
    };
    let stage_after_production = inspect_file_for_execution(
        plan,
        &mut stage_file,
        session,
        OperationFailureCode::ValidationFailed,
        || {},
    );
    if matches!(stage_after_production, Err(OperationFailureCode::Cancelled)) {
        return Err(OperationFailureCode::Cancelled);
    }
    match &stage_after_production {
        Ok(observed) => update_artifact_evidence(
            artifacts,
            &stage_name,
            Some(observed.identity),
            OperationArtifactRole::StagedOutput,
            Some(observed.snapshot.len),
            Some(observed.sha256),
        ),
        Err(_) => set_artifact_unverified(artifacts, &stage_name),
    }
    if let Err(producer_failure) = produced {
        if nsp_nsz(plan).is_none()
            && xci_to_xcz(plan).is_none()
            && let Ok(observed) = &stage_after_production
        {
            let (expected_length, expected_sha256) = planned_staged_output(plan);
            let stage_matches_plan =
                observed.snapshot.len == expected_length && observed.sha256 == expected_sha256;
            if !stage_matches_plan
                && !matches!(
                    producer_failure,
                    OperationFailureCode::SourceChanged | OperationFailureCode::Cancelled
                )
            {
                return Err(OperationFailureCode::ValidationFailed);
            }
        }
        return Err(producer_failure);
    }
    let stage_after_production =
        stage_after_production.map_err(|_| OperationFailureCode::ValidationFailed)?;
    let (expected_stage_length, expected_stage_sha256) = if let Some(conversion) = nsp_nsz(plan) {
        if stage_after_production.snapshot.len > conversion.output_upper_bound
            || conversion
                .known_output_length
                .is_some_and(|length| stage_after_production.snapshot.len != length)
        {
            return Err(OperationFailureCode::ValidationFailed);
        }
        (
            stage_after_production.snapshot.len,
            stage_after_production.sha256,
        )
    } else if let Some(conversion) = xci_to_xcz(plan) {
        if stage_after_production.snapshot.len > conversion.output_upper_bound {
            return Err(OperationFailureCode::ValidationFailed);
        }
        (
            stage_after_production.snapshot.len,
            stage_after_production.sha256,
        )
    } else {
        let (length, sha256) = planned_staged_output(plan);
        if stage_after_production.snapshot.len != length || stage_after_production.sha256 != sha256
        {
            return Err(OperationFailureCode::ValidationFailed);
        }
        (length, sha256)
    };
    stage_file
        .sync_all()
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    check_cancelled(session)?;

    verify_source_entry_during_execution_with_checkpoint(plan, &source_directory, session, || {
        checkpoint(ExecutionCheckpoint::SourceEvidenceReadChunk)
    })?;
    let mut staged = inspect_file_for_execution(
        plan,
        &mut stage_file,
        session,
        OperationFailureCode::ValidationFailed,
        || {},
    )?;
    if staged.snapshot.len != expected_stage_length || staged.sha256 != expected_stage_sha256 {
        return Err(OperationFailureCode::ValidationFailed);
    }
    if let Some(trim) = plan.xci_trim.as_ref() {
        if !files_prefix_equal_with_checkpoint(
            source_file,
            &mut stage_file,
            trim.endpoint,
            OperationFailureCode::SourceChanged,
            OperationFailureCode::ValidationFailed,
            || check_cancelled(session),
        )? {
            return Err(OperationFailureCode::ValidationFailed);
        }
    } else if multi_content_build_output(plan).is_none()
        && xci_to_nsp(plan).is_none()
        && xci_to_xcz(plan).is_none()
        && xcz_to_xci(plan).is_none()
        && nsp_nsz(plan).is_none()
        && plan.program_repack.is_none()
        && !files_equal_with_checkpoint(
            source_file,
            &mut stage_file,
            plan.source_baseline.snapshot.len,
            OperationFailureCode::SourceChanged,
            OperationFailureCode::ValidationFailed,
            || check_cancelled(session),
        )?
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    verify_source_entry_for_execution(plan, &source_directory, session)?;
    staged = inspect_file_for_execution(
        plan,
        &mut stage_file,
        session,
        OperationFailureCode::ValidationFailed,
        || {},
    )?;
    if staged.snapshot.len != expected_stage_length
        || staged.sha256 != expected_stage_sha256
        || staged.identity != stage_identity
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    if let Some(expected) = multi_content_build_output(plan) {
        let source = match plan.multi_content.as_ref() {
            Some(MultiContentPlan::Build(source)) => source,
            _ => return Err(OperationFailureCode::StalePlan),
        };
        validate_staged_content_package(
            &stage_directory_path.join(&stage_name),
            expected,
            source,
            session,
        )?;
    }
    if xci_to_nsp(plan).is_some() {
        validate_xci_to_nsp_package(
            &stage_directory_path.join(&stage_name),
            plan,
            session,
            checkpoint,
        )?;
        verify_source_entry_for_execution(plan, &source_directory, session)?;
    }
    if xci_to_xcz(plan).is_some() {
        let mut conversion_stage = ConversionStageContext {
            directory: &stage_directory,
            directory_path: &stage_directory_path,
            artifacts: &mut *artifacts,
            cleanup_artifact_retained: &mut *cleanup_artifact_retained,
        };
        validate_xci_to_xcz_package(
            source_file,
            &mut stage_file,
            &stage_directory_path.join(&stage_name),
            plan,
            session,
            &mut conversion_stage,
            checkpoint,
        )?;
        verify_source_entry_for_execution(plan, &source_directory, session)?;
    }
    if xcz_to_xci(plan).is_some() {
        validate_xcz_to_xci_package(
            source_file,
            &mut stage_file,
            &stage_directory_path.join(&stage_name),
            plan,
            session,
            checkpoint,
        )?;
        verify_source_entry_for_execution(plan, &source_directory, session)?;
    }
    if nsp_nsz(plan).is_some() {
        let mut nsp_nsz_stage = ConversionStageContext {
            directory: &stage_directory,
            directory_path: &stage_directory_path,
            artifacts: &mut *artifacts,
            cleanup_artifact_retained: &mut *cleanup_artifact_retained,
        };
        validate_nsp_nsz_output(
            source_file,
            &mut stage_file,
            plan,
            session,
            &mut nsp_nsz_stage,
            checkpoint,
        )?;
        verify_source_entry_for_execution(plan, &source_directory, session)?;
    }
    if let Some(trim) = plan.xci_trim.as_ref() {
        validate_xci_trim_staged_output(&mut stage_file, trim, session)?;
        verify_source_entry_for_execution(plan, &source_directory, session)?;
    }
    update_artifact_evidence(
        artifacts,
        &stage_name,
        Some(stage_identity),
        OperationArtifactRole::StagedOutput,
        Some(staged.snapshot.len),
        Some(staged.sha256),
    );
    let mut staged_path = open_file_at(&stage_directory, &stage_name)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    verify_file_evidence_for_execution(
        plan,
        &mut staged_path,
        &staged,
        Some(session),
        OperationFailureCode::ValidationFailed,
        || {},
    )?;
    milestones.push(OperationMilestone::Validated);
    session.record_milestone(OperationMilestone::Validated);

    if (nsp_nsz(plan).is_some() || xci_to_xcz(plan).is_some())
        && let Some(expected_destination) =
            plan.publication_authority().destination_baseline.as_ref()
    {
        ensure_destination_baseline(plan, &destination_directory)?;
        let mut current_destination = open_file_at(
            &destination_directory,
            &plan.publication_authority().destination.name,
        )
        .map_err(|_| OperationFailureCode::DestinationChanged)?;
        verify_destination_evidence(&mut current_destination, expected_destination)?;
        let identical = expected_destination.snapshot.len == staged.snapshot.len
            && expected_destination.sha256 == staged.sha256
            && nsp_nsz_spans_equal(
                &mut current_destination,
                0,
                &mut staged_path,
                0,
                staged.snapshot.len,
                session,
            )?;
        verify_source_entry_for_execution(plan, &source_directory, session)?;
        verify_conversion_key_identity(plan)?;
        ensure_destination_baseline(plan, &destination_directory)?;
        verify_file_evidence_for_execution(
            plan,
            &mut staged_path,
            &staged,
            Some(session),
            OperationFailureCode::ValidationFailed,
            || {},
        )?;
        if identical {
            verify_destination_entry(
                &destination_directory,
                &plan.publication_authority().destination.name,
                expected_destination,
            )?;
            check_cancelled(session)?;
            checkpoint(ExecutionCheckpoint::BeforeCompletion);
            if !session
                .begin_completion()
                .map_err(|_| OperationFailureCode::SessionUnavailable)?
            {
                return Err(OperationFailureCode::Cancelled);
            }
            return Ok(OperationOutcome::AlreadyUpToDate);
        }
        match plan.publication_snapshot().conflict_policy() {
            ConflictPolicy::Fail => return Err(OperationFailureCode::DestinationConflict),
            ConflictPolicy::Skip => {
                verify_destination_entry(
                    &destination_directory,
                    &plan.publication_authority().destination.name,
                    expected_destination,
                )?;
                check_cancelled(session)?;
                checkpoint(ExecutionCheckpoint::BeforeCompletion);
                if !session
                    .begin_completion()
                    .map_err(|_| OperationFailureCode::SessionUnavailable)?
                {
                    return Err(OperationFailureCode::Cancelled);
                }
                return Ok(OperationOutcome::Skipped);
            }
            ConflictPolicy::Replace => {}
        }
    }

    check_cancelled(session)?;
    validate_plan_routes(
        plan,
        workspace_runtime_identity,
        Some(destination_parent_identity),
    )?;
    let mut current_source = open_file_at(&source_directory, &plan.source.name)
        .map_err(|_| OperationFailureCode::SourceChanged)?;
    verify_file_evidence_for_execution(
        plan,
        &mut current_source,
        &plan.source_baseline,
        Some(session),
        OperationFailureCode::SourceChanged,
        || {},
    )?;
    ensure_destination_baseline(plan, &destination_directory)?;
    let mut current_stage = open_file_at(&stage_directory, &stage_name)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    verify_file_evidence_for_execution(
        plan,
        &mut current_stage,
        &staged,
        Some(session),
        OperationFailureCode::ValidationFailed,
        || {},
    )?;

    let backup_name = if replacing_existing_destination {
        let name = plan
            .publication_authority()
            .backup_name
            .as_deref()
            .ok_or(OperationFailureCode::StalePlan)?;
        create_destination_backup(
            plan,
            &destination_directory,
            &stage_directory,
            &stage_directory_path,
            session,
            artifacts,
            cleanup_artifact_retained,
        )?;
        Some(name.to_os_string())
    } else {
        None
    };

    // Backup creation can take time. Revalidate every planned entry again so
    // the replacement commit follows the freshest available evidence.
    validate_plan_routes(
        plan,
        workspace_runtime_identity,
        Some(destination_parent_identity),
    )?;
    verify_source_entry_for_execution(plan, &source_directory, session)?;
    ensure_destination_baseline(plan, &destination_directory)?;
    verify_conversion_key_identity(plan)?;
    let mut current_stage = open_file_at(&stage_directory, &stage_name)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    verify_file_evidence_for_execution(
        plan,
        &mut current_stage,
        &staged,
        Some(session),
        OperationFailureCode::ValidationFailed,
        || {},
    )?;

    checkpoint(ExecutionCheckpoint::BeforePromotion);
    verify_source_entry_for_execution(plan, &source_directory, session)?;
    verify_conversion_key_identity(plan)?;
    let destination_artifact_directory = destination_directory
        .try_clone()
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    let publication = PublicationContext {
        plan,
        source_directory: &source_directory,
        destination_directory: &destination_directory,
        destination_artifact_directory,
        destination_lock: &destination_lock,
        destination_parent_identity,
        stage_directory: &stage_directory,
        workspace_runtime_identity,
        stage_name: &stage_name,
        stage_identity,
        staged: &staged,
        session,
        backup_name: backup_name.as_deref(),
        checkpoint,
        milestones,
        artifacts,
        cleanup_artifact_retained,
    };
    let result = if replacing_existing_destination {
        publish_replacement(publication)?
    } else {
        publish_new(publication)?
    };
    if let Some(milestone) = milestones.last().copied() {
        session.record_milestone(milestone);
    }
    if plan.xci_trim.is_some() && result == OperationOutcome::Copied {
        Ok(OperationOutcome::Trimmed)
    } else if xci_to_nsp(plan).is_some() && result == OperationOutcome::Copied {
        Ok(OperationOutcome::Converted)
    } else if xcz_to_xci(plan).is_some() && result == OperationOutcome::Copied {
        Ok(OperationOutcome::Decompressed)
    } else if let Some(conversion) = nsp_nsz(plan)
        && result == OperationOutcome::Copied
    {
        Ok(match conversion.package.direction {
            crate::nsp_nsz::NspNszDirection::NspToNsz => OperationOutcome::Compressed,
            crate::nsp_nsz::NspNszDirection::NszToNsp => OperationOutcome::Decompressed,
        })
    } else if xci_to_xcz(plan).is_some() && result == OperationOutcome::Copied {
        Ok(OperationOutcome::Compressed)
    } else if plan.program_repack.is_some() && result == OperationOutcome::Copied {
        Ok(OperationOutcome::Repacked)
    } else if multi_content_build_output(plan).is_some() && result == OperationOutcome::Copied {
        Ok(OperationOutcome::Built)
    } else {
        Ok(result)
    }
}

#[cfg(target_os = "macos")]
fn execute_multi_content_split_unix(
    plan: &OperationPlan,
    session: &OperationSession,
    outputs: &mut ExecutionOutputs<'_>,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<OperationOutcome, OperationFailureCode> {
    let MultiContentPlan::Split {
        source,
        destination_baseline,
        staged_directory_name,
    } = plan
        .multi_content
        .as_ref()
        .ok_or(OperationFailureCode::StalePlan)?
    else {
        return Err(OperationFailureCode::StalePlan);
    };
    let milestones = &mut *outputs.milestones;
    let artifacts = &mut *outputs.artifacts;
    let cleanup_artifact_retained = &mut *outputs.cleanup_artifact_retained;
    let source_lock = &mut *outputs.source_lock;
    let additional_source_locks = &mut *outputs.additional_source_locks;
    let destination_parent_identity = &mut *outputs.destination_parent_identity;

    check_cancelled(session)?;
    validate_file_route(&plan.publication_authority().destination, None)
        .map_err(|_| OperationFailureCode::StalePlan)?;
    validate_directory_route(&plan.publication_authority().workspace, None)
        .map_err(|_| OperationFailureCode::StalePlan)?;
    for file in &source.files {
        validate_file_route(file, None).map_err(|_| OperationFailureCode::StalePlan)?;
    }

    let destination_anchor = open_directory(plan.publication_authority().destination.anchor())
        .map_err(|_| OperationFailureCode::DestinationUnavailable)?;
    verify_directory_identity(
        &destination_anchor,
        plan.publication_authority().destination.parent_identity,
    )?;
    let workspace_anchor_path = plan
        .publication_authority()
        .workspace
        .identity
        .map(|_| plan.publication_authority().workspace.path.as_path())
        .or(plan
            .publication_authority()
            .workspace
            .creation_parent
            .as_deref())
        .ok_or(OperationFailureCode::WorkspaceUnavailable)?;
    let mut workspace_directory = open_directory(workspace_anchor_path)
        .map_err(|_| OperationFailureCode::WorkspaceUnavailable)?;
    let workspace_anchor_identity = plan
        .publication_authority()
        .workspace
        .identity
        .or(plan
            .publication_authority()
            .workspace
            .creation_parent_identity)
        .ok_or(OperationFailureCode::WorkspaceUnavailable)?;
    verify_directory_identity(&workspace_directory, workspace_anchor_identity)?;
    if !qualified_local_apfs_volume(&destination_anchor)
        || !qualified_local_apfs_volume(&workspace_directory)
        || !handle_identity(&workspace_directory)
            .zip(handle_identity(&destination_anchor))
            .is_some_and(|(workspace, destination)| workspace.same_filesystem_as(destination))
    {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    require_directory_writable(&workspace_directory)?;

    if source_lock.is_none() {
        let first_file = source
            .files
            .first()
            .ok_or(OperationFailureCode::StalePlan)?;
        let first_evidence = source
            .evidence
            .first()
            .ok_or(OperationFailureCode::StalePlan)?;
        *source_lock = Some(acquire_content_source_lock(
            first_file,
            first_evidence,
            session,
            checkpoint,
        )?);
        for (file, evidence) in source.files.iter().zip(&source.evidence).skip(1) {
            additional_source_locks.push(acquire_content_source_lock(
                file, evidence, session, checkpoint,
            )?);
        }
    }
    verify_content_sources_with_checkpoint(source, session, || {
        checkpoint(ExecutionCheckpoint::SourceEvidenceReadChunk);
    })?;

    let mut destination_directory = destination_anchor;
    if plan
        .publication_authority()
        .destination
        .creation_parent
        .is_some()
    {
        validate_file_route(&plan.publication_authority().destination, None)
            .map_err(|_| OperationFailureCode::StalePlan)?;
        let parent_name = plan
            .publication_authority()
            .destination
            .parent
            .file_name()
            .ok_or(OperationFailureCode::UnsafePath)?;
        match make_directory_at(&destination_directory, parent_name) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(OperationFailureCode::StalePlan);
            }
            Err(_) => return Err(OperationFailureCode::DestinationUnavailable),
        }
        destination_directory = open_directory_at(&destination_directory, parent_name)
            .map_err(|_| OperationFailureCode::DestinationUnavailable)?;
        let identity = handle_identity(&destination_directory)
            .ok_or(OperationFailureCode::UnsupportedCapability)?;
        if !qualified_local_apfs_volume(&destination_directory)
            || !handle_identity(&workspace_directory)
                .is_some_and(|workspace| workspace.same_filesystem_as(identity))
        {
            return Err(OperationFailureCode::UnsupportedCapability);
        }
        require_directory_writable(&destination_directory)
            .map_err(|_| OperationFailureCode::DestinationUnavailable)?;
        *destination_parent_identity = Some(identity);
    }
    let destination_parent_identity =
        destination_parent_identity.ok_or(OperationFailureCode::DestinationUnavailable)?;
    validate_file_route(
        &plan.publication_authority().destination,
        Some(destination_parent_identity),
    )
    .map_err(|_| OperationFailureCode::StalePlan)?;
    ensure_multi_content_directory_baseline(plan, &destination_directory)?;

    let lock_name = plan
        .publication_authority()
        .destination_lock_path
        .file_name()
        .ok_or(OperationFailureCode::UnsafePath)?
        .to_os_string();
    if lock_name == plan.publication_authority().destination.name
        || source.files.iter().any(|file| {
            file.parent == plan.publication_authority().destination.parent && file.name == lock_name
        })
    {
        return Err(OperationFailureCode::UnsafePath);
    }
    let first_evidence = source
        .evidence
        .first()
        .ok_or(OperationFailureCode::StalePlan)?;
    let destination_lock = acquire_destination_lock(
        &destination_directory,
        &lock_name,
        &plan.publication_authority().destination.parent,
        first_evidence,
        None,
        session,
        checkpoint,
    )?;
    if source
        .evidence
        .iter()
        .any(|evidence| evidence.identity == destination_lock.marker_identity)
    {
        return Err(OperationFailureCode::UnsafePath);
    }
    validate_destination_lock(
        &destination_lock,
        &destination_directory,
        plan,
        destination_parent_identity,
    )?;
    validate_directory_route(&plan.publication_authority().workspace, None)
        .map_err(|_| OperationFailureCode::StalePlan)?;
    verify_content_sources_with_checkpoint(source, session, || {
        checkpoint(ExecutionCheckpoint::SourceEvidenceReadChunk);
    })?;
    ensure_multi_content_directory_baseline(plan, &destination_directory)?;

    if plan.publication_snapshot().conflict_policy() == ConflictPolicy::Fail
        && destination_baseline.is_some()
        && !plan.publication_authority().already_up_to_date
    {
        return Err(OperationFailureCode::DestinationConflict);
    }
    if plan.publication_authority().skipped {
        verify_content_sources_with_checkpoint(source, session, || {
            checkpoint(ExecutionCheckpoint::SourceEvidenceReadChunk);
        })?;
        return Ok(OperationOutcome::Skipped);
    }
    if plan.publication_authority().already_up_to_date {
        let expected = destination_baseline
            .as_ref()
            .ok_or(OperationFailureCode::DestinationChanged)?;
        let observed = inspect_output_directory_at(
            &destination_directory,
            &plan.publication_authority().destination.name,
            &plan.publication_authority().destination.path,
        )?
        .ok_or(OperationFailureCode::DestinationChanged)?;
        if &observed != expected
            || !directory_matches_content_outputs(
                &plan.publication_authority().destination.path,
                expected,
                &source.outputs,
            )
            .map_err(|error| error.code())?
        {
            return Err(OperationFailureCode::DestinationChanged);
        }
        check_cancelled(session)?;
        if !session
            .begin_completion()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?
        {
            return Err(OperationFailureCode::Cancelled);
        }
        milestones.push(OperationMilestone::Validated);
        session.record_milestone(OperationMilestone::Validated);
        return Ok(OperationOutcome::AlreadyUpToDate);
    }

    check_cancelled(session)?;
    require_directory_writable(&workspace_directory)?;
    check_storage_capacity(&workspace_directory, plan)?;
    let mut workspace_runtime_identity = plan.publication_authority().workspace.identity;
    if workspace_runtime_identity.is_none() {
        let workspace_name = plan
            .publication_authority()
            .workspace
            .path
            .file_name()
            .ok_or(OperationFailureCode::UnsafePath)?;
        let parent_handle = workspace_directory
            .try_clone()
            .map_err(|_| OperationFailureCode::WriteFailed)?;
        match make_directory_at(&workspace_directory, workspace_name) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(OperationFailureCode::StalePlan);
            }
            Err(_) => return Err(OperationFailureCode::WorkspaceUnavailable),
        }
        let created = open_directory_at(&workspace_directory, workspace_name).ok();
        let created_identity = created.as_ref().and_then(handle_identity);
        let parent_identity = handle_identity(&workspace_directory);
        let id = next_artifact_id(artifacts);
        let parent_artifact_id =
            parent_artifact_id_for_path(artifacts, workspace_anchor_path, parent_identity);
        artifacts.push(OwnedArtifact {
            id,
            parent_artifact_id,
            relative_name: PathBuf::from(workspace_name),
            parent_identity,
            directory: parent_handle,
            name: workspace_name.to_os_string(),
            path: plan.publication_authority().workspace.path.clone(),
            identity: created_identity,
            kind: OwnedArtifactKind::Directory,
            role: OperationArtifactRole::WorkspaceDirectory,
            length: None,
            sha256: None,
            path_identity: created_identity,
            path_length: None,
            keep: created_identity.is_none(),
        });
        workspace_directory = created.ok_or(OperationFailureCode::UnsupportedCapability)?;
        workspace_runtime_identity =
            Some(created_identity.ok_or(OperationFailureCode::UnsupportedCapability)?);
        validate_directory_route(
            &plan.publication_authority().workspace,
            workspace_runtime_identity,
        )?;
    }

    let stage_directory_name = plan
        .publication_authority()
        .stage_directory_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let staged_directory_name = staged_directory_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let stage_directory_path = plan
        .publication_authority()
        .workspace
        .path
        .join(stage_directory_name);
    let (stage_directory, _) = create_private_stage_directory(
        &workspace_directory,
        &plan.publication_authority().workspace.path,
        stage_directory_name,
        artifacts,
        cleanup_artifact_retained,
    )?;
    let staged_directory_path = stage_directory_path.join(staged_directory_name);
    let (staged_directory, _staged_directory_identity) = create_private_stage_directory(
        &stage_directory,
        &stage_directory_path,
        staged_directory_name,
        artifacts,
        cleanup_artifact_retained,
    )?;
    let staged_root_artifact_id = artifacts
        .last()
        .map(|artifact| artifact.id)
        .ok_or(OperationFailureCode::UnsupportedCapability)?;
    if let Some(artifact) = artifacts.last_mut() {
        artifact.role = OperationArtifactRole::StagedOutput;
    }

    let mut completed = 0_u64;
    for output in &source.outputs {
        check_cancelled(session)?;
        let name = output
            .name
            .as_ref()
            .ok_or(OperationFailureCode::StalePlan)?;
        let (mut staged_file, identity) = create_artifact(
            &staged_directory,
            &staged_directory_path,
            name,
            OperationArtifactRole::StagedOutput,
            artifacts,
            cleanup_artifact_retained,
        )?;
        write_multi_content_package_with_progress(
            &output.members,
            &mut staged_file,
            session,
            &mut completed,
        )?;
        staged_file
            .sync_all()
            .map_err(|_| OperationFailureCode::WriteFailed)?;
        let staged_evidence =
            inspect_file(&mut staged_file).map_err(|_| OperationFailureCode::ValidationFailed)?;
        if staged_evidence.identity != identity
            || staged_evidence.snapshot.len != output.length
            || staged_evidence.sha256 != output.sha256
        {
            return Err(OperationFailureCode::ValidationFailed);
        }
        validate_staged_content_package(
            &staged_directory_path.join(name),
            output,
            source,
            session,
        )?;
        verify_file_evidence(&mut staged_file, &staged_evidence)
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        update_artifact_evidence(
            artifacts,
            name,
            Some(identity),
            OperationArtifactRole::StagedOutput,
            Some(staged_evidence.snapshot.len),
            Some(staged_evidence.sha256),
        );
    }
    let staged_output_evidence = validate_content_output_directory(
        &staged_directory_path,
        &staged_directory,
        &source.outputs,
        source,
        session,
    )?;
    if let Some(artifact) = artifacts
        .iter_mut()
        .find(|artifact| artifact.id == staged_root_artifact_id)
    {
        artifact.sha256 = Some(staged_output_evidence.manifest_sha256);
    }
    milestones.push(OperationMilestone::Validated);
    session.record_milestone(OperationMilestone::Validated);

    check_cancelled(session)?;
    validate_directory_route(
        &plan.publication_authority().workspace,
        workspace_runtime_identity,
    )?;
    validate_file_route(
        &plan.publication_authority().destination,
        Some(destination_parent_identity),
    )
    .map_err(|_| OperationFailureCode::StalePlan)?;
    verify_content_sources_with_checkpoint(source, session, || {
        checkpoint(ExecutionCheckpoint::SourceEvidenceReadChunk);
    })?;
    ensure_multi_content_directory_baseline(plan, &destination_directory)?;
    validate_destination_lock(
        &destination_lock,
        &destination_directory,
        plan,
        destination_parent_identity,
    )?;
    let current_stage_area = open_directory(&stage_directory_path)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    if handle_identity(&current_stage_area) != handle_identity(&stage_directory) {
        return Err(OperationFailureCode::ValidationFailed);
    }
    let current_staged_directory = open_directory_at(&stage_directory, staged_directory_name)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    if handle_identity(&current_staged_directory) != Some(staged_output_evidence.identity) {
        return Err(OperationFailureCode::ValidationFailed);
    }
    let final_staged_evidence = validate_content_output_directory(
        &staged_directory_path,
        &current_staged_directory,
        &source.outputs,
        source,
        session,
    )?;
    if final_staged_evidence != staged_output_evidence {
        return Err(OperationFailureCode::ValidationFailed);
    }

    checkpoint(ExecutionCheckpoint::BeforePromotion);
    if !session
        .begin_promotion()
        .map_err(|_| OperationFailureCode::SessionUnavailable)?
    {
        return Err(OperationFailureCode::Cancelled);
    }
    let replacing = destination_baseline.is_some()
        && plan.publication_snapshot().conflict_policy() == ConflictPolicy::Replace;
    if replacing {
        qualify_rename_swap(&destination_directory)?;
    }
    let promotion = if replacing {
        rename_swap_at(
            &stage_directory,
            staged_directory_name,
            &destination_directory,
            &plan.publication_authority().destination.name,
        )
    } else {
        rename_exclusive_at(
            &stage_directory,
            staged_directory_name,
            &destination_directory,
            &plan.publication_authority().destination.name,
        )
    };
    if promotion.is_ok() {
        milestones.push(OperationMilestone::Published);
        session.record_milestone(OperationMilestone::Published);
    }
    let finish_promotion = session.finish_promotion();
    if finish_promotion.is_err() {
        return Err(if promotion.is_ok() {
            OperationFailureCode::PublicationUncertain
        } else {
            OperationFailureCode::SessionUnavailable
        });
    }
    if let Err(error) = promotion {
        return Err(if replacing {
            if ensure_multi_content_directory_baseline(plan, &destination_directory).is_err() {
                OperationFailureCode::DestinationChanged
            } else if is_unsupported_rename_error(&error) || is_unsupported_capability_error(&error)
            {
                OperationFailureCode::UnsupportedCapability
            } else {
                OperationFailureCode::PublicationFailed
            }
        } else if no_clobber_link_error_code(&error).is_some() {
            no_clobber_link_error_code(&error).unwrap_or(OperationFailureCode::DestinationChanged)
        } else if is_unsupported_rename_error(&error) || is_unsupported_capability_error(&error) {
            OperationFailureCode::UnsupportedCapability
        } else {
            OperationFailureCode::PublicationFailed
        });
    }

    let displaced = if replacing {
        inspect_output_directory_at(
            &stage_directory,
            staged_directory_name,
            &staged_directory_path,
        )?
    } else {
        None
    };
    if replacing {
        let artifact = artifacts
            .iter_mut()
            .find(|artifact| artifact.id == staged_root_artifact_id)
            .ok_or(OperationFailureCode::PublicationUncertain)?;
        artifact.role = OperationArtifactRole::DisplacedDestination;
        artifact.keep = true;
        if let Some(displaced) = &displaced {
            artifact.identity = Some(displaced.identity);
            artifact.path_identity = Some(displaced.identity);
            artifact.sha256 = Some(displaced.manifest_sha256);
        } else {
            artifact.identity = destination_baseline
                .as_ref()
                .map(|evidence| evidence.identity);
            artifact.sha256 = destination_baseline
                .as_ref()
                .map(|evidence| evidence.manifest_sha256);
        }
    } else {
        artifacts.retain(|artifact| artifact.id != staged_root_artifact_id);
    }

    let published_directory = open_directory_at(
        &destination_directory,
        &plan.publication_authority().destination.name,
    )
    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let published_identity =
        handle_identity(&published_directory).ok_or(OperationFailureCode::PublicationUncertain)?;
    let published_root_id = record_published_content_directory(
        plan,
        &destination_directory,
        published_identity,
        staged_output_evidence.manifest_sha256,
        artifacts,
    )?;
    for artifact in artifacts.iter_mut().filter(|artifact| {
        artifact.kind == OwnedArtifactKind::File
            && artifact.parent_artifact_id == Some(staged_root_artifact_id)
    }) {
        artifact.role = OperationArtifactRole::PublishedDestination;
        artifact.path = plan
            .publication_authority()
            .destination
            .path
            .join(&artifact.name);
        artifact.parent_artifact_id = Some(published_root_id);
        artifact.keep = true;
    }

    if let Some(displaced) = &displaced {
        if destination_baseline.as_ref() != Some(displaced) {
            *cleanup_artifact_retained = true;
            return Err(OperationFailureCode::DestinationChanged);
        }
    } else if replacing {
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }

    let final_published_evidence = validate_content_output_directory(
        &plan.publication_authority().destination.path,
        &published_directory,
        &source.outputs,
        source,
        session,
    )
    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    if final_published_evidence.identity != published_identity
        || final_published_evidence.manifest_sha256 != staged_output_evidence.manifest_sha256
    {
        return Err(OperationFailureCode::PublicationUncertain);
    }
    verify_content_sources_with_checkpoint(source, session, || {
        checkpoint(ExecutionCheckpoint::FinalValidationHashChunk);
    })
    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    validate_file_route(
        &plan.publication_authority().destination,
        Some(destination_parent_identity),
    )
    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    ensure_published_content_directory_route(
        plan,
        destination_parent_identity,
        published_identity,
        staged_output_evidence.manifest_sha256,
    )?;
    session.record_milestone(OperationMilestone::Validated);
    Ok(OperationOutcome::Split)
}

#[cfg(target_os = "macos")]
fn verify_directory_identity(
    directory: &File,
    expected: FileIdentity,
) -> Result<(), OperationFailureCode> {
    if handle_identity(directory) == Some(expected) {
        Ok(())
    } else {
        Err(OperationFailureCode::StalePlan)
    }
}

#[cfg(target_os = "macos")]
fn validate_batch_destination_anchor(
    plan: &OperationPlan,
    expected: FileIdentity,
) -> Result<(), OperationFailureCode> {
    validate_file_route(&plan.publication_authority().destination, None)
        .map_err(|_| OperationFailureCode::StalePlan)?;
    let directory = open_directory(&plan.publication_authority().destination.parent)
        .map_err(|_| OperationFailureCode::DestinationUnavailable)?;
    verify_directory_identity(&directory, expected)
        .map_err(|_| OperationFailureCode::DestinationChanged)?;
    require_directory_writable(&directory).map_err(|_| OperationFailureCode::DestinationUnavailable)
}

#[cfg(target_os = "macos")]
fn validate_plan_routes(
    plan: &OperationPlan,
    workspace_runtime_identity: Option<FileIdentity>,
    destination_parent_identity: Option<FileIdentity>,
) -> Result<(), OperationFailureCode> {
    validate_file_route(&plan.source, None).map_err(|_| OperationFailureCode::StalePlan)?;
    validate_file_route(
        &plan.publication_authority().destination,
        destination_parent_identity,
    )
    .map_err(|_| OperationFailureCode::StalePlan)?;
    validate_directory_route(
        &plan.publication_authority().workspace,
        workspace_runtime_identity,
    )
    .map_err(|_| OperationFailureCode::StalePlan)
}

#[cfg(target_os = "macos")]
fn ensure_destination_baseline(
    plan: &OperationPlan,
    destination_directory: &File,
) -> Result<(), OperationFailureCode> {
    ensure_destination_baseline_with_checkpoint(plan, destination_directory, || {})
}

#[cfg(target_os = "macos")]
fn ensure_destination_baseline_with_checkpoint(
    plan: &OperationPlan,
    destination_directory: &File,
    checkpoint: impl FnMut(),
) -> Result<(), OperationFailureCode> {
    let observed = inspect_destination_with_checkpoint(
        destination_directory,
        &plan.publication_authority().destination.name,
        checkpoint,
    )?;
    match (&plan.publication_authority().destination_baseline, observed) {
        (None, None) => Ok(()),
        (Some(expected), Some(observed)) if *expected == observed => Ok(()),
        _ => Err(OperationFailureCode::DestinationChanged),
    }
}

#[cfg(target_os = "macos")]
fn verify_destination_evidence(
    file: &mut File,
    expected: &FileEvidence,
) -> Result<(), OperationFailureCode> {
    let observed = inspect_file(file).map_err(|_| OperationFailureCode::DestinationChanged)?;
    if observed == *expected {
        Ok(())
    } else {
        Err(OperationFailureCode::DestinationChanged)
    }
}

#[cfg(target_os = "macos")]
fn verify_destination_entry(
    directory: &File,
    name: &OsStr,
    expected: &FileEvidence,
) -> Result<(), OperationFailureCode> {
    let mut file =
        open_file_at(directory, name).map_err(|_| OperationFailureCode::DestinationChanged)?;
    verify_destination_evidence(&mut file, expected)
}

#[cfg(target_os = "macos")]
fn verify_destination_on_current_route(
    plan: &OperationPlan,
    destination_parent_identity: FileIdentity,
    expected: &FileEvidence,
) -> Result<(), OperationFailureCode> {
    let directory = open_destination_parent_on_current_route(plan, destination_parent_identity)?;
    verify_destination_entry(
        &directory,
        &plan.publication_authority().destination.name,
        expected,
    )?;
    validate_file_route(
        &plan.publication_authority().destination,
        Some(destination_parent_identity),
    )
    .map_err(|_| OperationFailureCode::DestinationChanged)
}

#[cfg(target_os = "macos")]
fn open_destination_parent_on_current_route(
    plan: &OperationPlan,
    destination_parent_identity: FileIdentity,
) -> Result<File, OperationFailureCode> {
    validate_file_route(
        &plan.publication_authority().destination,
        Some(destination_parent_identity),
    )
    .map_err(|_| OperationFailureCode::DestinationChanged)?;
    let directory = open_directory(&plan.publication_authority().destination.parent)
        .map_err(|_| OperationFailureCode::DestinationChanged)?;
    verify_directory_identity(&directory, destination_parent_identity)
        .map_err(|_| OperationFailureCode::DestinationChanged)?;
    Ok(directory)
}

#[cfg(target_os = "macos")]
fn verify_published_destination_on_current_route(
    plan: &OperationPlan,
    destination_parent_identity: FileIdentity,
    identity: FileIdentity,
    expected: &FileEvidence,
) -> Result<(), OperationFailureCode> {
    let directory = open_destination_parent_on_current_route(plan, destination_parent_identity)?;
    validate_published_file(
        &directory,
        &plan.publication_authority().destination.name,
        identity,
        expected,
    )?;
    validate_file_route(
        &plan.publication_authority().destination,
        Some(destination_parent_identity),
    )
    .map_err(|_| OperationFailureCode::PublicationUncertain)
}

#[cfg(target_os = "macos")]
fn same_file_identity_and_content(observed: &FileEvidence, expected: &FileEvidence) -> bool {
    observed.identity == expected.identity
        && observed.snapshot.len == expected.snapshot.len
        && observed.sha256 == expected.sha256
}

#[cfg(target_os = "macos")]
fn check_cancelled(session: &OperationSession) -> Result<(), OperationFailureCode> {
    if session
        .cancellation_requested()
        .map_err(|_| OperationFailureCode::SessionUnavailable)?
    {
        session.record_observed_cancellation();
        Err(OperationFailureCode::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn write_multi_content_package(
    members: &[ContentMember],
    stage: &mut File,
    session: &OperationSession,
) -> Result<(), OperationFailureCode> {
    let mut completed = 0_u64;
    write_multi_content_package_with_progress(members, stage, session, &mut completed)
}

#[cfg(target_os = "macos")]
fn write_multi_content_package_with_progress(
    members: &[ContentMember],
    stage: &mut File,
    session: &OperationSession,
    completed: &mut u64,
) -> Result<(), OperationFailureCode> {
    stage
        .seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    let mut cancellation_observed = false;
    crate::multi_content_format::write_pfs0(stage, members, |written| {
        cancellation_observed |= check_cancelled(session).is_err();
        if cancellation_observed {
            return Err(FormatError::OutputUnavailable);
        }
        *completed = completed
            .checked_add(written)
            .ok_or(FormatError::ResourceLimit)?;
        session.record_progress(*completed);
        Ok(())
    })
    .map_err(|error| match error {
        FormatError::SourceUnavailable => OperationFailureCode::SourceChanged,
        FormatError::OutputUnavailable if cancellation_observed => OperationFailureCode::Cancelled,
        other => map_content_format_error(other),
    })
}

#[cfg(all(test, target_os = "macos"))]
fn copy_source_to_stage(
    source: &mut File,
    stage: &mut File,
    session: &OperationSession,
) -> Result<(), OperationFailureCode> {
    let planned_length = source
        .metadata()
        .map_err(|_| OperationFailureCode::SourceUnavailable)?
        .len();
    copy_source_to_stage_with_length(source, stage, planned_length, session)
}

#[cfg(target_os = "macos")]
fn copy_source_to_stage_with_length(
    source: &mut File,
    stage: &mut File,
    planned_length: u64,
    session: &OperationSession,
) -> Result<(), OperationFailureCode> {
    copy_source_to_stage_with_length_and_checkpoint(source, stage, planned_length, session, || {})
}

#[cfg(target_os = "macos")]
fn copy_source_to_stage_with_length_and_checkpoint(
    source: &mut File,
    stage: &mut File,
    planned_length: u64,
    session: &OperationSession,
    after_chunk: impl FnMut(),
) -> Result<(), OperationFailureCode> {
    copy_source_bytes_to_stage_with_checkpoint(
        source,
        stage,
        planned_length,
        session,
        true,
        after_chunk,
    )
}

#[cfg(target_os = "macos")]
fn copy_source_prefix_to_stage(
    source: &mut File,
    stage: &mut File,
    planned_length: u64,
    session: &OperationSession,
) -> Result<(), OperationFailureCode> {
    copy_source_bytes_to_stage_with_checkpoint(source, stage, planned_length, session, false, || {})
}

#[cfg(target_os = "macos")]
fn copy_source_bytes_to_stage_with_checkpoint(
    source: &mut File,
    stage: &mut File,
    planned_length: u64,
    session: &OperationSession,
    require_eof: bool,
    mut after_chunk: impl FnMut(),
) -> Result<(), OperationFailureCode> {
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::SourceUnavailable)?;
    stage
        .seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    let mut buffer = [0_u8; IO_BUFFER_SIZE];
    let mut remaining = planned_length;
    while remaining > 0 {
        check_cancelled(session)?;
        let capacity = usize::try_from(remaining.min(IO_BUFFER_SIZE as u64))
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        let read = loop {
            match source.read(&mut buffer[..capacity]) {
                Ok(0) => return Err(OperationFailureCode::SourceChanged),
                Ok(read) => break read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(OperationFailureCode::SourceChanged),
            }
        };
        stage
            .write_all(&buffer[..read])
            .map_err(|_| OperationFailureCode::WriteFailed)?;
        remaining = remaining
            .checked_sub(read as u64)
            .ok_or(OperationFailureCode::SourceChanged)?;
        session.record_progress(planned_length.saturating_sub(remaining));
        after_chunk();
    }

    check_cancelled(session)?;
    if require_eof {
        let mut extra_byte = [0_u8; 1];
        loop {
            match source.read(&mut extra_byte) {
                Ok(0) => break,
                Ok(_) => return Err(OperationFailureCode::SourceChanged),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    check_cancelled(session)?;
                }
                Err(_) => return Err(OperationFailureCode::SourceChanged),
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn acquire_destination_lock(
    directory: &File,
    name: &OsStr,
    parent_path: &Path,
    source: &FileEvidence,
    destination: Option<&FileEvidence>,
    session: &OperationSession,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<DestinationLock, OperationFailureCode> {
    let parent_identity =
        handle_identity(directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let lock =
        open_lock_file_at(directory, name).map_err(|error| destination_lock_failure(&error))?;
    let lock_identity =
        handle_identity(&lock).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if lock_identity == source.identity
        || destination.is_some_and(|evidence| evidence.identity == lock_identity)
    {
        return Err(OperationFailureCode::UnsafePath);
    }
    // Own the descriptor before any locked validation can fail. Closing it
    // alone does not release a lock inherited by another process.
    let lock = DestinationLock {
        _file: lock,
        marker_name: name.to_os_string(),
        marker_identity: lock_identity,
        parent_identity,
        parent_path: parent_path.to_path_buf(),
    };
    loop {
        check_cancelled(session)?;
        match lock._file.try_lock_exclusive() {
            Ok(()) => break,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                checkpoint(ExecutionCheckpoint::DestinationLockWait);
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => return Err(destination_lock_failure(&error)),
        }
    }
    checkpoint(ExecutionCheckpoint::DestinationLockAcquired);
    let named_lock =
        open_file_at(directory, name).map_err(|error| destination_lock_failure(&error))?;
    if handle_identity(&named_lock) != Some(lock_identity) {
        return Err(OperationFailureCode::StalePlan);
    }
    Ok(lock)
}

#[cfg(target_os = "macos")]
fn validate_destination_lock(
    lock: &DestinationLock,
    directory: &File,
    plan: &OperationPlan,
    destination_parent_identity: FileIdentity,
) -> Result<(), OperationFailureCode> {
    if lock.parent_path != plan.publication_authority().destination.parent
        || lock.parent_identity != destination_parent_identity
        || handle_identity(directory) != Some(lock.parent_identity)
        || handle_identity(&lock._file) != Some(lock.marker_identity)
    {
        return Err(OperationFailureCode::StalePlan);
    }

    let current_parent =
        open_directory(&lock.parent_path).map_err(|_| OperationFailureCode::StalePlan)?;
    if handle_identity(&current_parent) != Some(lock.parent_identity) {
        return Err(OperationFailureCode::StalePlan);
    }

    let named_lock =
        open_file_at(directory, &lock.marker_name).map_err(|_| OperationFailureCode::StalePlan)?;
    if handle_identity(&named_lock) != Some(lock.marker_identity) {
        return Err(OperationFailureCode::StalePlan);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn acquire_source_lock(
    source_file: &File,
    source_directory: &File,
    plan: &OperationPlan,
    session: &OperationSession,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    let expected_identity =
        handle_identity(source_file).ok_or(OperationFailureCode::UnsupportedCapability)?;
    loop {
        check_cancelled(session)?;
        match fs2::FileExt::try_lock_shared(source_file) {
            Ok(()) => break,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                checkpoint(ExecutionCheckpoint::SourceLockWait);
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) if is_unsupported_capability_error(&error) => {
                return Err(OperationFailureCode::UnsupportedCapability);
            }
            Err(_) => return Err(OperationFailureCode::SourceUnavailable),
        }
    }
    checkpoint(ExecutionCheckpoint::SourceLockAcquired);

    let mut current_source = open_file_at(source_directory, &plan.source.name)
        .map_err(|_| OperationFailureCode::SourceChanged)?;
    if handle_identity(&current_source) != Some(expected_identity) {
        return Err(OperationFailureCode::SourceChanged);
    }
    verify_file_evidence_for_execution(
        plan,
        &mut current_source,
        &plan.source_baseline,
        Some(session),
        OperationFailureCode::SourceChanged,
        || {},
    )
}

#[cfg(target_os = "macos")]
fn acquire_content_source_lock(
    source: &ResolvedFile,
    expected: &FileEvidence,
    session: &OperationSession,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<SourceLockGuard, OperationFailureCode> {
    validate_file_route(source, None).map_err(|_| OperationFailureCode::StalePlan)?;
    let directory =
        open_directory(&source.parent).map_err(|_| OperationFailureCode::SourceChanged)?;
    let file =
        open_file_at(&directory, &source.name).map_err(|_| OperationFailureCode::SourceChanged)?;
    if handle_identity(&file) != Some(expected.identity) {
        return Err(OperationFailureCode::SourceChanged);
    }
    let guard = SourceLockGuard { file };
    loop {
        check_cancelled(session)?;
        match fs2::FileExt::try_lock_shared(&guard.file) {
            Ok(()) => break,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                checkpoint(ExecutionCheckpoint::SourceLockWait);
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) if is_unsupported_capability_error(&error) => {
                return Err(OperationFailureCode::UnsupportedCapability);
            }
            Err(_) => return Err(OperationFailureCode::SourceUnavailable),
        }
    }
    checkpoint(ExecutionCheckpoint::SourceLockAcquired);
    let mut current =
        open_file_at(&directory, &source.name).map_err(|_| OperationFailureCode::SourceChanged)?;
    if handle_identity(&current) != Some(expected.identity) {
        return Err(OperationFailureCode::SourceChanged);
    }
    verify_file_evidence(&mut current, expected)
        .map_err(|_| OperationFailureCode::SourceChanged)?;
    Ok(guard)
}

#[cfg(target_os = "macos")]
struct SourceLockGuard {
    /// Locked source descriptor held until terminal result construction ends.
    file: File,
}

#[cfg(target_os = "macos")]
impl Drop for SourceLockGuard {
    fn drop(&mut self) {
        // Closing this descriptor alone may leave the lock held by a descriptor
        // inherited across fork. Release the shared lock at terminal finalization
        // even when another reference to the open file description survives.
        while let Err(error) = fs2::FileExt::unlock(&self.file) {
            if error.kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn create_artifact(
    directory: &File,
    directory_path: &Path,
    name: &OsStr,
    role: OperationArtifactRole,
    artifacts: &mut Vec<OwnedArtifact>,
    cleanup_artifact_retained: &mut bool,
) -> Result<(File, FileIdentity), OperationFailureCode> {
    let directory_handle = directory
        .try_clone()
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    let parent_identity = handle_identity(directory);
    let id = next_artifact_id(artifacts);
    let parent_artifact_id =
        parent_artifact_id_for_path(artifacts, directory_path, parent_identity);
    let file = match create_file_at(directory, name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(OperationFailureCode::StalePlan);
        }
        Err(_) => return Err(OperationFailureCode::WriteFailed),
    };
    let identity = handle_identity(&file);
    artifacts.push(OwnedArtifact {
        id,
        parent_artifact_id,
        relative_name: PathBuf::from(name),
        parent_identity,
        directory: directory_handle,
        name: name.to_os_string(),
        path: directory_path.join(name),
        identity,
        kind: OwnedArtifactKind::File,
        role,
        length: Some(0),
        sha256: None,
        path_identity: identity,
        path_length: Some(0),
        keep: false,
    });
    match identity {
        Some(identity) => Ok((file, identity)),
        None => {
            *cleanup_artifact_retained = true;
            Err(OperationFailureCode::UnsupportedCapability)
        }
    }
}

#[cfg(target_os = "macos")]
fn create_private_stage_directory(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
    artifacts: &mut Vec<OwnedArtifact>,
    cleanup_artifact_retained: &mut bool,
) -> Result<(File, FileIdentity), OperationFailureCode> {
    let parent_handle = parent
        .try_clone()
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    let parent_identity = handle_identity(parent);
    let id = next_artifact_id(artifacts);
    let parent_artifact_id = parent_artifact_id_for_path(artifacts, parent_path, parent_identity);
    match make_directory_at(parent, name) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(OperationFailureCode::StalePlan);
        }
        Err(_) => return Err(OperationFailureCode::WriteFailed),
    }
    let path = parent_path.join(name);
    let directory = match open_directory_at(parent, name) {
        Ok(directory) => directory,
        Err(_) => {
            artifacts.push(OwnedArtifact {
                id,
                parent_artifact_id,
                relative_name: PathBuf::from(name),
                parent_identity,
                directory: parent_handle,
                name: name.to_os_string(),
                path,
                identity: None,
                kind: OwnedArtifactKind::Directory,
                role: OperationArtifactRole::PrivateStagingDirectory,
                length: None,
                sha256: None,
                path_identity: None,
                path_length: None,
                keep: true,
            });
            *cleanup_artifact_retained = true;
            return Err(OperationFailureCode::UnsupportedCapability);
        }
    };
    let identity = handle_identity(&directory);
    artifacts.push(OwnedArtifact {
        id,
        parent_artifact_id,
        relative_name: PathBuf::from(name),
        parent_identity,
        directory: parent_handle,
        name: name.to_os_string(),
        path,
        identity,
        kind: OwnedArtifactKind::Directory,
        role: OperationArtifactRole::PrivateStagingDirectory,
        length: None,
        sha256: None,
        path_identity: identity,
        path_length: None,
        keep: identity.is_none(),
    });
    if identity.is_none() {
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    Ok((
        directory,
        identity.ok_or(OperationFailureCode::UnsupportedCapability)?,
    ))
}

#[cfg(target_os = "macos")]
fn make_directory_at(parent: &File, name: &OsStr) -> io::Result<()> {
    let name = c_name(name)?;
    // SAFETY: the descriptor refers to an open directory and the C string is
    // a single path component. Mode 0700 isolates the operation's stage names
    // from filesystem users with different effective user IDs.
    let result = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn open_directory_at(parent: &File, name: &OsStr) -> io::Result<File> {
    #[cfg(test)]
    if TEST_DIRECTORY_OPEN_FAILURE.with(|failure| {
        let mut failure = failure.borrow_mut();
        if failure.as_deref() == Some(name) {
            failure.take();
            true
        } else {
            false
        }
    }) {
        return Err(io::Error::from_raw_os_error(libc::EMFILE));
    }
    let name = c_name(name)?;
    // SAFETY: the descriptor refers to an open directory; flags prevent
    // following a symbolic link or opening a non-directory entry.
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: openat returned a new owned file descriptor.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }
}

#[cfg(target_os = "macos")]
fn create_destination_backup(
    plan: &OperationPlan,
    destination_directory: &File,
    stage_directory: &File,
    stage_directory_path: &Path,
    session: &OperationSession,
    artifacts: &mut Vec<OwnedArtifact>,
    cleanup_artifact_retained: &mut bool,
) -> Result<(), OperationFailureCode> {
    let backup_name = plan
        .publication_authority()
        .backup_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let expected = plan
        .publication_authority()
        .destination_baseline
        .as_ref()
        .ok_or(OperationFailureCode::UnsupportedCapability)?;
    let (mut backup, backup_identity) = create_artifact(
        stage_directory,
        stage_directory_path,
        backup_name,
        OperationArtifactRole::DestinationBackup,
        artifacts,
        cleanup_artifact_retained,
    )?;
    let mut destination = open_file_at(
        destination_directory,
        &plan.publication_authority().destination.name,
    )
    .map_err(|_| OperationFailureCode::DestinationChanged)?;
    verify_destination_evidence(&mut destination, expected)?;

    destination
        .seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::DestinationChanged)?;
    backup
        .seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    let mut buffer = [0_u8; IO_BUFFER_SIZE];
    let mut remaining = expected.snapshot.len;
    while remaining > 0 {
        check_cancelled(session)?;
        let chunk = remaining.min(IO_BUFFER_SIZE as u64) as usize;
        destination
            .read_exact(&mut buffer[..chunk])
            .map_err(|_| OperationFailureCode::DestinationChanged)?;
        backup
            .write_all(&buffer[..chunk])
            .map_err(|_| OperationFailureCode::WriteFailed)?;
        remaining -= chunk as u64;
    }
    let mut probe = [0_u8; 1];
    if destination
        .read(&mut probe)
        .map_err(|_| OperationFailureCode::DestinationChanged)?
        != 0
    {
        return Err(OperationFailureCode::DestinationChanged);
    }
    backup
        .sync_all()
        .map_err(|_| OperationFailureCode::WriteFailed)?;

    if !files_equal(&mut destination, &mut backup, expected.snapshot.len)
        .map_err(|_| OperationFailureCode::DestinationChanged)?
    {
        return Err(OperationFailureCode::DestinationChanged);
    }
    verify_destination_evidence(&mut destination, expected)?;
    ensure_destination_baseline(plan, destination_directory)?;
    let observed_backup =
        inspect_file(&mut backup).map_err(|_| OperationFailureCode::ValidationFailed)?;
    if observed_backup.identity != backup_identity
        || observed_backup.snapshot.len != expected.snapshot.len
        || observed_backup.sha256 != expected.sha256
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    update_artifact_evidence(
        artifacts,
        backup_name,
        Some(backup_identity),
        OperationArtifactRole::DestinationBackup,
        Some(observed_backup.snapshot.len),
        Some(observed_backup.sha256),
    );
    Ok(())
}

#[cfg(target_os = "macos")]
fn next_artifact_name(role: &str) -> Result<OsString, OperationFailureCode> {
    #[cfg(all(test, target_os = "macos"))]
    if let Some(name) = TEST_ARTIFACT_NAME_QUEUE.with(|queue| queue.borrow_mut().pop_front()) {
        return Ok(name);
    }

    random_artifact_name(role)
}

#[cfg(target_os = "macos")]
fn random_artifact_name(role: &str) -> Result<OsString, OperationFailureCode> {
    let mut entropy =
        File::open("/dev/urandom").map_err(|_| OperationFailureCode::UnsupportedCapability)?;
    let mut random = [0_u8; 16];
    entropy
        .read_exact(&mut random)
        .map_err(|_| OperationFailureCode::UnsupportedCapability)?;
    let id = NEXT_ARTIFACT_ID.fetch_add(1, Ordering::Relaxed);
    let nonce = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(format!(".nscb-{role}-{}-{id}-{nonce}", std::process::id()).into())
}

#[cfg(target_os = "macos")]
fn cleanup_artifacts(artifacts: &mut [OwnedArtifact]) -> bool {
    cleanup_artifacts_with_probe(artifacts, |_| {})
}

#[cfg(target_os = "macos")]
fn cleanup_artifacts_with_probe(
    artifacts: &mut [OwnedArtifact],
    mut after_probe: impl FnMut(&OwnedArtifact),
) -> bool {
    for artifact in artifacts.iter_mut().rev() {
        after_probe(artifact);
        match artifact.kind {
            OwnedArtifactKind::File => {
                if let Ok(file) = open_file_at(&artifact.directory, &artifact.name) {
                    let metadata = file.metadata().ok();
                    artifact.path_identity = handle_identity(&file);
                    artifact.path_length = metadata.as_ref().map(std::fs::Metadata::len);
                } else {
                    artifact.path_identity = None;
                    artifact.path_length = None;
                }
            }
            OwnedArtifactKind::Directory => {
                if let Ok(directory) = open_directory_at(&artifact.directory, &artifact.name) {
                    artifact.path_identity = handle_identity(&directory);
                    artifact.path_length = None;
                } else {
                    artifact.path_identity = None;
                    artifact.path_length = None;
                }
            }
        }
        artifact.keep = true;
    }
    !artifacts.is_empty()
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OwnedArtifactKind {
    File,
    Directory,
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct OwnedArtifact {
    id: u64,
    parent_artifact_id: Option<u64>,
    relative_name: PathBuf,
    parent_identity: Option<FileIdentity>,
    directory: File,
    name: OsString,
    path: PathBuf,
    identity: Option<FileIdentity>,
    kind: OwnedArtifactKind,
    role: OperationArtifactRole,
    length: Option<u64>,
    sha256: Option<Sha256Digest>,
    path_identity: Option<FileIdentity>,
    path_length: Option<u64>,
    keep: bool,
}

#[cfg(target_os = "macos")]
fn retain_late_destination_competitors(
    plan: &OperationPlan,
    artifacts: &mut Vec<OwnedArtifact>,
    cleanup_artifact_retained: &mut bool,
    checkpoint: &mut impl FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    const MAX_ANCHORED_COMPETITORS: usize = 32;
    const PRIVATE_DIRECTORY_ATTEMPTS: usize = 8;

    if plan.extraction.is_some() {
        for artifact in artifacts.iter().filter(|artifact| {
            artifact.kind == OwnedArtifactKind::Directory
                && artifact.role == OperationArtifactRole::PublishedDestination
        }) {
            if artifact.path != plan.publication_authority().destination.path
                || artifact.name != plan.publication_authority().destination.name
                || artifact.identity.is_none()
            {
                return Err(OperationFailureCode::PublicationUncertain);
            }
            let identity = artifact
                .identity
                .ok_or(OperationFailureCode::PublicationUncertain)?;
            let parent_identity = artifact
                .parent_identity
                .ok_or(OperationFailureCode::PublicationUncertain)?;
            let parent_path = artifact
                .path
                .parent()
                .ok_or(OperationFailureCode::PublicationUncertain)?;
            if handle_identity(&artifact.directory) != Some(parent_identity)
                || open_directory(parent_path)
                    .ok()
                    .as_ref()
                    .and_then(handle_identity)
                    != Some(parent_identity)
                || validate_file_route(
                    &plan.publication_authority().destination,
                    Some(parent_identity),
                )
                .is_err()
            {
                return Err(OperationFailureCode::PublicationUncertain);
            }
            let observed = open_directory_at(&artifact.directory, &artifact.name)
                .map_err(|_| OperationFailureCode::PublicationUncertain)?;
            if handle_identity(&observed) != Some(identity)
                || path_identity(&artifact.path) != Some(identity)
            {
                return Err(OperationFailureCode::PublicationUncertain);
            }
            let observed_again = open_directory_at(&artifact.directory, &artifact.name)
                .map_err(|_| OperationFailureCode::PublicationUncertain)?;
            if handle_identity(&observed_again) != Some(identity)
                || validate_file_route(
                    &plan.publication_authority().destination,
                    Some(parent_identity),
                )
                .is_err()
            {
                return Err(OperationFailureCode::PublicationUncertain);
            }
        }
    }

    let published_indices = artifacts
        .iter()
        .enumerate()
        .filter_map(|(index, artifact)| {
            (artifact.kind == OwnedArtifactKind::File
                && artifact.role == OperationArtifactRole::PublishedDestination)
                .then_some(index)
        })
        .collect::<Vec<_>>();
    let mut anchored_identities = Vec::new();
    let mut anchored_count = 0;

    loop {
        let mut competitor = None;
        for index in &published_indices {
            let artifact = &artifacts[*index];
            let published_identity = artifact
                .identity
                .ok_or(OperationFailureCode::PublicationUncertain)?;
            let parent_identity = artifact
                .parent_identity
                .ok_or(OperationFailureCode::PublicationUncertain)?;
            if handle_identity(&artifact.directory) != Some(parent_identity) {
                return Err(OperationFailureCode::PublicationUncertain);
            }
            let parent_path = artifact
                .path
                .parent()
                .ok_or(OperationFailureCode::PublicationUncertain)?;
            if open_directory(parent_path)
                .ok()
                .as_ref()
                .and_then(handle_identity)
                != Some(parent_identity)
            {
                return Err(OperationFailureCode::PublicationUncertain);
            }

            let mut current = match open_file_at(&artifact.directory, &artifact.name) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return Err(OperationFailureCode::PublicationUncertain),
            };
            let current_identity =
                handle_identity(&current).ok_or(OperationFailureCode::PublicationUncertain)?;
            if current_identity == published_identity
                || anchored_identities.contains(&current_identity)
            {
                continue;
            }
            let current_length = current
                .metadata()
                .map_err(|_| OperationFailureCode::PublicationUncertain)?
                .len();
            let evidence =
                inspect_file_with_length_and_checkpoint(&mut current, current_length, || {})
                    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
            if evidence.identity != current_identity {
                return Err(OperationFailureCode::PublicationUncertain);
            }
            let directory = artifact
                .directory
                .try_clone()
                .map_err(|_| OperationFailureCode::PublicationUncertain)?;
            competitor = Some((
                directory,
                parent_path.to_path_buf(),
                artifact.name.to_os_string(),
                parent_identity,
                published_identity,
                evidence,
                current,
            ));
            break;
        }

        let Some((
            parent_directory,
            parent_path,
            destination_name,
            parent_identity,
            published_identity,
            observed_evidence,
            held_competitor,
        )) = competitor
        else {
            return Ok(());
        };
        if handle_identity(&parent_directory) != Some(parent_identity) {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        if anchored_count >= MAX_ANCHORED_COMPETITORS {
            return Err(OperationFailureCode::PublicationUncertain);
        }

        let mut private_directory = None;
        for _ in 0..PRIVATE_DIRECTORY_ATTEMPTS {
            let directory_name = random_artifact_name("late-competitor")
                .map_err(|_| OperationFailureCode::PublicationUncertain)?;
            match create_private_stage_directory(
                &parent_directory,
                &parent_path,
                &directory_name,
                artifacts,
                cleanup_artifact_retained,
            ) {
                Ok((directory, identity)) => {
                    private_directory = Some((directory_name, directory, identity));
                    break;
                }
                Err(OperationFailureCode::StalePlan) => continue,
                Err(_) => return Err(OperationFailureCode::PublicationUncertain),
            }
        }
        let Some((private_directory_name, private_directory, private_directory_identity)) =
            private_directory
        else {
            return Err(OperationFailureCode::PublicationUncertain);
        };
        *cleanup_artifact_retained = true;
        let private_directory_index = artifacts.len() - 1;
        let private_directory_path = parent_path.join(&private_directory_name);
        if open_directory_at(&parent_directory, &private_directory_name)
            .ok()
            .as_ref()
            .and_then(handle_identity)
            != Some(private_directory_identity)
        {
            return Err(OperationFailureCode::PublicationUncertain);
        }

        let alias_name = OsString::from("entry");
        // Reserve bookkeeping before linkat. Once it succeeds, register the
        // alias before any observation can fail, keeping unknown evidence unknown.
        let alias_parent = clone_competitor_inventory_directory(&private_directory)
            .map_err(|_| OperationFailureCode::PublicationUncertain)?;
        let alias_parent_identity = private_directory_identity;
        let alias_parent_artifact_id = parent_artifact_id_for_path(
            artifacts,
            &private_directory_path,
            Some(alias_parent_identity),
        );
        checkpoint(ExecutionCheckpoint::BeforeCompetitorLink);
        if hard_link_at(
            &parent_directory,
            &destination_name,
            &private_directory,
            &alias_name,
        )
        .is_err()
        {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        let alias_path = private_directory_path.join(&alias_name);
        let alias_artifact_id = next_artifact_id(artifacts);
        let alias_index = artifacts.len();
        artifacts.push(OwnedArtifact {
            id: alias_artifact_id,
            parent_artifact_id: alias_parent_artifact_id,
            relative_name: PathBuf::from(&alias_name),
            parent_identity: Some(alias_parent_identity),
            directory: alias_parent,
            name: alias_name.clone(),
            path: alias_path,
            identity: None,
            kind: OwnedArtifactKind::File,
            role: OperationArtifactRole::UncertainEntry,
            length: None,
            sha256: None,
            path_identity: None,
            path_length: None,
            keep: false,
        });
        checkpoint(ExecutionCheckpoint::AfterCompetitorLink);

        let mut alias_file = open_file_at(&private_directory, &alias_name).ok();
        let alias_path_identity = alias_file.as_ref().and_then(handle_identity);
        let alias_path_length = alias_file
            .as_ref()
            .and_then(|file| file.metadata().ok())
            .map(|metadata| metadata.len());
        let alias_evidence = match (&mut alias_file, alias_path_length) {
            (Some(file), Some(length)) => {
                inspect_file_with_length_and_checkpoint(file, length, || {}).ok()
            }
            _ => None,
        };
        // Keep the observed descriptor open until the pathname link and alias
        // have both been verified. An open descriptor prevents the observed
        // inode from being reallocated, so equal content on a replacement
        // inode cannot be mistaken for the object observed before `linkat`.
        let held_competitor_identity =
            handle_identity(&held_competitor).ok_or(OperationFailureCode::PublicationUncertain)?;
        if held_competitor_identity != observed_evidence.identity {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        let alias_verified = alias_evidence.as_ref().is_some_and(|evidence| {
            evidence.identity == observed_evidence.identity
                && evidence.snapshot.len == observed_evidence.snapshot.len
                && evidence.sha256 == observed_evidence.sha256
                && Some(evidence.identity) == alias_path_identity
                && evidence.identity != published_identity
                && handle_identity(&held_competitor) == Some(observed_evidence.identity)
        });
        let alias_identity = alias_evidence
            .as_ref()
            .map(|evidence| evidence.identity)
            .or(alias_path_identity);
        let alias_length = alias_evidence
            .as_ref()
            .map(|evidence| evidence.snapshot.len)
            .or(alias_path_length);
        let alias_digest = alias_evidence
            .as_ref()
            .map(|evidence| evidence.sha256)
            .or_else(|| {
                (alias_path_identity == Some(observed_evidence.identity))
                    .then_some(observed_evidence.sha256)
            });
        let alias_artifact = &mut artifacts[alias_index];
        alias_artifact.identity = alias_identity;
        alias_artifact.length = alias_length;
        alias_artifact.sha256 = alias_digest;
        alias_artifact.path_identity = alias_path_identity;
        alias_artifact.path_length = alias_path_length;
        if !alias_verified {
            return Err(OperationFailureCode::PublicationUncertain);
        }

        artifacts[private_directory_index].keep = true;
        artifacts
            .last_mut()
            .ok_or(OperationFailureCode::PublicationUncertain)?
            .keep = true;
        anchored_identities.push(observed_evidence.identity);
        anchored_count += 1;
        checkpoint(ExecutionCheckpoint::AfterCompetitorRetention);
    }
}

#[cfg(target_os = "macos")]
fn clone_competitor_inventory_directory(directory: &File) -> io::Result<File> {
    #[cfg(test)]
    if TEST_COMPETITOR_INVENTORY_DUP_FAILURE.with(|failure| failure.replace(false)) {
        return Err(io::Error::from_raw_os_error(libc::EMFILE));
    }
    directory.try_clone()
}

#[cfg(all(test, target_os = "macos"))]
fn artifact_inventory(
    artifacts: &[OwnedArtifact],
) -> (Vec<OperationArtifact>, Option<OperationFailureCode>) {
    artifact_inventory_with_checkpoint(None, artifacts, &mut |_| {})
}

#[cfg(target_os = "macos")]
fn artifact_inventory_with_checkpoint(
    plan: Option<&OperationPlan>,
    artifacts: &[OwnedArtifact],
    checkpoint: &mut dyn FnMut(ExecutionCheckpoint),
) -> (Vec<OperationArtifact>, Option<OperationFailureCode>) {
    let mut inventory_failure = None;
    let mut operation_artifacts = Vec::with_capacity(artifacts.len() + 1);
    let mut next_synthetic_id = next_artifact_id(artifacts);
    for artifact in artifacts {
        let mut current_entry = match artifact.kind {
            OwnedArtifactKind::File => open_file_at(&artifact.directory, &artifact.name).ok(),
            OwnedArtifactKind::Directory => {
                open_directory_at(&artifact.directory, &artifact.name).ok()
            }
        };
        let current_entry_identity = current_entry.as_ref().and_then(handle_identity);
        let current_entry_length = if artifact.kind == OwnedArtifactKind::File {
            current_entry
                .as_ref()
                .and_then(|entry| entry.metadata().ok())
                .map(|metadata| metadata.len())
        } else {
            None
        };
        let identity_matches = artifact
            .identity
            .zip(current_entry_identity)
            .is_some_and(|(recorded, observed)| recorded == observed);
        let mut refreshed_directory_manifest = if artifact.kind == OwnedArtifactKind::Directory
            && matches!(
                artifact.role,
                OperationArtifactRole::DisplacedDestination
                    | OperationArtifactRole::PublishedDestination
            )
            && identity_matches
        {
            current_entry
                .as_ref()
                .map(|entry| directory_manifest(&artifact.path, entry))
        } else {
            None
        };
        let refreshed_content = if artifact.kind == OwnedArtifactKind::File && identity_matches {
            current_entry.as_mut().map(|entry| {
                let current_length =
                    current_entry_length.ok_or(OperationFailureCode::PublicationUncertain)?;
                if artifact.length != Some(current_length) {
                    return Err(OperationFailureCode::DestinationChanged);
                }
                let evidence =
                    inspect_file_with_length_and_checkpoint(entry, current_length, || {})?;
                if Some(evidence.identity) != artifact.identity {
                    return Err(OperationFailureCode::PublicationUncertain);
                }
                Ok(evidence)
            })
        } else {
            None
        };
        let competing_content =
            if artifact.role == OperationArtifactRole::PublishedDestination && !identity_matches {
                current_entry.as_mut().and_then(|entry| {
                    let length = current_entry_length?;
                    inspect_file_with_length_and_checkpoint(entry, length, || {})
                        .ok()
                        .filter(|evidence| Some(evidence.identity) == current_entry_identity)
                })
            } else {
                None
            };
        if artifact.role == OperationArtifactRole::PublishedDestination {
            checkpoint(ExecutionCheckpoint::AfterPublishedDestinationContentInspection);
        }
        let inspected_entry = match artifact.kind {
            OwnedArtifactKind::File => open_file_at(&artifact.directory, &artifact.name).ok(),
            OwnedArtifactKind::Directory => {
                open_directory_at(&artifact.directory, &artifact.name).ok()
            }
        };
        let inspected_entry_length = if artifact.kind == OwnedArtifactKind::File {
            inspected_entry
                .as_ref()
                .and_then(|entry| entry.metadata().ok())
                .map(|metadata| metadata.len())
        } else {
            None
        };
        let extraction_published_directory = plan.is_some_and(|plan| {
            plan.extraction.is_some()
                && artifact.kind == OwnedArtifactKind::Directory
                && artifact.role == OperationArtifactRole::PublishedDestination
                && artifact.path == plan.publication_authority().destination.path
                && artifact.name == plan.publication_authority().destination.name
        });
        if extraction_published_directory {
            let exact_tree_matches = plan
                .and_then(|plan| plan.extraction.as_ref())
                .zip(inspected_entry.as_ref())
                .is_some_and(|(extraction, bundle)| {
                    artifact.identity == handle_identity(bundle)
                        && extraction::validate_published_bundle_tree(bundle, extraction).is_ok()
                });
            if !exact_tree_matches {
                refreshed_directory_manifest = None;
            }
        }
        // Reopen after exact tree validation so identity and route checks use a
        // fresh child lookup through the held parent directory.
        let post_inspection_entry = if extraction_published_directory {
            open_directory_at(&artifact.directory, &artifact.name).ok()
        } else {
            inspected_entry
        };
        let post_inspection_entry_identity =
            post_inspection_entry.as_ref().and_then(handle_identity);
        let post_inspection_entry_length = if artifact.kind == OwnedArtifactKind::File {
            post_inspection_entry
                .as_ref()
                .and_then(|entry| entry.metadata().ok())
                .map(|metadata| metadata.len())
        } else {
            inspected_entry_length
        };
        let path_stable_after_inspection = current_entry_identity == post_inspection_entry_identity
            && current_entry_length == post_inspection_entry_length;
        let refreshed_identity_alias =
            if artifact.kind == OwnedArtifactKind::File && !identity_matches {
                artifact
                    .identity
                    .and_then(|identity| refresh_owned_file_identity(artifacts, identity))
            } else {
                None
            };
        let parent_path_identity = artifact
            .path
            .parent()
            .and_then(|path| open_directory(path).ok())
            .as_ref()
            .and_then(handle_identity);
        let parent_identity_matches = artifact
            .parent_identity
            .zip(parent_path_identity)
            .map(|(recorded, observed)| recorded == observed);
        let parent_path_verified = parent_identity_matches == Some(true);
        let extraction_published_directory_route_verified = plan
            .filter(|plan| plan.extraction.is_some())
            .filter(|_| {
                artifact.kind == OwnedArtifactKind::Directory
                    && artifact.role == OperationArtifactRole::PublishedDestination
            })
            .is_none_or(|plan| {
                artifact.path == plan.publication_authority().destination.path
                    && artifact.name == plan.publication_authority().destination.name
                    && artifact.identity == post_inspection_entry_identity
                    && parent_path_verified
                    && artifact.parent_identity.is_some_and(|parent_identity| {
                        validate_file_route(
                            &plan.publication_authority().destination,
                            Some(parent_identity),
                        )
                        .is_ok()
                            && path_identity(&plan.publication_authority().destination.path)
                                == artifact.identity
                    })
            });
        let retained_uncertain_entry_verified = artifact.role
            != OperationArtifactRole::UncertainEntry
            || !artifact.keep
            || (parent_path_verified
                && identity_matches
                && path_stable_after_inspection
                && current_entry_length == artifact.length
                && matches!(
                    refreshed_content.as_ref(),
                    Some(Ok(evidence))
                        if Some(evidence.identity) == artifact.identity
                            && Some(evidence.snapshot.len) == artifact.length
                            && Some(evidence.sha256) == artifact.sha256
                ));
        let classification = if !path_stable_after_inspection
            || !extraction_published_directory_route_verified
        {
            Some(OperationFailureCode::PublicationUncertain)
        } else {
            match artifact.role {
                OperationArtifactRole::DisplacedDestination => {
                    if artifact.kind == OwnedArtifactKind::Directory {
                        if !identity_matches {
                            Some(OperationFailureCode::PublicationUncertain)
                        } else {
                            match refreshed_directory_manifest.as_ref() {
                                Some(Ok(manifest)) if Some(*manifest) == artifact.sha256 => None,
                                Some(Ok(_)) => Some(OperationFailureCode::DestinationChanged),
                                Some(Err(OperationFailureCode::DestinationChanged)) => {
                                    Some(OperationFailureCode::DestinationChanged)
                                }
                                Some(Err(_)) | None => {
                                    Some(OperationFailureCode::PublicationUncertain)
                                }
                            }
                        }
                    } else if !identity_matches || current_entry_length.is_none() {
                        Some(OperationFailureCode::PublicationUncertain)
                    } else if current_entry_length != artifact.length {
                        Some(OperationFailureCode::DestinationChanged)
                    } else {
                        match refreshed_content.as_ref() {
                            Some(Ok(evidence)) if Some(evidence.sha256) != artifact.sha256 => {
                                Some(OperationFailureCode::DestinationChanged)
                            }
                            Some(Ok(_)) => None,
                            Some(Err(OperationFailureCode::SourceChanged))
                            | Some(Err(OperationFailureCode::DestinationChanged)) => {
                                Some(OperationFailureCode::DestinationChanged)
                            }
                            Some(Err(_)) | None => Some(OperationFailureCode::PublicationUncertain),
                        }
                    }
                }
                OperationArtifactRole::PublishedDestination => {
                    let planned_output_still_matches = match artifact.kind {
                        OwnedArtifactKind::File => {
                            identity_matches
                                && current_entry_length == artifact.length
                                && matches!(
                                    refreshed_content.as_ref(),
                                    Some(Ok(evidence)) if Some(evidence.sha256) == artifact.sha256
                                )
                        }
                        OwnedArtifactKind::Directory => {
                            identity_matches
                                && matches!(
                                    refreshed_directory_manifest.as_ref(),
                                    Some(Ok(manifest)) if Some(*manifest) == artifact.sha256
                                )
                        }
                    };
                    (!planned_output_still_matches)
                        .then_some(OperationFailureCode::PublicationUncertain)
                }
                OperationArtifactRole::UncertainEntry
                    if artifact.keep && !retained_uncertain_entry_verified =>
                {
                    Some(OperationFailureCode::PublicationUncertain)
                }
                OperationArtifactRole::UncertainEntry => None,
                _ => None,
            }
        };
        inventory_failure = classification
            .filter(|failure| *failure == OperationFailureCode::PublicationUncertain)
            .or(inventory_failure)
            .or(classification);
        let (length, sha256) = if artifact.kind == OwnedArtifactKind::File {
            if identity_matches {
                (
                    current_entry_length,
                    refreshed_content
                        .as_ref()
                        .and_then(|result| result.as_ref().ok())
                        .map(|evidence| evidence.sha256),
                )
            } else {
                refreshed_identity_alias.unwrap_or((None, None))
            }
        } else {
            (
                None,
                refreshed_directory_manifest
                    .as_ref()
                    .and_then(|result| result.as_ref().ok())
                    .copied(),
            )
        };
        operation_artifacts.push(OperationArtifact {
            artifact_id: artifact.id,
            parent_artifact_id: artifact.parent_artifact_id,
            relative_name: artifact.relative_name.clone(),
            parent_device: artifact.parent_identity.map(FileIdentity::device),
            parent_inode: artifact.parent_identity.map(FileIdentity::inode),
            parent_identity_matches,
            role: artifact.role,
            path: artifact.path.clone(),
            device: artifact.identity.map(FileIdentity::device),
            inode: artifact.identity.map(FileIdentity::inode),
            length,
            sha256,
            recorded_length: artifact.length,
            recorded_sha256: artifact.sha256,
            path_identity_matches: parent_path_verified
                .then(|| {
                    artifact
                        .identity
                        .zip(post_inspection_entry_identity)
                        .map(|(recorded, observed)| recorded == observed)
                })
                .flatten(),
            path_device: parent_path_verified
                .then(|| post_inspection_entry_identity.map(FileIdentity::device))
                .flatten(),
            path_inode: parent_path_verified
                .then(|| post_inspection_entry_identity.map(FileIdentity::inode))
                .flatten(),
            path_length: parent_path_verified
                .then_some(post_inspection_entry_length)
                .flatten(),
            retained: artifact.keep
                && (artifact.role != OperationArtifactRole::UncertainEntry
                    || retained_uncertain_entry_verified),
        });

        if artifact.role == OperationArtifactRole::PublishedDestination
            && !identity_matches
            && path_stable_after_inspection
        {
            let already_inventoried = artifacts.iter().any(|candidate| {
                candidate.role == OperationArtifactRole::UncertainEntry
                    && candidate.path == artifact.path
                    && candidate.identity == post_inspection_entry_identity
            });
            if !already_inventoried && post_inspection_entry_identity.is_some() {
                let observed = competing_content.as_ref();
                if observed.is_none() {
                    inventory_failure = Some(OperationFailureCode::PublicationUncertain);
                }
                operation_artifacts.push(OperationArtifact {
                    artifact_id: next_synthetic_id,
                    parent_artifact_id: artifact.parent_artifact_id,
                    relative_name: artifact.relative_name.clone(),
                    parent_device: artifact.parent_identity.map(FileIdentity::device),
                    parent_inode: artifact.parent_identity.map(FileIdentity::inode),
                    parent_identity_matches,
                    role: OperationArtifactRole::UncertainEntry,
                    path: artifact.path.clone(),
                    device: post_inspection_entry_identity.map(FileIdentity::device),
                    inode: post_inspection_entry_identity.map(FileIdentity::inode),
                    length: observed
                        .map(|evidence| evidence.snapshot.len)
                        .or(post_inspection_entry_length),
                    sha256: observed.map(|evidence| evidence.sha256),
                    recorded_length: observed
                        .map(|evidence| evidence.snapshot.len)
                        .or(post_inspection_entry_length),
                    recorded_sha256: observed.map(|evidence| evidence.sha256),
                    path_identity_matches: parent_path_verified
                        .then(|| post_inspection_entry_identity.map(|_| true))
                        .flatten(),
                    path_device: parent_path_verified
                        .then(|| post_inspection_entry_identity.map(FileIdentity::device))
                        .flatten(),
                    path_inode: parent_path_verified
                        .then(|| post_inspection_entry_identity.map(FileIdentity::inode))
                        .flatten(),
                    path_length: parent_path_verified
                        .then_some(post_inspection_entry_length)
                        .flatten(),
                    retained: false,
                });
                next_synthetic_id = next_synthetic_id.saturating_add(1);
            }
        }
    }
    (operation_artifacts, inventory_failure)
}

#[cfg(target_os = "macos")]
fn refresh_owned_file_identity(
    artifacts: &[OwnedArtifact],
    identity: FileIdentity,
) -> Option<(Option<u64>, Option<Sha256Digest>)> {
    let mut observed_length = None;
    for alias in artifacts.iter().filter(|artifact| {
        artifact.kind == OwnedArtifactKind::File && artifact.identity == Some(identity)
    }) {
        let Ok(mut file) = open_file_at(&alias.directory, &alias.name) else {
            continue;
        };
        if handle_identity(&file) != Some(identity) {
            continue;
        }
        let Some(length) = file.metadata().ok().map(|metadata| metadata.len()) else {
            continue;
        };
        observed_length = Some(length);
        if alias.length != Some(length) {
            continue;
        }
        if let Ok(evidence) = inspect_file_with_length_and_checkpoint(&mut file, length, || {})
            && evidence.identity == identity
        {
            return Some((Some(evidence.snapshot.len), Some(evidence.sha256)));
        }
    }
    observed_length.map(|length| (Some(length), None))
}

#[cfg(target_os = "macos")]
fn next_artifact_id(artifacts: &[OwnedArtifact]) -> u64 {
    artifacts
        .iter()
        .map(|artifact| artifact.id)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

#[cfg(target_os = "macos")]
fn parent_artifact_id_for_path(
    artifacts: &[OwnedArtifact],
    path: &Path,
    identity: Option<FileIdentity>,
) -> Option<u64> {
    artifacts
        .iter()
        .find(|artifact| {
            artifact.kind == OwnedArtifactKind::Directory
                && artifact.path == path
                && artifact.identity == identity
        })
        .map(|artifact| artifact.id)
}

/// Holds the validated paths and staging evidence needed during publication.
#[cfg(target_os = "macos")]
struct PublicationContext<'a> {
    plan: &'a OperationPlan,
    source_directory: &'a File,
    destination_directory: &'a File,
    destination_artifact_directory: File,
    destination_lock: &'a DestinationLock,
    destination_parent_identity: FileIdentity,
    stage_directory: &'a File,
    workspace_runtime_identity: Option<FileIdentity>,
    stage_name: &'a OsStr,
    stage_identity: FileIdentity,
    staged: &'a FileEvidence,
    session: &'a OperationSession,
    backup_name: Option<&'a OsStr>,
    checkpoint: &'a mut dyn FnMut(ExecutionCheckpoint),
    milestones: &'a mut Vec<OperationMilestone>,
    artifacts: &'a mut Vec<OwnedArtifact>,
    cleanup_artifact_retained: &'a mut bool,
}

/// Immutable evidence and handles shared by both final pre-promotion checks.
#[cfg(target_os = "macos")]
struct PromotionValidation<'a> {
    plan: &'a OperationPlan,
    workspace_runtime_identity: Option<FileIdentity>,
    destination_directory: &'a File,
    destination_lock: &'a DestinationLock,
    destination_parent_identity: FileIdentity,
    stage_directory: &'a File,
    stage_name: &'a OsStr,
    stage_identity: FileIdentity,
    staged: &'a FileEvidence,
}

#[cfg(target_os = "macos")]
fn validate_promotion_operands(
    validation: &PromotionValidation<'_>,
) -> Result<(), OperationFailureCode> {
    let plan = validation.plan;
    let workspace_runtime_identity = validation.workspace_runtime_identity;
    let destination_directory = validation.destination_directory;
    let destination_lock = validation.destination_lock;
    let destination_parent_identity = validation.destination_parent_identity;
    let stage_directory = validation.stage_directory;
    let stage_name = validation.stage_name;
    let stage_identity = validation.stage_identity;
    let staged = validation.staged;
    validate_directory_route(
        &plan.publication_authority().workspace,
        workspace_runtime_identity,
    )
    .map_err(|_| OperationFailureCode::StalePlan)?;

    let stage_directory_name = plan
        .publication_authority()
        .stage_directory_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let stage_directory_path = plan
        .publication_authority()
        .workspace
        .path
        .join(stage_directory_name);
    let named_stage_directory = open_directory(&stage_directory_path)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    if handle_identity(&named_stage_directory) != handle_identity(stage_directory) {
        return Err(OperationFailureCode::ValidationFailed);
    }

    let current_stage = open_file_at(stage_directory, stage_name)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    let current_stage_length = current_stage
        .metadata()
        .map_err(|_| OperationFailureCode::ValidationFailed)?
        .len();
    if handle_identity(&current_stage) != Some(stage_identity)
        || current_stage_length != staged.snapshot.len
    {
        return Err(OperationFailureCode::ValidationFailed);
    }

    // Check the marker last so this path check is adjacent to the promotion syscall.
    validate_destination_lock(
        destination_lock,
        destination_directory,
        plan,
        destination_parent_identity,
    )
}

#[cfg(target_os = "macos")]
fn revalidate_before_promotion(
    validation: &PromotionValidation<'_>,
    source_directory: &File,
    session: &OperationSession,
    checkpoint: &mut dyn FnMut(ExecutionCheckpoint),
) -> Result<(), OperationFailureCode> {
    let plan = validation.plan;
    let workspace_runtime_identity = validation.workspace_runtime_identity;
    let destination_directory = validation.destination_directory;
    let destination_lock = validation.destination_lock;
    let destination_parent_identity = validation.destination_parent_identity;
    let stage_directory = validation.stage_directory;
    let stage_name = validation.stage_name;
    let stage_identity = validation.stage_identity;
    let staged = validation.staged;
    validate_destination_lock(
        destination_lock,
        destination_directory,
        plan,
        destination_parent_identity,
    )?;
    validate_plan_routes(
        plan,
        workspace_runtime_identity,
        Some(destination_parent_identity),
    )?;
    verify_source_entry_with_checkpoint(plan, source_directory, Some(session), || {
        checkpoint(if plan.xci_trim.is_some() {
            ExecutionCheckpoint::XciTrimFinalSourceHashChunk
        } else {
            ExecutionCheckpoint::FinalValidationHashChunk
        });
    })?;
    ensure_destination_baseline_with_checkpoint(plan, destination_directory, || {
        checkpoint(ExecutionCheckpoint::FinalValidationHashChunk);
    })?;

    let stage_directory_name = plan
        .publication_authority()
        .stage_directory_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let stage_directory_path = plan
        .publication_authority()
        .workspace
        .path
        .join(stage_directory_name);
    let named_stage_directory = open_directory(&stage_directory_path)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    if handle_identity(&named_stage_directory) != handle_identity(stage_directory) {
        return Err(OperationFailureCode::ValidationFailed);
    }
    let mut current_stage = open_file_at(stage_directory, stage_name)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    let observed = inspect_file_for_execution(
        plan,
        &mut current_stage,
        session,
        OperationFailureCode::ValidationFailed,
        || {
            checkpoint(if plan.xci_trim.is_some() {
                ExecutionCheckpoint::XciTrimFinalStagedHashChunk
            } else {
                ExecutionCheckpoint::FinalValidationHashChunk
            });
        },
    )?;
    if observed.identity != stage_identity
        || observed.snapshot.len != staged.snapshot.len
        || observed.sha256 != staged.sha256
        || observed != *staged
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn record_published_destination(
    plan: &OperationPlan,
    destination_directory: File,
    stage_identity: FileIdentity,
    staged: &FileEvidence,
    artifacts: &mut Vec<OwnedArtifact>,
) -> Result<(), OperationFailureCode> {
    let observed_file = open_file_at(
        &destination_directory,
        &plan.publication_authority().destination.name,
    )
    .ok();
    let observed_length = observed_file
        .as_ref()
        .and_then(|file| file.metadata().ok())
        .map(|metadata| metadata.len());
    let observed_identity = observed_file.as_ref().and_then(handle_identity);
    let evidence = observed_file.as_ref().and_then(|file| {
        (observed_length == Some(staged.snapshot.len))
            .then(|| {
                let mut file = file.try_clone().ok()?;
                inspect_file_with_length_and_checkpoint(&mut file, staged.snapshot.len, || {}).ok()
            })
            .flatten()
    });
    let published = evidence.as_ref().is_some_and(|observed| {
        observed.identity == stage_identity
            && observed.snapshot.len == staged.snapshot.len
            && observed.sha256 == staged.sha256
    });
    let identity = evidence
        .as_ref()
        .map(|observed| observed.identity)
        .or(observed_identity);
    let length = evidence
        .as_ref()
        .map(|observed| observed.snapshot.len)
        .or(observed_length);
    let parent_identity = handle_identity(&destination_directory);
    if published
        && artifacts.iter().any(|artifact| {
            artifact.role == OperationArtifactRole::PublishedDestination
                && artifact.path == plan.publication_authority().destination.path
        })
    {
        return Ok(());
    }
    let id = next_artifact_id(artifacts);
    let parent_artifact_id = parent_artifact_id_for_path(
        artifacts,
        &plan.publication_authority().destination.parent,
        parent_identity,
    );
    artifacts.push(OwnedArtifact {
        id,
        parent_artifact_id,
        relative_name: PathBuf::from(&plan.publication_authority().destination.name),
        parent_identity,
        directory: destination_directory,
        name: plan.publication_authority().destination.name.clone(),
        path: plan.publication_authority().destination.path.clone(),
        identity,
        kind: OwnedArtifactKind::File,
        role: if published {
            OperationArtifactRole::PublishedDestination
        } else {
            OperationArtifactRole::UncertainEntry
        },
        length,
        sha256: evidence.as_ref().map(|observed| observed.sha256),
        path_identity: identity,
        path_length: length,
        keep: true,
    });
    if published {
        Ok(())
    } else {
        Err(OperationFailureCode::PublicationUncertain)
    }
}

#[cfg(target_os = "macos")]
fn register_published_destination(
    plan: &OperationPlan,
    directory: File,
    stage_identity: FileIdentity,
    staged: &FileEvidence,
    artifacts: &mut Vec<OwnedArtifact>,
) {
    let parent_identity = handle_identity(&directory);
    let id = next_artifact_id(artifacts);
    let parent_artifact_id = parent_artifact_id_for_path(
        artifacts,
        &plan.publication_authority().destination.parent,
        parent_identity,
    );
    artifacts.push(OwnedArtifact {
        id,
        parent_artifact_id,
        relative_name: PathBuf::from(&plan.publication_authority().destination.name),
        parent_identity,
        directory,
        name: plan.publication_authority().destination.name.clone(),
        path: plan.publication_authority().destination.path.clone(),
        identity: Some(stage_identity),
        kind: OwnedArtifactKind::File,
        role: OperationArtifactRole::PublishedDestination,
        length: Some(staged.snapshot.len),
        sha256: Some(staged.sha256),
        path_identity: Some(stage_identity),
        path_length: Some(staged.snapshot.len),
        keep: true,
    });
}

#[cfg(target_os = "macos")]
fn record_published_content_directory(
    plan: &OperationPlan,
    destination_directory: &File,
    expected_identity: FileIdentity,
    expected_manifest: Sha256Digest,
    artifacts: &mut Vec<OwnedArtifact>,
) -> Result<u64, OperationFailureCode> {
    let directory = open_directory_at(
        destination_directory,
        &plan.publication_authority().destination.name,
    )
    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let identity = handle_identity(&directory).ok_or(OperationFailureCode::PublicationUncertain)?;
    let manifest =
        directory_manifest(&plan.publication_authority().destination.path, &directory).ok();
    let published = identity == expected_identity && manifest == Some(expected_manifest);
    let parent_identity = handle_identity(destination_directory);
    let id = next_artifact_id(artifacts);
    let parent_artifact_id = parent_artifact_id_for_path(
        artifacts,
        &plan.publication_authority().destination.parent,
        parent_identity,
    );
    artifacts.push(OwnedArtifact {
        id,
        parent_artifact_id,
        relative_name: PathBuf::from(&plan.publication_authority().destination.name),
        parent_identity,
        directory: destination_directory
            .try_clone()
            .map_err(|_| OperationFailureCode::PublicationUncertain)?,
        name: plan.publication_authority().destination.name.clone(),
        path: plan.publication_authority().destination.path.clone(),
        identity: Some(identity),
        kind: OwnedArtifactKind::Directory,
        role: if published {
            OperationArtifactRole::PublishedDestination
        } else {
            OperationArtifactRole::UncertainEntry
        },
        length: None,
        sha256: manifest,
        path_identity: Some(identity),
        path_length: None,
        keep: true,
    });
    if published {
        Ok(id)
    } else {
        Err(OperationFailureCode::PublicationUncertain)
    }
}

#[cfg(target_os = "macos")]
fn ensure_published_content_directory_route(
    plan: &OperationPlan,
    destination_parent_identity: FileIdentity,
    expected_identity: FileIdentity,
    expected_manifest: Sha256Digest,
) -> Result<(), OperationFailureCode> {
    validate_file_route(
        &plan.publication_authority().destination,
        Some(destination_parent_identity),
    )
    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let parent = open_directory(&plan.publication_authority().destination.parent)
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    verify_directory_identity(&parent, destination_parent_identity)
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let directory = open_directory_at(&parent, &plan.publication_authority().destination.name)
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    if handle_identity(&directory) != Some(expected_identity)
        || directory_manifest(&plan.publication_authority().destination.path, &directory)
            .map_err(|_| OperationFailureCode::PublicationUncertain)?
            != expected_manifest
    {
        return Err(OperationFailureCode::PublicationUncertain);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn recovery_output_artifact(
    plan: &OperationPlan,
    stage_directory: &File,
    name: &OsStr,
    identity: FileIdentity,
    staged: &FileEvidence,
    artifacts: &[OwnedArtifact],
) -> Result<OwnedArtifact, OperationFailureCode> {
    let directory = stage_directory
        .try_clone()
        .map_err(|_| OperationFailureCode::WriteFailed)?;
    let parent_identity =
        handle_identity(stage_directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let stage_directory_name = plan
        .publication_authority()
        .stage_directory_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let path = plan
        .publication_authority()
        .workspace
        .path
        .join(stage_directory_name)
        .join(name);
    Ok(OwnedArtifact {
        id: next_artifact_id(artifacts),
        parent_artifact_id: parent_artifact_id_for_path(
            artifacts,
            path.parent().ok_or(OperationFailureCode::UnsafePath)?,
            Some(parent_identity),
        ),
        relative_name: PathBuf::from(name),
        parent_identity: Some(parent_identity),
        directory,
        name: name.to_os_string(),
        path,
        identity: Some(identity),
        kind: OwnedArtifactKind::File,
        role: OperationArtifactRole::StagedOutput,
        length: Some(staged.snapshot.len),
        sha256: Some(staged.sha256),
        path_identity: Some(identity),
        path_length: Some(staged.snapshot.len),
        keep: true,
    })
}

#[cfg(target_os = "macos")]
struct DestinationCompetitorEvidence {
    identity: Option<FileIdentity>,
    length: Option<u64>,
    sha256: Option<Sha256Digest>,
    path_identity: Option<FileIdentity>,
    path_length: Option<u64>,
}

#[cfg(target_os = "macos")]
fn destination_competitor_artifact(
    plan: &OperationPlan,
    artifacts: &[OwnedArtifact],
    directory: File,
    parent_identity: FileIdentity,
    evidence: DestinationCompetitorEvidence,
) -> OwnedArtifact {
    let parent_artifact_id = parent_artifact_id_for_path(
        artifacts,
        &plan.publication_authority().destination.parent,
        Some(parent_identity),
    );
    OwnedArtifact {
        id: next_artifact_id(artifacts),
        parent_artifact_id,
        relative_name: PathBuf::from(&plan.publication_authority().destination.name),
        parent_identity: Some(parent_identity),
        directory,
        name: plan.publication_authority().destination.name.clone(),
        path: plan.publication_authority().destination.path.clone(),
        identity: evidence.identity,
        kind: OwnedArtifactKind::File,
        role: OperationArtifactRole::UncertainEntry,
        length: evidence.length,
        sha256: evidence.sha256,
        path_identity: evidence.path_identity,
        path_length: evidence.path_length,
        keep: true,
    }
}

#[cfg(target_os = "macos")]
struct CapturedDestinationCompetitor {
    artifact: OwnedArtifact,
    evidence_verified: bool,
}

#[cfg(target_os = "macos")]
fn capture_current_destination_competitor(
    plan: &OperationPlan,
    destination_parent_identity: Option<FileIdentity>,
    artifacts: &[OwnedArtifact],
    _checkpoint: &mut dyn FnMut(ExecutionCheckpoint),
) -> Result<Option<CapturedDestinationCompetitor>, OperationFailureCode> {
    let Some(destination_parent_identity) = destination_parent_identity else {
        return Ok(None);
    };
    let directory = open_destination_parent_on_current_route(plan, destination_parent_identity)
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let parent_identity =
        handle_identity(&directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let artifact_directory = directory
        .try_clone()
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    #[cfg(test)]
    _checkpoint(ExecutionCheckpoint::DestinationCompetitorBeforeOpen);
    let mut file = match open_file_at(&directory, &plan.publication_authority().destination.name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // EEXIST proved a competitor existed; retain path-only uncertainty without inventing bytes.
            return Ok(Some(CapturedDestinationCompetitor {
                artifact: destination_competitor_artifact(
                    plan,
                    artifacts,
                    artifact_directory,
                    parent_identity,
                    DestinationCompetitorEvidence {
                        identity: None,
                        length: None,
                        sha256: None,
                        path_identity: None,
                        path_length: None,
                    },
                ),
                evidence_verified: false,
            }));
        }
        Err(_) => {
            return Ok(Some(CapturedDestinationCompetitor {
                artifact: destination_competitor_artifact(
                    plan,
                    artifacts,
                    artifact_directory,
                    parent_identity,
                    DestinationCompetitorEvidence {
                        identity: None,
                        length: None,
                        sha256: None,
                        path_identity: None,
                        path_length: None,
                    },
                ),
                evidence_verified: false,
            }));
        }
    };
    let identity = handle_identity(&file);
    let length = file.metadata().ok().map(|metadata| metadata.len());
    let mut first_evidence = match (identity, length) {
        (Some(_), Some(length)) => {
            inspect_file_with_length_and_checkpoint(&mut file, length, || {}).ok()
        }
        _ => None,
    };
    #[cfg(test)]
    _checkpoint(ExecutionCheckpoint::DestinationCompetitorFirstRead);

    let mut evidence_verified = false;
    if let (Some(expected_identity), Some(expected_length), Some(expected)) =
        (identity, length, first_evidence.as_ref())
    {
        let second = open_file_at(&directory, &plan.publication_authority().destination.name)
            .and_then(|mut second| {
                if handle_identity(&second) != Some(expected_identity) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "destination identity changed after first inspection",
                    ));
                }
                let second =
                    inspect_file_with_length_and_checkpoint(&mut second, expected_length, || {})
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "destination content could not be revalidated",
                            )
                        })?;
                if second != *expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "destination content changed after first inspection",
                    ));
                }
                let final_entry =
                    open_file_at(&directory, &plan.publication_authority().destination.name)?;
                if handle_identity(&final_entry) != Some(expected_identity)
                    || final_entry.metadata()?.len() != expected_length
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "destination entry changed after content inspection",
                    ));
                }
                Ok(())
            });
        evidence_verified = second.is_ok();
    }

    let recorded = if evidence_verified {
        first_evidence.take()
    } else {
        None
    };
    let artifact = destination_competitor_artifact(
        plan,
        artifacts,
        artifact_directory,
        parent_identity,
        DestinationCompetitorEvidence {
            identity,
            length,
            sha256: recorded.as_ref().map(|evidence| evidence.sha256),
            path_identity: if evidence_verified { identity } else { None },
            path_length: if evidence_verified { length } else { None },
        },
    );
    Ok(Some(CapturedDestinationCompetitor {
        artifact,
        evidence_verified,
    }))
}

#[cfg(target_os = "macos")]
struct DestinationLock {
    _file: File,
    marker_name: OsString,
    marker_identity: FileIdentity,
    parent_identity: FileIdentity,
    parent_path: PathBuf,
}

#[cfg(target_os = "macos")]
impl Drop for DestinationLock {
    fn drop(&mut self) {
        while let Err(error) = fs2::FileExt::unlock(&self._file) {
            if error.kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn publish_new(context: PublicationContext<'_>) -> Result<OperationOutcome, OperationFailureCode> {
    let PublicationContext {
        plan,
        source_directory,
        destination_directory,
        destination_artifact_directory,
        destination_lock,
        destination_parent_identity,
        stage_directory,
        workspace_runtime_identity,
        stage_name,
        stage_identity,
        staged,
        session,
        backup_name: _,
        checkpoint,
        milestones,
        artifacts,
        cleanup_artifact_retained,
    } = context;
    ensure_destination_baseline_with_checkpoint(plan, destination_directory, || {
        checkpoint(ExecutionCheckpoint::FinalValidationHashChunk);
    })?;
    let mut current_stage = open_file_at(stage_directory, stage_name)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    verify_file_evidence_for_execution(
        plan,
        &mut current_stage,
        staged,
        Some(session),
        OperationFailureCode::ValidationFailed,
        || {
            checkpoint(if plan.xci_trim.is_some() {
                ExecutionCheckpoint::XciTrimFinalStagedHashChunk
            } else {
                ExecutionCheckpoint::FinalValidationHashChunk
            });
        },
    )?;
    checkpoint(ExecutionCheckpoint::AfterFinalDestinationValidation);
    check_cancelled(session)?;
    verify_source_entry_with_checkpoint(plan, source_directory, Some(session), || {
        checkpoint(if plan.xci_trim.is_some() {
            ExecutionCheckpoint::XciTrimFinalSourceHashChunk
        } else {
            ExecutionCheckpoint::FinalValidationHashChunk
        });
    })?;
    checkpoint(ExecutionCheckpoint::AfterFinalSourceValidation);
    validate_destination_lock(
        destination_lock,
        destination_directory,
        plan,
        destination_parent_identity,
    )?;
    let publication_inventory_directory = destination_artifact_directory
        .try_clone()
        .map_err(|_| OperationFailureCode::PublicationFailed)?;
    checkpoint(ExecutionCheckpoint::BeforeAtomicPromotion);
    let promotion = PromotionValidation {
        plan,
        workspace_runtime_identity,
        destination_directory,
        destination_lock,
        destination_parent_identity,
        stage_directory,
        stage_name,
        stage_identity,
        staged,
    };
    revalidate_before_promotion(&promotion, source_directory, session, checkpoint)?;
    if !session
        .begin_promotion()
        .map_err(|_| OperationFailureCode::SessionUnavailable)?
    {
        return Err(OperationFailureCode::Cancelled);
    }
    checkpoint(ExecutionCheckpoint::AtomicPromotionStarted);
    if let Err(failure) = validate_promotion_operands(&promotion) {
        return Err(match session.finish_promotion() {
            Ok(()) => failure,
            Err(session_failure) => session_failure,
        });
    }
    let link_result = hard_link_at(
        stage_directory,
        stage_name,
        destination_directory,
        &plan.publication_authority().destination.name,
    );
    if link_result.is_ok() {
        milestones.push(OperationMilestone::Published);
        session.record_milestone(OperationMilestone::Published);
        register_published_destination(
            plan,
            publication_inventory_directory,
            stage_identity,
            staged,
            artifacts,
        );
    }
    if session.finish_promotion().is_err() {
        return Err(if link_result.is_ok() {
            OperationFailureCode::PublicationUncertain
        } else {
            OperationFailureCode::SessionUnavailable
        });
    }
    if let Err(error) = link_result {
        if let Some(code) = no_clobber_link_error_code(&error) {
            return Err(code);
        }
        let destination_exists = inspect_destination(
            destination_directory,
            &plan.publication_authority().destination.name,
        )
        .ok()
        .flatten()
        .is_some();
        return Err(no_clobber_link_failure(&error, destination_exists));
    }
    checkpoint(ExecutionCheckpoint::AfterNoClobberLinkBeforeEvidence);
    if record_published_destination(
        plan,
        destination_artifact_directory,
        stage_identity,
        staged,
        artifacts,
    )
    .is_err()
    {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }
    checkpoint(ExecutionCheckpoint::AfterPromotion);
    let validation = validate_published_file(
        destination_directory,
        &plan.publication_authority().destination.name,
        stage_identity,
        staged,
    );
    if validation.is_err() {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }
    if verify_source_entry(plan, source_directory).is_err() {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }
    if validate_published_file(
        destination_directory,
        &plan.publication_authority().destination.name,
        stage_identity,
        staged,
    )
    .is_err()
    {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }
    if verify_source_entry(plan, source_directory).is_err() {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }
    if verify_published_destination_on_current_route(
        plan,
        destination_parent_identity,
        stage_identity,
        staged,
    )
    .is_err()
    {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }
    Ok(OperationOutcome::Copied)
}

#[cfg(target_os = "macos")]
fn publish_replacement(
    context: PublicationContext<'_>,
) -> Result<OperationOutcome, OperationFailureCode> {
    let PublicationContext {
        plan,
        source_directory,
        destination_directory,
        destination_artifact_directory,
        destination_lock,
        destination_parent_identity,
        stage_directory,
        workspace_runtime_identity,
        stage_name,
        stage_identity,
        staged,
        session,
        backup_name,
        checkpoint,
        milestones,
        artifacts,
        cleanup_artifact_retained,
    } = context;
    let recovery_name = plan
        .publication_authority()
        .published_recovery_name
        .as_deref()
        .ok_or(OperationFailureCode::StalePlan)?;
    let recovery_artifact = recovery_output_artifact(
        plan,
        stage_directory,
        recovery_name,
        stage_identity,
        staged,
        artifacts,
    )?;
    hard_link_at(stage_directory, stage_name, stage_directory, recovery_name)
        .map_err(|_| OperationFailureCode::PublicationFailed)?;
    artifacts.push(recovery_artifact);
    *cleanup_artifact_retained = true;
    let mut stage_after_recovery = open_file_at(stage_directory, stage_name)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    let stage_after_recovery = inspect_file(&mut stage_after_recovery)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    if stage_after_recovery.identity != stage_identity
        || stage_after_recovery.snapshot.len != staged.snapshot.len
        || stage_after_recovery.sha256 != staged.sha256
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    let staged = &stage_after_recovery;
    let expected_destination = plan
        .publication_authority()
        .destination_baseline
        .as_ref()
        .ok_or(OperationFailureCode::UnsupportedCapability)?;
    qualify_rename_swap(destination_directory)?;
    ensure_destination_baseline_with_checkpoint(plan, destination_directory, || {
        checkpoint(ExecutionCheckpoint::FinalValidationHashChunk);
    })?;
    let mut current_stage = open_file_at(stage_directory, stage_name)
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    verify_file_evidence_with_checkpoint(&mut current_stage, staged, || {
        checkpoint(ExecutionCheckpoint::FinalValidationHashChunk);
    })
    .map_err(|_| OperationFailureCode::ValidationFailed)?;
    checkpoint(ExecutionCheckpoint::AfterFinalDestinationValidation);
    check_cancelled(session)?;
    verify_source_entry_with_checkpoint(plan, source_directory, Some(session), || {
        checkpoint(ExecutionCheckpoint::FinalValidationHashChunk);
    })?;
    checkpoint(ExecutionCheckpoint::AfterFinalSourceValidation);
    validate_destination_lock(
        destination_lock,
        destination_directory,
        plan,
        destination_parent_identity,
    )?;
    let publication_inventory_directory = destination_artifact_directory
        .try_clone()
        .map_err(|_| OperationFailureCode::PublicationFailed)?;
    checkpoint(ExecutionCheckpoint::BeforeAtomicPromotion);
    let promotion = PromotionValidation {
        plan,
        workspace_runtime_identity,
        destination_directory,
        destination_lock,
        destination_parent_identity,
        stage_directory,
        stage_name,
        stage_identity,
        staged,
    };
    revalidate_before_promotion(&promotion, source_directory, session, checkpoint)?;
    if !session
        .begin_promotion()
        .map_err(|_| OperationFailureCode::SessionUnavailable)?
    {
        return Err(OperationFailureCode::Cancelled);
    }
    checkpoint(ExecutionCheckpoint::AtomicPromotionStarted);
    if let Err(failure) = validate_promotion_operands(&promotion) {
        return Err(match session.finish_promotion() {
            Ok(()) => failure,
            Err(session_failure) => session_failure,
        });
    }
    let swap_result = rename_swap_at(
        stage_directory,
        stage_name,
        destination_directory,
        &plan.publication_authority().destination.name,
    );
    if swap_result.is_ok() {
        milestones.push(OperationMilestone::Published);
        session.record_milestone(OperationMilestone::Published);
        register_published_destination(
            plan,
            publication_inventory_directory,
            stage_identity,
            staged,
            artifacts,
        );
    }
    if session.finish_promotion().is_err() {
        return Err(if swap_result.is_ok() {
            OperationFailureCode::PublicationUncertain
        } else {
            OperationFailureCode::SessionUnavailable
        });
    }
    swap_result.map_err(|error| {
        if ensure_destination_baseline(plan, destination_directory).is_err() {
            OperationFailureCode::DestinationChanged
        } else if is_unsupported_rename_error(&error) || is_unsupported_capability_error(&error) {
            OperationFailureCode::UnsupportedCapability
        } else {
            OperationFailureCode::PublicationFailed
        }
    })?;

    if record_published_destination(
        plan,
        destination_artifact_directory,
        stage_identity,
        staged,
        artifacts,
    )
    .is_err()
    {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }

    if let Some(backup_name) = backup_name {
        mark_artifact_retained(artifacts, backup_name);
        *cleanup_artifact_retained = true;
    }

    checkpoint(ExecutionCheckpoint::AfterPromotion);

    let mut displaced = match open_file_at(stage_directory, stage_name) {
        Ok(file) => file,
        Err(_) => {
            mark_artifact_retained(artifacts, stage_name);
            set_artifact_unverified(artifacts, stage_name);
            *cleanup_artifact_retained = true;
            return Err(OperationFailureCode::PublicationUncertain);
        }
    };
    let displaced_evidence = match inspect_file(&mut displaced) {
        Ok(evidence) => evidence,
        Err(_) => {
            mark_artifact_retained(artifacts, stage_name);
            set_artifact_unverified(artifacts, stage_name);
            *cleanup_artifact_retained = true;
            return Err(OperationFailureCode::PublicationUncertain);
        }
    };
    update_artifact_evidence(
        artifacts,
        stage_name,
        Some(displaced_evidence.identity),
        OperationArtifactRole::DisplacedDestination,
        Some(displaced_evidence.snapshot.len),
        Some(displaced_evidence.sha256),
    );
    let mut destination_changed = false;
    if displaced_evidence.identity != expected_destination.identity
        || displaced_evidence.snapshot.len != expected_destination.snapshot.len
        || displaced_evidence.sha256 != expected_destination.sha256
    {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        destination_changed = true;
    }
    checkpoint(ExecutionCheckpoint::AfterDisplacedEntryValidation);
    let mut current_displaced = match open_file_at(stage_directory, stage_name) {
        Ok(file) => file,
        Err(_) => {
            mark_artifact_retained(artifacts, stage_name);
            set_artifact_unverified(artifacts, stage_name);
            *cleanup_artifact_retained = true;
            return Err(OperationFailureCode::PublicationUncertain);
        }
    };
    let current_displaced_evidence = match inspect_file(&mut current_displaced) {
        Ok(evidence) => evidence,
        Err(_) => {
            mark_artifact_retained(artifacts, stage_name);
            set_artifact_unverified(artifacts, stage_name);
            *cleanup_artifact_retained = true;
            return Err(OperationFailureCode::PublicationUncertain);
        }
    };
    if current_displaced_evidence.identity == displaced_evidence.identity {
        // Same-inode content changes refresh evidence. A different identity at
        // this pathname is an unrelated current-path object, not the displaced
        // destination, so preserve the original recorded identity.
        update_artifact_evidence(
            artifacts,
            stage_name,
            Some(current_displaced_evidence.identity),
            OperationArtifactRole::DisplacedDestination,
            Some(current_displaced_evidence.snapshot.len),
            Some(current_displaced_evidence.sha256),
        );
    }
    if current_displaced_evidence != displaced_evidence {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        destination_changed = true;
    }
    if validate_published_file(
        destination_directory,
        &plan.publication_authority().destination.name,
        stage_identity,
        staged,
    )
    .is_err()
    {
        return Err(OperationFailureCode::PublicationUncertain);
    }
    if verify_source_entry(plan, source_directory).is_err() {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }
    if validate_published_file(
        destination_directory,
        &plan.publication_authority().destination.name,
        stage_identity,
        staged,
    )
    .is_err()
    {
        return Err(OperationFailureCode::PublicationUncertain);
    }
    if verify_source_entry(plan, source_directory).is_err() {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }
    if verify_published_destination_on_current_route(
        plan,
        destination_parent_identity,
        stage_identity,
        staged,
    )
    .is_err()
    {
        mark_artifact_retained(artifacts, stage_name);
        *cleanup_artifact_retained = true;
        return Err(OperationFailureCode::PublicationUncertain);
    }

    if destination_changed {
        return Err(OperationFailureCode::DestinationChanged);
    }
    Ok(OperationOutcome::Copied)
}

#[cfg(target_os = "macos")]
fn update_artifact_evidence(
    artifacts: &mut [OwnedArtifact],
    name: &OsStr,
    identity: Option<FileIdentity>,
    role: OperationArtifactRole,
    length: Option<u64>,
    sha256: Option<Sha256Digest>,
) {
    if let Some(artifact) = artifacts.iter_mut().find(|artifact| artifact.name == name) {
        artifact.identity = identity;
        artifact.role = role;
        artifact.length = length;
        artifact.sha256 = sha256;
    }
}

#[cfg(target_os = "macos")]
fn set_artifact_unverified(artifacts: &mut [OwnedArtifact], name: &OsStr) {
    update_artifact_evidence(
        artifacts,
        name,
        None,
        OperationArtifactRole::UncertainEntry,
        None,
        None,
    );
}

#[cfg(target_os = "macos")]
fn is_unsupported_capability_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Unsupported
        || error.raw_os_error().is_some_and(|code| {
            code == libc::ENOSYS || code == libc::ENOTSUP || code == libc::EOPNOTSUPP
        })
}

#[cfg(target_os = "macos")]
fn is_unsupported_filesystem_path_operation_error(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::EXDEV) || is_unsupported_capability_error(error)
}

#[cfg(target_os = "macos")]
fn destination_lock_failure(error: &io::Error) -> OperationFailureCode {
    if is_unsupported_capability_error(error) {
        OperationFailureCode::UnsupportedCapability
    } else {
        OperationFailureCode::DestinationUnavailable
    }
}

#[cfg(target_os = "macos")]
fn no_clobber_link_failure(error: &io::Error, destination_exists: bool) -> OperationFailureCode {
    if let Some(code) = no_clobber_link_error_code(error) {
        code
    } else if destination_exists {
        OperationFailureCode::DestinationChanged
    } else {
        OperationFailureCode::PublicationFailed
    }
}

#[cfg(target_os = "macos")]
fn no_clobber_link_error_code(error: &io::Error) -> Option<OperationFailureCode> {
    if error.kind() == io::ErrorKind::AlreadyExists {
        Some(OperationFailureCode::DestinationChanged)
    } else if is_unsupported_filesystem_path_operation_error(error) {
        Some(OperationFailureCode::UnsupportedCapability)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn is_unsupported_rename_error(error: &io::Error) -> bool {
    is_unsupported_filesystem_path_operation_error(error)
}

#[cfg(target_os = "macos")]
fn verify_source_entry(
    plan: &OperationPlan,
    source_directory: &File,
) -> Result<(), OperationFailureCode> {
    verify_source_entry_with_checkpoint(plan, source_directory, None, || {})
}

#[cfg(target_os = "macos")]
fn verify_source_entry_for_execution(
    plan: &OperationPlan,
    source_directory: &File,
    session: &OperationSession,
) -> Result<(), OperationFailureCode> {
    if plan.xci_trim.is_some() {
        verify_source_entry_with_checkpoint(plan, source_directory, Some(session), || {})
    } else {
        verify_source_entry(plan, source_directory)
    }
}

#[cfg(target_os = "macos")]
fn verify_source_entry_with_checkpoint(
    plan: &OperationPlan,
    source_directory: &File,
    session: Option<&OperationSession>,
    mut checkpoint: impl FnMut(),
) -> Result<(), OperationFailureCode> {
    if let Some(repack) = plan.program_repack.as_ref() {
        return program_repack_operation::verify_repack_inputs(repack, session);
    }
    if let Some(multi_content) = plan.multi_content.as_ref() {
        let source = match multi_content {
            MultiContentPlan::Build(source) | MultiContentPlan::Split { source, .. } => source,
        };
        return verify_content_sources_for_execution(source, &mut checkpoint);
    }
    validate_file_route(&plan.source, None).map_err(|_| OperationFailureCode::StalePlan)?;
    let mut source = open_file_at(source_directory, &plan.source.name)
        .map_err(|_| OperationFailureCode::SourceChanged)?;
    verify_file_evidence_for_execution(
        plan,
        &mut source,
        &plan.source_baseline,
        session,
        OperationFailureCode::SourceChanged,
        checkpoint,
    )
}

#[cfg(target_os = "macos")]
fn verify_source_entry_during_execution_with_checkpoint(
    plan: &OperationPlan,
    source_directory: &File,
    session: &OperationSession,
    checkpoint: impl FnMut(),
) -> Result<(), OperationFailureCode> {
    if let Some(repack) = plan.program_repack.as_ref() {
        return program_repack_operation::verify_repack_inputs(repack, Some(session));
    }
    let Some(multi_content) = plan.multi_content.as_ref() else {
        return verify_source_entry_with_checkpoint(
            plan,
            source_directory,
            Some(session),
            checkpoint,
        );
    };
    let source = match multi_content {
        MultiContentPlan::Build(source) | MultiContentPlan::Split { source, .. } => source,
    };
    verify_content_sources_with_checkpoint(source, session, checkpoint)
}

#[cfg(target_os = "macos")]
fn validate_published_file(
    directory: &File,
    name: &OsStr,
    identity: FileIdentity,
    expected: &FileEvidence,
) -> Result<(), OperationFailureCode> {
    let mut file =
        open_file_at(directory, name).map_err(|_| OperationFailureCode::PublicationUncertain)?;
    if handle_identity(&file) != Some(identity) {
        return Err(OperationFailureCode::PublicationUncertain);
    }
    let observed =
        inspect_file(&mut file).map_err(|_| OperationFailureCode::PublicationUncertain)?;
    if same_file_identity_and_content(&observed, expected) {
        Ok(())
    } else {
        Err(OperationFailureCode::ValidationFailed)
    }
}

#[cfg(target_os = "macos")]
fn mark_artifact_retained(artifacts: &mut [OwnedArtifact], name: &OsStr) {
    if let Some(artifact) = artifacts.iter_mut().find(|artifact| artifact.name == name) {
        artifact.keep = true;
    }
}

/// One independent source and exact destination in a copy batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyBatchItemRequest {
    item_key: Option<String>,
    source: PathBuf,
    destination: Option<PathBuf>,
    forced_failure: Option<OperationFailureCode>,
    qualified_split: Option<SplitQualification>,
    resolver_confirmed_empty_selection: bool,
}

impl CopyBatchItemRequest {
    /// Creates an item whose stable key is assigned from its request order.
    pub fn new(source: impl Into<PathBuf>, destination: impl Into<PathBuf>) -> Self {
        Self {
            item_key: None,
            source: source.into(),
            destination: Some(destination.into()),
            forced_failure: None,
            qualified_split: None,
            resolver_confirmed_empty_selection: false,
        }
    }

    /// Preserves an exact key from a prior failed-item retry.
    pub fn with_key(
        item_key: impl Into<String>,
        source: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
    ) -> Self {
        Self {
            item_key: Some(item_key.into()),
            source: source.into(),
            destination: Some(destination.into()),
            forced_failure: None,
            qualified_split: None,
            resolver_confirmed_empty_selection: false,
        }
    }
}

/// Requests sequential copy-through of independent regular files.
///
/// Planning is read-only. The destination directory must already exist and
/// every assigned destination must be its direct child. The returned plan
/// records item-local preflight failures only when another item is viable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyBatchRequest {
    destination_directory: PathBuf,
    workspace: PathBuf,
    workspace_selection: WorkspaceSelection,
    conflict_policy: ConflictPolicy,
    items: Vec<CopyBatchItemRequest>,
}

impl CopyBatchRequest {
    /// Creates an explicit-workspace batch request with no items.
    pub fn new(destination_directory: impl Into<PathBuf>, workspace: impl Into<PathBuf>) -> Self {
        Self {
            destination_directory: destination_directory.into(),
            workspace: workspace.into(),
            workspace_selection: WorkspaceSelection::Explicit,
            conflict_policy: ConflictPolicy::Fail,
            items: Vec::new(),
        }
    }

    /// Creates a request using the host-default staging workspace.
    pub fn with_host_default_workspace(
        destination_directory: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
    ) -> Self {
        let mut request = Self::new(destination_directory, workspace);
        request.workspace_selection = WorkspaceSelection::HostDefault;
        request
    }

    /// Adds a source whose destination is its basename in the output directory.
    #[must_use]
    pub fn with_source(mut self, source: impl Into<PathBuf>) -> Self {
        let source = source.into();
        let destination = source
            .file_name()
            .map(|name| self.destination_directory.join(name))
            .unwrap_or_else(|| self.destination_directory.clone());
        self.items
            .push(CopyBatchItemRequest::new(source, destination));
        self
    }

    /// Adds an item with an exact destination.
    #[must_use]
    pub fn with_item(
        mut self,
        source: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
    ) -> Self {
        self.items
            .push(CopyBatchItemRequest::new(source, destination));
        self
    }

    /// Adds an item while preserving its key from a prior failed-item retry.
    #[must_use]
    pub fn with_keyed_item(
        mut self,
        item_key: impl Into<String>,
        source: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
    ) -> Self {
        self.items.push(CopyBatchItemRequest::with_key(
            item_key,
            source,
            destination,
        ));
        self
    }

    /// Adds an exact keyed item whose qualified Split copy-through failure was
    /// restored from durable batch provenance.
    ///
    /// The caller must validate the persisted qualification before calling
    /// this method. The Engine treats the evidence as one logical item and does
    /// not inspect its physical Split members.
    #[must_use]
    pub fn with_keyed_qualified_split_input_unsupported(
        mut self,
        item_key: impl Into<String>,
        source: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
        qualification: SplitQualification,
    ) -> Self {
        self.items.push(CopyBatchItemRequest {
            item_key: Some(item_key.into()),
            source: source.into(),
            destination: Some(destination.into()),
            forced_failure: Some(OperationFailureCode::SplitInputUnsupported),
            qualified_split: Some(qualification),
            resolver_confirmed_empty_selection: false,
        });
        self
    }

    /// Adds an item with a typed item-local preflight failure already established.
    ///
    /// `SplitInputUnsupported` is a qualification result, not a general
    /// item-local planning failure. Callers must use
    /// [`Self::with_qualified_split_input_unsupported`] with the resolved
    /// qualification evidence so an untrusted or unsafe Split still rejects
    /// the whole batch before admission.
    #[must_use]
    pub fn with_preflight_failure(
        mut self,
        source: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
        failure: OperationFailureCode,
    ) -> Self {
        let mut item = CopyBatchItemRequest::new(source, destination);
        item.forced_failure = Some(failure);
        self.items.push(item);
        self
    }

    /// Adds a resolver-confirmed empty selection without assigning a destination.
    ///
    /// Only an `EmptySelection` result from batch input resolution is accepted.
    /// The item keeps its request-order key and can appear in a mixed batch result,
    /// but it has no output path to validate or publish.
    pub fn with_resolved_empty_selection_failure(
        mut self,
        failure: crate::InputResolutionFailure,
    ) -> Result<Self, Box<crate::InputResolutionFailure>> {
        if failure.code() != crate::InputResolutionErrorCode::EmptySelection {
            return Err(Box::new(failure));
        }
        self.items.push(CopyBatchItemRequest {
            item_key: None,
            source: failure.requested_path().to_path_buf(),
            destination: None,
            forced_failure: Some(OperationFailureCode::EmptySelection),
            qualified_split: None,
            resolver_confirmed_empty_selection: true,
        });
        Ok(self)
    }

    /// Adds an item whose Split qualification succeeded before batch planning.
    ///
    /// Copy-through does not accept Split inputs, so a qualified Split remains
    /// an item-local `SplitInputUnsupported` failure. Planning rejects this
    /// method's evidence if the resolved input no longer carries qualification.
    #[must_use]
    pub fn with_qualified_split_input_unsupported(
        mut self,
        input: ResolvedInput,
        destination: impl Into<PathBuf>,
    ) -> Self {
        let source = input.logical_selection_path();
        let qualification = input.qualification;
        self.items.push(CopyBatchItemRequest {
            item_key: None,
            source,
            destination: Some(destination.into()),
            forced_failure: Some(OperationFailureCode::SplitInputUnsupported),
            qualified_split: qualification,
            resolver_confirmed_empty_selection: false,
        });
        self
    }

    /// Selects explicit destination conflict handling for every item.
    #[must_use]
    pub fn with_conflict_policy(mut self, policy: ConflictPolicy) -> Self {
        self.conflict_policy = policy;
        self
    }
}

/// Planning disposition for one stable independent item.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CopyBatchItemPlanState {
    /// Item has an executable copy-through plan.
    Viable,
    /// Item-local planning failed and will be reported without aborting others.
    PreflightFailed,
}

/// Read-only planning snapshot for one independent item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CopyBatchItemPlanSnapshot {
    item_key: String,
    source: PathBuf,
    destination: Option<PathBuf>,
    state: CopyBatchItemPlanState,
    failure_code: Option<OperationFailureCode>,
}

impl CopyBatchItemPlanSnapshot {
    /// Returns the stable item key.
    pub fn item_key(&self) -> &str {
        &self.item_key
    }

    /// Returns the canonical source path used by this item.
    pub fn source(&self) -> &Path {
        &self.source
    }

    /// Returns the reserved destination, when the item has one.
    pub fn destination(&self) -> Option<&Path> {
        self.destination.as_deref()
    }

    /// Returns whether the item is viable or failed preflight.
    pub const fn state(&self) -> CopyBatchItemPlanState {
        self.state
    }

    /// Returns the sanitized item-local failure, when one exists.
    pub const fn failure_code(&self) -> Option<OperationFailureCode> {
        self.failure_code
    }
}

/// Read-only view of one immutable independent copy batch plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CopyBatchPlanSnapshot {
    kind: &'static str,
    nscb_version: &'static str,
    destination_directory: PathBuf,
    workspace: PathBuf,
    conflict_policy: ConflictPolicy,
    items: Vec<CopyBatchItemPlanSnapshot>,
}

impl CopyBatchPlanSnapshot {
    /// Returns the stable serialized document kind.
    pub const fn kind(&self) -> &'static str {
        self.kind
    }

    /// Returns the NSCB package version that produced this plan.
    pub const fn nscb_version(&self) -> &'static str {
        self.nscb_version
    }

    /// Returns the existing output directory shared by all items.
    pub fn destination_directory(&self) -> &Path {
        &self.destination_directory
    }

    /// Returns the selected staging workspace.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// Returns the conflict policy frozen for every item.
    pub const fn conflict_policy(&self) -> ConflictPolicy {
        self.conflict_policy
    }

    /// Returns item snapshots in execution order.
    pub fn items(&self) -> &[CopyBatchItemPlanSnapshot] {
        &self.items
    }
}

#[cfg(target_os = "macos")]
struct CopyBatchItemPlan {
    item_key: String,
    source: PathBuf,
    destination: Option<PathBuf>,
    operation: Result<OperationPlan, OperationError>,
}

/// An immutable, non-replayable capability for sequential independent copy.
pub struct CopyBatchPlan {
    snapshot: CopyBatchPlanSnapshot,
    #[cfg(target_os = "macos")]
    items: Vec<CopyBatchItemPlan>,
    #[cfg(target_os = "macos")]
    destination_directory_identity: FileIdentity,
}

impl CopyBatchPlan {
    /// Returns the inspection-only view of this plan.
    pub const fn snapshot(&self) -> &CopyBatchPlanSnapshot {
        &self.snapshot
    }
}

/// Terminal state of one independent batch item.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CopyBatchItemState {
    /// Item was retained as a typed preflight failure.
    PreflightFailed,
    /// Item completed with validated success or no destination change required.
    Succeeded,
    /// Existing destination was deliberately left unchanged.
    Skipped,
    /// Item did not reach validated success.
    Failed,
    /// Publication state could not be established safely.
    Uncertain,
    /// Item was cancelled before validated completion.
    Cancelled,
    /// Execution stopped before this item could start.
    NotStarted,
}

/// Authoritative result for one independent batch item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CopyBatchItemResult {
    item_key: String,
    source: PathBuf,
    destination: Option<PathBuf>,
    state: CopyBatchItemState,
    outcome: Option<OperationOutcome>,
    failure: Option<OperationFailure>,
    cleanup_warning: Option<OperationFailure>,
    milestones: Vec<OperationMilestone>,
    cleanup_artifact_retained: bool,
    artifacts: Vec<OperationArtifact>,
}

impl CopyBatchItemResult {
    /// Returns the stable item key.
    pub fn item_key(&self) -> &str {
        &self.item_key
    }

    /// Returns the exact source path observed for this item.
    pub fn source(&self) -> &Path {
        &self.source
    }

    /// Returns the reserved destination, when the item has one.
    pub fn destination(&self) -> Option<&Path> {
        self.destination.as_deref()
    }

    /// Returns the item terminal state.
    pub const fn state(&self) -> CopyBatchItemState {
        self.state
    }

    /// Returns the publication outcome reached by a successful item.
    pub const fn outcome(&self) -> Option<OperationOutcome> {
        self.outcome
    }

    /// Returns the authoritative item failure, when one exists.
    pub const fn failure(&self) -> Option<&OperationFailure> {
        self.failure.as_ref()
    }

    /// Returns a cleanup warning that does not erase successful publication.
    pub const fn cleanup_warning(&self) -> Option<&OperationFailure> {
        self.cleanup_warning.as_ref()
    }

    /// Returns item milestones in execution order.
    pub fn milestones(&self) -> &[OperationMilestone] {
        &self.milestones
    }

    /// Reports whether an operation-owned artifact was retained.
    pub const fn cleanup_artifact_retained(&self) -> bool {
        self.cleanup_artifact_retained
    }

    /// Returns item artifact evidence for reconciliation and history.
    pub fn artifacts(&self) -> &[OperationArtifact] {
        &self.artifacts
    }

    #[cfg(target_os = "macos")]
    fn from_operation(
        item_key: String,
        source: PathBuf,
        destination: PathBuf,
        result: OperationResult,
    ) -> Self {
        let state = match (
            result.state(),
            result.failure().map(|failure| failure.code()),
        ) {
            (JobState::Succeeded, _) if result.outcome() == Some(OperationOutcome::Skipped) => {
                CopyBatchItemState::Skipped
            }
            (JobState::Succeeded, _) => CopyBatchItemState::Succeeded,
            (JobState::Cancelled, _) => CopyBatchItemState::Cancelled,
            (_, Some(OperationFailureCode::PublicationUncertain)) => CopyBatchItemState::Uncertain,
            _ => CopyBatchItemState::Failed,
        };
        Self {
            item_key,
            source,
            destination: Some(destination),
            state,
            outcome: result.outcome(),
            failure: result.failure().copied(),
            cleanup_warning: result.cleanup_warning().copied(),
            milestones: result.milestones().to_vec(),
            cleanup_artifact_retained: result.cleanup_artifact_retained(),
            artifacts: result.artifacts().to_vec(),
        }
    }

    #[cfg(target_os = "macos")]
    fn preflight_failed(
        item_key: String,
        source: PathBuf,
        destination: Option<PathBuf>,
        code: OperationFailureCode,
    ) -> Self {
        Self {
            item_key,
            source,
            destination,
            state: CopyBatchItemState::PreflightFailed,
            outcome: None,
            failure: Some(OperationFailure::new(code)),
            cleanup_warning: None,
            milestones: vec![OperationMilestone::Planned, OperationMilestone::Failed],
            cleanup_artifact_retained: false,
            artifacts: Vec::new(),
        }
    }

    #[cfg(target_os = "macos")]
    fn cancelled(item_key: String, source: PathBuf, destination: Option<PathBuf>) -> Self {
        Self {
            item_key,
            source,
            destination,
            state: CopyBatchItemState::Cancelled,
            outcome: None,
            failure: Some(OperationFailure::new(OperationFailureCode::Cancelled)),
            cleanup_warning: None,
            milestones: vec![OperationMilestone::Planned, OperationMilestone::Cancelled],
            cleanup_artifact_retained: false,
            artifacts: Vec::new(),
        }
    }

    #[cfg(target_os = "macos")]
    fn not_started(item_key: String, source: PathBuf, destination: Option<PathBuf>) -> Self {
        Self {
            item_key,
            source,
            destination,
            state: CopyBatchItemState::NotStarted,
            outcome: None,
            failure: None,
            cleanup_warning: None,
            milestones: vec![OperationMilestone::Planned],
            cleanup_artifact_retained: false,
            artifacts: Vec::new(),
        }
    }
}

/// One authoritative aggregate result for an admitted independent batch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CopyBatchResult {
    state: JobState,
    failure: Option<OperationFailure>,
    items: Vec<CopyBatchItemResult>,
}

impl CopyBatchResult {
    /// Returns the aggregate terminal state.
    pub const fn state(&self) -> JobState {
        self.state
    }

    /// Returns a batch-level failure that affects continuation of the whole Job.
    pub const fn failure(&self) -> Option<&OperationFailure> {
        self.failure.as_ref()
    }

    /// Returns complete item results in original request order.
    pub fn items(&self) -> &[CopyBatchItemResult] {
        &self.items
    }

    /// Returns all item artifact evidence for reconciliation.
    pub fn artifacts(&self) -> impl Iterator<Item = &OperationArtifact> {
        self.items.iter().flat_map(|item| item.artifacts.iter())
    }
}

/// Result of an execution that attempted durable item checkpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyBatchExecution {
    result: CopyBatchResult,
    checkpoint_failed: bool,
    failed_checkpoint: Option<CopyBatchItemCheckpoint>,
}

impl CopyBatchExecution {
    /// Returns the authoritative aggregate result.
    pub const fn result(&self) -> &CopyBatchResult {
        &self.result
    }

    /// Reports whether continuation stopped because a checkpoint was uncertain.
    pub const fn checkpoint_failed(&self) -> bool {
        self.checkpoint_failed
    }

    /// Returns the item checkpoint the host rejected, when checkpointing stopped.
    pub const fn failed_checkpoint(&self) -> Option<&CopyBatchItemCheckpoint> {
        self.failed_checkpoint.as_ref()
    }

    /// Consumes the execution wrapper and returns the aggregate result.
    pub fn into_result(self) -> CopyBatchResult {
        self.result
    }
}

/// Durable item checkpoint supplied to a host before the next item starts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyBatchItemCheckpoint {
    sequence: u64,
    item: CopyBatchItemResult,
}

impl CopyBatchItemCheckpoint {
    /// Returns the item's one-based order among checkpoint callbacks in this execution.
    ///
    /// This sequence is independent of the job-event journal sequence.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns authoritative item result and publication evidence.
    pub const fn item(&self) -> &CopyBatchItemResult {
        &self.item
    }
}

/// Host-side checkpoint failure. Callers keep their own diagnostic detail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyBatchCheckpointError;

pub(crate) fn plan_copy_batch(request: CopyBatchRequest) -> Result<CopyBatchPlan, OperationError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = request;
        Err(OperationError::new(
            OperationFailureCode::UnsupportedCapability,
        ))
    }
    #[cfg(target_os = "macos")]
    {
        plan_copy_batch_unix(request)
    }
}

#[cfg(target_os = "macos")]
fn plan_copy_batch_unix(request: CopyBatchRequest) -> Result<CopyBatchPlan, OperationError> {
    if request.items.is_empty() {
        return Err(OperationError::new(OperationFailureCode::EmptyBatch));
    }
    if !request.destination_directory.is_absolute() {
        return Err(OperationError::new(
            OperationFailureCode::DestinationUnavailable,
        ));
    }
    let destination_directory_metadata = fs::symlink_metadata(&request.destination_directory)
        .map_err(|_| OperationError::new(OperationFailureCode::DestinationUnavailable))?;
    if destination_directory_metadata.file_type().is_symlink()
        || !destination_directory_metadata.is_dir()
    {
        return Err(OperationError::new(OperationFailureCode::UnsafePath));
    }
    let destination_directory = fs::canonicalize(&request.destination_directory)
        .map_err(|_| OperationError::new(OperationFailureCode::DestinationUnavailable))?;
    let destination_directory_file = open_directory(&destination_directory)
        .map_err(|_| OperationError::new(OperationFailureCode::DestinationUnavailable))?;
    let destination_directory_identity = required_identity(&destination_directory_file)
        .map_err(|_| OperationError::new(OperationFailureCode::UnsupportedCapability))?;

    let mut source_paths = std::collections::HashSet::new();
    let mut source_identities = std::collections::HashSet::new();
    let mut destination_keys = std::collections::HashSet::new();
    let mut item_keys = std::collections::HashSet::new();
    let mut prepared = Vec::with_capacity(request.items.len());

    for (ordinal, item) in request.items.into_iter().enumerate() {
        let item_key = item
            .item_key
            .unwrap_or_else(|| format!("batch-item-{:04}", ordinal + 1));
        if item_key.is_empty() || !item_keys.insert(item_key.clone()) {
            return Err(OperationError::new(OperationFailureCode::DuplicateInput));
        }
        if item.forced_failure == Some(OperationFailureCode::EmptySelection)
            && !item.resolver_confirmed_empty_selection
        {
            return Err(OperationError::new(OperationFailureCode::EmptySelection));
        }
        if item.resolver_confirmed_empty_selection
            && item.forced_failure != Some(OperationFailureCode::EmptySelection)
        {
            return Err(OperationError::new(OperationFailureCode::EmptySelection));
        }
        let source = absolute_path(&item.source)
            .map_err(|_| OperationError::new(OperationFailureCode::SourceUnavailable))?;
        if !source_paths.insert(normalized_batch_path_key(&source)) {
            return Err(OperationError::new(OperationFailureCode::DuplicateInput));
        }
        if let Some(identity) = path_identity(&source)
            && !source_identities.insert(identity)
        {
            return Err(OperationError::new(OperationFailureCode::DuplicateInput));
        }

        let destination = match item.destination {
            Some(destination) => {
                let destination = absolute_path(&destination).map_err(|_| {
                    OperationError::new(OperationFailureCode::DestinationUnavailable)
                })?;
                let name = destination
                    .file_name()
                    .filter(|name| *name != OsStr::new(".") && *name != OsStr::new(".."))
                    .ok_or_else(|| {
                        OperationError::new(OperationFailureCode::DestinationUnavailable)
                    })?;
                let parent = destination.parent().ok_or_else(|| {
                    OperationError::new(OperationFailureCode::DestinationUnavailable)
                })?;
                let canonical_parent = fs::canonicalize(parent).map_err(|_| {
                    OperationError::new(OperationFailureCode::DestinationUnavailable)
                })?;
                if canonical_parent != destination_directory {
                    return Err(OperationError::new(
                        OperationFailureCode::DestinationUnavailable,
                    ));
                }
                if !destination_keys.insert(normalized_batch_component_key(name)) {
                    return Err(OperationError::new(
                        OperationFailureCode::DestinationCollision,
                    ));
                }
                Some(destination_directory.join(name))
            }
            None if item.resolver_confirmed_empty_selection => None,
            None => {
                return Err(OperationError::new(
                    OperationFailureCode::DestinationUnavailable,
                ));
            }
        };
        prepared.push((
            item_key,
            source,
            destination,
            item.forced_failure,
            item.qualified_split,
        ));
    }

    let all_source_paths = prepared
        .iter()
        .map(|(_, source, _, _, _)| normalized_batch_path_key(source))
        .collect::<std::collections::HashSet<_>>();
    let all_source_identities = prepared
        .iter()
        .filter_map(|(_, source, _, _, _)| path_identity(source))
        .collect::<std::collections::HashSet<_>>();
    for (_, _, destination, _, _) in &prepared {
        let Some(destination) = destination.as_ref() else {
            continue;
        };
        if all_source_paths.contains(&normalized_batch_path_key(destination)) {
            return Err(OperationError::new(OperationFailureCode::UnsafePath));
        }
        if path_identity(destination)
            .is_some_and(|identity| all_source_identities.contains(&identity))
        {
            return Err(OperationError::new(OperationFailureCode::UnsafePath));
        }
    }

    let mut items = Vec::with_capacity(prepared.len());
    let mut snapshots = Vec::with_capacity(prepared.len());
    let mut first_local_failure = None;
    let mut viable_count = 0_usize;
    for (item_key, source, destination, forced_failure, qualified_split) in prepared {
        let qualified_split_failure = forced_failure
            == Some(OperationFailureCode::SplitInputUnsupported)
            && qualified_split.is_some();
        if forced_failure == Some(OperationFailureCode::SplitInputUnsupported)
            && qualified_split.is_none()
        {
            return Err(OperationError::new(
                OperationFailureCode::SplitInputUnsupported,
            ));
        }
        let operation = if let Some(failure) = forced_failure {
            Err(OperationError::new(failure))
        } else {
            let Some(destination) = destination.as_ref() else {
                return Err(OperationError::new(
                    OperationFailureCode::DestinationUnavailable,
                ));
            };
            let mut copy_request =
                CopyThroughRequest::new(&source, destination, &request.workspace)
                    .with_conflict_policy(request.conflict_policy);
            if request.workspace_selection == WorkspaceSelection::HostDefault {
                copy_request = CopyThroughRequest::with_host_default_workspace(
                    &source,
                    destination,
                    &request.workspace,
                )
                .with_conflict_policy(request.conflict_policy);
            }
            plan_copy_through(copy_request)
        };
        let (canonical_source, state, failure_code) = match &operation {
            Ok(operation) => {
                viable_count += 1;
                (
                    operation.snapshot().source().path().to_path_buf(),
                    CopyBatchItemPlanState::Viable,
                    None,
                )
            }
            Err(error) => {
                if !is_item_local_preflight_failure(error.code()) && !qualified_split_failure {
                    return Err(*error);
                }
                first_local_failure.get_or_insert(error.code());
                (
                    source,
                    CopyBatchItemPlanState::PreflightFailed,
                    Some(error.code()),
                )
            }
        };
        snapshots.push(CopyBatchItemPlanSnapshot {
            item_key: item_key.clone(),
            source: canonical_source.clone(),
            destination: destination.clone(),
            state,
            failure_code,
        });
        items.push(CopyBatchItemPlan {
            item_key,
            source: canonical_source,
            destination,
            operation,
        });
    }
    if viable_count == 0 {
        return Err(OperationError::new(
            first_local_failure.unwrap_or(OperationFailureCode::SourceUnavailable),
        ));
    }

    Ok(CopyBatchPlan {
        snapshot: CopyBatchPlanSnapshot {
            kind: "copy_batch_plan",
            nscb_version: env!("CARGO_PKG_VERSION"),
            destination_directory,
            workspace: request.workspace,
            conflict_policy: request.conflict_policy,
            items: snapshots,
        },
        items,
        destination_directory_identity,
    })
}

#[cfg(target_os = "macos")]
fn is_item_local_preflight_failure(code: OperationFailureCode) -> bool {
    matches!(
        code,
        OperationFailureCode::EmptySelection
            | OperationFailureCode::SourceUnavailable
            | OperationFailureCode::SourceChanged
            | OperationFailureCode::DestinationUnavailable
            | OperationFailureCode::DestinationConflict
            | OperationFailureCode::DestinationChanged
    )
}

#[cfg(target_os = "macos")]
fn normalized_batch_component_key(name: &OsStr) -> Vec<u8> {
    let mut key = Vec::new();
    if let Some(text) = name.to_str() {
        key.push(0);
        key.extend(
            text.nfkc()
                .flat_map(char::to_lowercase)
                .collect::<String>()
                .as_bytes(),
        );
    } else {
        key.push(1);
        key.extend_from_slice(name.as_bytes());
    }
    key
}

#[cfg(target_os = "macos")]
fn normalized_batch_path_key(path: &Path) -> Vec<u8> {
    let mut key = Vec::new();
    for component in path.components() {
        key.push(b'/');
        key.extend_from_slice(&normalized_batch_component_key(component.as_os_str()));
    }
    key
}

/// Execution phase for one host-owned independent batch session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CopyBatchSessionPhase {
    /// No batch is currently admitted.
    #[default]
    Idle,
    /// Independent items are executing sequentially.
    Running,
    /// Execution is finalizing the aggregate result.
    Completing,
}

/// Current or most recent status of one independent batch session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CopyBatchSessionStatus {
    /// No batch has run since creation or the most recent admission.
    #[default]
    Idle,
    /// At least one item may execute.
    Running,
    /// Cancellation was accepted and unfinished items are being finalized.
    CancellationRequested,
    /// Every viable item and skipped item completed successfully.
    Succeeded,
    /// At least one item succeeded and at least one failed.
    CompletedWithIssues,
    /// No viable item completed successfully, or a batch-level failure occurred.
    Failed,
    /// The batch stopped under an accepted cancellation decision.
    Cancelled,
}

/// Latest-value progress for one independent batch execution.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CopyBatchProgress {
    total_items: u64,
    completed_items: u64,
    succeeded_items: u64,
    failed_items: u64,
    skipped_items: u64,
    cancelled_items: u64,
    completed_bytes: u64,
    total_bytes: u64,
    current_item_key: Option<String>,
    current_item_completed_bytes: u64,
    current_item_total_bytes: u64,
}

impl CopyBatchProgress {
    /// Returns the number of planned items, including preflight failures.
    pub const fn total_items(&self) -> u64 {
        self.total_items
    }

    /// Returns the number of items with terminal item results.
    pub const fn completed_items(&self) -> u64 {
        self.completed_items
    }

    /// Returns independently successful or skipped items.
    pub const fn succeeded_items(&self) -> u64 {
        self.succeeded_items
    }

    /// Returns failed, uncertain, or preflight-failed items.
    pub const fn failed_items(&self) -> u64 {
        self.failed_items
    }

    /// Returns deliberately skipped items.
    pub const fn skipped_items(&self) -> u64 {
        self.skipped_items
    }

    /// Returns items cancelled under the accepted batch cancellation.
    pub const fn cancelled_items(&self) -> u64 {
        self.cancelled_items
    }

    /// Returns source bytes accounted through successful or partial execution.
    pub const fn completed_bytes(&self) -> u64 {
        self.completed_bytes
    }

    /// Returns viable source bytes admitted for this batch.
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Returns the currently executing stable item key, if any.
    pub fn current_item_key(&self) -> Option<&str> {
        self.current_item_key.as_deref()
    }

    /// Returns bytes copied by the active item so far.
    pub const fn current_item_completed_bytes(&self) -> u64 {
        self.current_item_completed_bytes
    }

    /// Returns the active item's planned source length.
    pub const fn current_item_total_bytes(&self) -> u64 {
        self.current_item_total_bytes
    }
}

/// Ephemeral authoritative snapshot for one independent batch session.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CopyBatchSessionSnapshot {
    phase: CopyBatchSessionPhase,
    status: CopyBatchSessionStatus,
    #[serde(flatten)]
    progress: CopyBatchProgress,
}

impl CopyBatchSessionSnapshot {
    /// Returns the current execution phase.
    pub const fn phase(&self) -> CopyBatchSessionPhase {
        self.phase
    }

    /// Returns the current or terminal status.
    pub const fn status(&self) -> CopyBatchSessionStatus {
        self.status
    }

    /// Returns authoritative latest-value progress.
    pub const fn progress(&self) -> &CopyBatchProgress {
        &self.progress
    }
}

/// One ordered semantic event from an admitted independent batch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CopyBatchEvent {
    sequence: u64,
    snapshot: CopyBatchSessionSnapshot,
    #[serde(flatten)]
    event: CopyBatchEventKind,
}

impl CopyBatchEvent {
    /// Returns the execution-local monotonically increasing sequence number.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the snapshot captured with this transition.
    pub fn snapshot(&self) -> CopyBatchSessionSnapshot {
        self.snapshot.clone()
    }

    /// Returns the typed semantic payload.
    pub const fn event(&self) -> &CopyBatchEventKind {
        &self.event
    }
}

/// Bounded semantic transitions emitted by independent batch execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum CopyBatchEventKind {
    /// Admission succeeded and aggregate work was frozen.
    Started {
        /// Number of plan items, including preflight failures.
        total_items: u64,
        /// Sum of viable source bytes.
        total_bytes: u64,
    },
    /// A viable item is beginning execution.
    ItemStarted {
        /// Stable item key without a filesystem path.
        item_key: String,
        /// Planned source bytes for this item.
        total_bytes: u64,
    },
    /// One item reached its authoritative terminal result.
    ItemCompleted {
        /// Stable item key without a filesystem path.
        item_key: String,
        /// Terminal item state.
        state: CopyBatchItemState,
        /// Publication outcome, if any.
        outcome: Option<OperationOutcome>,
        /// Sanitized failure code, if any.
        failure_code: Option<OperationFailureCode>,
    },
    /// Cancellation was accepted or refused for the batch.
    CancellationRequested {
        /// Whether cancellation will stop unfinished items.
        accepted: bool,
    },
    /// A host checkpoint failed, so execution stopped before the next item.
    CheckpointFailed {
        /// Last successfully executed item key, when one exists.
        item_key: Option<String>,
    },
    /// The aggregate batch result is authoritative and complete.
    Completed {
        /// Complete aggregate result, including item paths and artifact evidence.
        result: CopyBatchResult,
    },
}

/// Single logical semantic-event consumer for one batch session.
#[derive(Debug)]
pub struct CopyBatchEventConsumer {
    state: Arc<Mutex<CopyBatchSessionState>>,
    event_ready: Arc<std::sync::Condvar>,
    subscription: u64,
}

impl CopyBatchEventConsumer {
    /// Blocks until the next event arrives or the batch reaches its terminal state.
    pub fn recv(&self) -> Result<CopyBatchEvent, std::sync::mpsc::RecvError> {
        let state = self.state.lock().map_err(|_| std::sync::mpsc::RecvError)?;
        let mut state = self
            .event_ready
            .wait_while(state, |state| {
                state.event_queue.is_empty() && !self.is_finished(state)
            })
            .map_err(|_| std::sync::mpsc::RecvError)?;
        state
            .event_queue
            .pop_front()
            .ok_or(std::sync::mpsc::RecvError)
    }

    /// Waits up to `timeout` for the next event.
    pub fn recv_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<CopyBatchEvent, std::sync::mpsc::RecvTimeoutError> {
        let state = self
            .state
            .lock()
            .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected)?;
        let (mut state, _) = self
            .event_ready
            .wait_timeout_while(state, timeout, |state| {
                state.event_queue.is_empty() && !self.is_finished(state)
            })
            .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected)?;
        if let Some(event) = state.event_queue.pop_front() {
            Ok(event)
        } else if self.is_finished(&state) {
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        } else {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        }
    }

    /// Returns the next queued event without blocking.
    pub fn try_recv(&self) -> Result<CopyBatchEvent, std::sync::mpsc::TryRecvError> {
        let Ok(mut state) = self.state.lock() else {
            return Err(std::sync::mpsc::TryRecvError::Disconnected);
        };
        if let Some(event) = state.event_queue.pop_front() {
            Ok(event)
        } else if self.is_finished(&state) {
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        } else {
            Err(std::sync::mpsc::TryRecvError::Empty)
        }
    }

    fn is_finished(&self, state: &CopyBatchSessionState) -> bool {
        state.event_subscription != Some(self.subscription)
            || (state.phase == CopyBatchSessionPhase::Idle && state.terminal_completion.is_some())
    }
}

impl Drop for CopyBatchEventConsumer {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock()
            && state.event_subscription == Some(self.subscription)
        {
            state.event_consumer_connected = false;
            state.event_queue.clear();
            if state.phase == CopyBatchSessionPhase::Idle {
                state.event_subscription = None;
                state.event_queue_limit = 0;
            }
            self.event_ready.notify_all();
        }
    }
}

/// Latest authoritative completion retained by an independent batch session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyBatchCompletion {
    sequence: u64,
    snapshot: CopyBatchSessionSnapshot,
    result: CopyBatchResult,
}

impl CopyBatchCompletion {
    /// Returns the terminal semantic sequence number.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the terminal session snapshot.
    pub fn snapshot(&self) -> CopyBatchSessionSnapshot {
        self.snapshot.clone()
    }

    /// Returns the authoritative aggregate result.
    pub const fn result(&self) -> &CopyBatchResult {
        &self.result
    }
}

/// Explicit host-owned admission and cancellation state for copy batches.
#[derive(Clone, Debug)]
pub struct CopyBatchSession {
    state: Arc<Mutex<CopyBatchSessionState>>,
    event_ready: Arc<std::sync::Condvar>,
}

impl Default for CopyBatchSession {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(CopyBatchSessionState::default())),
            event_ready: Arc::new(std::sync::Condvar::new()),
        }
    }
}

#[derive(Debug, Default)]
struct CopyBatchSessionState {
    phase: CopyBatchSessionPhase,
    status: CopyBatchSessionStatus,
    cancel_requested: bool,
    cancellation: Option<CancellationHandle>,
    progress: CopyBatchProgress,
    #[cfg(target_os = "macos")]
    current_item_base_bytes: u64,
    event_queue: std::collections::VecDeque<CopyBatchEvent>,
    event_queue_initial_capacity: usize,
    event_queue_limit: usize,
    event_consumer_connected: bool,
    event_subscription: Option<u64>,
    next_subscription: u64,
    event_sequence: u64,
    cancellation_event_emitted: bool,
    completing_refusal_event_emitted: bool,
    terminal_result: Option<CopyBatchResult>,
    terminal_completion: Option<CopyBatchCompletion>,
}

impl CopyBatchSessionState {
    fn snapshot(&self) -> CopyBatchSessionSnapshot {
        CopyBatchSessionSnapshot {
            phase: self.phase,
            status: self.status,
            progress: self.progress.clone(),
        }
    }

    #[cfg(target_os = "macos")]
    fn cancellation_flag(&self) -> bool {
        self.cancel_requested
            || self
                .cancellation
                .as_ref()
                .is_some_and(CancellationHandle::is_cancelled)
    }
}

fn emit_batch_event(
    state: &mut CopyBatchSessionState,
    event: CopyBatchEventKind,
    event_ready: &std::sync::Condvar,
) -> CopyBatchEvent {
    let sequence = state.event_sequence;
    state.event_sequence = state.event_sequence.saturating_add(1);
    let event = CopyBatchEvent {
        sequence,
        snapshot: state.snapshot(),
        event,
    };
    if state.event_consumer_connected {
        assert!(
            state.event_queue.len() < state.event_queue_limit,
            "batch semantic events exceeded their per-plan bound"
        );
        state.event_queue.push_back(event.clone());
        event_ready.notify_one();
    }
    event
}

fn observe_batch_cancellation(
    state: &mut CopyBatchSessionState,
    accepted: bool,
    event_ready: &std::sync::Condvar,
) {
    if accepted {
        state.cancel_requested = true;
        if let Some(cancellation) = state.cancellation.as_ref() {
            cancellation.cancel();
        }
        state.status = CopyBatchSessionStatus::CancellationRequested;
        if !state.cancellation_event_emitted {
            state.cancellation_event_emitted = true;
            emit_batch_event(
                state,
                CopyBatchEventKind::CancellationRequested { accepted },
                event_ready,
            );
        }
    } else if !state.completing_refusal_event_emitted {
        state.completing_refusal_event_emitted = true;
        emit_batch_event(
            state,
            CopyBatchEventKind::CancellationRequested { accepted },
            event_ready,
        );
    }
}

#[cfg(any(test, target_os = "macos"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CopyBatchCompletionDecision {
    Complete,
    Cancel,
}

impl CopyBatchSession {
    /// Creates an idle independent batch session.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns latest-value session state without blocking execution.
    pub fn current_operation(&self) -> Result<CopyBatchSessionSnapshot, OperationFailureCode> {
        self.state
            .lock()
            .map(|state| state.snapshot())
            .map_err(|_| OperationFailureCode::SessionUnavailable)
    }

    /// Requests cancellation of the active batch and all unfinished items.
    ///
    /// Returns `true` while the session is running. Once the session enters
    /// `Completing`, cancellation returns `false`. The first refusal in that
    /// phase records one semantic event; repeated requests remain idempotent.
    pub fn cancel(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state.phase == CopyBatchSessionPhase::Running {
            observe_batch_cancellation(&mut state, true, &self.event_ready);
            true
        } else {
            if state.phase == CopyBatchSessionPhase::Completing {
                observe_batch_cancellation(&mut state, false, &self.event_ready);
            }
            false
        }
    }

    /// Reports whether this shared session owns an active batch.
    pub fn is_busy(&self) -> bool {
        self.state
            .lock()
            .map(|state| state.phase != CopyBatchSessionPhase::Idle)
            .unwrap_or(true)
    }

    /// Claims the single semantic-event consumer for the next admission.
    pub fn subscribe_events(&self) -> Result<CopyBatchEventConsumer, OperationFailureCode> {
        self.subscribe_events_with_capacity(16)
    }

    /// Claims the single semantic-event consumer and sets its initial buffer size.
    ///
    /// Semantic transitions are retained in order up to a bound derived from
    /// the admitted item count, so a slow consumer never blocks execution.
    /// High-frequency progress stays in the latest session snapshot. A consumer
    /// dropped during execution cannot be replaced until the terminal result.
    pub fn subscribe_events_with_capacity(
        &self,
        capacity: usize,
    ) -> Result<CopyBatchEventConsumer, OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        if state.phase != CopyBatchSessionPhase::Idle || state.event_subscription.is_some() {
            return Err(OperationFailureCode::EventConsumerUnavailable);
        }
        state.next_subscription = state
            .next_subscription
            .checked_add(1)
            .ok_or(OperationFailureCode::SessionUnavailable)?;
        let subscription = state.next_subscription;
        state.event_queue.clear();
        state.event_queue_initial_capacity = capacity.max(1);
        state.event_queue_limit = 0;
        state.event_consumer_connected = true;
        state.event_subscription = Some(subscription);
        state.event_sequence = 0;
        Ok(CopyBatchEventConsumer {
            state: Arc::clone(&self.state),
            event_ready: Arc::clone(&self.event_ready),
            subscription,
        })
    }

    /// Returns the most recent authoritative aggregate result.
    pub fn last_result(&self) -> Result<Option<CopyBatchResult>, OperationFailureCode> {
        self.state
            .lock()
            .map(|state| state.terminal_result.clone())
            .map_err(|_| OperationFailureCode::SessionUnavailable)
    }

    /// Returns the most recent terminal completion, independent of consumer delivery.
    pub fn last_completion(&self) -> Result<Option<CopyBatchCompletion>, OperationFailureCode> {
        self.state
            .lock()
            .map(|state| state.terminal_completion.clone())
            .map_err(|_| OperationFailureCode::SessionUnavailable)
    }

    #[cfg(target_os = "macos")]
    fn admit(
        &self,
        cancellation: &CancellationHandle,
        total_items: u64,
        total_bytes: u64,
    ) -> Result<(), OperationFailureCode> {
        let event_limit = max_copy_batch_event_count(total_items)
            .ok_or(OperationFailureCode::SessionUnavailable)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        if state.phase != CopyBatchSessionPhase::Idle {
            return Err(OperationFailureCode::Busy);
        }
        let initial_capacity = state.event_queue_initial_capacity.min(event_limit);
        state.event_queue = std::collections::VecDeque::with_capacity(initial_capacity);
        state.event_queue_limit = event_limit;
        let pre_cancelled = cancellation.is_cancelled();
        state.phase = CopyBatchSessionPhase::Running;
        state.status = CopyBatchSessionStatus::Running;
        state.cancel_requested = false;
        state.cancellation = Some(cancellation.clone());
        state.progress = CopyBatchProgress {
            total_items,
            total_bytes,
            ..CopyBatchProgress::default()
        };
        state.event_sequence = 0;
        state.cancellation_event_emitted = false;
        state.completing_refusal_event_emitted = false;
        state.terminal_result = None;
        state.terminal_completion = None;
        emit_batch_event(
            &mut state,
            CopyBatchEventKind::Started {
                total_items,
                total_bytes,
            },
            &self.event_ready,
        );
        if pre_cancelled {
            observe_batch_cancellation(&mut state, true, &self.event_ready);
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn cancellation_requested(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return true;
        };
        if state.cancellation_flag() {
            if state.phase == CopyBatchSessionPhase::Running {
                observe_batch_cancellation(&mut state, true, &self.event_ready);
            }
            true
        } else {
            false
        }
    }

    #[cfg(target_os = "macos")]
    fn begin_completing(&self) -> Result<CopyBatchCompletionDecision, OperationFailureCode> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| OperationFailureCode::SessionUnavailable)?;
        if state.phase != CopyBatchSessionPhase::Running {
            return Err(OperationFailureCode::SessionUnavailable);
        }
        let decision = if state.cancellation_flag() {
            observe_batch_cancellation(&mut state, true, &self.event_ready);
            CopyBatchCompletionDecision::Cancel
        } else {
            CopyBatchCompletionDecision::Complete
        };
        state.completing_refusal_event_emitted = false;
        state.phase = CopyBatchSessionPhase::Completing;
        Ok(decision)
    }

    #[cfg(target_os = "macos")]
    fn start_item(&self, item_key: &str, total_bytes: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.current_item_base_bytes = state.progress.completed_bytes;
            state.progress.current_item_key = Some(item_key.to_owned());
            state.progress.current_item_completed_bytes = 0;
            state.progress.current_item_total_bytes = total_bytes;
            emit_batch_event(
                &mut state,
                CopyBatchEventKind::ItemStarted {
                    item_key: item_key.to_owned(),
                    total_bytes,
                },
                &self.event_ready,
            );
        }
    }

    #[cfg(target_os = "macos")]
    fn record_item_progress(&self, item_key: &str, completed_bytes: u64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if state.progress.current_item_key.as_deref() != Some(item_key) {
            return;
        }
        let completed_bytes = completed_bytes.min(state.progress.current_item_total_bytes);
        state.progress.current_item_completed_bytes = completed_bytes;
        state.progress.completed_bytes = state
            .current_item_base_bytes
            .saturating_add(completed_bytes);
    }

    #[cfg(target_os = "macos")]
    fn complete_item(&self, item: &CopyBatchItemResult, completed_bytes: u64) -> Option<()> {
        let mut state = self.state.lock().ok()?;
        state.progress.completed_items = state.progress.completed_items.saturating_add(1);
        if state.progress.current_item_key.as_deref() == Some(item.item_key.as_str()) {
            state.progress.completed_bytes = state
                .current_item_base_bytes
                .saturating_add(completed_bytes.min(state.progress.current_item_total_bytes));
        }
        match item.state {
            CopyBatchItemState::Succeeded => {
                state.progress.succeeded_items = state.progress.succeeded_items.saturating_add(1);
            }
            CopyBatchItemState::Skipped => {
                state.progress.succeeded_items = state.progress.succeeded_items.saturating_add(1);
                state.progress.skipped_items = state.progress.skipped_items.saturating_add(1);
            }
            CopyBatchItemState::Cancelled => {
                state.progress.cancelled_items = state.progress.cancelled_items.saturating_add(1);
            }
            CopyBatchItemState::Failed
            | CopyBatchItemState::Uncertain
            | CopyBatchItemState::PreflightFailed => {
                state.progress.failed_items = state.progress.failed_items.saturating_add(1);
            }
            CopyBatchItemState::NotStarted => {}
        }
        state.progress.current_item_key = None;
        state.progress.current_item_completed_bytes = 0;
        state.progress.current_item_total_bytes = 0;
        emit_batch_event(
            &mut state,
            CopyBatchEventKind::ItemCompleted {
                item_key: item.item_key.clone(),
                state: item.state,
                outcome: item.outcome,
                failure_code: item.failure.map(|failure| failure.code()),
            },
            &self.event_ready,
        );
        Some(())
    }

    #[cfg(target_os = "macos")]
    fn checkpoint_failed(&self, item_key: Option<String>) {
        if let Ok(mut state) = self.state.lock() {
            emit_batch_event(
                &mut state,
                CopyBatchEventKind::CheckpointFailed { item_key },
                &self.event_ready,
            );
        }
    }

    #[cfg(target_os = "macos")]
    fn finish(&self, result: CopyBatchResult) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.phase = CopyBatchSessionPhase::Idle;
        state.status = batch_session_status(result.state());
        state.progress.current_item_key = None;
        let event = emit_batch_event(
            &mut state,
            CopyBatchEventKind::Completed {
                result: result.clone(),
            },
            &self.event_ready,
        );
        if !state.event_consumer_connected {
            state.event_subscription = None;
            state.event_queue.clear();
            state.event_queue_limit = 0;
        }
        state.terminal_result = Some(result.clone());
        state.terminal_completion = Some(CopyBatchCompletion {
            sequence: event.sequence,
            snapshot: event.snapshot,
            result,
        });
        self.event_ready.notify_all();
    }
}

/// Returns the fixed journal bound for one admitted batch.
///
/// The bound covers one start transition, up to two item transitions per
/// planned item, the accepted and refused cancellation transitions, one
/// checkpoint-failure transition, and one aggregate completion transition.
#[cfg(target_os = "macos")]
fn max_copy_batch_event_count(total_items: u64) -> Option<usize> {
    usize::try_from(total_items)
        .ok()?
        .checked_mul(2)?
        .checked_add(5)
}

#[cfg(target_os = "macos")]
fn batch_session_status(state: JobState) -> CopyBatchSessionStatus {
    match state {
        JobState::Succeeded => CopyBatchSessionStatus::Succeeded,
        JobState::CompletedWithIssues => CopyBatchSessionStatus::CompletedWithIssues,
        JobState::Cancelled => CopyBatchSessionStatus::Cancelled,
        _ => CopyBatchSessionStatus::Failed,
    }
}

#[cfg(any(test, target_os = "macos"))]
fn batch_contains_publication_uncertainty(items: &[CopyBatchItemResult]) -> bool {
    items.iter().any(|item| {
        item.state == CopyBatchItemState::Uncertain
            || item
                .failure
                .as_ref()
                .is_some_and(|failure| failure.code() == OperationFailureCode::PublicationUncertain)
    })
}

#[cfg(any(test, target_os = "macos"))]
fn aggregate_batch_result(items: Vec<CopyBatchItemResult>) -> CopyBatchResult {
    let successes = items
        .iter()
        .filter(|item| item.state == CopyBatchItemState::Succeeded)
        .count();
    let failures = items
        .iter()
        .filter(|item| {
            matches!(
                item.state,
                CopyBatchItemState::Failed
                    | CopyBatchItemState::Uncertain
                    | CopyBatchItemState::PreflightFailed
            )
        })
        .count();
    let cancelled = items
        .iter()
        .any(|item| item.state == CopyBatchItemState::Cancelled);
    let not_started = items
        .iter()
        .any(|item| item.state == CopyBatchItemState::NotStarted);
    let publication_uncertain = batch_contains_publication_uncertainty(&items);
    let state = if publication_uncertain {
        JobState::Failed
    } else if cancelled {
        JobState::Cancelled
    } else if not_started {
        JobState::Failed
    } else if failures == 0 {
        JobState::Succeeded
    } else if successes > 0 {
        JobState::CompletedWithIssues
    } else {
        JobState::Failed
    };
    CopyBatchResult {
        state,
        failure: publication_uncertain.then_some(OperationFailure::new(
            OperationFailureCode::PublicationUncertain,
        )),
        items,
    }
}

#[cfg(target_os = "macos")]
fn operation_session_for_batch_item(
    session: &CopyBatchSession,
    item_key: &str,
    total_bytes: u64,
) -> OperationSession {
    let session = session.clone();
    let item_key = item_key.to_owned();
    let _ = total_bytes;
    OperationSession::with_progress_observer(move |completed_bytes| {
        session.record_item_progress(&item_key, completed_bytes);
    })
}

/// Applies the terminal decision after aggregate item outcomes are known.
///
/// Durable checkpoint failure takes precedence because execution cannot continue
/// safely without the host's acknowledgement. Otherwise, uncertain publication
/// outranks an accepted cancellation so the aggregate never understates it.
#[cfg(any(test, target_os = "macos"))]
fn finalize_batch_result(
    mut result: CopyBatchResult,
    completion: Result<CopyBatchCompletionDecision, OperationFailureCode>,
    checkpoint_failed: bool,
) -> CopyBatchResult {
    if checkpoint_failed {
        result.state = JobState::Failed;
        result.failure = Some(OperationFailure::new(
            OperationFailureCode::CheckpointFailed,
        ));
        return result;
    }

    match completion {
        Ok(CopyBatchCompletionDecision::Cancel) => {
            if batch_contains_publication_uncertainty(&result.items) {
                result.state = JobState::Failed;
                result.failure = Some(OperationFailure::new(
                    OperationFailureCode::PublicationUncertain,
                ));
            } else {
                result.state = JobState::Cancelled;
            }
        }
        Ok(CopyBatchCompletionDecision::Complete) => {}
        Err(code) => {
            result.state = JobState::Failed;
            result.failure = Some(OperationFailure::new(
                if batch_contains_publication_uncertainty(&result.items) {
                    OperationFailureCode::PublicationUncertain
                } else {
                    code
                },
            ));
        }
    }
    result
}

#[cfg(target_os = "macos")]
pub(crate) fn execute_copy_batch_with_checkpoint_and_cancellation(
    plan: CopyBatchPlan,
    session: &CopyBatchSession,
    cancellation: CancellationHandle,
    mut checkpoint: impl FnMut(CopyBatchItemCheckpoint) -> Result<(), CopyBatchCheckpointError>,
) -> CopyBatchExecution {
    let total_bytes = plan
        .items
        .iter()
        .filter_map(|item| item.operation.as_ref().ok())
        .fold(0_u64, |total, operation| {
            total.saturating_add(operation.snapshot().source().size())
        });
    let destination_directory_identity = plan.destination_directory_identity;
    if let Err(code) = session.admit(&cancellation, plan.items.len() as u64, total_bytes) {
        let result = CopyBatchResult {
            state: JobState::Failed,
            failure: Some(OperationFailure::new(code)),
            items: Vec::new(),
        };
        return CopyBatchExecution {
            result,
            checkpoint_failed: false,
            failed_checkpoint: None,
        };
    }

    let mut results = Vec::with_capacity(plan.items.len());
    let mut checkpoint_failed = false;
    let mut failed_checkpoint = None;
    let mut checkpoint_sequence = 0_u64;
    for item in plan.items {
        if checkpoint_failed {
            results.push(CopyBatchItemResult::not_started(
                item.item_key,
                item.source,
                item.destination,
            ));
            continue;
        }
        if session.cancellation_requested() {
            let result =
                CopyBatchItemResult::cancelled(item.item_key, item.source, item.destination);
            checkpoint_sequence = checkpoint_sequence.saturating_add(1);
            let pending_checkpoint = CopyBatchItemCheckpoint {
                sequence: checkpoint_sequence,
                item: result.clone(),
            };
            if checkpoint(pending_checkpoint.clone()).is_err() {
                checkpoint_failed = true;
                failed_checkpoint = Some(pending_checkpoint);
                session.checkpoint_failed(Some(result.item_key.clone()));
            } else if session.complete_item(&result, 0).is_none() {
                checkpoint_failed = true;
            }
            results.push(result);
            continue;
        }

        let operation = match item.operation {
            Ok(operation) => operation,
            Err(error) => {
                let result = CopyBatchItemResult::preflight_failed(
                    item.item_key,
                    item.source,
                    item.destination,
                    error.code(),
                );
                checkpoint_sequence = checkpoint_sequence.saturating_add(1);
                let pending_checkpoint = CopyBatchItemCheckpoint {
                    sequence: checkpoint_sequence,
                    item: result.clone(),
                };
                if checkpoint(pending_checkpoint.clone()).is_err() {
                    checkpoint_failed = true;
                    failed_checkpoint = Some(pending_checkpoint);
                    session.checkpoint_failed(Some(result.item_key.clone()));
                } else if session.complete_item(&result, 0).is_none() {
                    checkpoint_failed = true;
                }
                results.push(result);
                continue;
            }
        };
        let source = operation.snapshot().source().path().to_path_buf();
        let destination = operation.publication_snapshot().destination().to_path_buf();
        let item_bytes = operation.snapshot().source().size();
        session.start_item(&item.item_key, item_bytes);
        let operation_session =
            operation_session_for_batch_item(session, &item.item_key, item_bytes);
        let operation_result =
            match validate_batch_destination_anchor(&operation, destination_directory_identity) {
                Ok(()) => execute_operation_with_cancellation(
                    operation,
                    &operation_session,
                    &cancellation,
                ),
                Err(code) => failed_result(Vec::new(), code, false),
            };
        let completed_bytes = operation_session
            .current_operation()
            .map(|snapshot| snapshot.completed_bytes())
            .unwrap_or(0);
        let result = CopyBatchItemResult::from_operation(
            item.item_key,
            source,
            destination,
            operation_result,
        );
        if result.state() == CopyBatchItemState::Cancelled {
            let _ = session.cancellation_requested();
        }
        checkpoint_sequence = checkpoint_sequence.saturating_add(1);
        let pending_checkpoint = CopyBatchItemCheckpoint {
            sequence: checkpoint_sequence,
            item: result.clone(),
        };
        if checkpoint(pending_checkpoint.clone()).is_err() {
            checkpoint_failed = true;
            failed_checkpoint = Some(pending_checkpoint);
            session.checkpoint_failed(Some(result.item_key.clone()));
        } else if session.complete_item(&result, completed_bytes).is_none() {
            checkpoint_failed = true;
        }
        results.push(result);
    }

    let completion = session.begin_completing();
    let result = finalize_batch_result(
        aggregate_batch_result(results),
        completion,
        checkpoint_failed,
    );
    session.finish(result.clone());
    CopyBatchExecution {
        result,
        checkpoint_failed,
        failed_checkpoint,
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn execute_copy_batch_with_checkpoint_and_cancellation(
    _plan: CopyBatchPlan,
    _session: &CopyBatchSession,
    _cancellation: CancellationHandle,
    _checkpoint: impl FnMut(CopyBatchItemCheckpoint) -> Result<(), CopyBatchCheckpointError>,
) -> CopyBatchExecution {
    CopyBatchExecution {
        result: CopyBatchResult {
            state: JobState::Failed,
            failure: Some(OperationFailure::new(
                OperationFailureCode::UnsupportedCapability,
            )),
            items: Vec::new(),
        },
        checkpoint_failed: false,
        failed_checkpoint: None,
    }
}

#[cfg(all(test, not(target_os = "macos")))]
pub(crate) fn unsupported_copy_batch_plan_for_test() -> CopyBatchPlan {
    CopyBatchPlan {
        snapshot: CopyBatchPlanSnapshot {
            kind: "copy_batch_plan",
            nscb_version: env!("CARGO_PKG_VERSION"),
            destination_directory: PathBuf::from("/missing-output"),
            workspace: PathBuf::from("/missing-workspace"),
            conflict_policy: ConflictPolicy::Fail,
            items: Vec::new(),
        },
    }
}

#[cfg(test)]
mod copy_batch_aggregation_tests {
    use super::*;

    fn item(state: CopyBatchItemState) -> CopyBatchItemResult {
        let failure = match state {
            CopyBatchItemState::PreflightFailed
            | CopyBatchItemState::Failed
            | CopyBatchItemState::Uncertain
            | CopyBatchItemState::Cancelled => Some(OperationFailure::new(
                if state == CopyBatchItemState::Uncertain {
                    OperationFailureCode::PublicationUncertain
                } else {
                    OperationFailureCode::DestinationUnavailable
                },
            )),
            CopyBatchItemState::Succeeded
            | CopyBatchItemState::Skipped
            | CopyBatchItemState::NotStarted => None,
        };
        CopyBatchItemResult {
            item_key: format!("item-{state:?}"),
            source: PathBuf::from("/source"),
            destination: Some(PathBuf::from("/destination")),
            state,
            outcome: (state == CopyBatchItemState::Succeeded).then_some(OperationOutcome::Copied),
            failure,
            cleanup_warning: None,
            milestones: Vec::new(),
            cleanup_artifact_retained: false,
            artifacts: Vec::new(),
        }
    }

    #[test]
    fn skipped_items_do_not_count_as_successes_when_classifying_a_batch() {
        let all_skipped = aggregate_batch_result(vec![item(CopyBatchItemState::Skipped)]);
        assert_eq!(all_skipped.state, JobState::Succeeded);

        let succeeded_and_skipped = aggregate_batch_result(vec![
            item(CopyBatchItemState::Succeeded),
            item(CopyBatchItemState::Skipped),
        ]);
        assert_eq!(succeeded_and_skipped.state, JobState::Succeeded);

        let skipped_and_failed = aggregate_batch_result(vec![
            item(CopyBatchItemState::Skipped),
            item(CopyBatchItemState::PreflightFailed),
        ]);
        assert_eq!(skipped_and_failed.state, JobState::Failed);

        let success_skip_and_failure = aggregate_batch_result(vec![
            item(CopyBatchItemState::Succeeded),
            item(CopyBatchItemState::Skipped),
            item(CopyBatchItemState::PreflightFailed),
        ]);
        assert_eq!(
            success_skip_and_failure.state,
            JobState::CompletedWithIssues
        );
    }

    #[test]
    fn completion_error_does_not_replace_publication_uncertainty() {
        let result = finalize_batch_result(
            aggregate_batch_result(vec![item(CopyBatchItemState::Uncertain)]),
            Err(OperationFailureCode::DestinationUnavailable),
            false,
        );

        assert_eq!(result.state, JobState::Failed);
        assert_eq!(
            result.failure.as_ref().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
    }

    #[test]
    fn completed_batch_with_uncertain_item_promotes_publication_uncertainty() {
        let result = finalize_batch_result(
            aggregate_batch_result(vec![item(CopyBatchItemState::Uncertain)]),
            Ok(CopyBatchCompletionDecision::Complete),
            false,
        );

        assert_eq!(result.state, JobState::Failed);
        assert_eq!(
            result.failure.as_ref().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
    }

    #[test]
    fn completed_mixed_batch_with_uncertain_item_is_failed() {
        let result = finalize_batch_result(
            aggregate_batch_result(vec![
                item(CopyBatchItemState::Succeeded),
                item(CopyBatchItemState::Uncertain),
            ]),
            Ok(CopyBatchCompletionDecision::Complete),
            false,
        );

        assert_eq!(result.state, JobState::Failed);
        assert_eq!(
            result.failure.as_ref().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
    }

    #[test]
    fn all_failed_batch_with_uncertain_item_uses_publication_uncertainty() {
        for items in [
            vec![
                item(CopyBatchItemState::Uncertain),
                item(CopyBatchItemState::Uncertain),
            ],
            vec![
                item(CopyBatchItemState::Failed),
                item(CopyBatchItemState::Uncertain),
            ],
        ] {
            let result = finalize_batch_result(
                aggregate_batch_result(items),
                Ok(CopyBatchCompletionDecision::Complete),
                false,
            );

            assert_eq!(result.state, JobState::Failed);
            assert_eq!(
                result.failure.as_ref().map(|failure| failure.code()),
                Some(OperationFailureCode::PublicationUncertain)
            );
        }
    }

    #[test]
    fn accepted_cancellation_does_not_hide_publication_uncertainty() {
        let result = finalize_batch_result(
            aggregate_batch_result(vec![
                item(CopyBatchItemState::Succeeded),
                item(CopyBatchItemState::Uncertain),
            ]),
            Ok(CopyBatchCompletionDecision::Cancel),
            false,
        );

        assert_eq!(result.state, JobState::Failed);
        assert_eq!(
            result.failure.as_ref().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
    }

    #[test]
    fn checkpoint_failure_takes_precedence_over_publication_uncertainty() {
        for completion in [
            Ok(CopyBatchCompletionDecision::Complete),
            Ok(CopyBatchCompletionDecision::Cancel),
        ] {
            let result = finalize_batch_result(
                aggregate_batch_result(vec![item(CopyBatchItemState::Uncertain)]),
                completion,
                true,
            );

            assert_eq!(result.state, JobState::Failed);
            assert_eq!(
                result.failure.as_ref().map(|failure| failure.code()),
                Some(OperationFailureCode::CheckpointFailed)
            );
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static TEST_COMPETITOR_INVENTORY_DUP_FAILURE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    // A single named open fails after mkdirat, without exhausting the process's
    // descriptors or affecting tests running on other threads.
    static TEST_DIRECTORY_OPEN_FAILURE: std::cell::RefCell<Option<OsString>> =
        const { std::cell::RefCell::new(None) };
    static TEST_ARTIFACT_NAME_QUEUE:
        std::cell::RefCell<std::collections::VecDeque<OsString>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::mpsc;
    use std::time::Duration;
    use tempfile::TempDir;

    fn fixture() -> (TempDir, PathBuf, PathBuf, PathBuf) {
        let root = tempfile::tempdir().expect("create operation fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let workspace = root.path().join("workspace");
        fs::write(&source, b"operation test source bytes").expect("write source fixture");
        fs::create_dir(&workspace).expect("create workspace");
        (root, source, destination, workspace)
    }

    fn application_multi_group_build_plan(
        root: &std::path::Path,
        destination: &std::path::Path,
        conflict_policy: ConflictPolicy,
    ) -> (OperationPlan, Vec<(PathBuf, Vec<u8>)>, PathBuf) {
        let workspace = root.join("workspace");
        fs::create_dir(&workspace).expect("create Application workspace");
        let first = crate::synthetic_nsp_qualification::valid();
        let control = crate::control_nca_qualification::synthetic_fixture::build_for_program_id(
            &crate::control_nca_qualification::synthetic_fixture::empty_romfs(),
            crate::control_nca_qualification::synthetic_fixture::Mutation::None,
            0x1112_1314_1516_1718,
        );
        let second = crate::synthetic_nsp_qualification::build_application_with_control(
            &control.bytes,
            0x1112_1314_1516_1718,
        );
        let first_source = root.join("first-application.pfs0");
        let second_source = root.join("second-application.pfs0");
        let key_file = root.join("prod.keys");
        fs::write(&first_source, &first.package).expect("write first Application");
        fs::write(&second_source, &second.package).expect("write second Application");
        fs::write(&key_file, &first.key_file).expect("write Application keys");
        let source_bytes = vec![
            (
                first_source.clone(),
                fs::read(&first_source).expect("read first Application"),
            ),
            (
                second_source.clone(),
                fs::read(&second_source).expect("read second Application"),
            ),
        ];
        let plan = plan_multi_content_build(
            MultiContentBuildRequest::new([first_source, second_source], destination, &workspace)
                .with_profile(MultiContentProfile::RightsFreeBaseApplicationV1)
                .with_key_file(&key_file)
                .with_conflict_policy(conflict_policy),
        )
        .expect("plan multi-group Application Build");
        (plan, source_bytes, workspace)
    }

    fn application_single_group_split_plan(
        root: &std::path::Path,
        destination: &std::path::Path,
    ) -> (OperationPlan, PathBuf, Vec<u8>, PathBuf) {
        let workspace = root.join("workspace");
        fs::create_dir(&workspace).expect("create Application workspace");
        let fixture = crate::synthetic_nsp_qualification::valid();
        let source = root.join("application.pfs0");
        let key_file = root.join("prod.keys");
        fs::write(&source, &fixture.package).expect("write Application source");
        fs::write(&key_file, &fixture.key_file).expect("write Application keys");
        let source_bytes = fs::read(&source).expect("read Application source");
        let plan = plan_multi_content_split(
            MultiContentSplitRequest::new(&source, destination, &workspace)
                .with_profile(MultiContentProfile::RightsFreeBaseApplicationV1)
                .with_key_file(&key_file),
        )
        .expect("plan single-group Application Split");
        (plan, source, source_bytes, workspace)
    }

    fn plan(source: &Path, destination: &Path, workspace: &Path) -> OperationPlan {
        plan_copy_through(CopyThroughRequest::new(source, destination, workspace))
            .expect("create operation plan")
    }

    fn xci_fixture_plan() -> (TempDir, PathBuf, PathBuf, OperationPlan) {
        let fixture = crate::test_synthetic_xci::valid();
        let root = tempfile::tempdir().expect("create XCI operation fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let key_file = root.path().join("keys.dat");
        let workspace = root.path().join("workspace");
        fs::write(&source, &fixture.image).expect("write XCI source");
        fs::write(&key_file, &fixture.key_file).expect("write key fixture");
        fs::create_dir(&workspace).expect("create XCI workspace");
        let plan = plan_xci_to_nsp(crate::xci_to_nsp::XciToNspRequest::new(
            &source,
            &destination,
            &workspace,
            &key_file,
        ))
        .expect("create XCI conversion plan");
        (root, destination, workspace, plan)
    }

    fn xci_control_fixture_plan() -> (TempDir, PathBuf, PathBuf, OperationPlan) {
        let title_id = crate::synthetic_nsp_qualification::PROGRAM_ID;
        let control = crate::control_nca_qualification::synthetic_fixture::build_for_program_id(
            &crate::control_nca_qualification::synthetic_fixture::empty_romfs(),
            crate::control_nca_qualification::synthetic_fixture::Mutation::None,
            title_id,
        );
        let nsp = crate::synthetic_nsp_qualification::build_application_with_control(
            &control.bytes,
            title_id,
        );
        let fixture = crate::test_synthetic_xci::with_three_members(
            [
                ("control-looking-name.nca", &nsp.control_nca),
                ("meta-data.bin", &nsp.meta_nca),
                ("program.bin", &nsp.program_nca),
            ],
            &nsp.meta_nca,
            &nsp.program_nca,
            &nsp.control_nca,
            &nsp.key_file,
        );
        let root = tempfile::tempdir().expect("create Control XCI fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let key_file = root.path().join("keys.dat");
        let workspace = root.path().join("workspace");
        fs::write(&source, &fixture.image).expect("write Control XCI source");
        fs::write(&key_file, &fixture.key_file).expect("write Control key fixture");
        fs::create_dir(&workspace).expect("create Control XCI workspace");
        let plan = plan_xci_to_nsp(crate::xci_to_nsp::XciToNspRequest::new(
            &source,
            &destination,
            &workspace,
            &key_file,
        ))
        .expect("create Control XCI conversion plan");
        (root, destination, workspace, plan)
    }

    #[test]
    fn application_group_qualification_observes_cancellation_probe() {
        let root = tempfile::tempdir().expect("create Application fixture");
        let fixture = crate::synthetic_nsp_qualification::build_with_program_payload(
            &vec![0xa5; 0x9000],
            |_| {},
        );
        let source = root.path().join("application.pfs0");
        let key_file = root.path().join("keys.dat");
        fs::write(&source, &fixture.package).expect("write Application source");
        fs::write(&key_file, &fixture.key_file).expect("write Application keys");

        let mut inventory_probe_calls = 0;
        let inventory =
            crate::nsp_semantic_qualification::inspect_application_members_with_cancellation_probe(
                crate::nsp_semantic_qualification::NspSemanticQualificationRequest::new(
                    source.clone(),
                    key_file.clone(),
                ),
                || {
                    inventory_probe_calls += 1;
                    false
                },
            )
            .expect("inspect Application members");
        assert!(matches!(
            inventory,
            crate::nsp_semantic_qualification::NspApplicationMemberInspectionOutcome::Inspected(_)
        ));

        let cancel_on_call = inventory_probe_calls + 2;
        let mut observed_probe_calls = 0;
        let error = resolve_content_sources_with_cancellation_probe(
            std::slice::from_ref(&source),
            MultiContentProfile::RightsFreeBaseApplicationV1,
            Some(&key_file),
            || {
                observed_probe_calls += 1;
                observed_probe_calls >= cancel_on_call
            },
        )
        .expect_err("group qualification observes cancellation");
        assert_eq!(error.code(), OperationFailureCode::Cancelled);
        assert_eq!(observed_probe_calls, cancel_on_call);
    }

    #[test]
    fn application_build_rejects_corrupted_staged_semantic_output() {
        let root = tempfile::tempdir().expect("create Application fixture");
        let destination = root.path().join("combined.pfs0");
        let (plan, sources, workspace) =
            application_multi_group_build_plan(root.path(), &destination, ConflictPolicy::Fail);
        let stage_path = workspace
            .join(
                plan.publication_authority()
                    .stage_directory_name
                    .as_ref()
                    .expect("planned staging directory"),
            )
            .join(
                plan.publication_authority()
                    .stage_file_name
                    .as_ref()
                    .expect("planned staging file"),
            );
        let members = match plan.multi_content.as_ref() {
            Some(MultiContentPlan::Build(source)) => source.members.clone(),
            _ => panic!("expected a multi-content Build plan"),
        };
        let mut corrupted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            move |_, stage, session| write_multi_content_package(&members, stage, session),
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !corrupted {
                    corrupted = true;
                    let mut stage = OpenOptions::new()
                        .write(true)
                        .open(&stage_path)
                        .expect("open validated Application stage");
                    stage.set_len(0).expect("truncate staged package");
                    stage
                        .write_all(b"staged semantic output corruption")
                        .expect("corrupt staged package");
                    stage.sync_all().expect("sync corrupted package");
                }
            },
        );

        assert!(
            corrupted,
            "semantic staging checkpoint did not run: {result:?}"
        );
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::ValidationFailed)
        );
        assert!(!destination.exists());
        for (source, expected) in sources {
            assert_eq!(
                fs::read(source).expect("read unchanged Application source"),
                expected
            );
        }
        assert_cleanup_incomplete(&result);
        let staged = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert!(staged.retained());
        assert_ne!(staged.sha256(), staged.recorded_sha256());
    }

    #[test]
    fn application_split_rejects_corrupted_staged_semantic_output() {
        let root = tempfile::tempdir().expect("create Application fixture");
        let destination = root.path().join("split-output");
        let (plan, source, source_bytes, workspace) =
            application_single_group_split_plan(root.path(), &destination);
        let stage_path = match plan.multi_content.as_ref() {
            Some(MultiContentPlan::Split {
                source,
                staged_directory_name,
                ..
            }) => workspace
                .join(
                    plan.publication_authority()
                        .stage_directory_name
                        .as_ref()
                        .expect("planned staging directory"),
                )
                .join(
                    staged_directory_name
                        .as_ref()
                        .expect("planned staged output directory"),
                )
                .join(
                    source
                        .outputs
                        .first()
                        .and_then(|output| output.name.as_ref())
                        .expect("planned Split package name"),
                ),
            _ => panic!("expected a multi-content Split plan"),
        };
        let mut corrupted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            |_, _, _| Ok(()),
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::SourceEvidenceReadChunk
                    && stage_path.is_file()
                    && !corrupted
                {
                    corrupted = true;
                    let mut stage = OpenOptions::new()
                        .write(true)
                        .open(&stage_path)
                        .expect("open staged Split package");
                    stage.set_len(0).expect("truncate staged Split package");
                    stage
                        .write_all(b"staged semantic output corruption")
                        .expect("corrupt staged Split package");
                    stage.sync_all().expect("sync corrupted Split package");
                }
            },
        );

        assert!(corrupted, "semantic staging checkpoint did not run");
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::ValidationFailed)
        );
        assert!(!destination.exists());
        assert_eq!(
            fs::read(&source).expect("read unchanged Application source"),
            source_bytes
        );
        assert_cleanup_incomplete(&result);
        let staged = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert!(staged.retained());
        assert_ne!(staged.sha256(), staged.recorded_sha256());
    }

    #[test]
    fn application_build_publication_interruption_does_not_report_success() {
        let root = tempfile::tempdir().expect("create Application fixture");
        let destination = root.path().join("combined.pfs0");
        let original_destination = b"previous package bytes";
        let competing_destination = b"competing writer bytes";
        fs::write(&destination, original_destination).expect("write existing destination");
        let (plan, sources, _) =
            application_multi_group_build_plan(root.path(), &destination, ConflictPolicy::Replace);
        let members = match plan.multi_content.as_ref() {
            Some(MultiContentPlan::Build(source)) => source.members.clone(),
            _ => panic!("expected a multi-content Build plan"),
        };
        let mut interrupted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            move |_, stage, session| write_multi_content_package(&members, stage, session),
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterPromotion && !interrupted {
                    interrupted = true;
                    fs::remove_file(&destination).expect("remove committed package");
                    fs::write(&destination, competing_destination)
                        .expect("install competing destination");
                }
            },
        );

        assert!(
            interrupted,
            "publication checkpoint did not run: {result:?}"
        );
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert!(result.milestones().contains(&OperationMilestone::Published));
        assert_eq!(
            fs::read(&destination).expect("read competing destination"),
            competing_destination
        );
        for (source, expected) in sources {
            assert_eq!(
                fs::read(source).expect("read unchanged Application source"),
                expected
            );
        }
        let backup = retained_artifact(&result, OperationArtifactRole::DestinationBackup);
        assert!(backup.retained());
        assert_eq!(
            fs::read(backup.path()).expect("read destination backup"),
            original_destination
        );
    }

    #[test]
    fn application_split_publication_interruption_reports_uncertain_output() {
        let root = tempfile::tempdir().expect("create Application fixture");
        let destination = root.path().join("split-output");
        let (plan, source, source_bytes, _) =
            application_single_group_split_plan(root.path(), &destination);
        let output_path = match plan.multi_content.as_ref() {
            Some(MultiContentPlan::Split { source, .. }) => destination.join(
                source
                    .outputs
                    .first()
                    .and_then(|output| output.name.as_ref())
                    .expect("planned Split package name"),
            ),
            _ => panic!("expected a multi-content Split plan"),
        };
        let competing_output = b"output changed during final verification";
        let mut interrupted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            |_, _, _| Ok(()),
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::FinalValidationHashChunk
                    && output_path.is_file()
                    && !interrupted
                {
                    interrupted = true;
                    let mut output = OpenOptions::new()
                        .write(true)
                        .open(&output_path)
                        .expect("open published Split output");
                    output.set_len(0).expect("truncate published Split output");
                    output
                        .write_all(competing_output)
                        .expect("mutate published Split output");
                    output.sync_all().expect("sync changed Split output");
                }
            },
        );

        assert!(
            interrupted,
            "post-publication verification checkpoint did not run: {result:?}"
        );
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(
            fs::read(&source).expect("read unchanged Application source"),
            source_bytes
        );
        assert!(result.milestones().contains(&OperationMilestone::Published));
        assert_eq!(fs::read(&output_path).unwrap(), competing_output);
        let published = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::PublishedDestination
                    && artifact.path().is_file()
            })
            .unwrap_or_else(|| panic!("published Split file is missing: {result:?}"));
        assert!(published.retained());
        let output_bytes = fs::read(&output_path).expect("read published Split output");
        assert_eq!(published.length(), Some(output_bytes.len() as u64));
        assert_ne!(published.recorded_length(), published.length());
        assert_ne!(
            published.recorded_sha256(),
            Some(Sha256Digest::digest(&output_bytes))
        );
        assert!(
            published
                .sha256()
                .is_none_or(|digest| digest == Sha256Digest::digest(&output_bytes))
        );
    }

    #[test]
    fn application_split_cancellation_preserves_source_and_reports_artifacts() {
        let root = tempfile::tempdir().expect("create Application fixture");
        let destination = root.path().join("split-output");
        let (plan, source, source_bytes, _) =
            application_single_group_split_plan(root.path(), &destination);
        let session = OperationSession::new();
        let mut cancellation_accepted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            |_, _, _| Ok(()),
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !cancellation_accepted {
                    cancellation_accepted = session.cancel();
                }
            },
        );

        assert!(
            cancellation_accepted,
            "staged Split cancellation was not accepted"
        );
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert!(!destination.exists());
        assert_eq!(
            fs::read(&source).expect("read unchanged Application source"),
            source_bytes
        );
        assert_eq!(
            result.cleanup_artifact_retained(),
            result
                .artifacts()
                .iter()
                .any(|artifact| artifact.retained())
        );
        for artifact in result
            .artifacts()
            .iter()
            .filter(|artifact| artifact.retained())
        {
            assert!(
                artifact.path().exists(),
                "retained artifact path remains present"
            );
        }
    }

    #[cfg(target_arch = "aarch64")]
    mod xcz {
        use super::*;
        use crate::{Engine, XciToXczRequest, XczToXciRequest, test_synthetic_xci};

        fn inspect_ordinary_xci(path: &Path) -> crate::recognition::XciConversionSource {
            let result = Engine::new()
                .recognize_content(crate::ContentRecognitionRequest::new(path))
                .expect("recognize ordinary XCI");
            assert_eq!(
                result.recognition,
                crate::RecognitionOutcome::Recognized {
                    family: crate::RecognizedFamily::Xci,
                    compression_variant: crate::CompressionVariant::NotEstablished,
                }
            );
            let mut file = File::open(path).unwrap();
            let length = file.metadata().unwrap().len();
            let input = crate::recognition::inspect_xci_for_conversion(&mut file, length)
                .expect("ordinary XCI with valid HFS0 prefix hashes");
            assert_eq!(input.secure_members.len(), 2);
            input
        }

        fn compress_canonical_xci(
            source: &Path,
            destination: &Path,
            workspace: &Path,
            keys: &Path,
        ) -> test_synthetic_xci::Fixture {
            let nsp = crate::synthetic_nsp_qualification::build_with_program_payload(
                &vec![0xA5; 0x9000],
                |_| {},
            );
            let canonical = test_synthetic_xci::build(
                &nsp.meta_nca,
                &nsp.program_nca,
                &nsp.package,
                &nsp.key_file,
                ["meta_payload.nca", "program_payload.nca"],
                false,
            );
            fs::write(source, &canonical.image).unwrap();
            fs::write(keys, &canonical.key_file).unwrap();
            let engine = Engine::new();
            let plan = engine
                .plan_xci_to_xcz(XciToXczRequest::new(source, destination, workspace, keys))
                .expect("plan canonical compression");
            let result = engine.execute_operation(plan, &OperationSession::new());
            assert_eq!(result.state(), JobState::Succeeded);
            assert_eq!(result.outcome(), Some(OperationOutcome::Compressed));
            assert!(fs::read(source).unwrap() == canonical.image);
            assert!(fs::read(keys).unwrap() == canonical.key_file);
            canonical
        }

        #[test]
        fn xci_compression_rejects_padded_normal_before_staging() {
            let (control, xci, xcz, work) = fixture();
            let canonical =
                compress_canonical_xci(&xci, &xcz, &work, &control.path().join("keys.dat"));
            let padded = test_synthetic_xci::with_padded_normal(canonical);

            let (root, source, destination, workspace) = fixture();
            let keys = root.path().join("keys.dat");
            fs::write(&source, &padded.image).unwrap();
            fs::write(&keys, &padded.key_file).unwrap();
            let input = inspect_ordinary_xci(&source);
            let unsupported = OperationFailureCode::UnsupportedContentProfile;
            assert_eq!(
                crate::xci_to_xcz::validate_empty_auxiliary_partitions(
                    &mut File::open(&source).unwrap(),
                    padded.image.len() as u64,
                    &input,
                ),
                Err(unsupported)
            );
            let plan = Engine::new().plan_xci_to_xcz(XciToXczRequest::new(
                &source,
                &destination,
                &workspace,
                &keys,
            ));
            assert_eq!(plan.err().map(|error| error.code()), Some(unsupported));
            assert!(!destination.exists());
            assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
            assert_eq!(fs::read_dir(root.path()).unwrap().count(), 3);
            assert!(fs::read(source).unwrap() == padded.image);
            assert!(fs::read(keys).unwrap() == padded.key_file);
        }

        // Reconstruction pads the root header to 32 KiB. Check the output layout
        // before editing the second root entry and its empty normal partition.
        fn pad_reconstructed_normal(path: &Path, planned: (u64, Sha256Digest)) -> Sha256Digest {
            const ROOT: std::ops::Range<usize> = 0xF000..0x17000;
            const NORMAL: std::ops::Range<usize> = 0x17200..0x17400;
            const NORMAL_DIGEST: std::ops::Range<usize> = 0xF070..0xF090;

            let mut image = fs::read(path).unwrap();
            assert_eq!(image.len() as u64, planned.0);
            assert!(Sha256Digest::digest(&image) == planned.1);
            let input = inspect_ordinary_xci(path);
            let normal = &input.root_entries[1];
            assert!(image[0x130..0x138] == (ROOT.start as u64).to_le_bytes());
            assert_eq!(input.root_hfs0_header_size, ROOT.len() as u64);
            assert_eq!(normal.name, "normal");
            assert_eq!(
                (normal.offset, normal.length, normal.hashed_size),
                (NORMAL.start as u64, 512, 512)
            );
            assert!(&image[NORMAL][..4] == b"HFS0");
            assert!(image[NORMAL][4..].iter().all(|&byte| byte == 0));
            assert!(image[NORMAL_DIGEST] == normal.digest);
            assert!(&image[0x140..0x160] == Sha256Digest::digest(&image[ROOT]).as_bytes());

            image[NORMAL][8..12].copy_from_slice(&496_u32.to_le_bytes());
            let prefix = Sha256Digest::digest(&image[NORMAL]);
            image[NORMAL_DIGEST].copy_from_slice(prefix.as_bytes());
            let root = Sha256Digest::digest(&image[ROOT]);
            image[0x140..0x160].copy_from_slice(root.as_bytes());
            let mut stage = OpenOptions::new().write(true).open(path).unwrap();
            stage.write_all(&image).unwrap();
            stage.sync_all().unwrap();
            let observed = inspect_file(&mut File::open(path).unwrap()).unwrap();
            assert!(handle_identity(&stage) == Some(observed.identity));
            assert_eq!(observed.snapshot.len, planned.0);
            assert!(observed.sha256 == Sha256Digest::digest(&image));
            assert!(observed.sha256 != planned.1);
            inspect_ordinary_xci(path);
            observed.sha256
        }

        #[test]
        fn xcz_reconstruction_rejects_recognizable_xci_that_differs_from_plan() {
            let (root, source, compressed, workspace) = fixture();
            let keys = root.path().join("keys.dat");
            let original = compress_canonical_xci(&source, &compressed, &workspace, &keys);
            let compressed_bytes = fs::read(&compressed).unwrap();
            let destination = root.path().join("reconstructed.xci");
            let plan = Engine::new()
                .plan_xcz_to_xci(XczToXciRequest::new(
                    &compressed,
                    &destination,
                    &workspace,
                    &keys,
                ))
                .expect("plan reconstruction from canonical XCZ");
            let planned = planned_staged_output(&plan);
            let stage = workspace
                .join(
                    plan.publication_authority()
                        .stage_directory_name
                        .as_ref()
                        .unwrap(),
                )
                .join(
                    plan.publication_authority()
                        .stage_file_name
                        .as_ref()
                        .unwrap(),
                );
            let mut changed = None;
            let result = execute_with_producer_and_checkpoint(
                plan,
                &OperationSession::new(),
                |_, _, _| panic!("expected the XCZ reconstruction producer"),
                |checkpoint| match checkpoint {
                    // Execution rechecks the source after syncing the complete
                    // stage and then compares the staged bytes with the plan.
                    ExecutionCheckpoint::SourceEvidenceReadChunk
                        if changed.is_none() && stage.is_file() =>
                    {
                        changed = Some(pad_reconstructed_normal(&stage, planned));
                    }
                    ExecutionCheckpoint::XciToNspSemanticVerification
                    | ExecutionCheckpoint::BeforePromotion
                    | ExecutionCheckpoint::BeforeAtomicPromotion => {
                        panic!("changed stage passed the planned-byte check")
                    }
                    _ => {}
                },
            );
            assert!(changed.is_some());
            assert_eq!(result.state(), JobState::Failed);
            assert_eq!(result.outcome(), None);
            assert_eq!(
                result.failure().unwrap().code(),
                OperationFailureCode::ValidationFailed
            );
            assert!(!destination.exists());
            assert!(result.cleanup_artifact_retained());
            assert_eq!(
                result.cleanup_warning().map(|warning| warning.code()),
                Some(OperationFailureCode::CleanupIncomplete)
            );
            let retained = result
                .artifacts()
                .iter()
                .find(|artifact| artifact.role() == OperationArtifactRole::StagedOutput)
                .expect("changed stage retained for reconciliation");
            assert!(retained.retained());
            assert!(retained.recorded_sha256() == Some(planned.1));
            assert!(retained.sha256() == changed);
            assert!(fs::read(compressed).unwrap() == compressed_bytes);
            assert!(fs::read(source).unwrap() == original.image);
            assert!(fs::read(keys).unwrap() == original.key_file);
        }
    }

    #[test]
    fn xci_staged_output_corruption_is_rejected_with_retained_evidence() {
        let (_root, destination, workspace, plan) = xci_fixture_plan();
        let stage_path = workspace
            .join(
                plan.publication_authority()
                    .stage_directory_name
                    .as_ref()
                    .expect("planned stage directory"),
            )
            .join(
                plan.publication_authority()
                    .stage_file_name
                    .as_ref()
                    .expect("planned stage file"),
            );
        let mut corrupted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !corrupted {
                    corrupted = true;
                    let mut stage = OpenOptions::new()
                        .write(true)
                        .open(&stage_path)
                        .expect("open staged output for injected corruption");
                    stage
                        .write_all(b"staged-output-corruption")
                        .expect("corrupt staged output");
                    stage.sync_all().expect("sync corrupt staged output");
                }
            },
        );

        assert!(corrupted);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::ValidationFailed)
        );
        assert!(!destination.exists());
        assert_eq!(
            result.cleanup_warning().map(|warning| warning.code()),
            Some(OperationFailureCode::CleanupIncomplete)
        );
        assert!(result.cleanup_artifact_retained());
        let retained = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert!(retained.retained());
        assert_eq!(retained.path(), fs::canonicalize(&stage_path).unwrap());
        assert_eq!(retained.length(), retained.recorded_length());
        assert_ne!(retained.sha256(), retained.recorded_sha256());
        assert!(
            fs::read(&stage_path)
                .unwrap()
                .starts_with(b"staged-output-corruption")
        );
        let remaining = fs::read_dir(&workspace).unwrap().count();
        assert_eq!(
            remaining, 1,
            "preserve the staging directory for reconciliation"
        );
    }

    #[test]
    fn xci_control_staged_output_corruption_is_rejected_with_retained_evidence() {
        let (_root, destination, workspace, plan) = xci_control_fixture_plan();
        let stage_path = workspace
            .join(
                plan.publication_authority()
                    .stage_directory_name
                    .as_ref()
                    .expect("planned stage directory"),
            )
            .join(
                plan.publication_authority()
                    .stage_file_name
                    .as_ref()
                    .expect("planned stage file"),
            );
        let mut corrupted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !corrupted {
                    corrupted = true;
                    let mut stage = OpenOptions::new()
                        .write(true)
                        .open(&stage_path)
                        .expect("open staged output for injected corruption");
                    stage
                        .write_all(b"staged-control-output-corruption")
                        .expect("corrupt staged Control output");
                    stage.sync_all().expect("sync corrupt staged output");
                }
            },
        );

        assert!(corrupted);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::ValidationFailed)
        );
        assert!(!destination.exists());
        let retained = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert!(retained.retained());
        assert_ne!(retained.sha256(), retained.recorded_sha256());
    }

    #[test]
    fn xci_destination_race_is_not_overwritten_and_retains_cleanup_evidence() {
        let (_root, destination, workspace, plan) = xci_fixture_plan();
        let competing_bytes = b"competing destination bytes";
        let mut raced = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AtomicPromotionStarted && !raced {
                    raced = true;
                    fs::write(&destination, competing_bytes)
                        .expect("install competing destination at publication boundary");
                }
            },
        );

        assert!(raced);
        assert_eq!(result.state(), JobState::Failed);
        assert_ne!(result.outcome(), Some(OperationOutcome::Converted));
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::DestinationChanged)
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);
        assert_eq!(
            result.cleanup_warning().map(|warning| warning.code()),
            Some(OperationFailureCode::CleanupIncomplete)
        );
        assert!(result.cleanup_artifact_retained());
        let staged = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert!(staged.retained());
        assert!(staged.path().is_file());
        let canonical_destination = fs::canonicalize(&destination).unwrap();
        let competitor = destination_competitor(&result, &canonical_destination);
        assert!(competitor.retained());
        assert_eq!(fs::read(competitor.path()).unwrap(), competing_bytes);
        assert_eq!(fs::read_dir(workspace).unwrap().count(), 1);
    }

    #[test]
    fn xci_control_destination_race_is_not_overwritten() {
        let (_root, destination, workspace, plan) = xci_control_fixture_plan();
        let competing_bytes = b"competing Control destination bytes";
        let mut raced = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AtomicPromotionStarted && !raced {
                    raced = true;
                    fs::write(&destination, competing_bytes)
                        .expect("install competing destination at publication boundary");
                }
            },
        );

        assert!(raced);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::DestinationChanged)
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);
        let staged = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert!(staged.retained());
        assert!(staged.path().is_file());
        assert_eq!(fs::read_dir(workspace).unwrap().count(), 1);
    }

    #[test]
    fn xci_cancellation_before_promotion_does_not_publish_the_package() {
        let (root, destination, _workspace, plan) = xci_fixture_plan();
        let source = root.path().join("source.bin");
        let source_before = fs::read(&source).expect("read source before execution");
        let session = OperationSession::new();
        let cancellation_session = session.clone();
        let mut accepted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !accepted {
                    accepted = cancellation_session.cancel();
                }
            },
        );

        assert!(accepted);
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(result.outcome(), None);
        assert!(!destination.exists());
        assert_eq!(fs::read(source).unwrap(), source_before);
    }

    #[test]
    fn xci_control_cancellation_before_promotion_does_not_publish_the_package() {
        let (root, destination, _workspace, plan) = xci_control_fixture_plan();
        let source = root.path().join("source.bin");
        let source_before = fs::read(&source).expect("read source before execution");
        let session = OperationSession::new();
        let cancellation_session = session.clone();
        let mut accepted = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !accepted {
                    accepted = cancellation_session.cancel();
                }
            },
        );

        assert!(accepted);
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(result.outcome(), None);
        assert!(!destination.exists());
        assert_eq!(fs::read(source).unwrap(), source_before);
    }

    #[test]
    fn xci_cancellation_during_semantic_verification_stops_before_promotion() {
        let (_root, destination, _workspace, plan) = xci_fixture_plan();
        let session = OperationSession::new();
        let cancellation_session = session.clone();
        let mut accepted = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::XciToNspSemanticVerification && !accepted {
                    accepted = cancellation_session.cancel();
                }
            },
        );

        assert!(accepted);
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert!(!destination.exists());
    }

    #[test]
    fn cancellation_stops_source_hashing_after_the_current_chunk() {
        let root = tempfile::tempdir().expect("create cancellation fixture");
        let source = root.path().join("source.bin");
        let bytes = vec![0x5a; IO_BUFFER_SIZE * 3];
        fs::write(&source, &bytes).expect("write source fixture");

        let mut expected_file = File::open(&source).expect("open expected source");
        let expected = inspect_file_with_checkpoint(&mut expected_file, || {})
            .expect("inspect expected source");
        let mut file = File::open(&source).expect("open source for verification");
        let mut checkpoint_count = 0;

        let result = verify_file_evidence_with_fallible_checkpoint(&mut file, &expected, || {
            checkpoint_count += 1;
            Err(OperationFailureCode::Cancelled)
        });

        assert_eq!(result, Err(OperationFailureCode::Cancelled));
        assert_eq!(checkpoint_count, 1);
        assert_eq!(
            file.stream_position().expect("read source position"),
            IO_BUFFER_SIZE as u64
        );
    }

    /// Holds inherited descriptors until the parent signals the release socket.
    /// The fork child uses only async-signal-safe syscalls and never resumes Rust
    /// execution or destructors from the multithreaded test harness.
    struct InheritedDescriptorHolder {
        release: Option<std::os::unix::net::UnixStream>,
        child: libc::pid_t,
    }

    impl InheritedDescriptorHolder {
        fn new() -> Self {
            let (parent, child) = std::os::unix::net::UnixStream::pair().unwrap();
            let parent_fd = parent.as_raw_fd();
            let child_fd = child.as_raw_fd();
            // SAFETY: the child only closes, reads, and exits via libc. It does
            // not touch locks, allocation, or Rust-owned resources after fork.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork descriptor holder");
            if pid == 0 {
                let mut byte = 0_u8;
                // SAFETY: the descriptors are valid inherited socket ends, and
                // byte is writable storage. _exit avoids inherited destructors.
                unsafe {
                    libc::close(parent_fd);
                    loop {
                        let count = libc::read(child_fd, (&mut byte as *mut u8).cast(), 1);
                        if count >= 0 || *libc::__error() != libc::EINTR {
                            break;
                        }
                    }
                    libc::_exit(0);
                }
            }
            drop(child);
            Self {
                release: Some(parent),
                child: pid,
            }
        }
    }

    impl Drop for InheritedDescriptorHolder {
        fn drop(&mut self) {
            if let Some(mut release) = self.release.take() {
                // An explicit byte also works when another concurrent fork
                // inherited a reference to the parent's socket endpoint.
                let _ = release.write_all(&[1]);
            }
            // SAFETY: this holder owns the child PID; no other code reaps it.
            while unsafe { libc::waitpid(self.child, std::ptr::null_mut(), 0) } < 0 {
                if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    break;
                }
            }
        }
    }

    fn assert_destination_lock_released_with_inherited_reference(retarget: bool) {
        let (root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);
        let marker = plan
            .publication_snapshot()
            .destination_lock_path()
            .to_path_buf();
        let displaced = root.path().join("displaced-destination-marker");
        let mut holder = None;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::DestinationLockAcquired && holder.is_none() {
                    holder = Some(InheritedDescriptorHolder::new());
                    if retarget {
                        fs::rename(&marker, &displaced).unwrap();
                        fs::write(&marker, b"replacement marker").unwrap();
                    }
                }
            },
        );
        assert!(holder.is_some());
        if retarget {
            assert_eq!(
                result.failure().unwrap().code(),
                OperationFailureCode::StalePlan
            );
            assert!(!destination.exists());
        } else {
            assert_eq!(result.state(), JobState::Succeeded, "{result:?}");
        }
        let contender = File::open(if retarget { &displaced } else { &marker }).unwrap();
        let acquired = fs2::FileExt::try_lock_exclusive(&contender);
        drop(holder);
        acquired.expect("destination lock must release before the inherited reference closes");
        fs2::FileExt::unlock(&contender).unwrap();
    }

    #[test]
    fn destination_lock_release_does_not_wait_for_inherited_descriptor_close() {
        assert_destination_lock_released_with_inherited_reference(false);
    }

    #[test]
    fn destination_lock_validation_failure_releases_inherited_lock() {
        assert_destination_lock_released_with_inherited_reference(true);
    }

    #[test]
    fn competitor_inventory_descriptor_failure_does_not_leave_unreported_alias() {
        let (_root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);
        let temporary = workspace.join("competitor.tmp");
        let mut installed = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeArtifactInventory && !installed {
                    installed = true;
                    fs::write(&temporary, b"late competitor").unwrap();
                    fs::rename(&temporary, &destination).unwrap();
                    TEST_COMPETITOR_INVENTORY_DUP_FAILURE.with(|failure| failure.set(true));
                }
            },
        );
        assert!(installed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(result.cleanup_artifact_retained());
        assert!(result.cleanup_warning().is_some());
        let mut checked = false;
        for artifact in result.artifacts() {
            if artifact.role() == OperationArtifactRole::PrivateStagingDirectory
                && artifact.path().exists()
            {
                checked = true;
                for entry in fs::read_dir(artifact.path()).unwrap() {
                    let path = entry.unwrap().path();
                    assert!(
                        result
                            .artifacts()
                            .iter()
                            .any(|record| record.path() == path),
                        "created alias is missing from terminal inventory: {}",
                        path.display()
                    );
                }
            }
        }
        assert!(checked, "inspect retained competitor directory");
        assert_eq!(fs::read(destination).unwrap(), b"late competitor");
    }

    fn stage_file_in(workspace: &Path) -> PathBuf {
        let stage_area = fs::read_dir(workspace)
            .expect("read operation workspace")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                path.is_dir()
                    && path
                        .file_name()
                        .is_some_and(|name| name.to_string_lossy().starts_with(".nscb-stage-area-"))
            })
            .expect("find private staging directory");
        fs::read_dir(stage_area)
            .expect("read private staging directory")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                path.is_file()
                    && path
                        .file_name()
                        .is_some_and(|name| name.to_string_lossy().starts_with(".nscb-stage-"))
            })
            .expect("find staging file")
    }

    fn retained_artifact(
        result: &OperationResult,
        role: OperationArtifactRole,
    ) -> &OperationArtifact {
        result
            .artifacts()
            .iter()
            .find(|artifact| artifact.role() == role)
            .unwrap_or_else(|| {
                panic!(
                    "missing retained {role:?} artifact: {:?}",
                    result.artifacts()
                )
            })
    }

    fn destination_competitor<'a>(
        result: &'a OperationResult,
        path: &Path,
    ) -> &'a OperationArtifact {
        result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() == path
                    && artifact.retained()
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing retained destination competitor {path:?}: {:?}",
                    result.artifacts()
                )
            })
    }

    fn assert_cleanup_incomplete(result: &OperationResult) {
        assert!(result.cleanup_artifact_retained(), "{result:?}");
        assert_eq!(
            result.cleanup_warning().map(|warning| warning.code()),
            Some(OperationFailureCode::CleanupIncomplete),
            "{result:?}"
        );
        assert!(!result.artifacts().is_empty(), "{result:?}");

        for artifact in result.artifacts() {
            if !artifact.retained() {
                // A live destination observation is reported without claiming ownership.
                assert_eq!(
                    artifact.role(),
                    OperationArtifactRole::UncertainEntry,
                    "{artifact:?}"
                );
            }
            assert!(artifact.path().is_absolute(), "{artifact:?}");
            if artifact.parent_identity_matches() != Some(true) {
                assert_eq!(artifact.path_identity_matches(), None, "{artifact:?}");
                continue;
            }
            let metadata = fs::symlink_metadata(artifact.path())
                .unwrap_or_else(|error| panic!("missing reported artifact {artifact:?}: {error}"));
            let handle = if metadata.is_dir() {
                open_directory(artifact.path()).expect("open reported artifact directory")
            } else {
                File::open(artifact.path()).expect("open reported artifact file")
            };
            let current = handle_identity(&handle).expect("read current path identity");
            assert_eq!(
                artifact.path_device(),
                Some(current.device()),
                "{artifact:?}"
            );
            assert_eq!(artifact.path_inode(), Some(current.inode()), "{artifact:?}");

            match artifact.path_identity_matches() {
                Some(true) => {
                    assert_eq!(artifact.device(), Some(current.device()), "{artifact:?}");
                    assert_eq!(artifact.inode(), Some(current.inode()), "{artifact:?}");
                    if let (false, Some(length), Some(digest)) =
                        (metadata.is_dir(), artifact.length(), artifact.sha256())
                    {
                        let bytes = fs::read(artifact.path()).expect("read reported artifact");
                        assert_eq!(bytes.len() as u64, length, "{artifact:?}");
                        assert_eq!(Sha256Digest::digest(&bytes), digest, "{artifact:?}");
                    }
                }
                Some(false) => {
                    assert_ne!(
                        artifact.device().zip(artifact.inode()),
                        Some((current.device(), current.inode())),
                        "{artifact:?}"
                    );
                    assert_eq!(artifact.path_length(), Some(metadata.len()), "{artifact:?}");
                }
                None => assert!(artifact.device().is_none() || artifact.inode().is_none()),
            }
        }
    }

    fn contains_file_with_bytes(directory: &Path, expected: &[u8]) -> bool {
        fs::read_dir(directory)
            .expect("read artifact directory")
            .filter_map(Result::ok)
            .any(|entry| {
                let path = entry.path();
                if path.is_dir() {
                    contains_file_with_bytes(&path, expected)
                } else {
                    fs::read(path).is_ok_and(|bytes| bytes.as_slice() == expected)
                }
            })
    }

    #[test]
    fn bounded_copy_rejects_source_truncation_after_planning() {
        let root = tempfile::tempdir().expect("create bounded-copy fixture");
        let source_path = root.path().join("source.bin");
        let stage_path = root.path().join("stage.bin");
        fs::write(&source_path, b"planned").expect("write planned source");
        let mut source = File::open(&source_path).expect("open planned source");
        let mut stage = File::create(&stage_path).expect("create stage");
        fs::write(&source_path, b"short").expect("truncate source after planning");

        let result =
            copy_source_to_stage_with_length(&mut source, &mut stage, 7, &OperationSession::new());

        assert_eq!(result, Err(OperationFailureCode::SourceChanged));
        assert_eq!(fs::read(&stage_path).unwrap(), b"short");
    }

    #[test]
    fn bounded_copy_rejects_source_growth_without_staging_extra_bytes() {
        let root = tempfile::tempdir().expect("create bounded-copy fixture");
        let source_path = root.path().join("source.bin");
        let stage_path = root.path().join("stage.bin");
        fs::write(&source_path, b"base").expect("write planned source");
        let mut source = File::open(&source_path).expect("open planned source");
        let mut stage = File::create(&stage_path).expect("create stage");
        OpenOptions::new()
            .append(true)
            .open(&source_path)
            .expect("open source for growth")
            .write_all(b"unbounded growth")
            .expect("grow source after planning");

        let result =
            copy_source_to_stage_with_length(&mut source, &mut stage, 4, &OperationSession::new());

        assert_eq!(result, Err(OperationFailureCode::SourceChanged));
        assert_eq!(fs::read(&stage_path).unwrap(), b"base");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn failed_producer_output_is_still_checked_against_planned_length_and_digest() {
        let (_root, source, destination, workspace) = fixture();
        let operation_plan = plan(&source, &destination, &workspace);

        let result =
            execute_with_producer(operation_plan, &OperationSession::new(), |_, stage, _| {
                stage.write_all(b"invalid partial output").unwrap();
                Err(OperationFailureCode::WriteFailed)
            });

        assert_eq!(result.state(), JobState::Failed, "{result:?}");
        assert_eq!(
            result.failure().map(OperationFailure::code),
            Some(OperationFailureCode::ValidationFailed),
            "{result:?}"
        );
        assert!(!destination.exists());
    }

    #[test]
    fn source_evidence_hash_bounds_growth_to_one_probe_byte() {
        let root = tempfile::tempdir().expect("create bounded-hash fixture");
        let source_path = root.path().join("source.bin");
        fs::write(&source_path, b"base").expect("write planned source");
        let mut source = File::open(&source_path).expect("open source evidence");
        let mut grew = false;

        let result = inspect_file_with_checkpoint(&mut source, || {
            if !grew {
                grew = true;
                OpenOptions::new()
                    .append(true)
                    .open(&source_path)
                    .expect("open source for concurrent growth")
                    .write_all(&vec![0x5a; 2 * 1024 * 1024])
                    .expect("grow source during evidence hashing");
            }
        });

        assert_eq!(result, Err(OperationFailureCode::SourceChanged));
        assert!(grew);
        assert_eq!(source.stream_position().unwrap(), 5);
    }

    #[test]
    fn storage_capacity_reserves_source_backup_and_safety_margin() {
        assert_eq!(MINIMUM_FREE_SPACE_RESERVE, 64 * 1024 * 1024);
        assert_eq!(required_storage_bytes(8, Some(4), 16), Ok(28));
        assert_eq!(ensure_storage_capacity(28, 8, Some(4), 16), Ok(()));
        assert_eq!(
            ensure_storage_capacity(27, 8, Some(4), 16),
            Err(OperationFailureCode::InsufficientStorage)
        );
        assert_eq!(
            required_storage_bytes(u64::MAX, Some(1), 1),
            Err(OperationFailureCode::InsufficientStorage)
        );
    }

    #[test]
    fn cross_filesystem_host_workspace_selects_destination_local_fallback() {
        assert_eq!(
            select_staging_strategy(WorkspaceSelection::HostDefault, false),
            Ok(StagingStrategy::DestinationLocalFallback)
        );
        assert_eq!(
            select_staging_strategy(WorkspaceSelection::HostDefault, true),
            Ok(StagingStrategy::HostWorkspace)
        );
        assert_eq!(
            select_staging_strategy(WorkspaceSelection::Explicit, false),
            Err(OperationFailureCode::UnsupportedCapability)
        );
        assert_eq!(
            select_staging_strategy(WorkspaceSelection::Explicit, true),
            Ok(StagingStrategy::ExplicitWorkspace)
        );
    }

    #[test]
    fn destination_local_fallback_anchors_the_selected_parent_identity() {
        let root = tempfile::tempdir().expect("create destination-parent fixture");
        let destination_parent = root.path().canonicalize().expect("canonicalize parent");
        let parent = open_directory(&destination_parent).expect("open destination parent");
        let identity = required_identity(&parent).expect("identify destination parent");

        let workspace = destination_local_workspace(&destination_parent, identity);

        assert_eq!(workspace.requested, destination_parent);
        assert_eq!(workspace.path, destination_parent);
        assert_eq!(workspace.identity, Some(identity));
        assert!(workspace.creation_parent.is_none());
        assert!(workspace.creation_parent_identity.is_none());
    }

    #[test]
    fn selected_host_fallback_records_destination_workspace_and_identity() {
        let root = tempfile::tempdir().expect("create fallback-selection fixture");
        let destination_parent = root.path().canonicalize().expect("canonicalize parent");
        let destination_directory = open_directory(&destination_parent).expect("open parent");
        let destination_identity =
            required_identity(&destination_directory).expect("identify parent");
        let requested_path = destination_parent.join("host-cache");
        let requested_workspace = ResolvedDirectory {
            requested: requested_path.clone(),
            path: requested_path,
            identity: None,
            creation_parent: Some(destination_parent.clone()),
            creation_parent_identity: Some(destination_identity),
        };

        let (workspace, strategy) = select_staging_workspace(
            WorkspaceSelection::HostDefault,
            requested_workspace,
            false,
            &destination_parent,
            destination_identity,
        )
        .expect("select destination-local fallback");

        assert_eq!(strategy, StagingStrategy::DestinationLocalFallback);
        assert_eq!(workspace.path, destination_parent);
        assert_eq!(workspace.identity, Some(destination_identity));
        assert_eq!(
            workspace.identity.unwrap().fingerprint(),
            destination_identity.fingerprint()
        );
    }

    #[test]
    fn available_space_uses_the_open_workspace_directory_after_path_retarget() {
        let root = tempfile::tempdir().expect("create workspace capacity fixture");
        let workspace = root.path().join("workspace");
        let moved_workspace = root.path().join("workspace-opened-before-retarget");
        fs::create_dir(&workspace).expect("create original workspace");
        let opened_workspace = open_directory(&workspace).expect("open original workspace");
        let opened_identity = handle_identity(&opened_workspace).expect("identify open workspace");

        fs::rename(&workspace, &moved_workspace).expect("retarget the workspace path");
        fs::create_dir(&workspace).expect("create a different entry at the original path");
        let retargeted_identity = handle_identity(&open_directory(&workspace).unwrap())
            .expect("identify retargeted path");
        assert_ne!(opened_identity, retargeted_identity);

        assert!(available_space_on_open_directory(&opened_workspace).is_ok());
    }

    #[test]
    fn bounded_copy_stops_promptly_when_cancelled_between_chunks() {
        let root = tempfile::tempdir().expect("create bounded-copy fixture");
        let source_path = root.path().join("source.bin");
        let stage_path = root.path().join("stage.bin");
        fs::write(&source_path, vec![0x5a; IO_BUFFER_SIZE * 3]).expect("write large source");
        let mut source = File::open(&source_path).expect("open source");
        let mut stage = File::create(&stage_path).expect("create stage");
        let session = OperationSession::new();
        let _admission = session.admit().expect("admit test operation");
        let mut chunks = 0;

        let result = copy_source_to_stage_with_length_and_checkpoint(
            &mut source,
            &mut stage,
            (IO_BUFFER_SIZE * 3) as u64,
            &session,
            || {
                chunks += 1;
                session.cancel();
            },
        );

        assert_eq!(result, Err(OperationFailureCode::Cancelled));
        assert_eq!(chunks, 1);
        assert_eq!(
            fs::metadata(&stage_path).unwrap().len(),
            IO_BUFFER_SIZE as u64
        );
    }

    #[test]
    fn unsupported_advisory_lock_errors_map_to_unsupported_capability() {
        for error in [
            io::Error::from(io::ErrorKind::Unsupported),
            io::Error::from_raw_os_error(libc::ENOSYS),
            io::Error::from_raw_os_error(libc::ENOTSUP),
        ] {
            assert_eq!(
                destination_lock_failure(&error),
                OperationFailureCode::UnsupportedCapability
            );
        }
        assert_eq!(
            destination_lock_failure(&io::Error::from_raw_os_error(libc::EIO)),
            OperationFailureCode::DestinationUnavailable
        );
    }

    #[test]
    fn unsupported_no_clobber_link_errors_map_to_unsupported_capability() {
        for error in [
            io::Error::from(io::ErrorKind::Unsupported),
            io::Error::from_raw_os_error(libc::ENOSYS),
            io::Error::from_raw_os_error(libc::ENOTSUP),
            io::Error::from_raw_os_error(libc::EXDEV),
        ] {
            assert_eq!(
                no_clobber_link_failure(&error, false),
                OperationFailureCode::UnsupportedCapability
            );
        }
        assert_eq!(
            no_clobber_link_failure(&io::Error::from_raw_os_error(libc::EIO), false),
            OperationFailureCode::PublicationFailed
        );
    }

    #[test]
    fn linkat_eexist_is_destination_changed_when_entry_disappears_before_inspection() {
        let error = io::Error::from_raw_os_error(libc::EEXIST);
        let destination_exists_after_inspection = false;

        assert_eq!(
            no_clobber_link_error_code(&error),
            Some(OperationFailureCode::DestinationChanged)
        );
        assert_eq!(
            no_clobber_link_failure(&error, destination_exists_after_inspection),
            OperationFailureCode::DestinationChanged
        );
    }

    #[test]
    fn stage_name_equal_to_destination_never_exposes_partial_bytes() {
        let root = tempfile::tempdir().expect("create operation fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        fs::write(&source, b"operation test source bytes").expect("write source fixture");
        let plan = plan(&source, &destination, root.path());
        let names = VecDeque::from([
            destination.file_name().unwrap().to_os_string(),
            OsString::from(".nscb-stage-safe-retry"),
        ]);

        TEST_ARTIFACT_NAME_QUEUE.with(|queue| {
            *queue.borrow_mut() = names;
        });

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            |_, stage, _| {
                stage
                    .write_all(b"incomplete stage bytes")
                    .map_err(|_| OperationFailureCode::WriteFailed)?;
                assert!(
                    !destination.exists(),
                    "partial staging bytes must never appear at the destination"
                );
                Err(OperationFailureCode::WriteFailed)
            },
            |_| {},
        );

        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::ValidationFailed
        );
        assert!(!destination.exists());
    }

    #[test]
    fn artifact_names_include_a_random_collision_resistant_suffix() {
        let first = next_artifact_name("stage").expect("read system entropy");
        let second = next_artifact_name("stage").expect("read system entropy");
        let first_text = first.to_string_lossy();
        let nonce = first_text.rsplit('-').next().expect("find random suffix");

        assert_eq!(nonce.len(), 32);
        assert!(nonce.chars().all(|character| character.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn destination_inserted_before_promotion_is_not_overwritten() {
        let (_root, source, destination, workspace) = fixture();
        let competing_bytes = b"destination inserted after the final check";
        let mut inserted = false;

        let result = execute_with_producer_and_checkpoint(
            plan(&source, &destination, &workspace),
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !inserted {
                    fs::write(&destination, competing_bytes)
                        .expect("insert destination after lock-time validation");
                    inserted = true;
                }
            },
        );

        assert!(inserted);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert_eq!(fs::read(destination).unwrap(), competing_bytes);
    }

    #[test]
    fn producer_with_corrupt_output_is_rejected_and_stage_is_reported_for_reconciliation() {
        let (_root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);

        let result = execute_with_producer(plan, &OperationSession::new(), |_, stage, _| {
            stage
                .write_all(b"producer reported success but wrote bad bytes")
                .map_err(|_| OperationFailureCode::WriteFailed)
        });

        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::ValidationFailed
        );
        assert_cleanup_incomplete(&result);
        let stage = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        let corrupt_bytes = b"producer reported success but wrote bad bytes";
        assert_eq!(stage.length(), Some(corrupt_bytes.len() as u64));
        assert_eq!(stage.sha256(), Some(Sha256Digest::digest(corrupt_bytes)));
        assert_eq!(fs::read(stage.path()).unwrap(), corrupt_bytes);
        assert!(!destination.exists());
        assert_eq!(fs::read_dir(workspace).unwrap().count(), 1);
    }

    #[test]
    fn cleanup_keeps_an_unrelated_file_that_replaced_the_staging_entry() {
        let (_root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);

        let result = execute_with_producer(plan, &OperationSession::new(), |_, _, _| {
            let stage_path = stage_file_in(&workspace);
            fs::remove_file(&stage_path).expect("remove original staging entry");
            fs::write(&stage_path, b"unrelated replacement").expect("replace staging entry");
            Err(OperationFailureCode::WriteFailed)
        });

        assert_eq!(result.state(), JobState::Failed);
        assert_cleanup_incomplete(&result);
        let retained = stage_file_in(&workspace);
        assert_eq!(fs::read(&retained).unwrap(), b"unrelated replacement");
        let stage = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert_eq!(
            stage.path().canonicalize().unwrap(),
            retained.canonicalize().unwrap()
        );
        assert_eq!(stage.path_identity_matches(), Some(false));
        assert_eq!(
            stage.path_length(),
            Some(b"unrelated replacement".len() as u64)
        );
        let stage = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert_eq!(stage.path_identity_matches(), Some(false));
        assert_eq!(
            stage.path_length(),
            Some(b"unrelated replacement".len() as u64)
        );
        assert!(!destination.exists());
    }

    #[test]
    fn parent_directory_substitution_suppresses_child_absolute_path() {
        let (_root, _source, _destination, workspace) = fixture();
        let parent_name: OsString = ".nscb-private-stage-parent-race".into();
        let child_name: OsString = ".nscb-stage-child".into();
        let parent_path = workspace.join(&parent_name);
        let moved_parent_path = workspace.join("private-stage-before-swap");
        fs::create_dir(&parent_path).expect("create private parent directory");
        let workspace_directory = open_directory(&workspace).expect("open workspace");
        let workspace_identity = handle_identity(&workspace_directory).expect("workspace identity");
        let parent_directory = open_directory(&parent_path).expect("open private parent");
        let parent_identity = handle_identity(&parent_directory).expect("parent identity");
        let child_path = parent_path.join(&child_name);
        fs::write(&child_path, b"owned child bytes").expect("create child artifact");
        let child_file = open_file_at(&parent_directory, &child_name).expect("open child artifact");
        let child_identity = handle_identity(&child_file).expect("child identity");
        drop(child_file);

        let artifacts = vec![
            OwnedArtifact {
                id: 1,
                parent_artifact_id: None,
                relative_name: PathBuf::from(&parent_name),
                parent_identity: Some(workspace_identity),
                directory: workspace_directory,
                name: parent_name.clone(),
                path: parent_path.clone(),
                identity: Some(parent_identity),
                kind: OwnedArtifactKind::Directory,
                role: OperationArtifactRole::PrivateStagingDirectory,
                length: None,
                sha256: None,
                path_identity: Some(parent_identity),
                path_length: None,
                keep: true,
            },
            OwnedArtifact {
                id: 2,
                parent_artifact_id: Some(1),
                relative_name: PathBuf::from(&child_name),
                parent_identity: Some(parent_identity),
                directory: parent_directory,
                name: child_name.clone(),
                path: child_path.clone(),
                identity: Some(child_identity),
                kind: OwnedArtifactKind::File,
                role: OperationArtifactRole::StagedOutput,
                length: Some(b"owned child bytes".len() as u64),
                sha256: Some(Sha256Digest::digest(b"owned child bytes")),
                path_identity: Some(child_identity),
                path_length: Some(b"owned child bytes".len() as u64),
                keep: true,
            },
        ];

        fs::rename(&parent_path, &moved_parent_path).expect("move private parent directory");
        fs::create_dir(&parent_path).expect("substitute private parent directory");
        fs::write(parent_path.join(&child_name), b"unrelated substitute")
            .expect("create substitute child");

        let (inventory, inventory_failure) = artifact_inventory(&artifacts);
        assert_eq!(inventory_failure, None);
        let parent = &inventory[0];
        assert_eq!(parent.artifact_id(), 1);
        assert_eq!(parent.path(), parent_path.as_path());
        assert_eq!(parent.path_identity_matches(), Some(false));
        assert_eq!(parent.parent_identity_matches(), Some(true));

        let child = &inventory[1];
        assert_eq!(child.artifact_id(), 2);
        assert_eq!(child.path(), child_path.as_path());
        assert_eq!(child.relative_name(), Path::new(&child_name));
        assert_eq!(child.parent_artifact_id(), Some(1));
        assert_eq!(child.parent_device(), Some(parent_identity.device()));
        assert_eq!(child.parent_inode(), Some(parent_identity.inode()));
        assert_eq!(child.parent_identity_matches(), Some(false));
        assert_eq!(child.path_identity_matches(), None);
        assert_eq!(child.path_device(), None);
        assert_eq!(child.path_inode(), None);
        assert_eq!(child.path_length(), None);
        assert_eq!(child.device(), Some(child_identity.device()));
        assert_eq!(child.inode(), Some(child_identity.inode()));
        assert_eq!(child.length(), Some(b"owned child bytes".len() as u64));
        assert_eq!(
            child.sha256(),
            Some(Sha256Digest::digest(b"owned child bytes"))
        );

        let serialized = serde_json::to_value(&inventory).expect("serialize artifact inventory");
        assert_eq!(serialized[1]["path"], child_path.to_string_lossy().as_ref());
        assert_eq!(serialized[1]["relative_name"], ".nscb-stage-child");
        assert_eq!(serialized[1]["parent_artifact_id"], 1);
        assert_eq!(serialized[1]["parent_identity_matches"], false);
        assert_eq!(
            fs::read(moved_parent_path.join(&child_name)).unwrap(),
            b"owned child bytes"
        );
        assert_eq!(
            fs::read(parent_path.join(&child_name)).unwrap(),
            b"unrelated substitute"
        );
    }

    #[test]
    fn cleanup_path_substitution_is_never_unlinked_and_is_reported() {
        let (_root, _source, _destination, workspace) = fixture();
        let name: OsString = ".nscb-stage-cleanup-race".into();
        let stage_path = workspace.join(&name);
        let moved_path = workspace.join("stage-before-swap");
        fs::write(&stage_path, b"owned staging bytes").expect("create stage entry");
        let directory = open_directory(&workspace).expect("open workspace directory");
        let parent_identity = handle_identity(&directory).expect("read workspace identity");
        let file = open_file_at(&directory, &name).expect("open stage entry");
        let identity = handle_identity(&file).expect("read stage identity");
        drop(file);
        let mut artifacts = vec![OwnedArtifact {
            id: 1,
            parent_artifact_id: None,
            relative_name: PathBuf::from(&name),
            parent_identity: Some(parent_identity),
            directory: directory.try_clone().expect("clone workspace handle"),
            name: name.clone(),
            path: stage_path.clone(),
            identity: Some(identity),
            kind: OwnedArtifactKind::File,
            role: OperationArtifactRole::StagedOutput,
            length: Some(b"owned staging bytes".len() as u64),
            sha256: Some(Sha256Digest::digest(b"owned staging bytes")),
            path_identity: Some(identity),
            path_length: Some(b"owned staging bytes".len() as u64),
            keep: false,
        }];

        let retained = cleanup_artifacts_with_probe(&mut artifacts, |_| {
            fs::rename(&stage_path, &moved_path).expect("move checked stage entry");
            fs::write(&stage_path, b"unrelated replacement")
                .expect("substitute the path at the cleanup boundary");
        });

        assert!(retained);
        assert_eq!(fs::read(&moved_path).unwrap(), b"owned staging bytes");
        assert_eq!(fs::read(&stage_path).unwrap(), b"unrelated replacement");
        let (inventory, inventory_failure) = artifact_inventory(&artifacts);
        assert_eq!(inventory_failure, None);
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].role(), OperationArtifactRole::StagedOutput);
        assert_eq!(inventory[0].path(), stage_path.as_path());
        assert!(inventory[0].retained());
        assert_eq!(inventory[0].path_identity_matches(), Some(false));
        assert_eq!(
            inventory[0].device().zip(inventory[0].inode()),
            Some((identity.device(), identity.inode()))
        );
        assert_eq!(inventory[0].length(), None);
        assert_eq!(inventory[0].sha256(), None);
        assert_eq!(
            inventory[0].recorded_length(),
            Some(b"owned staging bytes".len() as u64)
        );
        assert_eq!(
            inventory[0].recorded_sha256(),
            Some(Sha256Digest::digest(b"owned staging bytes"))
        );
        assert_eq!(
            inventory[0].path_length(),
            Some(b"unrelated replacement".len() as u64)
        );
        assert_eq!(fs::read(moved_path).unwrap(), b"owned staging bytes");
    }

    #[test]
    fn already_up_to_date_cancellation_during_comparison_is_reported() {
        let (_root, source, destination, workspace) = fixture();
        fs::copy(&source, &destination).expect("create identical destination");
        let plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();

        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            |_, _, _| Ok(()),
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AlreadyUpToDateComparisonChunk {
                    assert!(session.cancel());
                }
            },
        );

        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::Cancelled
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
    }

    #[test]
    fn already_up_to_date_cancellation_wins_at_completion_handshake() {
        let (_root, source, destination, workspace) = fixture();
        fs::copy(&source, &destination).expect("create identical destination");
        let plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();

        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            |_, _, _| Ok(()),
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeCompletion {
                    assert!(session.cancel());
                }
            },
        );

        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::Cancelled
        );
        assert_eq!(result.outcome(), None);
    }

    #[test]
    fn already_up_to_date_reopens_and_revalidates_destination_after_comparison() {
        let (root, source, destination, workspace) = fixture();
        fs::copy(&source, &destination).expect("create identical destination");
        let plan = plan(&source, &destination, &workspace);
        let displaced = root.path().join("displaced-identical-destination");
        let competing_bytes = b"competing destination";
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            |_, _, _| Ok(()),
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AlreadyUpToDateCompared {
                    fs::rename(&destination, &displaced).expect("displace checked destination");
                    fs::write(&destination, competing_bytes)
                        .expect("install replacement destination");
                }
            },
        );

        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);
        let competitor = destination_competitor(&result, &expected_destination_path);
        let destination_file =
            File::open(&destination).expect("open the current competing destination");
        let destination_identity =
            handle_identity(&destination_file).expect("read competing identity");
        assert_eq!(
            competitor.device().zip(competitor.inode()),
            Some((destination_identity.device(), destination_identity.inode()))
        );
        assert_eq!(competitor.length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(competing_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));
        assert_eq!(
            result.retained_storage_bytes(),
            Some(competing_bytes.len() as u64)
        );
        assert_eq!(fs::read(&displaced).unwrap(), fs::read(&source).unwrap());
    }

    #[test]
    fn already_up_to_date_rejects_a_retargeted_destination_parent_before_success() {
        let (root, source, _destination, workspace) = fixture();
        let destination_parent = root.path().join("destination-parent");
        fs::create_dir(&destination_parent).expect("create destination parent");
        let destination = destination_parent.join("destination.bin");
        fs::copy(&source, &destination).expect("create identical destination");
        let plan = plan(&source, &destination, &workspace);
        let displaced_parent = root.path().join("displaced-destination-parent");

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            |_, _, _| Ok(()),
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeCompletion {
                    fs::rename(&destination_parent, &displaced_parent)
                        .expect("displace planned destination parent");
                    fs::create_dir(&destination_parent).expect("replace destination parent");
                    fs::write(&destination, b"competing destination")
                        .expect("install a destination at the retargeted path");
                }
            },
        );

        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert_eq!(fs::read(&destination).unwrap(), b"competing destination");
        assert_eq!(
            fs::read(displaced_parent.join("destination.bin")).unwrap(),
            fs::read(&source).unwrap()
        );
        assert!(!result.cleanup_artifact_retained(), "{result:?}");
        assert!(result.artifacts().is_empty(), "{result:?}");
        assert_eq!(result.retained_storage_bytes(), Some(0));
    }

    #[test]
    fn copy_publication_rejects_destination_parent_retarget_before_promotion() {
        let (root, source, _destination, workspace) = fixture();
        let destination_parent = root.path().join("destination-parent");
        fs::create_dir(&destination_parent).expect("create destination parent");
        let destination = destination_parent.join("destination.bin");
        let plan = plan(&source, &destination, &workspace);
        let displaced_parent = root.path().join("displaced-destination-parent");
        let mut retargeted = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !retargeted {
                    fs::rename(&destination_parent, &displaced_parent)
                        .expect("displace planned destination parent");
                    fs::create_dir(&destination_parent).expect("replace destination parent");
                    retargeted = true;
                }
            },
        );

        assert!(retargeted);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::StalePlan
        );
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert!(!destination.exists());
        assert!(!displaced_parent.join("destination.bin").exists());
        assert!(result.cleanup_artifact_retained());
        assert!(contains_file_with_bytes(
            &workspace,
            &fs::read(&source).unwrap()
        ));
    }

    #[test]
    fn replacement_reports_uncertain_and_preserves_recovery_data_if_parent_is_retargeted() {
        let (root, source, _destination, workspace) = fixture();
        let destination_parent = root.path().join("destination-parent");
        fs::create_dir(&destination_parent).expect("create destination parent");
        let destination = destination_parent.join("destination.bin");
        let original_destination = b"previous destination bytes";
        fs::write(&destination, original_destination).expect("create prior destination");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("create explicit-replacement plan");
        let displaced_parent = root.path().join("displaced-destination-parent");
        let mut retargeted = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterPromotion && !retargeted {
                    fs::rename(&destination_parent, &displaced_parent)
                        .expect("displace planned destination parent");
                    fs::create_dir(&destination_parent).expect("replace destination parent");
                    retargeted = true;
                }
            },
        );

        assert!(retargeted);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(!destination.exists());
        assert_eq!(
            fs::read(displaced_parent.join("destination.bin")).unwrap(),
            fs::read(&source).unwrap()
        );
        assert_cleanup_incomplete(&result);
        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(published.parent_identity_matches(), Some(false));
        assert_eq!(published.path_identity_matches(), None);
        let moved_output = displaced_parent.join("destination.bin");
        assert_eq!(fs::read(&moved_output).unwrap(), fs::read(&source).unwrap());
        let moved_identity = handle_identity(&File::open(moved_output).unwrap()).unwrap();
        assert_eq!(published.device(), Some(moved_identity.device()));
        assert_eq!(published.inode(), Some(moved_identity.inode()));
        let backup = retained_artifact(&result, OperationArtifactRole::DestinationBackup);
        assert_eq!(backup.length(), Some(original_destination.len() as u64));
        assert_eq!(
            backup.sha256(),
            Some(Sha256Digest::digest(original_destination))
        );
        assert_eq!(fs::read(backup.path()).unwrap(), original_destination);
    }

    #[test]
    fn cancellation_while_waiting_for_destination_lock_is_reported() {
        let (_root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);
        let lock_path = plan
            .publication_snapshot()
            .destination_lock_path()
            .to_path_buf();
        let held_lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("create destination lock marker");
        held_lock.lock_exclusive().expect("hold destination lock");
        let session = OperationSession::new();
        let worker_session = session.clone();
        let (waiting_sender, waiting_receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut notified = false;
            execute_with_producer_and_checkpoint(
                plan,
                &worker_session,
                copy_source_to_stage,
                move |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::DestinationLockWait && !notified {
                        notified = true;
                        waiting_sender.send(()).unwrap();
                    }
                },
            )
        });

        waiting_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("operation is waiting for the held destination lock");
        assert!(session.cancel());
        let result = worker.join().unwrap();

        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::Cancelled
        );
        assert!(!result.cleanup_artifact_retained(), "{result:?}");
        assert!(result.cleanup_warning().is_none(), "{result:?}");
        assert!(result.artifacts().is_empty(), "{result:?}");
        assert_eq!(fs::read_dir(workspace).unwrap().count(), 0);
        assert!(!destination.exists());
        drop(held_lock);
    }

    #[test]
    fn replaced_lock_marker_is_rejected_after_lock_acquisition() {
        let (_root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);
        let lock_path = plan
            .publication_snapshot()
            .destination_lock_path()
            .to_path_buf();
        let displaced = workspace.join("displaced-lock-marker");
        let mut replaced = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::DestinationLockAcquired && !replaced {
                    replaced = true;
                    fs::rename(&lock_path, &displaced).expect("displace locked marker");
                    fs::write(&lock_path, b"replacement lock marker")
                        .expect("install replacement marker");
                }
            },
        );

        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::StalePlan
        );
        assert!(!result.cleanup_artifact_retained(), "{result:?}");
        assert!(result.cleanup_warning().is_none(), "{result:?}");
        assert!(result.artifacts().is_empty(), "{result:?}");
        assert_eq!(fs::read(&lock_path).unwrap(), b"replacement lock marker");
        assert!(displaced.exists());
        assert_eq!(fs::read_dir(workspace).unwrap().count(), 1);
        assert!(!destination.exists());
    }

    #[test]
    fn retargeted_lock_marker_after_final_destination_check_fails_before_publication() {
        let (_root, source, destination, workspace) = fixture();
        let original_destination = b"planned destination baseline";
        fs::write(&destination, original_destination).expect("write destination baseline");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan replacement");
        let lock_path = plan
            .publication_snapshot()
            .destination_lock_path()
            .to_path_buf();
        let displaced = workspace.join("displaced-final-lock-marker");
        let mut retargeted = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterFinalDestinationValidation && !retargeted
                {
                    retargeted = true;
                    fs::rename(&lock_path, &displaced).expect("displace checked lock marker");
                    fs::write(&lock_path, b"replacement lock marker")
                        .expect("install replacement lock marker");
                }
            },
        );

        assert!(
            retargeted,
            "test must retarget after the final destination check"
        );
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::StalePlan
        );
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert_cleanup_incomplete(&result);
        assert_eq!(fs::read(&destination).unwrap(), original_destination);
        assert_eq!(fs::read(&lock_path).unwrap(), b"replacement lock marker");
        assert!(displaced.exists());
    }

    #[test]
    fn retargeted_destination_parent_after_final_check_fails_before_publication() {
        let (root, source, _fixture_destination, workspace) = fixture();
        let destination_parent = root.path().join("destination-parent");
        fs::create_dir(&destination_parent).expect("create destination parent");
        let destination = destination_parent.join("output.bin");
        let original_destination = b"planned destination baseline";
        fs::write(&destination, original_destination).expect("write destination baseline");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan replacement");
        let displaced_parent = root.path().join("displaced-destination-parent");
        let mut retargeted = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterFinalDestinationValidation && !retargeted
                {
                    retargeted = true;
                    fs::rename(&destination_parent, &displaced_parent)
                        .expect("displace checked destination parent");
                    fs::create_dir(&destination_parent)
                        .expect("install replacement destination parent");
                }
            },
        );

        assert!(
            retargeted,
            "test must retarget after the final destination check"
        );
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::StalePlan
        );
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert_cleanup_incomplete(&result);
        assert!(!destination.exists());
        assert_eq!(
            fs::read(displaced_parent.join("output.bin")).unwrap(),
            original_destination
        );
        assert!(
            fs::read_dir(&destination_parent)
                .expect("read replacement parent")
                .next()
                .is_none()
        );
    }

    #[test]
    fn source_mutation_during_final_evidence_read_is_detected() {
        let (_root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::SourceEvidenceReadChunk && !mutated {
                    mutated = true;
                    let mut file = OpenOptions::new()
                        .append(true)
                        .open(&source)
                        .expect("open source for concurrent mutation");
                    file.write_all(b"+")
                        .expect("append during source evidence read");
                }
            },
        );

        assert!(mutated);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::SourceChanged
        );
        assert_cleanup_incomplete(&result);
        assert!(!destination.exists());
    }

    #[test]
    fn source_mutation_before_promotion_is_rejected_without_publication() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source bytes");
        let plan = plan(&source, &destination, &workspace);
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !mutated {
                    mutated = true;
                    let mut file = OpenOptions::new()
                        .append(true)
                        .open(&source)
                        .expect("open source after its final validation");
                    file.write_all(b"+")
                        .expect("mutate source before promotion");
                }
            },
        );

        assert!(mutated);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::SourceChanged
        );
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert_cleanup_incomplete(&result);
        assert!(!destination.exists());
        assert_ne!(fs::read(&source).unwrap(), planned_source);
    }

    #[test]
    fn replacement_conflict_after_atomic_commit_is_not_rolled_back_over() {
        let (_root, source, destination, workspace) = fixture();
        let old_destination = b"original destination bytes";
        let competing_destination = b"noncooperating writer bytes";
        fs::write(&destination, old_destination).expect("write original destination");
        let planned_source = fs::read(&source).expect("read planned source");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan explicit replacement");
        let mut swapped = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterPromotion && !swapped {
                    swapped = true;
                    fs::remove_file(&destination).expect("remove committed destination");
                    fs::write(&destination, competing_destination)
                        .expect("write competing destination");
                }
            },
        );

        assert!(swapped);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(result.milestones().contains(&OperationMilestone::Published));
        assert_cleanup_incomplete(&result);
        assert_eq!(fs::read(&destination).unwrap(), competing_destination);
        let backup = retained_artifact(&result, OperationArtifactRole::DestinationBackup);
        assert_eq!(backup.path_identity_matches(), Some(true));
        assert_eq!(backup.length(), Some(old_destination.len() as u64));
        assert_eq!(backup.sha256(), Some(Sha256Digest::digest(old_destination)));
        assert_eq!(fs::read(backup.path()).unwrap(), old_destination);
        assert_ne!(fs::read(&destination).unwrap(), planned_source);
    }

    #[test]
    fn replacement_inventory_refreshes_digest_for_mutated_retained_inode() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        fs::write(&destination, b"old destination contents").expect("write original destination");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan explicit replacement");
        let current_bytes = vec![b'x'; planned_source.len()];
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterPromotion && !mutated {
                    mutated = true;
                    let mut published = OpenOptions::new()
                        .write(true)
                        .open(&destination)
                        .expect("open published inode for same-length rewrite");
                    published
                        .set_len(0)
                        .expect("truncate published inode in place");
                    published
                        .write_all(&current_bytes)
                        .expect("rewrite published inode in place");
                    published
                        .sync_all()
                        .expect("sync rewritten published inode");
                }
            },
        );

        assert!(mutated);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(published.path_identity_matches(), Some(true));
        assert_eq!(published.length(), Some(current_bytes.len() as u64));
        assert_eq!(
            published.sha256(),
            Some(Sha256Digest::digest(&current_bytes))
        );
        assert_eq!(
            published.recorded_sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(fs::read(&destination).unwrap(), current_bytes);
    }

    #[test]
    fn combined_replacement_source_and_destination_race_retains_both_entries() {
        let (_root, source, destination, workspace) = fixture();
        let old_destination = b"planned destination bytes";
        let competing_destination = b"unexpected competing entry";
        fs::write(&destination, old_destination).expect("write original destination");
        let old_destination_identity = handle_identity(&File::open(&destination).unwrap()).unwrap();
        let planned_source = fs::read(&source).expect("read planned source");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan explicit replacement");
        let competing_path = workspace.join("competing-destination.bin");
        let mut destination_raced = false;
        let mut source_raced = false;
        let mut competing_identity = None;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::AtomicPromotionStarted if !destination_raced => {
                    destination_raced = true;
                    fs::write(&competing_path, competing_destination)
                        .expect("write noncooperating destination entry");
                    competing_identity =
                        Some(handle_identity(&File::open(&competing_path).unwrap()).unwrap());
                    fs::rename(&competing_path, &destination)
                        .expect("replace destination after final revalidation");
                }
                ExecutionCheckpoint::AfterPromotion if !source_raced => {
                    source_raced = true;
                    let mut changed_source = OpenOptions::new()
                        .append(true)
                        .open(&source)
                        .expect("open source after promotion");
                    changed_source
                        .write_all(b" mutated")
                        .expect("mutate source after promotion");
                    changed_source.sync_all().expect("sync mutated source");
                }
                _ => {}
            },
        );

        assert!(destination_raced && source_raced);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(result.milestones().contains(&OperationMilestone::Published));
        assert_cleanup_incomplete(&result);
        assert_eq!(fs::read(&destination).unwrap(), planned_source);
        assert_ne!(fs::read(&source).unwrap(), planned_source);

        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(published.path_identity_matches(), Some(true));
        assert_eq!(
            published.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(fs::read(published.path()).unwrap(), planned_source);

        let displaced = retained_artifact(&result, OperationArtifactRole::DisplacedDestination);
        assert_eq!(displaced.path_identity_matches(), Some(true));
        assert_eq!(
            displaced.device().zip(displaced.inode()),
            competing_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(displaced.length(), Some(competing_destination.len() as u64));
        assert_eq!(
            displaced.sha256(),
            Some(Sha256Digest::digest(competing_destination))
        );
        assert_eq!(fs::read(displaced.path()).unwrap(), competing_destination);

        let backup = retained_artifact(&result, OperationArtifactRole::DestinationBackup);
        assert_eq!(backup.path_identity_matches(), Some(true));
        assert_ne!(
            backup.device().zip(backup.inode()),
            Some((
                old_destination_identity.device(),
                old_destination_identity.inode()
            ))
        );
        assert_eq!(backup.length(), Some(old_destination.len() as u64));
        assert_eq!(backup.sha256(), Some(Sha256Digest::digest(old_destination)));
        assert_eq!(fs::read(backup.path()).unwrap(), old_destination);
    }

    #[test]
    fn destination_lock_marker_retarget_is_rejected_before_promotion() {
        let (root, source, destination, workspace) = fixture();
        let first_plan = plan(&source, &destination, &workspace);
        let second_plan = plan(&source, &destination, &workspace);
        let marker_path = first_plan
            .publication_snapshot()
            .destination_lock_path()
            .to_path_buf();
        let displaced_marker_path = root.path().join("displaced-lock-marker");
        let first_session = OperationSession::new();
        let second_session = OperationSession::new();
        let mut second_plan = Some(second_plan);
        let mut second_result = None;
        let mut retargeted = false;

        let first_result = execute_with_producer_and_checkpoint(
            first_plan,
            &first_session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AtomicPromotionStarted && !retargeted {
                    retargeted = true;
                    fs::rename(&marker_path, &displaced_marker_path)
                        .expect("retarget the persistent destination marker");
                    fs::write(&marker_path, b"replacement marker")
                        .expect("create a replacement destination marker");
                    second_result = Some(execute_with_producer_and_checkpoint(
                        second_plan.take().expect("consume independent plan once"),
                        &second_session,
                        copy_source_to_stage,
                        |_| {},
                    ));
                }
            },
        );

        assert!(retargeted, "test must retarget after final revalidation");
        let second_result = second_result.expect("run the independent session");
        assert_eq!(
            second_result.state(),
            JobState::Succeeded,
            "{second_result:?}"
        );
        assert_eq!(second_result.outcome(), Some(OperationOutcome::Copied));
        assert_eq!(first_result.state(), JobState::Failed, "{first_result:?}");
        assert_eq!(
            first_result.failure().unwrap().code(),
            OperationFailureCode::StalePlan
        );
        assert!(first_result.outcome().is_none());
        assert!(
            !first_result
                .milestones()
                .contains(&OperationMilestone::Published)
        );
        assert_cleanup_incomplete(&first_result);
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
        assert!(
            marker_path.exists(),
            "replacement marker remains persistent"
        );
        assert!(
            displaced_marker_path.exists(),
            "original marker is preserved"
        );
    }

    #[test]
    fn staging_operand_retarget_is_rejected_before_promotion() {
        let (_root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);
        let replacement_bytes = b"unexpected staging operand";
        let mut replaced = false;
        let mut replacement_identity = None;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AtomicPromotionStarted && !replaced {
                    replaced = true;
                    let stage_path = stage_file_in(&workspace);
                    let replacement_path = stage_path.with_file_name("replacement-staging-operand");
                    fs::write(&replacement_path, replacement_bytes)
                        .expect("write replacement staging operand");
                    replacement_identity = handle_identity(&File::open(&replacement_path).unwrap());
                    fs::rename(&replacement_path, &stage_path)
                        .expect("replace the validated staging path");
                }
            },
        );

        assert!(
            replaced,
            "test must replace the stage after final revalidation"
        );
        assert_eq!(result.state(), JobState::Failed, "{result:?}");
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::ValidationFailed
        );
        assert!(result.outcome().is_none());
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert!(!destination.exists());
        assert_cleanup_incomplete(&result);
        let staging = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert_eq!(staging.path_identity_matches(), Some(false));
        assert_eq!(
            handle_identity(&File::open(staging.path()).unwrap()),
            replacement_identity
        );
        assert_eq!(fs::read(staging.path()).unwrap(), replacement_bytes);
    }

    #[test]
    fn operation_session_snapshot_tracks_progress_and_terminal_results() {
        let (_root, source, destination, workspace) = fixture();
        let copy_plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();
        let observer = session.clone();
        let mut saw_validated = false;
        let mut saw_published = false;

        let result = execute_with_producer_and_checkpoint(
            copy_plan,
            &session,
            copy_source_to_stage,
            |checkpoint| {
                let snapshot = observer.current_operation().unwrap();
                if checkpoint == ExecutionCheckpoint::BeforePromotion {
                    saw_validated = true;
                    assert_eq!(snapshot.phase(), OperationSessionPhase::Executing);
                    assert_eq!(snapshot.status(), OperationSessionStatus::Running);
                    assert_eq!(snapshot.milestone(), Some(OperationMilestone::Validated));
                }
                if checkpoint == ExecutionCheckpoint::AfterPromotion {
                    saw_published = true;
                    assert_eq!(snapshot.phase(), OperationSessionPhase::Completing);
                    assert_eq!(snapshot.milestone(), Some(OperationMilestone::Published));
                }
            },
        );

        assert!(saw_validated && saw_published);
        assert_eq!(result.state(), JobState::Succeeded);
        let snapshot = observer.current_operation().unwrap();
        assert_eq!(snapshot.phase(), OperationSessionPhase::Idle);
        assert_eq!(snapshot.status(), OperationSessionStatus::Succeeded);
        assert_eq!(snapshot.outcome(), Some(OperationOutcome::Copied));
        assert_eq!(snapshot.failure(), None);

        let (_root, source, destination, workspace) = fixture();
        let failed_plan = plan(&source, &destination, &workspace);
        let failed_session = OperationSession::new();
        let failed = execute_with_producer(failed_plan, &failed_session, |_, _, _| {
            Err(OperationFailureCode::WriteFailed)
        });
        let failure_snapshot = failed_session.current_operation().unwrap();
        assert_eq!(failed.state(), JobState::Failed);
        assert_eq!(failure_snapshot.status(), OperationSessionStatus::Failed);
        assert_eq!(
            failure_snapshot.failure(),
            Some(OperationFailureCode::ValidationFailed)
        );
        assert_eq!(failure_snapshot.outcome(), None);

        let (_root, source, destination, workspace) = fixture();
        let cancelled_plan = plan(&source, &destination, &workspace);
        let cancelled_session = OperationSession::new();
        let cancel_request_session = cancelled_session.clone();
        let cancelled =
            execute_with_producer(cancelled_plan, &cancelled_session, |source, stage, _| {
                source
                    .seek(SeekFrom::Start(0))
                    .map_err(|_| OperationFailureCode::SourceChanged)?;
                std::io::copy(source, stage).map_err(|_| OperationFailureCode::WriteFailed)?;
                assert!(cancel_request_session.cancel());
                Ok(())
            });
        let cancelled_snapshot = cancelled_session.current_operation().unwrap();
        assert_eq!(cancelled.state(), JobState::Cancelled, "{cancelled:?}");
        assert_eq!(
            cancelled_snapshot.status(),
            OperationSessionStatus::Cancelled
        );
        assert_eq!(
            cancelled_snapshot.failure(),
            Some(OperationFailureCode::Cancelled)
        );

        let (_root, source, destination, workspace) = fixture();
        fs::copy(&source, &destination).expect("make destination already current");
        let current_plan = plan(&source, &destination, &workspace);
        let current_session = OperationSession::new();
        let current = execute_with_producer(current_plan, &current_session, |_, _, _| {
            panic!("already-current destination must not stage output")
        });
        let current_snapshot = current_session.current_operation().unwrap();
        assert_eq!(current.state(), JobState::Succeeded);
        assert_eq!(current.outcome(), Some(OperationOutcome::AlreadyUpToDate));
        assert_eq!(current_snapshot.status(), OperationSessionStatus::Succeeded);
        assert_eq!(
            current_snapshot.outcome(),
            Some(OperationOutcome::AlreadyUpToDate)
        );
    }

    #[test]
    fn replacement_source_race_returns_uncertain_and_preserves_old_destination_backup() {
        let (_root, source, destination, workspace) = fixture();
        let old_destination = b"prior destination contents";
        fs::write(&destination, old_destination).expect("write original destination");
        let planned_source = fs::read(&source).expect("read planned source");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan explicit replacement");
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion && !mutated {
                    mutated = true;
                    let mut file = OpenOptions::new()
                        .append(true)
                        .open(&source)
                        .expect("open source after final validation");
                    file.write_all(b"+")
                        .expect("mutate source before the atomic commit");
                }
            },
        );

        assert!(mutated);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::SourceChanged
        );
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert_eq!(fs::read(&destination).unwrap(), old_destination);
        assert_ne!(fs::read(&source).unwrap(), planned_source);
        assert_cleanup_incomplete(&result);
    }

    #[test]
    fn cooperating_source_mutation_after_planning_is_rejected_after_lock_release() {
        use fs2::FileExt as _;

        let (_root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);
        let mut source_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&source)
            .expect("open source for cooperating writer");
        source_lock
            .lock_exclusive()
            .expect("lock source before execution");
        let (waiting_tx, waiting_rx) = mpsc::channel();
        let operation = std::thread::spawn(move || {
            execute_with_producer_and_checkpoint(
                plan,
                &OperationSession::new(),
                copy_source_to_stage,
                |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::SourceLockWait {
                        waiting_tx.send(()).expect("report source lock wait");
                    }
                },
            )
        });

        waiting_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("execution waits for the cooperating source writer");
        source_lock
            .set_len(0)
            .expect("truncate source while locked");
        source_lock
            .write_all(b"cooperating mutation")
            .expect("write cooperating source mutation");
        source_lock.sync_all().expect("sync cooperating mutation");
        source_lock
            .unlock()
            .expect("release source lock after mutation");

        let result = operation.join().expect("join copy operation");
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::SourceChanged
        );
        assert!(!destination.exists());
    }

    #[test]
    fn cooperating_source_writer_is_blocked_through_publication() {
        use fs2::FileExt as _;
        use std::io::Seek;

        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();
        let mut writer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&source)
            .expect("open cooperating writer descriptor");
        let mut before_promotion = None;
        let mut after_promotion = None;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::BeforeAtomicPromotion => {
                    assert_eq!(
                        session.current_operation().unwrap().phase(),
                        OperationSessionPhase::Executing
                    );
                    before_promotion = Some(
                        writer
                            .try_lock_exclusive()
                            .expect_err("writer must be blocked before promotion")
                            .kind(),
                    );
                }
                ExecutionCheckpoint::AfterPromotion => {
                    after_promotion = Some(
                        writer
                            .try_lock_exclusive()
                            .expect_err("writer must remain blocked after promotion")
                            .kind(),
                    );
                }
                _ => {}
            },
        );

        assert_eq!(result.state(), JobState::Succeeded, "{result:?}");
        assert_eq!(result.outcome(), Some(OperationOutcome::Copied));
        assert_cleanup_incomplete(&result);
        assert_eq!(before_promotion, Some(io::ErrorKind::WouldBlock));
        assert_eq!(after_promotion, Some(io::ErrorKind::WouldBlock));
        writer
            .try_lock_exclusive()
            .expect("writer acquires source lock after terminal release");
        writer
            .seek(std::io::SeekFrom::Start(0))
            .expect("seek to source start");
        writer.set_len(0).expect("truncate source after release");
        writer
            .write_all(b"writer after publication")
            .expect("write after release");
        assert_eq!(fs::read(destination).unwrap(), planned_source);
        assert_eq!(fs::read(source).unwrap(), b"writer after publication");
    }

    #[test]
    fn cooperating_source_lock_is_held_through_artifact_inventory_and_finalization() {
        use fs2::FileExt as _;

        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();
        let worker_session = session.clone();
        let checkpoint_session = worker_session.clone();
        let (paused_sender, paused_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        let operation = std::thread::spawn(move || {
            let mut paused = false;
            execute_with_producer_and_checkpoint(
                plan,
                &worker_session,
                copy_source_to_stage,
                move |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::BeforeArtifactInventory && !paused {
                        paused = true;
                        assert_eq!(
                            checkpoint_session.current_operation().unwrap().phase(),
                            OperationSessionPhase::Completing
                        );
                        assert!(
                            !checkpoint_session.cancel(),
                            "cancellation must be refused during finalization"
                        );
                        paused_sender
                            .send(())
                            .expect("report finalization inventory pause");
                        resume_receiver
                            .recv_timeout(Duration::from_secs(5))
                            .expect("resume finalization inventory");
                    }
                },
            )
        });

        paused_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("operation pauses before artifact inventory");
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&source)
            .expect("open competing cooperative source handle");
        let error = contender
            .try_lock_exclusive()
            .expect_err("source lock must remain held through finalization inventory");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        resume_sender
            .send(())
            .expect("resume finalization inventory");

        let result = operation.join().expect("join completed operation");
        assert_eq!(result.state(), JobState::Succeeded, "{result:?}");
        contender
            .try_lock_exclusive()
            .expect("cooperating writer acquires source lock after terminal return");
        contender.unlock().expect("release cooperating writer lock");
        assert_eq!(fs::read(destination).unwrap(), planned_source);
    }

    #[test]
    fn source_lock_release_does_not_wait_for_inherited_descriptor_close() {
        let (_root, source, _destination, _workspace) = fixture();
        let file = File::open(&source).expect("open source");
        fs2::FileExt::try_lock_shared(&file).expect("lock source");
        let guard = SourceLockGuard { file };
        // dup and fork retain references to the same open file description.
        // Keeping a duplicate alive deterministically exercises that lifetime
        // without forking the multithreaded Rust test process.
        let inherited = guard.file.try_clone().expect("duplicate locked descriptor");
        let contender = File::open(&source).expect("open independent contender");
        assert_eq!(
            fs2::FileExt::try_lock_exclusive(&contender)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(guard);
        fs2::FileExt::try_lock_exclusive(&contender)
            .expect("terminal release must unlock even while an inherited reference survives");
        fs2::FileExt::unlock(&contender).expect("unlock contender");
        drop(inherited);
    }

    #[test]
    fn created_workspace_open_failure_is_reported_in_terminal_artifacts() {
        let (_root, source, destination, workspace) = fixture();
        fs::remove_dir(&workspace).expect("request a new workspace");
        let plan = plan(&source, &destination, &workspace);
        TEST_DIRECTORY_OPEN_FAILURE.with(|failure| {
            *failure.borrow_mut() = workspace.file_name().map(OsStr::to_os_string);
        });
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |_| {},
        );
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::UnsupportedCapability
        );
        assert!(
            workspace.is_dir(),
            "mkdirat succeeded before the injected open failure"
        );
        assert_cleanup_incomplete(&result);
        let retained = retained_artifact(&result, OperationArtifactRole::WorkspaceDirectory);
        assert_eq!(retained.path(), workspace.canonicalize().unwrap());
        assert!(!destination.exists());
        assert_eq!(fs::read(source).unwrap(), b"operation test source bytes");
    }

    #[test]
    fn independent_sessions_serialize_and_revalidate_the_same_destination() {
        let (_root, source, destination, workspace) = fixture();
        let first_plan = plan(&source, &destination, &workspace);
        let second_plan = plan(&source, &destination, &workspace);
        let first_session = OperationSession::new();
        let second_session = OperationSession::new();
        let (first_locked_sender, first_locked_receiver) = mpsc::channel();
        let (release_first_sender, release_first_receiver) = mpsc::channel();

        let first_worker = std::thread::spawn(move || {
            let mut lock_reported = false;
            execute_with_producer_and_checkpoint(
                first_plan,
                &first_session,
                copy_source_to_stage,
                move |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::DestinationLockAcquired && !lock_reported
                    {
                        lock_reported = true;
                        first_locked_sender.send(()).unwrap();
                        release_first_receiver.recv().unwrap();
                    }
                },
            )
        });

        first_locked_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("first operation holds destination coordination lock");

        let (second_waiting_sender, second_waiting_receiver) = mpsc::channel();
        let second_worker = std::thread::spawn(move || {
            let mut wait_reported = false;
            execute_with_producer_and_checkpoint(
                second_plan,
                &second_session,
                copy_source_to_stage,
                move |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::DestinationLockWait && !wait_reported {
                        wait_reported = true;
                        second_waiting_sender.send(()).unwrap();
                    }
                },
            )
        });

        second_waiting_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("independent session waits on the same destination lock");
        release_first_sender
            .send(())
            .expect("allow first operation to publish");

        let first = first_worker.join().unwrap();
        let second = second_worker.join().unwrap();
        assert_eq!(first.state(), JobState::Succeeded, "{first:?}");
        assert_eq!(first.outcome(), Some(OperationOutcome::Copied));
        assert_eq!(second.state(), JobState::Failed, "{second:?}");
        assert_eq!(
            second.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert_cleanup_incomplete(&second);
        let competing_bytes = fs::read(&destination).unwrap();
        assert_eq!(competing_bytes, fs::read(&source).unwrap());
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let competitor = destination_competitor(&second, &expected_destination_path);
        assert_eq!(competitor.length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(&competing_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));
        assert_eq!(
            second.retained_storage_bytes(),
            Some(competing_bytes.len() as u64)
        );
    }

    #[test]
    fn independent_sessions_serialize_distinct_destinations_in_the_same_parent() {
        let (root, first_source, first_destination, workspace) = fixture();
        let second_source = root.path().join("second-source.bin");
        let second_destination = root.path().join("second-destination.bin");
        fs::write(&second_source, b"second operation source bytes")
            .expect("write second source fixture");
        let first_plan = plan(&first_source, &first_destination, &workspace);
        let second_plan = plan(&second_source, &second_destination, &workspace);
        let first_session = OperationSession::new();
        let second_session = OperationSession::new();
        let (first_locked_sender, first_locked_receiver) = mpsc::channel();
        let (release_first_sender, release_first_receiver) = mpsc::channel();
        let first_worker = std::thread::spawn(move || {
            let mut lock_reported = false;
            execute_with_producer_and_checkpoint(
                first_plan,
                &first_session,
                copy_source_to_stage,
                move |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::DestinationLockAcquired && !lock_reported
                    {
                        lock_reported = true;
                        first_locked_sender.send(()).unwrap();
                        release_first_receiver.recv().unwrap();
                    }
                },
            )
        });
        first_locked_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("first operation holds its parent-directory lock");
        let (second_waiting_sender, second_waiting_receiver) = mpsc::channel();
        let second_worker = std::thread::spawn(move || {
            let mut wait_reported = false;
            execute_with_producer_and_checkpoint(
                second_plan,
                &second_session,
                copy_source_to_stage,
                move |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::DestinationLockWait && !wait_reported {
                        wait_reported = true;
                        second_waiting_sender.send(()).unwrap();
                    }
                },
            )
        });
        second_waiting_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("distinct destination waits on the same parent-directory lock");
        release_first_sender
            .send(())
            .expect("allow both independent operations to complete");
        let first = first_worker.join().unwrap();
        let second = second_worker.join().unwrap();
        assert_eq!(first.state(), JobState::Succeeded, "{first:?}");
        assert_eq!(second.state(), JobState::Succeeded, "{second:?}");
        assert_eq!(first.outcome(), Some(OperationOutcome::Copied));
        assert_eq!(second.outcome(), Some(OperationOutcome::Copied));
        assert_eq!(
            fs::read(&first_destination).unwrap(),
            fs::read(&first_source).unwrap()
        );
        assert_eq!(
            fs::read(&second_destination).unwrap(),
            fs::read(&second_source).unwrap()
        );
    }

    #[test]
    fn independent_sessions_serialize_replace_and_revalidate_the_same_destination() {
        let (_root, source, destination, workspace) = fixture();
        let original_destination = b"original destination bytes";
        fs::write(&destination, original_destination).expect("create destination baseline");
        let replace_plan = || {
            plan_copy_through(
                CopyThroughRequest::new(&source, &destination, &workspace)
                    .with_conflict_policy(ConflictPolicy::Replace),
            )
            .expect("create replacement plan")
        };
        let first_plan = replace_plan();
        let second_plan = replace_plan();
        let first_session = OperationSession::new();
        let second_session = OperationSession::new();
        let (first_locked_sender, first_locked_receiver) = mpsc::channel();
        let (release_first_sender, release_first_receiver) = mpsc::channel();

        let first_worker = std::thread::spawn(move || {
            let mut lock_reported = false;
            execute_with_producer_and_checkpoint(
                first_plan,
                &first_session,
                copy_source_to_stage,
                move |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::DestinationLockAcquired && !lock_reported
                    {
                        lock_reported = true;
                        first_locked_sender.send(()).unwrap();
                        release_first_receiver.recv().unwrap();
                    }
                },
            )
        });

        first_locked_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("first replacement holds destination coordination lock");

        let (second_waiting_sender, second_waiting_receiver) = mpsc::channel();
        let second_worker = std::thread::spawn(move || {
            let mut wait_reported = false;
            execute_with_producer_and_checkpoint(
                second_plan,
                &second_session,
                copy_source_to_stage,
                move |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::DestinationLockWait && !wait_reported {
                        wait_reported = true;
                        second_waiting_sender.send(()).unwrap();
                    }
                },
            )
        });

        second_waiting_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("independent replacement waits on the same destination lock");
        release_first_sender
            .send(())
            .expect("allow first replacement to publish");

        let first = first_worker.join().unwrap();
        let second = second_worker.join().unwrap();
        assert_eq!(first.state(), JobState::Succeeded, "{first:?}");
        assert_eq!(first.outcome(), Some(OperationOutcome::Copied));
        assert_eq!(second.state(), JobState::Failed, "{second:?}");
        assert_eq!(
            second.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert_cleanup_incomplete(&second);
        let competing_bytes = fs::read(&destination).unwrap();
        assert_eq!(competing_bytes, fs::read(&source).unwrap());
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let competitor = destination_competitor(&second, &expected_destination_path);
        assert_eq!(competitor.length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(&competing_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));
        assert_eq!(
            second.retained_storage_bytes(),
            Some(competing_bytes.len() as u64)
        );

        let backup = first
            .artifacts()
            .iter()
            .find(|artifact| artifact.role() == OperationArtifactRole::DestinationBackup)
            .expect("inventory original destination recovery copy");
        assert!(backup.retained(), "{backup:?}");
        assert_eq!(backup.path_identity_matches(), Some(true), "{backup:?}");
        assert_eq!(backup.length(), Some(original_destination.len() as u64));
        assert_eq!(
            backup.sha256(),
            Some(Sha256Digest::digest(original_destination))
        );
        assert_eq!(fs::read(backup.path()).unwrap(), original_destination);
    }

    #[test]
    fn noncooperating_replace_before_promotion_preserves_competitor_and_baseline() {
        let (root, source, destination, workspace) = fixture();
        let original_destination = b"planned destination baseline";
        let competing_bytes = b"noncooperating replacement bytes";
        fs::write(&destination, original_destination).expect("write destination baseline");
        let original_identity =
            handle_identity(&File::open(&destination).expect("open destination baseline")).unwrap();
        let competitor = root.path().join("competing-writer.bin");
        fs::write(&competitor, competing_bytes).expect("write competing destination");
        let competing_identity =
            handle_identity(&File::open(&competitor).expect("open competitor")).unwrap();
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan explicit replacement");
        let mut replaced = false;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterFinalDestinationValidation && !replaced {
                    replaced = true;
                    fs::rename(&competitor, &destination)
                        .expect("noncooperating writer replaces validated destination");
                }
            },
        );

        assert!(replaced, "test must race before final revalidation");
        assert_eq!(result.state(), JobState::Failed, "{result:?}");
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert!(result.outcome().is_none());
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert_cleanup_incomplete(&result);
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);
        assert_eq!(
            handle_identity(&File::open(&destination).unwrap()),
            Some(competing_identity)
        );

        let backup = retained_artifact(&result, OperationArtifactRole::DestinationBackup);
        assert_eq!(backup.path_identity_matches(), Some(true));
        assert_ne!(
            backup.device().zip(backup.inode()),
            Some((original_identity.device(), original_identity.inode()))
        );
        assert_eq!(backup.length(), Some(original_destination.len() as u64));
        assert_eq!(
            backup.sha256(),
            Some(Sha256Digest::digest(original_destination))
        );
        assert_eq!(fs::read(backup.path()).unwrap(), original_destination);
    }

    #[test]
    fn cooperative_source_lock_remains_held_through_replace_publication() {
        use fs2::FileExt as _;

        let (_root, source, destination, workspace) = fixture();
        fs::write(&destination, b"planned destination baseline")
            .expect("write destination baseline");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan replacement");
        let session = OperationSession::new();
        let worker_session = session.clone();
        let (paused_sender, paused_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut paused = false;
            execute_with_producer_and_checkpoint(
                plan,
                &worker_session,
                copy_source_to_stage,
                move |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::AfterPromotion && !paused {
                        paused = true;
                        paused_sender.send(()).expect("report publication pause");
                        resume_receiver.recv().expect("resume publication");
                    }
                },
            )
        });

        paused_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("operation pauses after promotion");
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&source)
            .expect("open competing cooperative source handle");
        let error = contender
            .try_lock_exclusive()
            .expect_err("operation holds the source lock while publication is paused");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);

        resume_sender.send(()).expect("resume operation");
        let result = worker.join().unwrap();
        assert_eq!(result.state(), JobState::Succeeded, "{result:?}");
        assert_eq!(result.outcome(), Some(OperationOutcome::Copied));
        contender
            .try_lock_exclusive()
            .expect("operation releases the source lock after it exits");
        contender.unlock().expect("release test source lock");
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
    }

    #[test]
    fn replace_revalidates_a_held_source_handle_after_final_destination_check() {
        let (_root, source, destination, workspace) = fixture();
        let original_destination = b"planned destination baseline";
        let mutated_source = b"noncooperating source mutation";
        fs::write(&destination, original_destination).expect("write destination baseline");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan replacement");
        let mut held_source = OpenOptions::new()
            .write(true)
            .open(&source)
            .expect("open source descriptor before execution");
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterFinalDestinationValidation && !mutated {
                    mutated = true;
                    held_source
                        .set_len(0)
                        .and_then(|()| held_source.seek(SeekFrom::Start(0)).map(|_| ()))
                        .and_then(|()| held_source.write_all(mutated_source))
                        .expect("mutate source through the already-open descriptor");
                    held_source
                        .sync_all()
                        .expect("synchronize held source mutation");
                }
            },
        );

        assert!(mutated, "test must mutate after destination validation");
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::SourceChanged
        );
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert_cleanup_incomplete(&result);
        assert_eq!(fs::read(&destination).unwrap(), original_destination);
        assert_eq!(fs::read(&source).unwrap(), mutated_source);
    }

    #[test]
    fn source_mutation_after_final_source_validation_is_rejected_before_promotion() {
        let (_root, source, destination, workspace) = fixture();
        let original_destination = b"planned destination baseline";
        fs::write(&destination, original_destination).expect("write destination baseline");
        let planned_source = fs::read(&source).expect("read planned source bytes");
        let mutated_source = b"source changed after last recheck";
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan replacement");
        let mut held_source = OpenOptions::new()
            .write(true)
            .open(&source)
            .expect("open a noncooperating source writer descriptor");
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterFinalSourceValidation && !mutated {
                    mutated = true;
                    held_source
                        .set_len(0)
                        .and_then(|()| held_source.seek(SeekFrom::Start(0)).map(|_| ()))
                        .and_then(|()| held_source.write_all(mutated_source))
                        .expect("mutate source through the held descriptor");
                    held_source.sync_all().expect("synchronize source mutation");
                }
            },
        );

        assert!(mutated, "test must mutate after final source validation");
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::SourceChanged
        );
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert_eq!(fs::read(&destination).unwrap(), original_destination);
        assert_eq!(fs::read(&source).unwrap(), mutated_source);
        assert_cleanup_incomplete(&result);
        let staging = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert_eq!(staging.length(), Some(planned_source.len() as u64));
        assert_eq!(
            staging.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(fs::read(staging.path()).unwrap(), planned_source);
        let backup = retained_artifact(&result, OperationArtifactRole::DestinationBackup);
        assert_eq!(backup.length(), Some(original_destination.len() as u64));
        assert_eq!(
            backup.sha256(),
            Some(Sha256Digest::digest(original_destination))
        );
        assert_eq!(fs::read(backup.path()).unwrap(), original_destination);
    }

    #[test]
    fn replace_retains_displaced_inode_mutated_after_its_first_verification() {
        let (_root, source, destination, workspace) = fixture();
        let original_destination = b"planned destination baseline";
        let concurrent_bytes = b"writer changed displaced inode";
        fs::write(&destination, original_destination).expect("write destination baseline");
        let mut held_displaced = OpenOptions::new()
            .write(true)
            .open(&destination)
            .expect("hold a writer descriptor for the destination inode");
        let original_identity =
            handle_identity(&File::open(&destination).unwrap()).expect("read destination identity");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan replacement");
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterDisplacedEntryValidation && !mutated {
                    mutated = true;
                    held_displaced
                        .set_len(0)
                        .and_then(|()| held_displaced.seek(SeekFrom::Start(0)).map(|_| ()))
                        .and_then(|()| held_displaced.write_all(concurrent_bytes))
                        .expect("mutate displaced inode through held descriptor");
                    held_displaced
                        .sync_all()
                        .expect("synchronize concurrent displaced-entry mutation");
                }
            },
        );

        assert!(
            mutated,
            "test must mutate after displaced-entry verification"
        );
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
        assert_cleanup_incomplete(&result);
        let retained = retained_artifact(&result, OperationArtifactRole::DisplacedDestination);
        assert_eq!(retained.path_identity_matches(), Some(true));
        assert_eq!(retained.device(), Some(original_identity.device()));
        assert_eq!(retained.inode(), Some(original_identity.inode()));
        assert_eq!(retained.length(), Some(concurrent_bytes.len() as u64));
        assert_eq!(
            retained.sha256(),
            Some(Sha256Digest::digest(concurrent_bytes))
        );
        assert_eq!(fs::read(retained.path()).unwrap(), concurrent_bytes);
    }

    #[test]
    fn replacement_substitution_preserves_displaced_identity_and_reports_current_uncertainty() {
        let (root, source, destination, workspace) = fixture();
        let original_destination = b"planned destination baseline";
        let substitute_bytes = b"unowned replacement at displaced stage path";
        let moved_original = root.path().join("retained-original-destination.bin");
        fs::write(&destination, original_destination).expect("write destination baseline");
        let original_identity =
            handle_identity(&File::open(&destination).unwrap()).expect("read destination identity");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan replacement");
        let mut substituted = false;
        let mut substituted_stage_path = None;
        let mut substitute_identity = None;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterDisplacedEntryValidation && !substituted
                {
                    substituted = true;
                    let stage_directory = fs::read_dir(&workspace)
                        .expect("read operation workspace")
                        .filter_map(Result::ok)
                        .map(|entry| entry.path())
                        .find(|path| {
                            path.is_dir()
                                && path.file_name().is_some_and(|name| {
                                    name.to_string_lossy().starts_with(".nscb-stage-area-")
                                })
                        })
                        .expect("find private staging directory");
                    let stage_path = fs::read_dir(stage_directory)
                        .expect("read private staging directory")
                        .filter_map(Result::ok)
                        .map(|entry| entry.path())
                        .find(|path| {
                            path.is_file()
                                && handle_identity(&File::open(path).unwrap())
                                    == Some(original_identity)
                        })
                        .expect("find displaced destination entry");
                    fs::rename(&stage_path, &moved_original)
                        .expect("move originally displaced destination");
                    fs::write(&stage_path, substitute_bytes)
                        .expect("substitute displaced stage pathname");
                    substitute_identity = handle_identity(&File::open(&stage_path).unwrap());
                    substituted_stage_path = Some(stage_path);
                }
            },
        );
        assert!(
            substituted,
            "test must substitute the path after displaced-entry validation"
        );
        let substituted_stage_path = substituted_stage_path.expect("record substituted stage path");
        let substitute_identity = substitute_identity.expect("record substitute identity");
        assert_eq!(result.state(), JobState::Failed, "{result:?}");
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
        assert_eq!(fs::read(&moved_original).unwrap(), original_destination);
        assert_eq!(fs::read(&substituted_stage_path).unwrap(), substitute_bytes);
        assert_cleanup_incomplete(&result);

        let displaced = retained_artifact(&result, OperationArtifactRole::DisplacedDestination);
        assert_eq!(
            fs::canonicalize(displaced.path()).unwrap(),
            fs::canonicalize(&substituted_stage_path).unwrap()
        );
        assert_eq!(displaced.device(), Some(original_identity.device()));
        assert_eq!(displaced.inode(), Some(original_identity.inode()));
        assert_eq!(
            displaced.recorded_length(),
            Some(original_destination.len() as u64)
        );
        assert_eq!(
            displaced.recorded_sha256(),
            Some(Sha256Digest::digest(original_destination))
        );
        assert_eq!(displaced.length(), None);
        assert_eq!(displaced.sha256(), None);
        assert_eq!(displaced.path_identity_matches(), Some(false));
        assert_eq!(
            displaced.path_device().zip(displaced.path_inode()),
            Some((substitute_identity.device(), substitute_identity.inode()))
        );
        assert_eq!(displaced.path_length(), Some(substitute_bytes.len() as u64));
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );

        let backup = retained_artifact(&result, OperationArtifactRole::DestinationBackup);
        assert_eq!(fs::read(backup.path()).unwrap(), original_destination);
        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(
            fs::read(published.path()).unwrap(),
            fs::read(&source).unwrap()
        );
        assert_eq!(result.retained_storage_bytes(), None);
    }

    #[test]
    fn replacement_inventory_detects_late_displaced_inode_mutation() {
        let (_root, source, destination, workspace) = fixture();
        let planned_destination = b"planned destination baseline";
        let mutated_destination = b"updated destination baseline";
        fs::write(&destination, planned_destination).expect("write destination baseline");
        let mut held_displaced = OpenOptions::new()
            .write(true)
            .open(&destination)
            .expect("hold a writer descriptor for the destination inode");
        let original_identity =
            handle_identity(&File::open(&destination).unwrap()).expect("read destination identity");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan replacement");
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeArtifactInventory && !mutated {
                    mutated = true;
                    held_displaced
                        .set_len(0)
                        .and_then(|()| held_displaced.seek(SeekFrom::Start(0)).map(|_| ()))
                        .and_then(|()| held_displaced.write_all(mutated_destination))
                        .expect("mutate displaced inode before inventory");
                    held_displaced
                        .sync_all()
                        .expect("synchronize displaced-entry mutation");
                }
            },
        );

        assert!(mutated, "test must mutate after publication comparison");
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
        let displaced = retained_artifact(&result, OperationArtifactRole::DisplacedDestination);
        assert_eq!(displaced.path_identity_matches(), Some(true));
        assert_eq!(displaced.device(), Some(original_identity.device()));
        assert_eq!(displaced.inode(), Some(original_identity.inode()));
        assert_eq!(
            displaced.sha256(),
            Some(Sha256Digest::digest(mutated_destination))
        );
        assert_eq!(fs::read(displaced.path()).unwrap(), mutated_destination);
    }

    #[test]
    fn published_inventory_detects_late_same_inode_content_mutation() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let mut mutated_bytes = planned_source.clone();
        mutated_bytes[0] ^= 0xff;
        let plan = plan(&source, &destination, &workspace);
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeArtifactInventory && !mutated {
                    mutated = true;
                    let mut published = OpenOptions::new()
                        .write(true)
                        .open(&destination)
                        .expect("open published destination inode");
                    published
                        .seek(SeekFrom::Start(0))
                        .and_then(|_| published.write_all(&mutated_bytes))
                        .expect("rewrite published destination in place");
                    published
                        .sync_all()
                        .expect("synchronize published destination mutation");
                }
            },
        );

        assert!(mutated, "test must mutate after publication checks");
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(result.milestones().contains(&OperationMilestone::Published));
        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(published.path_identity_matches(), Some(true));
        assert_eq!(published.length(), Some(planned_source.len() as u64));
        assert_eq!(
            published.sha256(),
            Some(Sha256Digest::digest(&mutated_bytes))
        );
        assert_eq!(
            published.recorded_sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(fs::read(&destination).unwrap(), mutated_bytes);
    }

    #[test]
    fn published_inventory_detects_late_destination_identity_change() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let competing_bytes = b"competing destination bytes";
        let plan = plan(&source, &destination, &workspace);
        let mut replaced = false;
        let mut held_published: Option<File> = None;
        let mut original_identity: Option<FileIdentity> = None;
        let mut competing_identity: Option<FileIdentity> = None;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeArtifactInventory && !replaced {
                    replaced = true;
                    let held = File::open(&destination).expect("hold published destination inode");
                    original_identity = handle_identity(&held);
                    fs::remove_file(&destination).expect("remove published destination");
                    fs::write(&destination, competing_bytes)
                        .expect("create competing destination entry");
                    competing_identity =
                        handle_identity(&File::open(&destination).expect("open competing entry"));
                    held_published = Some(held);
                }
            },
        );

        assert!(
            replaced,
            "test must replace the destination before inventory"
        );
        assert!(held_published.is_some());
        assert_ne!(original_identity, competing_identity);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(result.milestones().contains(&OperationMilestone::Published));
        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(published.path_identity_matches(), Some(false));
        assert_eq!(
            published.path_device(),
            competing_identity.map(|identity| identity.device())
        );
        assert_eq!(
            published.path_inode(),
            competing_identity.map(|identity| identity.inode())
        );
        assert_eq!(published.length(), Some(planned_source.len() as u64));
        assert_eq!(
            published.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(published.path_length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            published.recorded_length(),
            Some(planned_source.len() as u64)
        );
        assert_eq!(
            published.recorded_sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);
    }

    #[test]
    fn published_inventory_revalidates_destination_name_after_content_read() {
        let (root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let competing_bytes = b"destination retargeted after inventory hashing";
        let displaced = root.path().join("displaced-published-output.bin");
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let plan = plan(&source, &destination, &workspace);
        let mut retargeted = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterPublishedDestinationContentInspection
                    && !retargeted
                {
                    retargeted = true;
                    fs::rename(&destination, &displaced)
                        .expect("displace the published destination after hashing");
                    fs::write(&destination, competing_bytes)
                        .expect("install a late destination name");
                }
            },
        );

        assert!(
            retargeted,
            "test must retarget after published content hashing"
        );
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);
        assert_eq!(fs::read(&displaced).unwrap(), planned_source);

        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        let competing_identity =
            handle_identity(&File::open(&destination).expect("open late destination"));
        assert_eq!(published.path_identity_matches(), Some(false));
        assert_eq!(
            published.path_device(),
            competing_identity.map(|identity| identity.device())
        );
        assert_eq!(
            published.path_inode(),
            competing_identity.map(|identity| identity.inode())
        );
        assert_eq!(published.path_length(), Some(competing_bytes.len() as u64));
        assert!(!result.artifacts().iter().any(|artifact| {
            artifact.role() == OperationArtifactRole::UncertainEntry
                && artifact.path() == expected_destination_path
        }));
        assert_cleanup_incomplete(&result);
        assert_eq!(
            result.retained_storage_bytes(),
            Some(planned_source.len() as u64)
        );
    }

    #[test]
    fn published_inventory_detects_late_destination_removal() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let plan = plan(&source, &destination, &workspace);
        let mut removed = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeArtifactInventory && !removed {
                    removed = true;
                    fs::remove_file(&destination).expect("remove published destination");
                }
            },
        );

        assert!(removed, "test must remove the destination before inventory");
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(result.milestones().contains(&OperationMilestone::Published));
        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(published.path_identity_matches(), None);
        assert_eq!(published.length(), Some(planned_source.len() as u64));
        assert_eq!(
            published.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(published.path_length(), None);
        assert_eq!(
            published.recorded_sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert!(!destination.exists());
    }

    #[test]
    fn late_fail_destination_competitor_is_hashed_and_counted_separately() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let competing_bytes = b"late Fail-policy competitor has distinct bytes";
        let competing_path = workspace.join("late-fail-competitor.bin");
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let plan = plan(&source, &destination, &workspace);
        let mut replaced = false;
        let mut held_published: Option<File> = None;
        let mut published_identity = None;
        let mut competing_identity = None;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeArtifactInventory && !replaced {
                    replaced = true;
                    let held = File::open(&destination).expect("hold published inode");
                    published_identity = handle_identity(&held);
                    held_published = Some(held);
                    fs::write(&competing_path, competing_bytes).expect("write competitor");
                    fs::rename(&competing_path, &destination).expect("replace published name");
                    competing_identity =
                        handle_identity(&File::open(&destination).expect("open competitor"));
                }
            },
        );

        assert!(
            replaced,
            "test must replace the name after publication checks"
        );
        assert!(held_published.is_some());
        assert_ne!(published_identity, competing_identity);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);

        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(
            published.device().zip(published.inode()),
            published_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(published.path_identity_matches(), Some(false));
        assert_eq!(
            published.path_device().zip(published.path_inode()),
            competing_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(published.length(), Some(planned_source.len() as u64));
        assert_eq!(
            published.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(published.path_length(), Some(competing_bytes.len() as u64));

        assert!(
            result.artifacts().iter().any(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() == expected_destination_path
            }),
            "inventory roles and paths: {:?}",
            result
                .artifacts()
                .iter()
                .map(|artifact| (artifact.role(), artifact.path().to_path_buf()))
                .collect::<Vec<_>>()
        );
        let competitor = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() == expected_destination_path
            })
            .expect("inventory must separate the competing destination entry");
        assert_eq!(
            competitor.device().zip(competitor.inode()),
            competing_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(competitor.length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(competing_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));

        let staging = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert!(staging.retained());
        assert_eq!(
            staging.device().zip(staging.inode()),
            published_identity.map(|identity| { (identity.device(), identity.inode()) })
        );
        assert_eq!(
            result.retained_storage_bytes(),
            Some((planned_source.len() + competing_bytes.len()) as u64)
        );
    }

    #[test]
    fn late_replace_destination_competitor_is_hashed_and_counted_separately() {
        let (_root, source, destination, workspace) = fixture();
        let old_destination = b"replacement baseline retained through inventory";
        let competing_bytes = b"late Replace-policy competitor has distinct bytes";
        fs::write(&destination, old_destination).expect("write destination baseline");
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let old_destination_identity =
            handle_identity(&File::open(&destination).unwrap()).expect("read baseline identity");
        let planned_source = fs::read(&source).expect("read planned source");
        let competing_path = workspace.join("late-replace-competitor.bin");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan explicit replacement");
        let mut replaced = false;
        let mut held_published: Option<File> = None;
        let mut published_identity = None;
        let mut competing_identity = None;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeArtifactInventory && !replaced {
                    replaced = true;
                    let held = File::open(&destination).expect("hold published inode");
                    published_identity = handle_identity(&held);
                    held_published = Some(held);
                    fs::write(&competing_path, competing_bytes).expect("write competitor");
                    fs::rename(&competing_path, &destination).expect("replace published name");
                    competing_identity =
                        handle_identity(&File::open(&destination).expect("open competitor"));
                }
            },
        );

        assert!(
            replaced,
            "test must replace the name after publication checks"
        );
        assert!(held_published.is_some());
        assert_ne!(published_identity, competing_identity);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);

        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(
            published.device().zip(published.inode()),
            published_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(published.path_identity_matches(), Some(false));
        assert_eq!(
            published.path_device().zip(published.path_inode()),
            competing_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(published.length(), Some(planned_source.len() as u64));
        assert_eq!(
            published.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );

        assert!(
            result.artifacts().iter().any(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() == expected_destination_path
            }),
            "inventory roles and paths: {:?}",
            result
                .artifacts()
                .iter()
                .map(|artifact| (artifact.role(), artifact.path().to_path_buf()))
                .collect::<Vec<_>>()
        );
        let competitor = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() == expected_destination_path
            })
            .expect("inventory must separate the competing destination entry");
        assert_eq!(
            competitor.device().zip(competitor.inode()),
            competing_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(competitor.length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(competing_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));

        let recovery = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.retained()
                    && artifact.role() == OperationArtifactRole::StagedOutput
                    && artifact.device().zip(artifact.inode())
                        == published_identity.map(|identity| (identity.device(), identity.inode()))
            })
            .expect("replacement must retain a recovery alias for the published inode");
        assert_eq!(recovery.length(), Some(planned_source.len() as u64));
        assert_eq!(
            recovery.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );

        let displaced = retained_artifact(&result, OperationArtifactRole::DisplacedDestination);
        assert_eq!(
            displaced.device().zip(displaced.inode()),
            Some((
                old_destination_identity.device(),
                old_destination_identity.inode()
            ))
        );
        assert_eq!(displaced.length(), Some(old_destination.len() as u64));
        assert_eq!(
            displaced.sha256(),
            Some(Sha256Digest::digest(old_destination))
        );

        let mut retained_identities = std::collections::BTreeMap::new();
        for artifact in result.artifacts().iter().filter(|artifact| {
            artifact.retained()
                && matches!(
                    artifact.role(),
                    OperationArtifactRole::StagedOutput
                        | OperationArtifactRole::DestinationBackup
                        | OperationArtifactRole::DisplacedDestination
                        | OperationArtifactRole::UncertainEntry
                )
        }) {
            retained_identities.insert(
                (artifact.device().unwrap(), artifact.inode().unwrap()),
                artifact.length().unwrap(),
            );
        }
        let expected_retained_bytes = retained_identities.values().sum::<u64>();
        assert_eq!(
            result.retained_storage_bytes(),
            Some(expected_retained_bytes)
        );
        assert!(retained_identities.contains_key(&(
            competing_identity.unwrap().device(),
            competing_identity.unwrap().inode()
        )));
    }

    #[test]
    fn fail_linkat_competitor_is_inventoried_with_content_evidence() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let competing_bytes = b"Fail competitor inserted at the no-clobber syscall";
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let plan = plan(&source, &destination, &workspace);
        let mut inserted = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AtomicPromotionStarted && !inserted {
                    fs::write(&destination, competing_bytes).expect("insert Fail competitor");
                    inserted = true;
                }
            },
        );

        assert!(inserted);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);

        let competitor = destination_competitor(&result, &expected_destination_path);
        let destination_file = File::open(&destination).expect("open competing destination");
        let destination_identity =
            handle_identity(&destination_file).expect("read competing identity");
        assert_eq!(
            competitor.device().zip(competitor.inode()),
            Some((destination_identity.device(), destination_identity.inode()))
        );
        assert_eq!(competitor.length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(competing_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));
        assert_eq!(
            result.retained_storage_bytes(),
            Some((planned_source.len() + competing_bytes.len()) as u64)
        );
    }

    #[test]
    fn fail_linkat_competitor_vanished_before_capture_is_uncertain() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let competing_bytes = b"Fail competitor removed before capture";
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let plan = plan(&source, &destination, &workspace);
        let mut inserted = false;
        let mut vanished = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::AtomicPromotionStarted if !inserted => {
                    fs::write(&destination, competing_bytes).expect("insert Fail competitor");
                    inserted = true;
                }
                ExecutionCheckpoint::DestinationCompetitorBeforeOpen => {
                    fs::remove_file(&destination)
                        .expect("remove competitor before first capture open");
                    vanished = true;
                }
                _ => {}
            },
        );

        assert!(inserted, "test must force no-clobber EEXIST");
        assert!(vanished, "test must vanish the competitor before capture");
        assert!(!destination.exists());
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        let competitor = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() == expected_destination_path
            })
            .expect("vanished competitor must remain inventoried as uncertain");
        assert!(!competitor.retained());
        assert_eq!(competitor.device(), None);
        assert_eq!(competitor.inode(), None);
        assert_eq!(competitor.length(), None);
        assert_eq!(competitor.sha256(), None);
        assert_eq!(competitor.path_identity_matches(), None);
        assert_eq!(competitor.recorded_length(), None);
        assert_eq!(competitor.recorded_sha256(), None);
        assert!(result.cleanup_artifact_retained());
        assert_eq!(
            result.cleanup_warning().map(|warning| warning.code()),
            Some(OperationFailureCode::CleanupIncomplete)
        );
        assert_eq!(
            result.retained_storage_bytes(),
            Some(planned_source.len() as u64)
        );
    }

    #[test]
    fn unverified_destination_competitor_is_inventoried_without_retention_claim() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let first_bytes = b"competitor bytes first";
        let second_bytes = b"competitor bytes later";
        assert_eq!(first_bytes.len(), second_bytes.len());
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let plan = plan(&source, &destination, &workspace);
        let mut inserted = false;
        let mut mutated = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::AtomicPromotionStarted if !inserted => {
                    fs::write(&destination, first_bytes).expect("insert Fail competitor");
                    inserted = true;
                }
                ExecutionCheckpoint::DestinationCompetitorFirstRead if !mutated => {
                    fs::write(&destination, second_bytes)
                        .expect("mutate competitor after its first inspection");
                    mutated = true;
                }
                _ => {}
            },
        );

        assert!(inserted);
        assert!(mutated);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert_eq!(fs::read(&destination).unwrap(), second_bytes);

        let competitor = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() == expected_destination_path
            })
            .expect("unverified competitor must remain inventoried");
        assert!(!competitor.retained(), "{competitor:?}");
        assert_eq!(competitor.recorded_sha256(), None);
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(second_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));
        assert_eq!(
            result.retained_storage_bytes(),
            Some(planned_source.len() as u64)
        );
    }

    #[test]
    fn replace_baseline_competitor_is_inventoried_before_promotion() {
        let (_root, source, destination, workspace) = fixture();
        let old_destination = b"Replace baseline replaced after lock acquisition";
        let competing_bytes = b"Replace competitor observed before promotion";
        fs::write(&destination, old_destination).expect("write Replace baseline");
        let expected_destination_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan explicit replacement");
        let mut replaced = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeAtomicPromotion && !replaced {
                    fs::write(&destination, competing_bytes)
                        .expect("replace destination baseline before promotion");
                    replaced = true;
                }
            },
        );

        assert!(replaced);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);

        let competitor = destination_competitor(&result, &expected_destination_path);
        let destination_file = File::open(&destination).expect("open competing destination");
        let destination_identity =
            handle_identity(&destination_file).expect("read competing identity");
        assert_eq!(
            competitor.device().zip(competitor.inode()),
            Some((destination_identity.device(), destination_identity.inode()))
        );
        assert_eq!(competitor.length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(competing_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));
    }

    #[test]
    fn published_bytes_remain_inventoried_when_evidence_recording_fails_after_linkat() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let plan = plan(&source, &destination, &workspace);
        let mut removed = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterNoClobberLinkBeforeEvidence && !removed {
                    removed = true;
                    fs::remove_file(&destination)
                        .expect("remove destination after successful linkat");
                }
            },
        );

        assert!(removed, "test must remove the destination after linkat");
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(result.milestones().contains(&OperationMilestone::Published));

        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        let expected_published_path = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        assert_eq!(published.path(), expected_published_path);
        assert_eq!(published.path_identity_matches(), None);
        assert_eq!(
            published.recorded_length(),
            Some(planned_source.len() as u64)
        );
        assert_eq!(
            published.recorded_sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert!(!published.path().exists());

        let recovery = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.retained()
                    && artifact.path().exists()
                    && fs::read(artifact.path()).ok().as_deref() == Some(&planned_source)
            })
            .expect("inventory must retain the published bytes under a recovery path");
        assert_eq!(
            recovery.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(fs::read(recovery.path()).unwrap(), planned_source);
        assert!(result.cleanup_artifact_retained());
    }

    #[test]
    fn retained_verified_competitor_alias_uses_uncertain_role_with_complete_identity_evidence() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let competing_bytes = vec![b'x'; planned_source.len()];
        let plan = plan(&source, &destination, &workspace);
        let mut replaced = false;
        let mut held_published: Option<File> = None;
        let mut published_identity: Option<FileIdentity> = None;
        let mut competing_identity: Option<FileIdentity> = None;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AfterNoClobberLinkBeforeEvidence && !replaced
                {
                    replaced = true;
                    let held = File::open(&destination).expect("hold published inode");
                    published_identity = handle_identity(&held);
                    fs::remove_file(&destination).expect("remove linked destination");
                    fs::write(&destination, &competing_bytes)
                        .expect("create competing destination entry");
                    competing_identity =
                        handle_identity(&File::open(&destination).expect("open competitor"));
                    held_published = Some(held);
                }
            },
        );

        assert!(
            replaced,
            "test must replace the name after successful linkat"
        );
        assert!(held_published.is_some());
        assert_ne!(published_identity, competing_identity);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(result.milestones().contains(&OperationMilestone::Published));

        let published = retained_artifact(&result, OperationArtifactRole::PublishedDestination);
        assert_eq!(
            published.device().zip(published.inode()),
            published_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(published.length(), Some(planned_source.len() as u64));
        assert_eq!(
            published.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(published.path_identity_matches(), Some(false));
        assert_eq!(
            published.path_device().zip(published.path_inode()),
            competing_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(published.path_length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            published.recorded_sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );

        let competitor = retained_artifact(&result, OperationArtifactRole::UncertainEntry);
        assert_eq!(
            competitor.device().zip(competitor.inode()),
            competing_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(competitor.length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(&competing_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);

        let staging = retained_artifact(&result, OperationArtifactRole::StagedOutput);
        assert!(staging.retained());
        assert_eq!(staging.path_identity_matches(), Some(true));
        assert_eq!(
            staging.device().zip(staging.inode()),
            published_identity.map(|identity| (identity.device(), identity.inode()))
        );
        assert_eq!(staging.length(), Some(planned_source.len() as u64));
        assert_eq!(
            staging.sha256(),
            Some(Sha256Digest::digest(&planned_source))
        );
        assert_eq!(fs::read(staging.path()).unwrap(), planned_source);
        assert_eq!(
            result.retained_storage_bytes(),
            Some((planned_source.len() + competing_bytes.len()) as u64)
        );
    }

    #[test]
    fn cloned_session_rejects_concurrent_work_and_cancels_before_promotion() {
        let (_root, source, first_destination, workspace) = fixture();
        let second_destination = workspace.join("second-output.bin");
        let first_plan = plan(&source, &first_destination, &workspace);
        let second_plan = plan(&source, &second_destination, &workspace);
        let session = OperationSession::new();
        let worker_session = session.clone();
        let (entered_sender, entered_receiver) = mpsc::channel();
        let (release_sender, release_receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            execute_with_producer(first_plan, &worker_session, |source, stage, _| {
                source
                    .seek(SeekFrom::Start(0))
                    .map_err(|_| OperationFailureCode::SourceUnavailable)?;
                std::io::copy(source, stage).map_err(|_| OperationFailureCode::WriteFailed)?;
                entered_sender.send(()).unwrap();
                release_receiver.recv().unwrap();
                Ok(())
            })
        });

        entered_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("worker reached its staging producer");
        let busy = execute_with_producer(second_plan, &session, |_, _, _| Ok(()));
        assert_eq!(busy.failure().unwrap().code(), OperationFailureCode::Busy);
        assert!(session.cancel());
        release_sender.send(()).unwrap();
        let cancelled = worker.join().unwrap();

        assert_eq!(cancelled.state(), JobState::Cancelled, "{cancelled:?}");
        assert_eq!(
            cancelled.failure().unwrap().code(),
            OperationFailureCode::Cancelled
        );
        assert_cleanup_incomplete(&cancelled);
        let staged = retained_artifact(&cancelled, OperationArtifactRole::StagedOutput);
        let planned_source = fs::read(&source).expect("read planned source bytes");
        assert_eq!(staged.length(), Some(planned_source.len() as u64));
        assert_eq!(staged.sha256(), Some(Sha256Digest::digest(&planned_source)));
        assert_eq!(fs::read(staged.path()).unwrap(), planned_source);
        assert!(!session.is_busy());
        assert!(!first_destination.exists());
        assert!(!second_destination.exists());
    }

    #[test]
    fn cancellation_at_destination_lock_acquisition_creates_no_owned_artifacts() {
        let root = tempfile::tempdir().expect("create cancellation fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let workspace = root.path().join("workspace");
        fs::write(&source, b"cancel before workspace creation").expect("write source fixture");
        let plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();
        let mut cancellation_accepted = false;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::DestinationLockAcquired {
                    cancellation_accepted = session.cancel();
                }
            },
        );

        assert!(cancellation_accepted);
        assert_eq!(result.state(), JobState::Cancelled, "{result:?}");
        assert_eq!(
            result.failure().map(OperationFailure::code),
            Some(OperationFailureCode::Cancelled)
        );
        assert!(result.artifacts().is_empty(), "{result:?}");
        assert!(!result.cleanup_artifact_retained(), "{result:?}");
        assert!(!workspace.exists());
        assert!(!destination.exists());
        assert!(!session.is_busy());
        let current = session
            .current_operation()
            .expect("read terminal session state");
        assert_eq!(current.phase(), OperationSessionPhase::Idle);
        assert_eq!(current.status(), OperationSessionStatus::Cancelled);
        assert_eq!(current.failure(), Some(OperationFailureCode::Cancelled));
    }

    #[test]
    fn cancellation_is_refused_during_the_atomic_promotion_syscall_window() {
        let session = OperationSession::new();
        let _admission = session.admit().expect("admit test operation");
        assert!(session.begin_promotion().unwrap());
        assert!(!session.cancel());
        assert!(session.is_busy());
    }

    #[test]
    fn finished_admission_guard_drop_does_not_clear_a_newer_shared_session_operation() {
        let session_a = OperationSession::new();
        let mut admission_a = session_a.admit().expect("admit operation A");
        let result_a = failed_result(
            vec![OperationMilestone::Planned],
            OperationFailureCode::WriteFailed,
            false,
        );
        admission_a.finish(&result_a);

        // A completed guard is inactive before a later operation can be
        // admitted. Dropping it afterward must not clear that newer operation.
        let session_b = session_a.clone();
        let admission_b = session_b.admit().expect("admit operation B");
        drop(admission_a);

        let current = session_a.current_operation().unwrap();
        assert!(session_a.is_busy());
        assert_eq!(current.phase(), OperationSessionPhase::Executing);
        assert_eq!(current.status(), OperationSessionStatus::Running);
        assert_eq!(current.milestone(), Some(OperationMilestone::Executing));

        let session_c = session_a.clone();
        assert_eq!(session_c.admit().err(), Some(OperationFailureCode::Busy));

        drop(admission_b);
        assert!(!session_a.is_busy());
    }

    #[test]
    fn late_fail_competitor_anchor_survives_second_replacement() {
        assert_late_competitor_anchor_survives_second_replacement(ConflictPolicy::Fail);
    }

    #[test]
    fn late_replace_competitor_anchor_survives_second_replacement() {
        assert_late_competitor_anchor_survives_second_replacement(ConflictPolicy::Replace);
    }

    fn assert_late_competitor_anchor_survives_second_replacement(policy: ConflictPolicy) {
        let (_root, source, destination, workspace) = fixture();
        let old_destination = b"replacement baseline bytes";
        if policy == ConflictPolicy::Replace {
            fs::write(&destination, old_destination).expect("write replacement baseline");
        }
        let planned_source = fs::read(&source).expect("read planned source");
        let first_bytes: &[u8] = b"first competitor retained by operation alias";
        let second_bytes: &[u8] = b"second competitor remains at destination";
        let first_temporary = workspace.join("first-competitor.tmp");
        let second_temporary = workspace.join("second-competitor.tmp");
        let plan = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace).with_conflict_policy(policy),
        )
        .expect("plan copy-through");
        let expected_destination = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let mut first_replaced = false;
        let mut second_replaced = false;
        let mut first_identity = None;
        let mut second_identity = None;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::BeforeArtifactInventory if !first_replaced => {
                    first_replaced = true;
                    fs::write(&first_temporary, first_bytes).expect("write first competitor");
                    fs::rename(&first_temporary, &destination)
                        .expect("replace published destination with first competitor");
                    first_identity = Some(
                        handle_identity(&File::open(&destination).expect("open first competitor"))
                            .expect("read first competitor identity"),
                    );
                }
                ExecutionCheckpoint::AfterCompetitorRetention if !second_replaced => {
                    second_replaced = true;
                    fs::write(&second_temporary, second_bytes).expect("write second competitor");
                    fs::rename(&second_temporary, &destination)
                        .expect("replace destination with second competitor");
                    second_identity = Some(
                        handle_identity(&File::open(&destination).expect("open second competitor"))
                            .expect("read second competitor identity"),
                    );
                }
                _ => {}
            },
        );

        assert!(first_replaced, "test must install the first competitor");
        assert!(
            second_replaced,
            "test must replace the destination after the first competitor is anchored"
        );
        let first_identity = first_identity.expect("record first competitor identity");
        let second_identity = second_identity.expect("record second competitor identity");
        assert_ne!(first_identity, second_identity);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert_eq!(fs::read(&destination).unwrap(), second_bytes);

        let observed_destination = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() == expected_destination
            })
            .expect("inventory current destination entry separately");
        assert!(!observed_destination.retained());
        assert_eq!(
            observed_destination
                .device()
                .zip(observed_destination.inode()),
            Some((second_identity.device(), second_identity.inode()))
        );
        assert_eq!(
            observed_destination.length(),
            Some(second_bytes.len() as u64)
        );
        assert_eq!(
            observed_destination.sha256(),
            Some(Sha256Digest::digest(second_bytes))
        );
        assert_eq!(fs::read(observed_destination.path()).unwrap(), second_bytes);

        let retained_first = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() != expected_destination
                    && artifact.device().zip(artifact.inode())
                        == Some((first_identity.device(), first_identity.inode()))
            })
            .expect("inventory an operation-owned alias for the first competitor");
        assert!(retained_first.retained());
        assert_eq!(retained_first.path_identity_matches(), Some(true));
        assert_eq!(retained_first.length(), Some(first_bytes.len() as u64));
        assert_eq!(
            retained_first.sha256(),
            Some(Sha256Digest::digest(first_bytes))
        );
        assert_eq!(fs::read(retained_first.path()).unwrap(), first_bytes);

        let retained_second = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() != expected_destination
                    && artifact.device().zip(artifact.inode())
                        == Some((second_identity.device(), second_identity.inode()))
            })
            .expect("inventory an operation-owned alias for the second competitor");
        assert!(retained_second.retained());
        assert_eq!(retained_second.path_identity_matches(), Some(true));
        assert_eq!(retained_second.length(), Some(second_bytes.len() as u64));
        assert_eq!(
            retained_second.sha256(),
            Some(Sha256Digest::digest(second_bytes))
        );
        assert_eq!(fs::read(retained_second.path()).unwrap(), second_bytes);

        let planned_output_digest = Sha256Digest::digest(&planned_source);
        let retained_planned_output = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.retained()
                    && artifact.path_identity_matches() == Some(true)
                    && artifact.length() == Some(planned_source.len() as u64)
                    && artifact.sha256() == Some(planned_output_digest)
            })
            .expect("planned output bytes remain available through a verified alias");
        assert_eq!(
            fs::read(retained_planned_output.path()).unwrap(),
            planned_source
        );

        let mut retained_identities = std::collections::BTreeMap::new();
        for artifact in result.artifacts().iter().filter(|artifact| {
            artifact.retained()
                && matches!(
                    artifact.role(),
                    OperationArtifactRole::StagedOutput
                        | OperationArtifactRole::DestinationBackup
                        | OperationArtifactRole::DisplacedDestination
                        | OperationArtifactRole::UncertainEntry
                )
        }) {
            if let (Some(device), Some(inode), Some(length)) =
                (artifact.device(), artifact.inode(), artifact.length())
            {
                let previous = retained_identities.insert((device, inode), length);
                assert!(
                    previous.is_none_or(|previous| previous == length),
                    "one retained identity must not have conflicting lengths"
                );
            }
        }
        let accounted = retained_identities.values().copied().sum::<u64>();
        assert_eq!(result.retained_storage_bytes(), Some(accounted));
        assert_eq!(
            retained_identities.get(&(first_identity.device(), first_identity.inode())),
            Some(&(first_bytes.len() as u64))
        );
        assert_eq!(
            retained_identities.get(&(second_identity.device(), second_identity.inode())),
            Some(&(second_bytes.len() as u64))
        );
        if policy == ConflictPolicy::Fail {
            assert_eq!(
                result.retained_storage_bytes(),
                Some((planned_source.len() + first_bytes.len() + second_bytes.len()) as u64)
            );
        }
    }

    #[test]
    fn late_competitor_replaced_before_link_is_uncertain_and_not_counted() {
        let (_root, source, destination, workspace) = fixture();
        let observed_bytes: &[u8] = b"competitor observed before link";
        let replacement_bytes: &[u8] = b"different inode installed before link";
        let observed_path = workspace.join("before-link-observed.bin");
        let observed_temporary = workspace.join("before-link-observed.tmp");
        let replacement_temporary = workspace.join("before-link-replacement.tmp");
        let plan = plan_copy_through(CopyThroughRequest::new(&source, &destination, &workspace))
            .expect("plan copy-through");
        let expected_destination = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let mut competitor_installed = false;
        let mut link_race_installed = false;
        let mut observed_identity = None;
        let mut replacement_identity = None;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::BeforeArtifactInventory if !competitor_installed => {
                    competitor_installed = true;
                    fs::write(&observed_temporary, observed_bytes)
                        .expect("write observed competitor");
                    fs::rename(&observed_temporary, &destination)
                        .expect("install observed competitor");
                    observed_identity = Some(
                        handle_identity(&File::open(&destination).expect("open competitor"))
                            .expect("read competitor identity"),
                    );
                }
                ExecutionCheckpoint::BeforeCompetitorLink if !link_race_installed => {
                    link_race_installed = true;
                    fs::rename(&destination, &observed_path)
                        .expect("preserve observed competitor for assertion");
                    fs::write(&replacement_temporary, replacement_bytes)
                        .expect("write replacement competitor");
                    fs::rename(&replacement_temporary, &destination)
                        .expect("replace destination before link");
                    replacement_identity = Some(
                        handle_identity(&File::open(&destination).expect("open replacement"))
                            .expect("read replacement identity"),
                    );
                }
                _ => {}
            },
        );

        assert!(competitor_installed);
        assert!(link_race_installed, "the pre-link checkpoint must run");
        let observed_identity = observed_identity.expect("record observed inode");
        let replacement_identity = replacement_identity.expect("record replacement inode");
        assert_ne!(observed_identity, replacement_identity);
        assert_eq!(fs::read(&observed_path).unwrap(), observed_bytes);
        assert_eq!(fs::read(&destination).unwrap(), replacement_bytes);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(!result.artifacts().iter().any(|artifact| {
            artifact.retained()
                && artifact.device().zip(artifact.inode())
                    == Some((observed_identity.device(), observed_identity.inode()))
        }));

        let mismatched_alias = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() != expected_destination
                    && artifact.device().zip(artifact.inode())
                        == Some((replacement_identity.device(), replacement_identity.inode()))
            })
            .expect("inventory the path-linked replacement separately");
        assert!(!mismatched_alias.retained());
        assert_eq!(mismatched_alias.path_identity_matches(), Some(true));
        assert_eq!(
            mismatched_alias.length(),
            Some(replacement_bytes.len() as u64)
        );
        assert_eq!(
            mismatched_alias.sha256(),
            Some(Sha256Digest::digest(replacement_bytes))
        );
        assert_eq!(
            fs::read(mismatched_alias.path()).unwrap(),
            replacement_bytes
        );

        let mut retained_identities = std::collections::BTreeMap::new();
        for artifact in result
            .artifacts()
            .iter()
            .filter(|artifact| artifact.retained())
        {
            if let (Some(device), Some(inode), Some(length)) =
                (artifact.device(), artifact.inode(), artifact.length())
            {
                let previous = retained_identities.insert((device, inode), length);
                assert!(previous.is_none_or(|previous| previous == length));
            }
        }
        assert!(
            !retained_identities
                .contains_key(&(observed_identity.device(), observed_identity.inode()))
        );
        assert_eq!(
            result.retained_storage_bytes(),
            Some(retained_identities.values().copied().sum())
        );
    }

    #[test]
    fn equal_content_pre_link_replacement_cannot_be_retained_as_observed_inode() {
        let (_root, source, destination, workspace) = fixture();
        let competitor_bytes: &[u8] = b"equal bytes on both competitor inodes";
        let first_temporary = workspace.join("equal-content-first.tmp");
        let replacement_temporary = workspace.join("equal-content-replacement.tmp");
        let plan = plan_copy_through(CopyThroughRequest::new(&source, &destination, &workspace))
            .expect("plan copy-through");
        let expected_destination = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let mut competitor_installed = false;
        let mut path_replaced_before_link = false;
        let mut observed_identity = None;
        let mut replacement_identity = None;
        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::BeforeArtifactInventory if !competitor_installed => {
                    competitor_installed = true;
                    fs::write(&first_temporary, competitor_bytes)
                        .expect("write observed competitor");
                    fs::rename(&first_temporary, &destination)
                        .expect("install observed competitor");
                    observed_identity = Some(
                        handle_identity(&File::open(&destination).expect("open competitor"))
                            .expect("read competitor identity"),
                    );
                }
                ExecutionCheckpoint::BeforeCompetitorLink if !path_replaced_before_link => {
                    path_replaced_before_link = true;
                    fs::remove_file(&destination).expect("remove observed competitor name");
                    fs::write(&replacement_temporary, competitor_bytes)
                        .expect("write equal-content replacement");
                    fs::rename(&replacement_temporary, &destination)
                        .expect("install equal-content replacement");
                    replacement_identity = Some(
                        handle_identity(&File::open(&destination).expect("open replacement"))
                            .expect("read replacement identity"),
                    );
                }
                _ => {}
            },
        );

        assert!(competitor_installed);
        assert!(
            path_replaced_before_link,
            "the pre-link replacement checkpoint must run"
        );
        let observed_identity = observed_identity.expect("record observed competitor identity");
        let replacement_identity = replacement_identity.expect("record replacement identity");
        // Holding the observation descriptor keeps the original inode allocated,
        // so recreating the same bytes at the same name requires another inode.
        assert_ne!(observed_identity, replacement_identity);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert!(!result.artifacts().iter().any(|artifact| {
            artifact.retained()
                && artifact.device().zip(artifact.inode())
                    == Some((observed_identity.device(), observed_identity.inode()))
        }));
        let replacement_alias = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.role() == OperationArtifactRole::UncertainEntry
                    && artifact.path() != expected_destination
                    && artifact.device().zip(artifact.inode())
                        == Some((replacement_identity.device(), replacement_identity.inode()))
            })
            .expect("inventory the unverified path-linked replacement");
        assert!(!replacement_alias.retained());
        assert_eq!(replacement_alias.path_identity_matches(), Some(true));
        assert_eq!(
            replacement_alias.length(),
            Some(competitor_bytes.len() as u64)
        );
        assert_eq!(
            replacement_alias.sha256(),
            Some(Sha256Digest::digest(competitor_bytes))
        );
    }

    #[test]
    fn late_competitor_link_alias_survives_replacement_after_link() {
        let (_root, source, destination, workspace) = fixture();
        let planned_bytes = fs::read(&source).expect("read planned output");
        let first_bytes: &[u8] = b"inode linked before path replacement";
        let second_bytes: &[u8] = b"replacement after successful link";
        let first_temporary = workspace.join("after-link-first.tmp");
        let second_temporary = workspace.join("after-link-second.tmp");
        let plan = plan_copy_through(CopyThroughRequest::new(&source, &destination, &workspace))
            .expect("plan copy-through");
        let expected_destination = fs::canonicalize(destination.parent().unwrap())
            .unwrap()
            .join(destination.file_name().unwrap());
        let mut competitor_installed = false;
        let mut path_replaced_after_link = false;
        let mut first_identity = None;
        let mut second_identity = None;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &OperationSession::new(),
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::BeforeArtifactInventory if !competitor_installed => {
                    competitor_installed = true;
                    fs::write(&first_temporary, first_bytes).expect("write first competitor");
                    fs::rename(&first_temporary, &destination).expect("install first competitor");
                    first_identity = Some(
                        handle_identity(&File::open(&destination).expect("open first competitor"))
                            .expect("read first competitor identity"),
                    );
                }
                ExecutionCheckpoint::AfterCompetitorLink if !path_replaced_after_link => {
                    path_replaced_after_link = true;
                    fs::write(&second_temporary, second_bytes).expect("write second competitor");
                    fs::rename(&second_temporary, &destination)
                        .expect("replace path after the alias was linked");
                    second_identity = Some(
                        handle_identity(&File::open(&destination).expect("open second competitor"))
                            .expect("read second competitor identity"),
                    );
                }
                _ => {}
            },
        );

        assert!(competitor_installed);
        assert!(
            path_replaced_after_link,
            "the post-link checkpoint must run"
        );
        let first_identity = first_identity.expect("record first competitor identity");
        let second_identity = second_identity.expect("record second competitor identity");
        assert_ne!(first_identity, second_identity);
        assert_eq!(fs::read(&destination).unwrap(), second_bytes);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );

        for (identity, expected_bytes) in [
            (first_identity, first_bytes),
            (second_identity, second_bytes),
        ] {
            let retained = result
                .artifacts()
                .iter()
                .find(|artifact| {
                    artifact.role() == OperationArtifactRole::UncertainEntry
                        && artifact.path() != expected_destination
                        && artifact.device().zip(artifact.inode())
                            == Some((identity.device(), identity.inode()))
                })
                .expect("inventory a private alias for each competitor");
            assert!(retained.retained());
            assert_eq!(retained.path_identity_matches(), Some(true));
            assert_eq!(retained.length(), Some(expected_bytes.len() as u64));
            assert_eq!(
                retained.sha256(),
                Some(Sha256Digest::digest(expected_bytes))
            );
            assert_eq!(fs::read(retained.path()).unwrap(), expected_bytes);
        }

        let planned_output_digest = Sha256Digest::digest(&planned_bytes);
        let retained_planned_output = result
            .artifacts()
            .iter()
            .find(|artifact| {
                artifact.retained()
                    && artifact.path_identity_matches() == Some(true)
                    && artifact.length() == Some(planned_bytes.len() as u64)
                    && artifact.sha256() == Some(planned_output_digest)
            })
            .expect("planned output remains available through a verified alias");
        assert_eq!(
            fs::read(retained_planned_output.path()).unwrap(),
            planned_bytes
        );
    }

    #[test]
    fn destination_coordination_serializes_paths_proven_to_be_filesystem_aliases() {
        let (root, source, _destination, workspace) = fixture();
        let destination_parent = root.path().join("alias-destination-parent");
        fs::create_dir(&destination_parent).expect("create destination parent");
        let destination = destination_parent.join("Output.bin");
        let alias = destination_parent.join("output.bin");
        fs::write(&destination, b"planned destination baseline").expect("write baseline");

        let canonical_destination = fs::canonicalize(&destination).unwrap_or_else(|error| {
            panic!("ALIAS_TEST_STATUS=INCOMPLETE: cannot resolve destination spelling: {error}")
        });
        let canonical_alias = match fs::canonicalize(&alias) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                eprintln!(
                    "ALIAS_TEST_STATUS=SKIPPED: filesystem resolves the spellings to distinct entries"
                );
                return;
            }
            Err(error) => {
                panic!("ALIAS_TEST_STATUS=INCOMPLETE: cannot resolve alias spelling: {error}")
            }
        };
        let destination_file = File::open(&destination).unwrap_or_else(|error| {
            panic!("ALIAS_TEST_STATUS=INCOMPLETE: cannot open destination spelling: {error}")
        });
        let alias_file = File::open(&alias).unwrap_or_else(|error| {
            panic!("ALIAS_TEST_STATUS=INCOMPLETE: cannot open alias spelling: {error}")
        });
        let destination_identity = handle_identity(&destination_file).unwrap_or_else(|| {
            panic!("ALIAS_TEST_STATUS=INCOMPLETE: destination identity is unavailable")
        });
        let alias_identity = handle_identity(&alias_file).unwrap_or_else(|| {
            panic!("ALIAS_TEST_STATUS=INCOMPLETE: alias identity is unavailable")
        });
        if canonical_destination != canonical_alias || destination_identity != alias_identity {
            eprintln!("ALIAS_TEST_STATUS=SKIPPED: spellings identify distinct directory entries");
            return;
        }
        eprintln!("ALIAS_TEST_STATUS=EXERCISED: both spellings identify the same directory entry");
        let plan_a = plan_copy_through(
            CopyThroughRequest::new(&source, &destination, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan first alias operation");
        let plan_b = plan_copy_through(
            CopyThroughRequest::new(&source, &alias, &workspace)
                .with_conflict_policy(ConflictPolicy::Replace),
        )
        .expect("plan second alias operation");
        assert_eq!(
            plan_a.publication_snapshot().destination_lock_path(),
            plan_b.publication_snapshot().destination_lock_path(),
            "one filesystem parent must use one destination coordination lock"
        );

        let (acquired_sender, acquired_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let session_a = OperationSession::new();
        let worker_session_a = session_a.clone();
        let worker_a = std::thread::spawn(move || {
            let mut paused = false;
            execute_with_producer_and_checkpoint(
                plan_a,
                &worker_session_a,
                copy_source_to_stage,
                |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::DestinationLockAcquired && !paused {
                        paused = true;
                        acquired_sender
                            .send(())
                            .expect("signal first lock acquired");
                        release_receiver
                            .recv()
                            .expect("wait to release first destination lock");
                    }
                },
            )
        });
        acquired_receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("first operation must hold the destination lock");

        let (waiting_sender, waiting_receiver) = std::sync::mpsc::channel();
        let session_b = OperationSession::new();
        let worker_session_b = session_b.clone();
        let worker_b = std::thread::spawn(move || {
            let mut reported_wait = false;
            execute_with_producer_and_checkpoint(
                plan_b,
                &worker_session_b,
                copy_source_to_stage,
                |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::DestinationLockWait && !reported_wait {
                        reported_wait = true;
                        waiting_sender
                            .send(())
                            .expect("signal second operation is waiting");
                    }
                },
            )
        });
        let second_waited = waiting_receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok();
        release_sender
            .send(())
            .expect("release first destination lock");
        let result_a = worker_a.join().expect("join first operation");
        let result_b = worker_b.join().expect("join second operation");

        assert!(
            second_waited,
            "the alias operation must wait while the first session holds the parent lock"
        );
        assert_eq!(result_a.state(), JobState::Succeeded);
        assert_eq!(result_b.state(), JobState::Failed);
        assert_eq!(
            result_b.failure().unwrap().code(),
            OperationFailureCode::DestinationChanged
        );
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
    }

    #[test]
    fn cancellation_during_final_file_hashing_is_accepted_before_promotion() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = vec![0x5a; IO_BUFFER_SIZE * 3];
        fs::write(&source, &planned_source).expect("write multi-chunk source");
        let plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();
        let mut final_hash_chunks = 0;

        let result = execute_with_producer_and_checkpoint(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::FinalValidationHashChunk {
                    final_hash_chunks += 1;
                    let snapshot = session.current_operation().unwrap();
                    assert_eq!(snapshot.phase(), OperationSessionPhase::Executing);
                    if final_hash_chunks == 1 {
                        assert_eq!(snapshot.status(), OperationSessionStatus::Running);
                        assert!(session.cancel());
                    }
                }
            },
        );

        assert!(
            final_hash_chunks >= 2,
            "final validation must hash by chunks"
        );
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::Cancelled
        );
        assert!(!destination.exists());
        let terminal = session.current_operation().unwrap();
        assert_eq!(terminal.phase(), OperationSessionPhase::Idle);
        assert_eq!(terminal.status(), OperationSessionStatus::Cancelled);
    }

    #[test]
    fn cancellation_is_accepted_after_final_revalidation_until_promotion_starts() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let mut reached_boundary = false;

        let result = execute_with_producer_and_checkpoint(
            plan(&source, &destination, &workspace),
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeAtomicPromotion {
                    reached_boundary = true;
                    let current = session.current_operation().unwrap();
                    assert_eq!(current.phase(), OperationSessionPhase::Executing);
                    assert_eq!(current.status(), OperationSessionStatus::Running);
                    assert!(session.cancel());
                }
            },
        );

        assert!(
            reached_boundary,
            "final revalidation must reach the transition"
        );
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::Cancelled
        );
        assert!(!destination.exists());
    }

    #[test]
    fn cancellation_accepted_at_finalization_boundary_is_not_ignored() {
        let (_root, source, destination, workspace) = fixture();
        let planned_source = fs::read(&source).expect("read planned source");
        let competing_bytes = b"destination competitor installed after staging".to_vec();
        let plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();
        let worker_session = session.clone();
        let checkpoint_session = session.clone();
        let destination_for_checkpoint = destination.clone();
        let competing_for_checkpoint = competing_bytes.clone();
        let (paused_sender, paused_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        let operation = std::thread::spawn(move || {
            let reached_finalization = std::rc::Rc::new(std::cell::Cell::new(false));
            let reached_finalization_checkpoint = std::rc::Rc::clone(&reached_finalization);
            let mut paused = false;
            let result = execute_with_producer_and_checkpoint(
                plan,
                &worker_session,
                copy_source_to_stage,
                move |checkpoint| match checkpoint {
                    ExecutionCheckpoint::BeforePromotion => {
                        fs::write(&destination_for_checkpoint, &competing_for_checkpoint)
                            .expect("install destination competitor after staging");
                    }
                    ExecutionCheckpoint::BeforeFinalization => {
                        reached_finalization_checkpoint.set(true);
                        let current = checkpoint_session.current_operation().unwrap();
                        assert_eq!(current.phase(), OperationSessionPhase::Executing);
                        assert_eq!(current.status(), OperationSessionStatus::Running);
                        assert!(
                            checkpoint_session.cancel(),
                            "cancellation must still be accepted before finalization locks"
                        );
                    }
                    ExecutionCheckpoint::BeforeArtifactInventory if !paused => {
                        paused = true;
                        let current = checkpoint_session.current_operation().unwrap();
                        assert_eq!(current.phase(), OperationSessionPhase::Completing);
                        assert_eq!(
                            current.status(),
                            OperationSessionStatus::CancellationRequested
                        );
                        assert_eq!(current.failure(), None);
                        assert_eq!(current.outcome(), None);
                        assert!(
                            !checkpoint_session.cancel(),
                            "cancellation must be refused during finalization"
                        );
                        paused_sender.send(()).expect("report inventory pause");
                        resume_receiver
                            .recv_timeout(Duration::from_secs(5))
                            .expect("resume inventory");
                    }
                    _ => {}
                },
            );
            (result, reached_finalization.get())
        });

        paused_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("operation pauses during post-handoff inventory");
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);
        resume_sender.send(()).expect("resume inventory");
        let (result, reached_finalization) = operation.join().expect("join operation");

        assert!(reached_finalization);
        assert_eq!(result.state(), JobState::Cancelled, "{result:?}");
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::Cancelled
        );
        assert_eq!(fs::read(&destination).unwrap(), competing_bytes);
        let artifacts = result.artifacts();
        let staged = artifacts
            .iter()
            .find(|artifact| artifact.role() == OperationArtifactRole::StagedOutput)
            .expect("retain staged output evidence");
        assert!(staged.retained(), "{staged:?}");
        assert_eq!(fs::read(staged.path()).unwrap(), planned_source);
        let competitor = artifacts
            .iter()
            .find(|artifact| artifact.role() == OperationArtifactRole::UncertainEntry)
            .unwrap_or_else(|| {
                panic!("retain current destination competitor evidence: {artifacts:?}")
            });
        assert_eq!(
            fs::canonicalize(competitor.path()).unwrap(),
            fs::canonicalize(&destination).unwrap()
        );
        let competitor_file = File::open(&destination).expect("open retained competitor");
        let competitor_identity = handle_identity(&competitor_file).expect("competitor identity");
        assert_eq!(
            competitor.device().zip(competitor.inode()),
            Some((competitor_identity.device(), competitor_identity.inode()))
        );
        assert_eq!(competitor.length(), Some(competing_bytes.len() as u64));
        assert_eq!(
            competitor.sha256(),
            Some(Sha256Digest::digest(&competing_bytes))
        );
        assert_eq!(competitor.path_identity_matches(), Some(true));
        assert!(competitor.retained(), "{competitor:?}");
    }

    #[test]
    fn accepted_cancellation_does_not_mask_unverified_publication_uncertainty() {
        let (_root, source, destination, workspace) = fixture();
        let first_bytes = b"competitor bytes first";
        let plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();
        let consumer = session.subscribe_events().expect("claim event consumer");
        let cancellation = CancellationHandle::new();
        let mut inserted = false;
        let mut removed = false;

        let result = execute_with_producer_and_checkpoint_and_cancellation(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::BeforePromotion if !inserted => {
                    fs::write(&destination, first_bytes).expect("install destination competitor");
                    inserted = true;
                }
                ExecutionCheckpoint::DestinationCompetitorBeforeOpen if !removed => {
                    fs::remove_file(&destination).expect("remove destination competitor");
                    removed = true;
                }
                ExecutionCheckpoint::BeforeFinalization => {
                    cancellation.cancel();
                }
                _ => {}
            },
            &cancellation,
        );

        assert!(inserted);
        assert!(removed);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert!(!destination.exists());
        assert!(result.milestones().contains(&OperationMilestone::Failed));
        assert!(!result.milestones().contains(&OperationMilestone::Cancelled));
        let events = std::iter::from_fn(|| consumer.try_recv().ok()).collect::<Vec<_>>();
        assert!(!events.iter().any(|event| matches!(
            event.event(),
            OperationEventKind::Milestone {
                milestone: OperationMilestone::Cancelled
            }
        )));
        let failed = events
            .iter()
            .position(|event| {
                matches!(
                    event.event(),
                    OperationEventKind::Milestone {
                        milestone: OperationMilestone::Failed
                    }
                )
            })
            .expect("final failure milestone");
        assert!(matches!(
            events[failed + 1].event(),
            OperationEventKind::Failure {
                code: OperationFailureCode::PublicationUncertain
            }
        ));
        assert!(matches!(
            events.last().map(OperationEvent::event),
            Some(OperationEventKind::Completed { result: terminal }) if terminal == &result
        ));
        assert!(events.iter().any(|event| matches!(
            event.event(),
            OperationEventKind::CancellationRequested { accepted: true }
        )));
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event(), OperationEventKind::Completed { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn accepted_cancellation_before_replacement_preserves_the_destination() {
        let (_root, source, destination, workspace) = fixture();
        let source_bytes = b"replacement source bytes".to_vec();
        let destination_bytes = b"original destination bytes".to_vec();
        fs::write(&source, &source_bytes).expect("write replacement source");
        fs::write(&destination, &destination_bytes).expect("write original destination");
        let plan = crate::Engine::new()
            .plan_copy_through(
                CopyThroughRequest::new(&source, &destination, &workspace)
                    .with_conflict_policy(ConflictPolicy::Replace),
            )
            .expect("create replacement plan");
        let session = OperationSession::new();
        let consumer = session.subscribe_events().expect("claim event consumer");
        let cancellation = CancellationHandle::new();

        let result = execute_with_producer_and_checkpoint_and_cancellation(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeAtomicPromotion {
                    cancellation.cancel();
                }
            },
            &cancellation,
        );

        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            fs::read(&destination).expect("read destination"),
            destination_bytes
        );
        assert_eq!(fs::read(&source).expect("read source"), source_bytes);
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        let events = std::iter::from_fn(|| consumer.try_recv().ok()).collect::<Vec<_>>();
        assert!(events.iter().any(|event| matches!(
            event.event(),
            OperationEventKind::CancellationRequested { accepted: true }
        )));
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event(), OperationEventKind::Completed { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn accepted_handle_cancellation_sets_the_live_cancellation_status() {
        let (_root, source, destination, workspace) = fixture();
        let plan = plan(&source, &destination, &workspace);
        let session = OperationSession::new();
        let cancellation = CancellationHandle::new();
        let mut observed_cancellation_status = false;

        let result = execute_with_producer_and_checkpoint_and_cancellation(
            plan,
            &session,
            copy_source_to_stage,
            |checkpoint| match checkpoint {
                ExecutionCheckpoint::BeforeAtomicPromotion => {
                    cancellation.cancel();
                }
                ExecutionCheckpoint::BeforeArtifactInventory => {
                    let snapshot = session.current_operation().expect("cancellation snapshot");
                    assert_eq!(snapshot.phase(), OperationSessionPhase::Completing);
                    assert_eq!(
                        snapshot.status(),
                        OperationSessionStatus::CancellationRequested
                    );
                    observed_cancellation_status = true;
                }
                _ => {}
            },
            &cancellation,
        );

        assert!(observed_cancellation_status);
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert!(!destination.exists());
    }

    #[test]
    fn promoting_covers_only_atomic_publication_then_completion_checks() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let mut promotion_started = false;
        let mut promotion_completed = false;

        let result = execute_with_producer_and_checkpoint(
            plan(&source, &destination, &workspace),
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AtomicPromotionStarted {
                    promotion_started = true;
                    let current = session.current_operation().unwrap();
                    assert_eq!(current.phase(), OperationSessionPhase::Promoting);
                    assert_eq!(current.status(), OperationSessionStatus::Running);
                    assert!(!session.cancel());
                }
                if checkpoint == ExecutionCheckpoint::AfterPromotion {
                    promotion_completed = true;
                    assert_eq!(
                        session.current_operation().unwrap().phase(),
                        OperationSessionPhase::Completing
                    );
                }
            },
        );

        assert!(promotion_started && promotion_completed);
        assert_eq!(result.state(), JobState::Succeeded);
        assert_eq!(fs::read(destination).unwrap(), fs::read(source).unwrap());
    }

    #[test]
    fn cancellation_before_atomic_promotion_is_accepted_without_publication() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let consumer = session.subscribe_events().expect("claim event consumer");

        let result = execute_with_producer_and_checkpoint(
            plan(&source, &destination, &workspace),
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeAtomicPromotion {
                    assert!(session.cancel());
                }
            },
        );

        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::Cancelled
        );
        assert!(!destination.exists());
        assert_eq!(fs::read(&source).unwrap(), b"operation test source bytes");
        assert!(!result.milestones().contains(&OperationMilestone::Published));

        let events = std::iter::from_fn(|| consumer.try_recv().ok()).collect::<Vec<_>>();
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event(), OperationEventKind::Completed { .. }))
                .count(),
            1
        );
        assert!(events.iter().any(|event| matches!(
            event.event(),
            OperationEventKind::CancellationRequested { accepted: true }
        )));
    }

    #[test]
    fn cancellation_refused_at_atomic_promotion_is_reported_without_rollback() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let consumer = session.subscribe_events().expect("claim event consumer");
        let mut refusal_observed = false;

        let result = execute_with_producer_and_checkpoint(
            plan(&source, &destination, &workspace),
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AtomicPromotionStarted {
                    refusal_observed = true;
                    assert_eq!(
                        session.current_operation().unwrap().phase(),
                        OperationSessionPhase::Promoting
                    );
                    assert!(!session.cancel());
                }
            },
        );

        assert!(refusal_observed);
        assert_eq!(result.state(), JobState::Succeeded);
        assert_eq!(fs::read(&source).unwrap(), b"operation test source bytes");
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
        assert!(result.milestones().contains(&OperationMilestone::Published));

        let events = std::iter::from_fn(|| consumer.try_recv().ok()).collect::<Vec<_>>();
        assert!(
            events
                .iter()
                .enumerate()
                .all(|(index, event)| event.sequence() == index as u64),
            "event sequences must be contiguous: {events:?}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event(), OperationEventKind::Completed { .. }))
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event.event(),
                    OperationEventKind::CancellationRequested { accepted: false }
                ))
                .count(),
            1
        );
        assert!(!events.iter().any(|event| matches!(
            event.event(),
            OperationEventKind::CancellationRequested { accepted: true }
        )));
        assert!(matches!(
            events.last().map(OperationEvent::event),
            Some(OperationEventKind::Completed { result: terminal }) if terminal == &result
        ));
    }

    #[test]
    fn cancellation_handle_requested_at_atomic_promotion_is_refused() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let consumer = session.subscribe_events().expect("claim event consumer");
        let cancellation = CancellationHandle::new();
        let mut refusal_requested = false;

        let result = execute_with_producer_and_checkpoint_and_cancellation(
            plan(&source, &destination, &workspace),
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::AtomicPromotionStarted {
                    refusal_requested = true;
                    cancellation.cancel();
                }
            },
            &cancellation,
        );

        assert!(refusal_requested);
        assert_eq!(result.state(), JobState::Succeeded);
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
        let events = std::iter::from_fn(|| consumer.try_recv().ok()).collect::<Vec<_>>();
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event.event(),
                    OperationEventKind::CancellationRequested { accepted: false }
                ))
                .count(),
            1
        );
        assert!(!events.iter().any(|event| matches!(
            event.event(),
            OperationEventKind::CancellationRequested { accepted: true }
        )));
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event(), OperationEventKind::Completed { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn progress_reports_staged_source_bytes_when_copy_is_cancelled() {
        let (root, _source, destination, workspace) = fixture();
        let source = root.path().join("large-source.bin");
        let body = vec![0x5a_u8; IO_BUFFER_SIZE * 2 + 37];
        fs::write(&source, &body).expect("write large source");
        let planned = body.len() as u64;
        let session = OperationSession::new();

        let result = execute_with_producer(
            plan(&source, &destination, &workspace),
            &session,
            move |source, stage, session| {
                let mut chunks = 0;
                copy_source_to_stage_with_length_and_checkpoint(
                    source,
                    stage,
                    planned,
                    session,
                    || {
                        chunks += 1;
                        if chunks == 1 {
                            let live = session.current_operation().expect("live progress snapshot");
                            assert_eq!(live.total_bytes(), Some(planned));
                            assert!(
                                live.completed_bytes() > 0 && live.completed_bytes() < planned,
                                "live completed bytes must describe staged bytes: {live:?}"
                            );
                            let _ = session.cancel();
                        }
                    },
                )
            },
        );

        assert_eq!(result.state(), JobState::Cancelled);
        let snapshot = session.current_operation().expect("progress snapshot");
        assert_eq!(snapshot.total_bytes(), Some(planned));
        assert!(
            snapshot.completed_bytes() > 0 && snapshot.completed_bytes() < planned,
            "completed bytes must describe staged bytes: {snapshot:?}"
        );
        assert!(!destination.exists());
        assert_eq!(fs::read(&source).unwrap(), body);
    }

    #[test]
    fn failed_execution_after_full_copy_reports_all_bytes_without_publication() {
        let (_root, source, destination, workspace) = fixture();
        let planned = fs::metadata(&source).expect("source metadata").len();
        let session = OperationSession::new();

        let result = execute_with_producer(
            plan(&source, &destination, &workspace),
            &session,
            |source, stage, session| {
                copy_source_to_stage(source, stage, session)?;
                Err(OperationFailureCode::ValidationFailed)
            },
        );

        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            result.failure().map(OperationFailure::code),
            Some(OperationFailureCode::ValidationFailed)
        );
        assert!(!destination.exists());
        assert_eq!(fs::read(&source).unwrap(), b"operation test source bytes");
        let snapshot = session.current_operation().expect("progress snapshot");
        assert_eq!(snapshot.total_bytes(), Some(planned));
        assert_eq!(
            snapshot.completed_bytes(),
            planned,
            "copy completion is not a publication or verification claim"
        );
    }

    #[test]
    fn busy_admission_does_not_publish_a_terminal_result() {
        let (root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let (paused_sender, paused_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        let active_session = session.clone();
        let active_source = source.clone();
        let active_destination = destination.clone();
        let active_workspace = workspace.clone();

        let worker = std::thread::spawn(move || {
            execute_with_producer_and_checkpoint(
                plan(&active_source, &active_destination, &active_workspace),
                &active_session,
                copy_source_to_stage,
                |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::BeforeAtomicPromotion {
                        paused_sender.send(()).expect("signal paused execution");
                        resume_receiver.recv().expect("wait to resume");
                    }
                },
            )
        });

        paused_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("execution reaches promotion checkpoint");
        let busy_plan = plan(
            &source,
            &root.path().join("busy-destination.bin"),
            &workspace,
        );
        let busy = execute_operation(busy_plan, &session);
        assert_eq!(
            busy.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Busy)
        );
        assert_eq!(session.last_result().expect("terminal state"), None);

        resume_sender.send(()).expect("resume execution");
        let completed = worker.join().expect("execution thread");
        assert_eq!(completed.state(), JobState::Succeeded);
        assert_eq!(
            session.last_result().expect("terminal result"),
            Some(completed)
        );
    }

    #[test]
    fn dropping_consumer_during_execution_does_not_block_completion() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let consumer = session.subscribe_events().expect("claim event consumer");
        let (paused_sender, paused_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        let worker_session = session.clone();
        let worker_source = source.clone();
        let worker_destination = destination.clone();
        let worker_workspace = workspace.clone();

        let worker = std::thread::spawn(move || {
            execute_with_producer_and_checkpoint(
                plan(&worker_source, &worker_destination, &worker_workspace),
                &worker_session,
                copy_source_to_stage,
                |checkpoint| {
                    if checkpoint == ExecutionCheckpoint::BeforeAtomicPromotion {
                        paused_sender.send(()).expect("signal paused execution");
                        resume_receiver.recv().expect("wait to resume");
                    }
                },
            )
        });

        paused_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("execution reaches promotion checkpoint");
        drop(consumer);
        resume_sender.send(()).expect("resume execution");

        let result = worker.join().expect("execution thread");
        assert_eq!(result.state(), JobState::Succeeded);
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
        assert_eq!(
            session.last_result().expect("terminal result"),
            Some(result)
        );
    }

    /// Drains without driving execution, then checks the contracted order and
    /// completion recovery independently of transport consumption.
    fn assert_terminal_transition_events(
        session: &OperationSession,
        consumer: &OperationEventConsumer,
        result: &OperationResult,
        expected: &[OperationMilestone],
    ) -> Vec<OperationEvent> {
        let events = std::iter::from_fn(|| consumer.try_recv().ok()).collect::<Vec<_>>();
        assert!(
            events.len() <= 16,
            "semantic cardinality is input-size independent"
        );
        for (index, event) in events.iter().enumerate() {
            assert_eq!(event.sequence(), index as u64);
        }
        let milestones = events
            .iter()
            .filter_map(|event| match event.event() {
                OperationEventKind::Milestone { milestone } => Some(*milestone),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(milestones, expected);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event(), OperationEventKind::Completed { .. }))
                .count(),
            1
        );
        assert!(
            matches!(events.last().map(OperationEvent::event), Some(OperationEventKind::Completed { result: terminal }) if terminal == result)
        );
        assert_eq!(session.last_result().unwrap(), Some(result.clone()));
        let terminal = events.last().expect("one terminal completion");
        let completion = session
            .last_completion()
            .expect("completion lock")
            .expect("terminal envelope retained");
        assert_eq!(completion.sequence(), terminal.sequence());
        assert_eq!(completion.snapshot(), terminal.snapshot());
        assert_eq!(completion.result(), result);
        assert_eq!(terminal.snapshot().phase(), OperationSessionPhase::Idle);
        assert_eq!(
            terminal.snapshot().status(),
            match result.state() {
                JobState::Succeeded => OperationSessionStatus::Succeeded,
                JobState::CompletedWithIssues => OperationSessionStatus::Failed,
                JobState::Failed => OperationSessionStatus::Failed,
                JobState::Cancelled => OperationSessionStatus::Cancelled,
            }
        );
        for event in &events[..events.len() - 1] {
            let json = serde_json::to_value(event).unwrap();
            assert!(json.get("result").is_none());
            assert!(json.get("artifacts").is_none());
            assert_eq!(
                json["snapshot"]["completed_bytes"],
                event.snapshot().completed_bytes()
            );
        }
        events
    }

    #[test]
    fn failure_emits_typed_transition_before_completion() {
        let (_root, source, destination, workspace) = fixture();
        fs::write(&destination, b"preserve existing destination").unwrap();
        let session = OperationSession::new();
        let consumer = session.subscribe_events().unwrap();
        let result = execute_operation(plan(&source, &destination, &workspace), &session);
        assert_eq!(result.state(), JobState::Failed);
        assert_eq!(
            fs::read(&destination).unwrap(),
            b"preserve existing destination"
        );
        assert_eq!(fs::read(&source).unwrap(), b"operation test source bytes");
        let events = assert_terminal_transition_events(
            &session,
            &consumer,
            &result,
            &[OperationMilestone::Executing, OperationMilestone::Failed],
        );
        let payloads = events
            .iter()
            .map(|e| serde_json::to_value(e.event()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            payloads[payloads.len() - 2],
            serde_json::json!({"event":"failure","code":"destination_conflict"})
        );
    }

    #[test]
    fn cancellation_emits_ordered_transition_before_completion() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let consumer = session.subscribe_events().unwrap();
        let result = execute_with_producer_and_checkpoint(
            plan(&source, &destination, &workspace),
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::SourceLockAcquired {
                    assert!(session.cancel());
                }
            },
        );
        assert_eq!(result.state(), JobState::Cancelled);
        assert!(!destination.exists());
        assert_eq!(fs::read(&source).unwrap(), b"operation test source bytes");
        let events = assert_terminal_transition_events(
            &session,
            &consumer,
            &result,
            &[OperationMilestone::Executing, OperationMilestone::Cancelled],
        );
        let request = events
            .iter()
            .position(|e| {
                matches!(
                    e.event(),
                    OperationEventKind::CancellationRequested { accepted: true }
                )
            })
            .unwrap();
        let cancelled = events
            .iter()
            .position(|e| {
                matches!(
                    e.event(),
                    OperationEventKind::Milestone {
                        milestone: OperationMilestone::Cancelled
                    }
                )
            })
            .unwrap();
        assert!(request < cancelled && cancelled < events.len() - 1);
    }

    #[test]
    fn full_staging_progress_does_not_claim_publication_before_cancel() {
        let (_root, source, destination, workspace) = fixture();
        let total_bytes = fs::metadata(&source).unwrap().len();
        let session = OperationSession::new();
        let consumer = session.subscribe_events().unwrap();
        let result = execute_with_producer_and_checkpoint(
            plan(&source, &destination, &workspace),
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforePromotion {
                    let snapshot = session.current_operation().unwrap();
                    assert_eq!(snapshot.completed_bytes(), total_bytes);
                    assert!(
                        session.cancel(),
                        "cancellation is accepted before promotion"
                    );
                }
            },
        );

        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.failure().map(OperationFailure::code),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(
            result.cleanup_warning().map(OperationFailure::code),
            Some(OperationFailureCode::CleanupIncomplete)
        );
        assert!(!destination.exists());
        let events = assert_terminal_transition_events(
            &session,
            &consumer,
            &result,
            &[
                OperationMilestone::Executing,
                OperationMilestone::Validated,
                OperationMilestone::Cancelled,
                OperationMilestone::CleanupIncomplete,
            ],
        );
        let warning = events
            .iter()
            .position(|event| {
                matches!(
                    event.event(),
                    OperationEventKind::Warning {
                        code: OperationFailureCode::CleanupIncomplete
                    }
                )
            })
            .expect("cleanup warning transition before completion");
        assert_eq!(warning + 1, events.len() - 1);
        let terminal = events.last().unwrap();
        assert_eq!(terminal.snapshot().completed_bytes(), total_bytes);
        assert_eq!(terminal.snapshot().total_bytes(), Some(total_bytes));
        assert_eq!(terminal.snapshot().outcome(), None);
        assert_eq!(
            terminal.snapshot().milestone(),
            Some(OperationMilestone::CleanupIncomplete)
        );
        assert_eq!(
            terminal.snapshot().status(),
            OperationSessionStatus::Cancelled
        );
    }

    #[test]
    fn cleanup_warning_emits_typed_transition_after_publication_before_completion() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let consumer = session.subscribe_events().unwrap();
        // An unrelated entry in the private staging directory prevents safe
        // directory cleanup without changing the validated published bytes.
        let result = execute_with_producer_and_checkpoint(
            plan(&source, &destination, &workspace),
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeAtomicPromotion {
                    let stage = stage_file_in(&workspace);
                    fs::write(stage.parent().unwrap().join("foreign-entry"), b"preserve").unwrap();
                }
            },
        );
        assert_eq!(result.state(), JobState::Succeeded);
        assert_eq!(fs::read(&destination).unwrap(), fs::read(&source).unwrap());
        assert_eq!(
            result.cleanup_warning().map(OperationFailure::code),
            Some(OperationFailureCode::CleanupIncomplete)
        );
        let events = assert_terminal_transition_events(
            &session,
            &consumer,
            &result,
            &[
                OperationMilestone::Executing,
                OperationMilestone::Validated,
                OperationMilestone::Published,
                OperationMilestone::CleanupIncomplete,
            ],
        );
        let payloads = events
            .iter()
            .map(|e| serde_json::to_value(e.event()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            payloads[payloads.len() - 2],
            serde_json::json!({"event":"warning","code":"cleanup_incomplete"})
        );
    }

    #[test]
    fn failure_and_cleanup_warning_emit_in_result_order_before_completion() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();
        let consumer = session.subscribe_events().unwrap();
        let result = execute_with_producer(
            plan(&source, &destination, &workspace),
            &session,
            |source, stage, session| {
                copy_source_to_stage(source, stage, session)?;
                let stage = stage_file_in(&workspace);
                fs::write(stage.parent().unwrap().join("foreign-entry"), b"preserve").unwrap();
                Err(OperationFailureCode::WriteFailed)
            },
        );
        assert_eq!(result.state(), JobState::Failed);
        assert!(!destination.exists());
        let events = assert_terminal_transition_events(
            &session,
            &consumer,
            &result,
            &[
                OperationMilestone::Executing,
                OperationMilestone::Failed,
                OperationMilestone::CleanupIncomplete,
            ],
        );
        let tail = events.iter().rev().take(5).collect::<Vec<_>>();
        assert_eq!(
            serde_json::to_value(tail[3].event()).unwrap(),
            serde_json::json!({"event":"failure","code":"write_failed"})
        );
        assert_eq!(
            serde_json::to_value(tail[1].event()).unwrap(),
            serde_json::json!({"event":"warning","code":"cleanup_incomplete"})
        );
    }

    #[test]
    fn subscription_during_execution_is_refused() {
        let (_root, source, destination, workspace) = fixture();
        let session = OperationSession::new();

        let result = execute_with_producer_and_checkpoint(
            plan(&source, &destination, &workspace),
            &session,
            copy_source_to_stage,
            |checkpoint| {
                if checkpoint == ExecutionCheckpoint::BeforeAtomicPromotion {
                    assert_eq!(
                        session.subscribe_events().unwrap_err(),
                        OperationFailureCode::EventConsumerUnavailable
                    );
                }
            },
        );

        assert_eq!(result.state(), JobState::Succeeded);
    }
}

#[cfg(all(test, target_os = "macos"))]
type CopyPlanningCheckpoint = Box<dyn FnOnce()>;

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static COPY_PLANNING_CHECKPOINT: std::cell::Cell<Option<CopyPlanningCheckpoint>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, target_os = "macos"))]
fn set_copy_planning_checkpoint(checkpoint: impl FnOnce() + 'static) {
    COPY_PLANNING_CHECKPOINT.with(|slot| {
        assert!(slot.replace(Some(Box::new(checkpoint))).is_none());
    });
}

#[cfg(all(test, target_os = "macos"))]
mod copy_planning_signal_tests {
    use super::{
        CopyThroughRequest, OperationError, OperationFailureCode, OperationPlan, plan_copy_through,
        set_copy_planning_checkpoint,
    };
    use crate::engine::Engine;
    use crate::inspection::CancellationHandle;
    use crate::operation::OperationSession;
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, mpsc};
    use std::thread;

    fn plan_while_delivering_signal(
        request: CopyThroughRequest,
        signal: i32,
    ) -> (
        Result<OperationPlan, OperationError>,
        CancellationHandle,
        Vec<signal_hook::SigId>,
    ) {
        let flag = Arc::new(AtomicBool::new(false));
        let interrupt = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&flag))
            .expect("register isolated interrupt flag");
        let terminate =
            signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&flag))
                .expect("register isolated terminate flag");
        let cancellation = CancellationHandle::from_flag(flag.clone());
        let (entered_sender, entered_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        set_copy_planning_checkpoint(move || {
            entered_sender
                .send(())
                .expect("signal thread waits for planner entry");
            resume_receiver
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("signal thread releases the planner");
        });
        let signal_thread = thread::spawn(move || {
            entered_receiver
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("copy planning reaches the synchronized checkpoint");
            signal_hook::low_level::raise(signal).expect("deliver signal during copy planning");
            resume_sender
                .send(())
                .expect("copy planner waits for signal delivery");
        });

        let plan = Engine::new().plan_copy_through(request);
        signal_thread
            .join()
            .expect("signal delivery thread completes");
        assert!(
            cancellation.is_cancelled(),
            "the signal is latched before synchronous planning returns"
        );
        (plan, cancellation, vec![interrupt, terminate])
    }

    fn unregister_signal_actions(actions: Vec<signal_hook::SigId>) {
        for action in actions {
            signal_hook::low_level::unregister(action);
        }
    }

    fn run_case(root: &Path, signal: i32) {
        let source = root.join("source.bin");
        let destination = root.join("destination.bin");
        let workspace = root.join("workspace");
        let source_bytes = b"signal during synchronous copy planning";
        fs::write(&source, source_bytes).expect("write source fixture");

        let (plan, cancellation, actions) = plan_while_delivering_signal(
            CopyThroughRequest::new(&source, &destination, &workspace),
            signal,
        );
        let session = OperationSession::new();
        let result = Engine::new().execute_operation_with_cancellation(
            plan.expect("successful planning preserves its plan"),
            &session,
            cancellation,
        );
        assert_eq!(result.state(), crate::operation::JobState::Cancelled);
        assert_eq!(
            session.last_result().unwrap(),
            Some(result),
            "cancellation before staging still produces the authoritative result"
        );
        assert_eq!(fs::read(&source).unwrap(), source_bytes);
        assert!(!destination.exists());
        assert!(!workspace.exists());
        unregister_signal_actions(actions);

        let later_source = root.join("later-source.bin");
        let later_destination = root.join("later-destination.bin");
        let later_workspace = root.join("later-workspace");
        let later_bytes = b"unrelated later invocation";
        fs::write(&later_source, later_bytes).expect("write later source");
        let later_plan = plan_copy_through(CopyThroughRequest::new(
            &later_source,
            &later_destination,
            &later_workspace,
        ))
        .expect("later planning is independent");
        let later_result = Engine::new().execute_operation_with_cancellation(
            later_plan,
            &OperationSession::new(),
            CancellationHandle::new(),
        );
        assert_eq!(later_result.state(), crate::operation::JobState::Succeeded);
        assert_eq!(fs::read(later_destination).unwrap(), later_bytes);
    }

    fn run_failure_case(root: &Path, signal: i32) {
        let missing = root.join("missing-source.bin");
        let destination = root.join("failed-destination.bin");
        let workspace = root.join("failed-workspace");
        let (plan, cancellation, actions) = plan_while_delivering_signal(
            CopyThroughRequest::new(&missing, &destination, &workspace),
            signal,
        );
        let error = match plan {
            Ok(_) => panic!("planning failure remains authoritative"),
            Err(error) => error,
        };
        assert_eq!(error.code(), OperationFailureCode::SourceUnavailable);
        assert!(cancellation.is_cancelled());
        assert!(!destination.exists());
        assert!(!workspace.exists());
        unregister_signal_actions(actions);
    }

    #[test]
    fn signals_during_synchronous_planning_are_latched_before_the_result_handoff() {
        const CHILD_SIGNAL: &str = "NSCB_TEST_SIGNAL_DURING_COPY_PLANNING";
        if let Some(signal) = std::env::var_os(CHILD_SIGNAL) {
            let signal = signal
                .to_string_lossy()
                .parse::<i32>()
                .expect("test signal number");
            let root = tempfile::tempdir().expect("copy planning signal fixture");
            run_case(root.path(), signal);
            run_failure_case(root.path(), signal);
            return;
        }

        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "operation::copy_planning_signal_tests::signals_during_synchronous_planning_are_latched_before_the_result_handoff",
                    "--nocapture",
                ])
                .env(CHILD_SIGNAL, signal.to_string())
                .output()
                .expect("run planning signal case in an isolated subprocess");
            assert!(
                output.status.success(),
                "signal {signal}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod copy_batch_session_tests {
    use super::{
        CancellationHandle, CopyBatchEventKind, CopyBatchItemResult, CopyBatchRequest,
        CopyBatchResult, CopyBatchSession, CopyBatchSessionPhase, CopyBatchSessionStatus,
        CopyThroughRequest, IO_BUFFER_SIZE, JobState,
        copy_source_to_stage_with_length_and_checkpoint,
        execute_copy_batch_with_checkpoint_and_cancellation, execute_with_producer,
        max_copy_batch_event_count, operation_session_for_batch_item, plan_copy_batch,
        plan_copy_through,
    };
    use fs2::FileExt;
    use std::fs;
    use std::sync::mpsc;

    #[test]
    fn semantic_event_journal_bound_covers_every_transition() {
        assert_eq!(max_copy_batch_event_count(0), Some(5));
        assert_eq!(max_copy_batch_event_count(1), Some(7));
        assert_eq!(max_copy_batch_event_count(2), Some(9));
        assert_eq!(max_copy_batch_event_count(u64::MAX), None);
    }

    #[test]
    fn completing_records_one_late_cancel_refusal_for_repeated_requests() {
        let session = CopyBatchSession::new();
        let consumer = session.subscribe_events_with_capacity(1).unwrap();
        session.admit(&CancellationHandle::new(), 0, 0).unwrap();
        assert!(session.cancel());
        session.begin_completing().unwrap();

        for _ in 0..128 {
            assert!(!session.cancel());
        }
        session.finish(CopyBatchResult {
            state: JobState::Succeeded,
            failure: None,
            items: Vec::new(),
        });

        let mut events = Vec::new();
        while let Ok(event) = consumer.try_recv() {
            events.push(event);
        }
        let cancellation_events = events
            .iter()
            .filter_map(|event| match event.event() {
                CopyBatchEventKind::CancellationRequested { accepted } => Some((
                    event.sequence(),
                    *accepted,
                    event.snapshot().phase(),
                    event.snapshot().status(),
                )),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            cancellation_events,
            vec![
                (
                    1,
                    true,
                    CopyBatchSessionPhase::Running,
                    CopyBatchSessionStatus::CancellationRequested
                ),
                (
                    2,
                    false,
                    CopyBatchSessionPhase::Completing,
                    CopyBatchSessionStatus::CancellationRequested
                )
            ]
        );
        assert!(events.len() <= max_copy_batch_event_count(0).unwrap());
        assert_eq!(
            events.last().map(|event| event.sequence()),
            Some(3),
            "the refusal precedes the one terminal event"
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event(), CopyBatchEventKind::Completed { .. }))
                .count(),
            1
        );
        assert!(matches!(
            events.last().map(|event| event.event()),
            Some(CopyBatchEventKind::Completed { result })
                if result.state() == JobState::Succeeded
        ));
    }

    #[test]
    fn stalled_capacity_one_consumer_does_not_block_progress_or_cancellation() {
        let root = tempfile::tempdir().unwrap();
        let output = root.path().join("output");
        let workspace = root.path().join("workspace");
        let first = root.path().join("first.bin");
        let second = root.path().join("second.bin");
        fs::create_dir(&output).unwrap();
        fs::create_dir(&workspace).unwrap();
        fs::write(&first, b"first copy batch item").unwrap();
        fs::write(&second, b"second copy batch item").unwrap();

        let plan = plan_copy_batch(
            CopyBatchRequest::new(&output, &workspace)
                .with_item(&first, output.join("first.bin"))
                .with_item(&second, output.join("second.bin")),
        )
        .unwrap();
        let session = CopyBatchSession::new();
        let consumer = session.subscribe_events_with_capacity(1).unwrap();
        let worker_session = session.clone();
        let (progress_sender, progress_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        let cancellation = CancellationHandle::new();
        let worker_cancellation = cancellation.clone();
        let worker = std::thread::spawn(move || {
            let mut paused = false;
            execute_copy_batch_with_checkpoint_and_cancellation(
                plan,
                &worker_session,
                worker_cancellation,
                |_| {
                    if !paused {
                        paused = true;
                        progress_sender
                            .send(worker_session.current_operation().unwrap())
                            .unwrap();
                        resume_receiver.recv().unwrap();
                    }
                    Ok(())
                },
            )
        });

        let live = progress_receiver.recv().unwrap();
        assert_eq!(live.progress().completed_items(), 0);
        assert_eq!(
            live.progress().completed_bytes(),
            b"first copy batch item".len() as u64
        );
        assert!(session.cancel());
        resume_sender.send(()).unwrap();

        let execution = worker.join().unwrap();
        assert_eq!(execution.result.state(), JobState::Cancelled);
        assert_eq!(
            fs::read(output.join("first.bin")).unwrap(),
            b"first copy batch item"
        );
        assert!(!output.join("second.bin").exists());
        assert_eq!(
            session
                .current_operation()
                .unwrap()
                .progress()
                .cancelled_items(),
            1
        );

        let events = std::iter::from_fn(|| consumer.try_recv().ok()).collect::<Vec<_>>();
        assert_eq!(
            events.len(),
            6,
            "the journal retains every semantic transition beyond its capacity hint"
        );
        assert!(events.len() <= max_copy_batch_event_count(2).unwrap());
        assert_eq!(
            events
                .iter()
                .map(|event| event.sequence())
                .collect::<Vec<_>>(),
            (0..events.len() as u64).collect::<Vec<_>>()
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event(), CopyBatchEventKind::Completed { .. }))
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event.event(),
                    CopyBatchEventKind::CancellationRequested { accepted: true }
                ))
                .count(),
            1
        );
        assert!(matches!(
            events.last().map(|event| event.event()),
            Some(CopyBatchEventKind::Completed { result })
                if result.state() == JobState::Cancelled
        ));
    }

    #[test]
    fn cancelled_item_event_follows_checkpoint_ack_and_cancellation_precedes_item_completion() {
        let root = tempfile::tempdir().unwrap();
        let output = root.path().join("output");
        let workspace = root.path().join("workspace");
        let source = root.path().join("source.bin");
        let destination = output.join("source.bin");
        fs::create_dir(&output).unwrap();
        fs::create_dir(&workspace).unwrap();
        fs::write(&source, b"cancel while waiting for the destination lock").unwrap();

        let plan = plan_copy_batch(
            CopyBatchRequest::new(&output, &workspace).with_item(&source, &destination),
        )
        .unwrap();
        let lock_path = plan.items[0]
            .operation
            .as_ref()
            .unwrap()
            .publication_snapshot()
            .destination_lock_path()
            .to_path_buf();
        let held_lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)
            .unwrap();
        held_lock.lock_exclusive().unwrap();

        let session = CopyBatchSession::new();
        let consumer = session.subscribe_events_with_capacity(8).unwrap();
        let cancellation = CancellationHandle::new();
        let worker_session = session.clone();
        let worker_cancellation = cancellation.clone();
        let (checkpoint_sender, checkpoint_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            execute_copy_batch_with_checkpoint_and_cancellation(
                plan,
                &worker_session,
                worker_cancellation,
                |checkpoint| {
                    checkpoint_sender.send(checkpoint.item.state()).unwrap();
                    resume_receiver.recv().unwrap();
                    Ok(())
                },
            )
        });

        let mut events = Vec::new();
        loop {
            let event = consumer.recv().expect("batch starts the locked child");
            let item_started = matches!(event.event(), CopyBatchEventKind::ItemStarted { .. });
            events.push(event);
            if item_started {
                break;
            }
        }
        cancellation.cancel();
        let checkpoint_state = checkpoint_receiver
            .recv()
            .expect("cancelled child reaches its durable checkpoint");
        let events_before_ack = events
            .into_iter()
            .chain(std::iter::from_fn(|| consumer.try_recv().ok()))
            .collect::<Vec<_>>();
        let cancellation_before_ack = events_before_ack.iter().any(|event| {
            matches!(
                event.event(),
                CopyBatchEventKind::CancellationRequested { accepted: true }
            )
        });
        let item_completion_before_ack = events_before_ack
            .iter()
            .any(|event| matches!(event.event(), CopyBatchEventKind::ItemCompleted { .. }));
        resume_sender.send(()).unwrap();
        let execution = worker.join().unwrap();
        assert_eq!(checkpoint_state, super::CopyBatchItemState::Cancelled);
        assert!(cancellation_before_ack);
        assert!(!item_completion_before_ack);
        assert_eq!(execution.result.state(), JobState::Cancelled);
        let mut events = events_before_ack;
        events.extend(std::iter::from_fn(|| consumer.try_recv().ok()));

        let cancellation_index = events
            .iter()
            .position(|event| {
                matches!(
                    event.event(),
                    CopyBatchEventKind::CancellationRequested { accepted: true }
                )
            })
            .unwrap();
        let item_completion_index = events
            .iter()
            .position(|event| {
                matches!(
                    event.event(),
                    CopyBatchEventKind::ItemCompleted {
                        state: super::CopyBatchItemState::Cancelled,
                        ..
                    }
                )
            })
            .unwrap();
        assert!(cancellation_index < item_completion_index);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event.event(),
                    CopyBatchEventKind::CancellationRequested { accepted: true }
                ))
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .map(|event| event.sequence())
                .collect::<Vec<_>>(),
            (0..events.len() as u64).collect::<Vec<_>>()
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event(), CopyBatchEventKind::Completed { .. }))
                .count(),
            1
        );
        drop(held_lock);
    }

    #[test]
    fn progress_updates_remain_latest_value_without_semantic_events() {
        let session = CopyBatchSession::new();
        let consumer = session.subscribe_events_with_capacity(1).unwrap();
        session.admit(&CancellationHandle::new(), 1, 100).unwrap();
        session.start_item("progress-item", 100);

        for completed_bytes in [10, 40, 90, 75] {
            session.record_item_progress("progress-item", completed_bytes);
        }

        let snapshot = session.current_operation().unwrap();
        assert_eq!(snapshot.progress().completed_bytes(), 75);
        let events = std::iter::from_fn(|| consumer.try_recv().ok()).collect::<Vec<_>>();
        assert_eq!(events.len(), 2, "progress must not create semantic events");
        assert!(matches!(
            events[0].event(),
            CopyBatchEventKind::Started { total_items: 1, .. }
        ));
        assert!(matches!(
            events[1].event(),
            CopyBatchEventKind::ItemStarted { item_key, .. } if item_key == "progress-item"
        ));
    }

    #[test]
    fn active_copy_progress_mirrors_inner_operation_bytes_before_item_completion() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let workspace = root.path().join("workspace");
        let body = vec![0x5a_u8; IO_BUFFER_SIZE * 2 + 37];
        fs::write(&source, &body).unwrap();
        fs::create_dir(&workspace).unwrap();
        let planned_bytes = u64::try_from(body.len()).unwrap();
        let plan =
            plan_copy_through(CopyThroughRequest::new(&source, &destination, &workspace)).unwrap();
        let session = CopyBatchSession::new();
        session
            .admit(&CancellationHandle::new(), 1, planned_bytes)
            .unwrap();
        session.start_item("item-1", planned_bytes);
        let operation_session = operation_session_for_batch_item(&session, "item-1", planned_bytes);
        let observer_session = session.clone();
        let (progress_sender, progress_receiver) = mpsc::channel();

        let result =
            execute_with_producer(plan, &operation_session, move |source, stage, session| {
                let mut observed = false;
                copy_source_to_stage_with_length_and_checkpoint(
                    source,
                    stage,
                    planned_bytes,
                    session,
                    || {
                        if !observed {
                            observed = true;
                            progress_sender
                                .send(observer_session.current_operation().unwrap())
                                .unwrap();
                        }
                    },
                )
            });

        let live = progress_receiver
            .recv()
            .expect("copy must publish live batch progress");
        assert_eq!(live.progress().current_item_key(), Some("item-1"));
        assert!(live.progress().completed_bytes() > 0);
        assert!(live.progress().completed_bytes() < planned_bytes);
        assert_eq!(
            live.progress().current_item_completed_bytes(),
            live.progress().completed_bytes()
        );
        assert_eq!(live.progress().current_item_total_bytes(), planned_bytes);

        let item = CopyBatchItemResult::from_operation(
            "item-1".to_owned(),
            source.clone(),
            destination.clone(),
            result,
        );
        session.complete_item(&item, planned_bytes).unwrap();
        let completed = session.current_operation().unwrap();
        assert_eq!(completed.progress().completed_bytes(), planned_bytes);
        assert_eq!(completed.progress().current_item_key(), None);
        assert_eq!(completed.progress().current_item_completed_bytes(), 0);
        assert_eq!(fs::read(destination).unwrap(), body);
    }
}
