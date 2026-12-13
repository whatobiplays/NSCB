#[cfg(target_os = "macos")]
use crate::cli_reporting::{ReportingControl, ReportingSession};
use crate::standalone::history::{
    AdmissionInput, AdmissionItem, AdmissionSource, BatchFailedItemsRetryIntent,
    COPY_BATCH_ITEM_PROVENANCE_KIND, COPY_BATCH_ITEM_PROVENANCE_SCHEMA_VERSION,
    ConflictPolicyProvenance, ConflictPolicyRecord, DestinationSelection, HistoryError,
    HistoryStore, JobDetail, JobKind, JobLease, JobSummary, PendingAdmission, PublicationMetadata,
    RetryScope, SubmissionKind, WorkspaceSelection,
};
use crate::standalone::{CopyDestinationSelection, StandaloneConfig};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use nscb::MacosMtpAdapter;
use nscb::{
    CancellationHandle, ConflictPolicy, ContainerProbeError, ContainerProbeErrorCode,
    CopyBatchCheckpointError, CopyBatchEventConsumer, CopyBatchEventKind, CopyBatchPlan,
    CopyBatchRequest, CopyBatchResult, CopyBatchSession, CopyBatchSessionSnapshot,
    CopyThroughRequest, DeviceDiscoveryContext, DeviceDiscoveryError, DeviceDiscoveryErrorCode,
    DeviceDiscoveryHost, DeviceInspection, DeviceSelector, Engine, ExtractionRequest,
    ExtractionSelection, ExtractionSelectors, InputResolutionCapabilities, InputResolutionControl,
    InputResolutionRequest, InputSelection, InputSelectionSource, InspectionErrorCode,
    InspectionHost, InspectionPreflightStatus, InspectionRequest, InspectionResult, JobState,
    LocalSplitTrustStore, NcaContentId, NcaContentType, OperationEventConsumer, OperationEventKind,
    OperationFailureCode, OperationPlan, OperationResult, OperationSession,
    OperationSessionSnapshot, ProgramId, PublicationApplicability, SplitLayout, SplitQualification,
    SplitQualificationKind, SplitRequest, SplitTrustWriter, UnavailableDeviceDiscoveryHost,
    VerificationErrorCode, VerificationProfile, VerificationRequest, XciTrimRequest,
};
use serde::Serialize;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const EXIT_SUCCESS: i32 = 0;
const EXIT_USAGE: i32 = 2;
const EXIT_INPUT: i32 = 3;
const EXIT_CONFLICT: i32 = 4;
const EXIT_PROVIDER_DEVICE: i32 = 5;
const EXIT_CANCELLED: i32 = 6;
const DEVICE_INVOCATION_DEADLINE: Duration = Duration::from_secs(60);
const EXIT_INTERNAL: i32 = 7;
const EXIT_COMPLETED_WITH_ISSUES: i32 = 8;
const EXTRACTION_USAGE: &str = concat!(
    "Usage: nscb extract --source NCA|NSP [--keys FILE] [--output-directory NEW_DIR] (--all | SELECTORS) [--json | --jsonl]\n",
    "Selectors: [--program-id 16-HEX-DIGITS] [--title-id 16-HEX-DIGITS] [--nca-content-id 32-HEX-DIGITS]\n",
    "           [--nca-type program|control | --role program|control]\n",
    "           [--partition 0..3]... [--path RELATIVE_PATH]...\n",
    "Use --all or at least one selector. Different selector dimensions combine with AND; repeated partition and path values combine with OR."
);

#[cfg(test)]
mod extraction_cli_contract_tests {
    use super::run;
    use nscb::Engine;
    use std::ffi::OsString;

    #[test]
    fn extract_missing_input_emits_one_machine_readable_failure() {
        let root = tempfile::tempdir().expect("create extraction CLI fixture");
        let source = root.path().join("missing.nca");
        let key_file = root.path().join("missing.keys");
        let destination = root.path().join("bundle");
        let args = vec![
            OsString::from("extract"),
            OsString::from("--source"),
            source.into_os_string(),
            OsString::from("--keys"),
            key_file.into_os_string(),
            OsString::from("--output-directory"),
            destination.clone().into_os_string(),
            OsString::from("--all"),
            OsString::from("--json"),
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit_code = run(&args, &Engine::new(), &mut stdout, &mut stderr);

        assert_eq!(exit_code, 3);
        let document: serde_json::Value =
            serde_json::from_slice(&stdout).expect("one JSON document");
        assert_eq!(document["kind"], "error");
        assert!(document["error"]["code"].is_string());
        assert!(!destination.exists());
        assert!(stderr.is_empty());
    }
}

#[cfg(test)]
mod extraction_cli_parser_tests {
    use super::parse_extraction;
    use nscb::{ExtractionSelection, NcaContentId, NcaContentType, ProgramId};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_typed_selectors_and_repeated_partition_and_path_values() {
        let invocation = parse_extraction(&args(&[
            "extract",
            "--source",
            "program.nca",
            "--keys",
            "prod.keys",
            "--output-directory",
            "bundle",
            "--program-id",
            "0102030405060708",
            "--title-id",
            "0100123456789abc",
            "--nca-content-id",
            "00112233445566778899aabbccddeeff",
            "--nca-type",
            "program",
            "--partition",
            "0",
            "--partition",
            "3",
            "--path",
            "main.npdm",
            "--path",
            "romfs/data.bin",
            "--jsonl",
        ]))
        .expect("valid extraction selector invocation");

        assert_eq!(invocation.source, PathBuf::from("program.nca"));
        assert_eq!(invocation.key_file, Some(PathBuf::from("prod.keys")));
        assert_eq!(invocation.output_directory, Some(PathBuf::from("bundle")));
        assert!(invocation.jsonl);
        assert!(!invocation.json);
        let ExtractionSelection::Selectors(selectors) = invocation.selection else {
            panic!("expected explicit selectors");
        };
        assert_eq!(
            selectors.program_id(),
            Some(ProgramId::from_u64(0x0102_0304_0506_0708))
        );
        assert_eq!(
            selectors.title_id(),
            Some(ProgramId::from_u64(0x0100_1234_5678_9abc))
        );
        assert_eq!(
            selectors.nca_content_id(),
            Some(
                NcaContentId::from_hex("00112233445566778899aabbccddeeff")
                    .expect("valid NCA ContentId")
            )
        );
        assert_eq!(selectors.nca_type(), Some(NcaContentType::Program));
        assert_eq!(selectors.partitions(), &[0, 3]);
        assert_eq!(
            selectors.paths(),
            &[String::from("main.npdm"), String::from("romfs/data.bin")]
        );
    }

    #[test]
    fn accepts_control_role_and_nca_type_selectors() {
        for option in ["--role", "--nca-type"] {
            let invocation = parse_extraction(&args(&[
                "extract",
                "--source",
                "control.nca",
                option,
                "control",
            ]))
            .expect("Control selector must be accepted");
            let ExtractionSelection::Selectors(selectors) = invocation.selection else {
                panic!("expected typed selectors");
            };
            assert_eq!(selectors.nca_type(), Some(NcaContentType::Control));
        }
    }

    #[test]
    fn accepts_all_only_without_selector_values() {
        let invocation = parse_extraction(&args(&["extract", "--source", "program.nca", "--all"]))
            .expect("valid full-tree invocation");
        assert!(matches!(invocation.selection, ExtractionSelection::All));

        assert!(
            parse_extraction(&args(&[
                "extract",
                "--source",
                "program.nca",
                "--all",
                "--partition",
                "0",
            ]))
            .is_err()
        );
    }

    #[test]
    fn requires_exactly_one_selection_mode() {
        assert!(parse_extraction(&args(&["extract", "--source", "program.nca"])).is_err());
        assert!(
            parse_extraction(&args(&[
                "extract",
                "--source",
                "program.nca",
                "--all",
                "--all",
            ]))
            .is_err()
        );
    }

    #[test]
    fn rejects_invalid_or_repeated_program_ids_and_role_dimensions() {
        for program_id in ["00000000000000G0", "000000000000000"] {
            assert!(
                parse_extraction(&args(&[
                    "extract",
                    "--source",
                    "program.nca",
                    "--program-id",
                    program_id,
                ]))
                .is_err()
            );
        }

        assert!(
            parse_extraction(&args(&[
                "extract",
                "--source",
                "program.nca",
                "--program-id",
                "0000000000000001",
                "--program-id",
                "0000000000000002",
            ]))
            .is_err()
        );
        assert!(
            parse_extraction(&args(&[
                "extract",
                "--source",
                "program.nca",
                "--nca-type",
                "program",
                "--role",
                "program",
            ]))
            .is_err()
        );
    }

    #[test]
    fn rejects_malformed_or_repeated_qualified_identity_selectors() {
        for (option, value) in [
            ("--title-id", "0100123456789abg"),
            ("--title-id", "0100123456789ab"),
            ("--nca-content-id", "00112233445566778899aabbccddeefg"),
            ("--nca-content-id", "00112233445566778899aabbccddeef"),
        ] {
            assert!(
                parse_extraction(&args(&[
                    "extract",
                    "--source",
                    "package.nsp",
                    option,
                    value
                ]))
                .is_err()
            );
        }
        for (option, first, second) in [
            ("--title-id", "0100123456789abc", "0100123456789abd"),
            (
                "--nca-content-id",
                "00112233445566778899aabbccddeeff",
                "10112233445566778899aabbccddeeff",
            ),
        ] {
            assert!(
                parse_extraction(&args(&[
                    "extract",
                    "--source",
                    "package.nsp",
                    option,
                    first,
                    option,
                    second,
                ]))
                .is_err()
            );
        }
    }

    #[test]
    fn rejects_out_of_range_partitions_unknown_roles_and_conflicting_output_modes() {
        for partition in ["4", "-1", "03"] {
            assert!(
                parse_extraction(&args(&[
                    "extract",
                    "--source",
                    "program.nca",
                    "--partition",
                    partition,
                ]))
                .is_err()
            );
        }

        assert!(
            parse_extraction(&args(&[
                "extract",
                "--source",
                "program.nca",
                "--role",
                "data",
            ]))
            .is_err()
        );
        assert!(
            parse_extraction(&args(&[
                "extract",
                "--source",
                "program.nca",
                "--all",
                "--json",
                "--jsonl",
            ]))
            .is_err()
        );
    }

    #[test]
    fn implicit_destination_appends_suffix_only_for_a_portable_bundle_leaf() {
        let parent = PathBuf::from("output");
        assert_eq!(
            super::implicit_extraction_destination(Path::new("Game.nca"), &parent),
            parent.join("Game.nca.extracted")
        );
        for source in ["Bad File.nca", "bad@name.nca", "CON.nca"] {
            assert_eq!(
                super::implicit_extraction_destination(Path::new(source), &parent),
                parent.join("nca-extracted")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn implicit_destination_falls_back_for_a_non_utf8_source_name() {
        use std::os::unix::ffi::OsStringExt;

        let source = PathBuf::from(std::ffi::OsString::from_vec(b"game-\xff.nca".to_vec()));
        assert_eq!(
            super::implicit_extraction_destination(&source, Path::new("output")),
            PathBuf::from("output/nca-extracted")
        );
    }
}

#[derive(Serialize)]
struct SuccessDocument<'a, T> {
    schema_version: u8,
    kind: &'static str,
    nscb_version: &'static str,
    result: &'a T,
}

#[cfg(test)]
mod inspection_cli_tests {
    use super::{parse_inspection, run};
    use nscb::Engine;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[cfg(unix)]
    #[test]
    fn inspection_signal_guard_reaches_the_execution_boundary() {
        const CHILD_SIGNAL: &str = "NSCB_TEST_INSPECTION_EXECUTION_SIGNAL";
        if let Ok(signal) = std::env::var(CHILD_SIGNAL) {
            let signal = signal.parse::<i32>().expect("test signal number");
            assert!([signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM].contains(&signal));
            super::INSPECTION_EXECUTION_CHECKPOINT.set(Some(Box::new(move |handle| {
                let handle = handle.expect("inspection has an invocation cancellation handle");
                assert!(!handle.is_cancelled());
                signal_hook::low_level::raise(signal).expect("deliver isolated test signal");
                assert!(
                    handle.is_cancelled(),
                    "inspection signal action was unregistered before execution"
                );
            })));
            let root = tempfile::tempdir().expect("inspection signal fixture");
            let invocation = vec![
                OsString::from("inspect"),
                root.path().join("missing-input.nca").into_os_string(),
                OsString::from("--keys"),
                root.path().join("missing-keys").into_os_string(),
                OsString::from("--cache-dir"),
                root.path().join("cache").into_os_string(),
                OsString::from("--json"),
            ];
            // The checkpoint observes the same shared flag passed to the host,
            // before prerequisite validation. No provider or key material is used.
            assert_eq!(
                run(
                    &invocation,
                    &Engine::new(),
                    &mut Vec::new(),
                    &mut Vec::new()
                ),
                3
            );
            assert!(super::INSPECTION_EXECUTION_CHECKPOINT.take().is_none());
            assert!(!root.path().join("cache").exists());
            return;
        }
        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "cli::inspection_cli_tests::inspection_signal_guard_reaches_the_execution_boundary", "--nocapture"])
                .env(CHILD_SIGNAL, signal.to_string())
                .output()
                .expect("run isolated signal test");
            assert!(
                output.status.success(),
                "signal {signal}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        }
    }

    #[test]
    fn inspection_parser_requires_one_input_and_accepts_optional_keys() {
        assert!(parse_inspection(&args(&["inspect"])).is_err());
        let implicit = parse_inspection(&args(&["inspect", "input.nca"])).unwrap();
        assert!(implicit.key_file.is_none());
        assert!(
            parse_inspection(&args(&[
                "inspect",
                "input.nca",
                "--keys",
                "prod.keys",
                "extra.nca"
            ]))
            .is_err()
        );
        let parsed = parse_inspection(&args(&[
            "inspect",
            "input.nca",
            "--keys",
            "prod.keys",
            "--cache-dir",
            "cache",
            "--allow-download",
            "--preflight",
            "--json",
        ]))
        .unwrap();
        assert!(parsed.allow_download);
        assert!(parsed.preflight);
        assert!(parsed.json);
        assert_eq!(parsed.key_file.as_deref(), Some(Path::new("prod.keys")));

        for values in [
            &["inspect", "input.nca", "--keys"][..],
            &["inspect", "input.nca", "--cache-dir"][..],
            &["inspect", "input.nca", "--keys", "--json"][..],
            &["inspect", "input.nca", "--cache-dir", "--json"][..],
        ] {
            assert!(parse_inspection(&args(values)).is_err(), "{values:?}");
        }
    }

    #[test]
    fn inspection_key_resolution_prefers_explicit_then_configured_then_home_default() {
        let home = PathBuf::from("/fixture/home");
        assert_eq!(
            super::resolve_inspection_key_file(
                Some(PathBuf::from("/explicit/prod.keys")),
                Some(PathBuf::from("/configured/prod.keys")),
                Some(home.clone()),
            )
            .unwrap(),
            PathBuf::from("/explicit/prod.keys")
        );
        assert_eq!(
            super::resolve_inspection_key_file(
                None,
                Some(PathBuf::from("/configured/prod.keys")),
                Some(home.clone()),
            )
            .unwrap(),
            PathBuf::from("/configured/prod.keys")
        );
        assert_eq!(
            super::resolve_inspection_key_file(None, None, Some(home)).unwrap(),
            PathBuf::from("/fixture/home/.switch/prod.keys")
        );
        assert_eq!(
            super::resolve_inspection_key_file(None, None, None).unwrap_err(),
            nscb::InspectionErrorCode::InvalidKeyPath
        );
    }

    #[test]
    fn configured_key_selection_precedes_home_without_requiring_file_existence() {
        let configured = PathBuf::from("/fixture/configured-missing.keys");
        assert_eq!(
            super::resolve_inspection_key_file(
                None,
                Some(configured.clone()),
                Some(PathBuf::from("/fixture/home")),
            )
            .unwrap(),
            configured
        );
    }

    #[test]
    fn shared_cli_key_file_resolver_preserves_explicit_and_home_defaults() {
        let home = PathBuf::from("/fixture/home");
        assert_eq!(
            super::resolve_cli_key_file(
                Some(PathBuf::from("/explicit/prod.keys")),
                None,
                Some(home.clone()),
            )
            .unwrap(),
            PathBuf::from("/explicit/prod.keys")
        );
        assert_eq!(
            super::resolve_cli_key_file(None, None, Some(home.clone())).unwrap(),
            home.join(".switch").join("prod.keys")
        );
        assert!(super::resolve_cli_key_file(None, None, None).is_err());
    }

    #[test]
    fn inspection_home_uses_home_on_all_platforms() {
        assert_eq!(
            super::resolve_home_directory(
                Some(PathBuf::from("/Users/tester")),
                Some(PathBuf::from("C:/Users/tester")),
                false,
            ),
            Some(PathBuf::from("/Users/tester"))
        );
    }

    #[test]
    fn inspection_home_uses_userprofile_as_a_windows_fallback() {
        assert_eq!(
            super::resolve_home_directory(None, Some(PathBuf::from("C:/Users/tester")), true,)
                .unwrap(),
            PathBuf::from("C:/Users/tester")
        );
    }

    #[test]
    fn inspection_home_prefers_home_over_windows_userprofile() {
        assert_eq!(
            super::resolve_home_directory(
                Some(PathBuf::from("/Users/tester")),
                Some(PathBuf::from("C:/Users/tester")),
                true,
            )
            .unwrap(),
            PathBuf::from("/Users/tester")
        );
    }

    #[test]
    fn inspection_home_is_missing_on_non_windows_without_home() {
        assert_eq!(
            super::resolve_home_directory(None, Some(PathBuf::from("C:/Users/tester")), false),
            None
        );
    }

    #[test]
    fn inspect_usage_is_human_readable_without_json() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run(
            &args(&["inspect"]),
            &Engine::new(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, 2);
        assert!(stdout.is_empty());
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("nscb inspect <path> [--keys <path>]")
        );
    }

    #[test]
    fn inspect_usage_is_sanitized_json_when_requested() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run(
            &args(&["inspect", "--json"]),
            &Engine::new(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, 2);
        assert!(stderr.is_empty());
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["kind"], "error");
        assert_eq!(document["error"]["code"], "usage_error");
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn missing_input_is_reported_as_a_localized_prerequisite_failure() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run(
            &args(&[
                "inspect",
                "/definitely/missing/input.nca",
                "--keys",
                "/definitely/missing/prod.keys",
                "--cache-dir",
                "/tmp/nscb-inspection-test-cache",
            ]),
            &Engine::new(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, 3);
        assert!(stdout.is_empty());
        let message = String::from_utf8(stderr).unwrap();
        assert!(message.contains("content input could not be read"));
        assert!(!message.contains("/definitely/missing"));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn unqualified_target_is_reported_without_disclosing_input_or_key_paths() {
        let input = "/definitely/missing/input.nca";
        let keys = "/definitely/missing/prod.keys";
        let engine = Engine::new();
        let invocation = [
            "inspect",
            input,
            "--keys",
            keys,
            "--cache-dir",
            "/tmp/nscb-inspection-test-cache",
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run(&args(&invocation), &engine, &mut stdout, &mut stderr);

        assert_eq!(exit, 3);
        assert!(stdout.is_empty());
        let message = String::from_utf8(stderr).unwrap();
        assert!(
            message
                .contains("NSTool v1.9.2 is not qualified for NCA inspection on this host target.")
        );
        assert!(!message.contains(input));
        assert!(!message.contains(keys));

        let json_invocation = [
            "inspect",
            input,
            "--keys",
            keys,
            "--cache-dir",
            "/tmp/nscb-inspection-test-cache",
            "--json",
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run(&args(&json_invocation), &engine, &mut stdout, &mut stderr);

        assert_eq!(exit, 3);
        assert!(stderr.is_empty());
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["kind"], "error");
        assert_eq!(document["error"]["code"], "provider_unqualified_target");
        let output = String::from_utf8(stdout).unwrap();
        assert!(!output.contains(input));
        assert!(!output.contains(keys));
    }

    #[test]
    fn input_unavailable_error_uses_localized_prerequisite_exit_class() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = super::emit_inspection_error(
            &mut stdout,
            &mut stderr,
            nscb::InspectionErrorCode::InputUnavailable,
            false,
        );

        assert_eq!(exit, 3);
        assert!(stdout.is_empty());
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "The content input could not be read.\n"
        );
    }

    #[test]
    fn verification_error_renderer_preserves_conflict_cancelled_and_internal_exits() {
        for (code, expected) in [
            (
                nscb::VerificationErrorCode::InputChangedDuringVerification,
                4,
            ),
            (nscb::VerificationErrorCode::Cancelled, 6),
            (nscb::VerificationErrorCode::InternalIo, 7),
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                super::emit_verification_error(&mut stdout, &mut stderr, code, true),
                expected
            );
            assert!(!stdout.is_empty());
            assert!(stderr.is_empty());
        }
    }
}

#[derive(Serialize)]
struct ErrorDocument {
    schema_version: u8,
    kind: &'static str,
    nscb_version: &'static str,
    error: ErrorDetail,
}

#[derive(Serialize)]
struct ErrorDetail {
    code: &'static str,
}

/// A validated command line invocation shared by the `probe` and `recognize`
/// subcommands: the target path, whether JSON output was requested, and which
/// subcommand selects the operation.
struct CliInvocation {
    path: PathBuf,
    json: bool,
    recognize: bool,
}

/// Adapts typed Container Probe requests and errors to the stable CLI contract.
#[cfg(test)]
pub(crate) fn run(
    args: &[OsString],
    engine: &Engine,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    #[cfg(target_os = "macos")]
    {
        run_with_control(
            args,
            engine,
            &UnavailableDeviceDiscoveryHost,
            None,
            stdout,
            stderr,
            None,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        run_with_control(
            args,
            engine,
            &UnavailableDeviceDiscoveryHost,
            None,
            stdout,
            stderr,
        )
    }
}

#[cfg(test)]
fn run_with_device_host(
    args: &[OsString],
    engine: &Engine,
    device_host: &dyn DeviceCommandHost,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    #[cfg(target_os = "macos")]
    {
        run_with_control(args, engine, device_host, None, stdout, stderr, None)
    }
    #[cfg(not(target_os = "macos"))]
    {
        run_with_control(args, engine, device_host, None, stdout, stderr)
    }
}

pub(crate) fn run_split_finalization_if_requested(
    args: &[OsString],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Option<i32> {
    args.first()
        .is_some_and(|argument| argument == OsStr::new("finalize-split-set"))
        .then(|| run_split_finalization_command(args, stdout, stderr))
}

fn split_finalization_error_document(
    code: &str,
    manifest_consistency_verified: bool,
) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "kind": "split_finalization.error",
        "error": {
            "code": code,
            "manifest_consistency": if manifest_consistency_verified {
                "verified"
            } else {
                "not_established"
            },
            "source_backed_completeness": "not_established",
            "consumer_interoperability": "not_established"
        }
    })
}

#[cfg(test)]
mod split_finalization_cli_contract_tests {
    use super::{run_split_finalization_command, split_finalization_error_document};
    use std::ffi::OsString;

    #[test]
    fn finalization_usage_uses_localized_resource() {
        let args = [OsString::from("finalize-split-set")];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_split_finalization_command(&args, &mut stdout, &mut stderr);

        assert_eq!(exit, super::EXIT_USAGE);
        assert!(stdout.is_empty());
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "Usage: nscb finalize-split-set <canonical-directory> [--json]\n"
        );
    }

    #[test]
    fn finalization_input_error_uses_localized_resource() {
        let directory = tempfile::tempdir().unwrap();
        let args = [
            OsString::from("finalize-split-set"),
            directory.path().as_os_str().to_owned(),
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_split_finalization_command(&args, &mut stdout, &mut stderr);

        assert_eq!(exit, super::EXIT_INPUT);
        assert!(stdout.is_empty());
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "Manifest consistency: not established\nSource-backed completeness: not established\nConsumer interoperability: not established\nError: invalid_split_set\n"
        );
    }

    #[test]
    fn verified_attribute_failures_keep_manifest_evidence_and_open_claims() {
        for code in [
            "attribute_read_failed",
            "attribute_set_failed",
            "attribute_readback_failed",
        ] {
            let document = split_finalization_error_document(code, true);

            assert_eq!(document["kind"], "split_finalization.error");
            assert_eq!(document["error"]["code"], code);
            assert_eq!(document["error"]["manifest_consistency"], "verified");
            assert_eq!(
                document["error"]["source_backed_completeness"],
                "not_established"
            );
            assert_eq!(
                document["error"]["consumer_interoperability"],
                "not_established"
            );
        }
    }
}

pub(crate) fn run_split_finalization_command(
    args: &[OsString],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let mut directory = None;
    let mut json = false;
    for argument in args.iter().skip(1) {
        if argument == OsStr::new("--json") {
            if json {
                return emit_split_finalization_usage(stdout, stderr, true);
            }
            json = true;
        } else if argument.to_string_lossy().starts_with('-') {
            // Prefix a relative path with `./` when its name begins with a dash.
            return emit_split_finalization_usage(stdout, stderr, json);
        } else if directory.is_none() {
            directory = Some(PathBuf::from(argument));
        } else {
            return emit_split_finalization_usage(stdout, stderr, json);
        }
    }
    let Some(directory) = directory else {
        return emit_split_finalization_usage(stdout, stderr, json);
    };

    match nscb::split_finalization::finalize_split_directory(directory) {
        Ok(status) => {
            let finalized = matches!(
                status,
                nscb::split_finalization::SplitArchiveAttributeStatus::Set
                    | nscb::split_finalization::SplitArchiveAttributeStatus::AlreadySet
            );
            if json {
                let document = serde_json::json!({
                    "schema_version": 1,
                    "kind": "split_finalization.result",
                    "result": {
                        "manifest_consistency": "verified",
                        "source_backed_completeness": "not_established",
                        "archive_attribute": status.as_str(),
                        "archive_attribute_readback": if finalized { "verified" } else { "not_available" },
                        "platform_capability": status.platform_capability(),
                        "consumer_interoperability": "not_established"
                    }
                });
                if serde_json::to_writer(&mut *stdout, &document).is_err()
                    || writeln!(stdout).is_err()
                {
                    return EXIT_INTERNAL;
                }
            } else if writeln!(
                stdout,
                "manifest consistency: verified\nsource-backed completeness: not established\narchive attribute: {}\nplatform capability: {}\nconsumer interoperability: not established",
                status.as_str(),
                status.platform_capability()
            )
            .is_err()
            {
                return EXIT_INTERNAL;
            }
            if finalized {
                EXIT_SUCCESS
            } else {
                EXIT_COMPLETED_WITH_ISSUES
            }
        }
        Err(error) => {
            let exit = match error.code() {
                nscb::split_finalization::SplitFinalizationErrorCode::InvalidSplitSet
                | nscb::split_finalization::SplitFinalizationErrorCode::DestinationChanged => {
                    EXIT_INPUT
                }
                nscb::split_finalization::SplitFinalizationErrorCode::AttributeReadFailed
                | nscb::split_finalization::SplitFinalizationErrorCode::AttributeSetFailed
                | nscb::split_finalization::SplitFinalizationErrorCode::AttributeReadbackFailed => {
                    EXIT_COMPLETED_WITH_ISSUES
                }
                _ => EXIT_COMPLETED_WITH_ISSUES,
            };
            if json {
                let document = split_finalization_error_document(
                    error.code().as_str(),
                    error.manifest_consistency_verified(),
                );
                if serde_json::to_writer(&mut *stdout, &document).is_err()
                    || writeln!(stdout).is_err()
                {
                    return EXIT_INTERNAL;
                }
            } else if writeln!(
                stderr,
                "{}",
                crate::localization::english::split_finalization_error(
                    if error.manifest_consistency_verified() {
                        "verified"
                    } else {
                        "not established"
                    },
                    error.code().as_str(),
                )
            )
            .is_err()
            {
                return EXIT_INTERNAL;
            }
            exit
        }
    }
}

fn emit_split_finalization_usage(
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    json: bool,
) -> i32 {
    if json {
        emit_error(stdout, "usage_error", EXIT_USAGE)
    } else if writeln!(
        stderr,
        "{}",
        crate::localization::english::split_finalization_usage()
    )
    .is_ok()
    {
        EXIT_USAGE
    } else {
        EXIT_INTERNAL
    }
}

pub(crate) fn run_with_standalone_config(
    args: &[OsString],
    engine: &Engine,
    config: &StandaloneConfig,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let device_host = MacosMtpAdapter::new();
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    let device_host = UnavailableDeviceDiscoveryHost;
    #[cfg(target_os = "macos")]
    {
        run_with_control(
            args,
            engine,
            &device_host,
            Some(config),
            stdout,
            stderr,
            None,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        run_with_control(args, engine, &device_host, Some(config), stdout, stderr)
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn run_with_reporting_and_standalone_config(
    args: &[OsString],
    engine: &Engine,
    config: &StandaloneConfig,
    reporting: &mut ReportingSession,
) -> i32 {
    let control = reporting.control();
    let (stdout, stderr) = reporting.writers();
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let device_host = MacosMtpAdapter::new();
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    let device_host = UnavailableDeviceDiscoveryHost;
    run_with_control(
        args,
        engine,
        &device_host,
        Some(config),
        stdout,
        stderr,
        Some(&control),
    )
}

pub(crate) fn is_copy_command(args: &[OsString]) -> bool {
    args.first()
        .is_some_and(|argument| argument == OsStr::new("copy"))
}

fn is_xci_trim_command(args: &[OsString]) -> bool {
    args.first()
        .is_some_and(|argument| argument == OsStr::new("xci-trim"))
}

pub(crate) fn is_copy_batch_command(args: &[OsString]) -> bool {
    args.first()
        .is_some_and(|argument| argument == OsStr::new("copy-batch"))
}

fn is_split_command(args: &[OsString]) -> bool {
    args.first()
        .is_some_and(|argument| argument == OsStr::new("split"))
}

/// Reports machine output requested before the positional delimiter.
///
/// Parsing normally supplies the authoritative mode. This fallback is used
/// only when parsing fails and the CLI must still choose the diagnostic stream.
fn machine_output_requested_before_delimiter(args: &[OsString]) -> bool {
    args.iter()
        .take_while(|argument| argument.as_os_str() != OsStr::new("--"))
        .any(|argument| argument == OsStr::new("--json") || argument == OsStr::new("--jsonl"))
}

#[cfg(target_os = "macos")]
pub(crate) fn requires_reporting_session(args: &[OsString]) -> bool {
    is_copy_command(args)
        || is_copy_batch_command(args)
        || is_split_command(args)
        || is_xci_trim_command(args)
        || args.first().is_some_and(|argument| {
            argument == OsStr::new("xci-to-nsp")
                || argument == OsStr::new("xci-to-xcz")
                || argument == OsStr::new("xcz-to-xci")
                || argument == OsStr::new("nsp-to-nsz")
                || argument == OsStr::new("nsz-to-nsp")
        })
        || (args
            .first()
            .is_some_and(|argument| argument == OsStr::new("jobs"))
            && args
                .get(1)
                .is_some_and(|argument| argument == OsStr::new("retry")))
}

fn run_with_control(
    args: &[OsString],
    engine: &Engine,
    device_host: &dyn DeviceCommandHost,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    if let Some(exit) = run_split_finalization_if_requested(args, stdout, stderr) {
        return exit;
    }
    if args
        .first()
        .is_some_and(|argument| argument == OsStr::new("device"))
    {
        return run_device_command(args, engine, device_host, stdout, stderr);
    }
    if args
        .first()
        .is_some_and(|argument| argument == OsStr::new("extract"))
    {
        return run_extraction(args, engine, standalone, stdout, stderr);
    }
    if args
        .first()
        .is_some_and(|argument| argument == OsStr::new("jobs"))
    {
        return run_jobs_command(
            args,
            engine,
            standalone,
            stdout,
            stderr,
            #[cfg(target_os = "macos")]
            reporting,
        );
    }
    if is_xci_trim_command(args) {
        #[cfg(target_os = "macos")]
        {
            return run_xci_trim_impl(args, engine, standalone, stdout, stderr, reporting);
        }
        #[cfg(not(target_os = "macos"))]
        {
            return run_xci_trim_impl(args, engine, standalone, stdout, stderr);
        }
    }
    if is_copy_command(args) {
        #[cfg(target_os = "macos")]
        {
            return run_copy_with_control(args, engine, standalone, stdout, stderr, reporting);
        }
        #[cfg(not(target_os = "macos"))]
        {
            return run_copy_with_standalone_config(args, engine, standalone, stdout, stderr);
        }
    }
    if is_copy_batch_command(args) {
        #[cfg(target_os = "macos")]
        {
            return run_copy_batch_with_control(
                args, engine, standalone, stdout, stderr, reporting,
            );
        }
        #[cfg(not(target_os = "macos"))]
        {
            return run_copy_batch(args, engine, standalone, stdout, stderr);
        }
    }

    if args.first().is_some_and(|argument| {
        argument == OsStr::new("multi-content-build")
            || argument == OsStr::new("multi-content-split")
            || argument == OsStr::new("repack")
            || argument == OsStr::new("xci-to-nsp")
            || argument == OsStr::new("xci-to-xcz")
            || argument == OsStr::new("xcz-to-xci")
            || argument == OsStr::new("nsp-to-nsz")
            || argument == OsStr::new("nsz-to-nsp")
    }) {
        return run_multi_content_command(args, engine, standalone, stdout, stderr);
    }

    if is_split_command(args) {
        #[cfg(target_os = "macos")]
        {
            return run_split_with_control(args, engine, standalone, stdout, stderr, reporting);
        }
        #[cfg(not(target_os = "macos"))]
        {
            return run_split_with_standalone_config(args, engine, standalone, stdout, stderr);
        }
    }

    if args
        .first()
        .is_some_and(|argument| argument == OsStr::new("inspect"))
    {
        return run_inspection(args, engine, standalone, stdout, stderr);
    }

    if args
        .first()
        .is_some_and(|argument| argument == OsStr::new("resolve"))
    {
        return run_input_resolution(args, engine, stdout, stderr);
    }

    if args
        .first()
        .is_some_and(|argument| argument == OsStr::new("verify"))
    {
        return run_verification(args, engine, standalone, stdout, stderr);
    }

    let json_requested = args.iter().any(|argument| argument == OsStr::new("--json"));
    let parsed = match parse(args) {
        Ok(parsed) => parsed,
        Err(()) => {
            if json_requested {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            return if writeln!(
                stderr,
                "{}",
                if args
                    .first()
                    .is_some_and(|arg| arg == OsStr::new("recognize"))
                {
                    crate::localization::english::recognition_usage()
                } else {
                    crate::localization::english::usage()
                }
            )
            .is_ok()
            {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
    };

    if parsed.recognize {
        return run_recognition(parsed, engine, stdout, stderr);
    }
    match engine.probe_container(nscb::ContainerProbeRequest::new(parsed.path)) {
        Ok(result) if parsed.json => {
            let document = SuccessDocument {
                schema_version: 1,
                kind: "container_probe.result",
                nscb_version: env!("CARGO_PKG_VERSION"),
                result: &result,
            };
            if write_json(&document, stdout) {
                EXIT_SUCCESS
            } else {
                report_output_failure(stderr)
            }
        }
        Ok(result) => {
            let message =
                crate::localization::english::success(result.entries.len(), result.payload_offset);
            if writeln!(stdout, "{message}").is_ok() {
                EXIT_SUCCESS
            } else {
                report_output_failure(stderr)
            }
        }
        Err(error) if parsed.json => emit_error(stdout, error.code().as_str(), exit_for(&error)),
        Err(error) => {
            let code = exit_for(&error);
            if writeln!(
                stderr,
                "{}",
                crate::localization::english::error_message(error.code())
            )
            .is_err()
            {
                EXIT_INTERNAL
            } else {
                code
            }
        }
    }
}

struct DeviceCommandInspection {
    result: Result<DeviceInspection, DeviceDiscoveryError>,
    diagnostics: Vec<String>,
}

trait DeviceCommandHost: DeviceDiscoveryHost {
    fn inspect_selected(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
        _include_diagnostics: bool,
    ) -> DeviceCommandInspection;
}

impl DeviceCommandHost for UnavailableDeviceDiscoveryHost {
    fn inspect_selected(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
        _include_diagnostics: bool,
    ) -> DeviceCommandInspection {
        DeviceCommandInspection {
            result: engine.inspect_device_with_context(self, selector, context),
            diagnostics: Vec::new(),
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl DeviceCommandHost for MacosMtpAdapter {
    fn inspect_selected(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
        include_diagnostics: bool,
    ) -> DeviceCommandInspection {
        let (result, diagnostics) =
            self.inspect_selected_with_diagnostics(engine, selector, context, include_diagnostics);
        DeviceCommandInspection {
            result,
            diagnostics,
        }
    }
}

enum DeviceCommandAction {
    List,
    Inspect(DeviceSelector),
}

struct DeviceCommandInvocation {
    action: DeviceCommandAction,
    json: bool,
    diagnostics: bool,
}

#[derive(Clone, Copy)]
enum DeviceCommandParseError {
    Usage,
    InvalidSelector,
}

fn parse_device_command(
    args: &[OsString],
) -> Result<DeviceCommandInvocation, DeviceCommandParseError> {
    let action = match args.get(1).and_then(|argument| argument.to_str()) {
        Some("list") => 0,
        Some("inspect") => 1,
        _ => return Err(DeviceCommandParseError::Usage),
    };
    let mut json = false;
    let mut diagnostics = false;
    let mut selector = None;
    let mut index = 2;
    while index < args.len() {
        if args[index] == OsStr::new("--json") {
            if json {
                return Err(DeviceCommandParseError::Usage);
            }
            json = true;
            index += 1;
            continue;
        }
        if args[index] == OsStr::new("--diagnostics") && action == 1 && !diagnostics {
            diagnostics = true;
            index += 1;
            continue;
        }
        if args[index] == OsStr::new("--device") && action == 1 && selector.is_none() {
            let Some(value_argument) = args.get(index + 1) else {
                return Err(DeviceCommandParseError::Usage);
            };
            let Some(value) = value_argument.to_str() else {
                return Err(DeviceCommandParseError::InvalidSelector);
            };
            selector = Some(
                DeviceSelector::parse(value.to_owned())
                    .map_err(|_| DeviceCommandParseError::InvalidSelector)?,
            );
            index += 2;
            continue;
        }
        return Err(DeviceCommandParseError::Usage);
    }

    let action = match (action, selector) {
        (0, None) => DeviceCommandAction::List,
        (1, Some(selector)) => DeviceCommandAction::Inspect(selector),
        _ => return Err(DeviceCommandParseError::Usage),
    };
    Ok(DeviceCommandInvocation {
        action,
        json,
        diagnostics,
    })
}

fn run_device_command(
    args: &[OsString],
    engine: &Engine,
    host: &dyn DeviceCommandHost,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let json_requested = args.iter().any(|argument| argument == OsStr::new("--json"));
    let invocation = match parse_device_command(args) {
        Ok(invocation) => invocation,
        Err(DeviceCommandParseError::Usage) if json_requested => {
            return emit_error(stdout, "usage_error", EXIT_USAGE);
        }
        Err(DeviceCommandParseError::Usage) => {
            return if writeln!(stderr, "{}", crate::localization::english::device_usage()).is_ok() {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
        Err(DeviceCommandParseError::InvalidSelector) => {
            return emit_device_error(
                DeviceDiscoveryErrorCode::InvalidSelector,
                json_requested,
                stdout,
                stderr,
            );
        }
    };

    let cancellation = match scoped_cancellation() {
        Ok(cancellation) => cancellation,
        Err(_) => {
            return emit_device_error(
                DeviceDiscoveryErrorCode::DiscoveryFailed,
                invocation.json,
                stdout,
                stderr,
            );
        }
    };
    let context = DeviceDiscoveryContext::new(
        cancellation.handle(),
        Instant::now() + DEVICE_INVOCATION_DEADLINE,
    );

    match invocation.action {
        DeviceCommandAction::List => match engine.discover_devices_with_context(host, &context) {
            Ok(devices) if invocation.json => {
                let document = SuccessDocument {
                    schema_version: 1,
                    kind: "device.list.result",
                    nscb_version: env!("CARGO_PKG_VERSION"),
                    result: &devices,
                };
                if write_json(&document, stdout) {
                    EXIT_SUCCESS
                } else {
                    report_output_failure(stderr)
                }
            }
            Ok(devices) => {
                let output = crate::localization::english::device_list(&devices);
                if write_copy_record(stdout, &output) {
                    EXIT_SUCCESS
                } else {
                    report_output_failure(stderr)
                }
            }
            Err(error) => emit_device_error(error.code(), invocation.json, stdout, stderr),
        },
        DeviceCommandAction::Inspect(selector) => {
            let attempt =
                host.inspect_selected(engine, &selector, &context, invocation.diagnostics);
            if invocation.diagnostics && !write_device_diagnostics(&attempt.diagnostics, stderr) {
                return EXIT_INTERNAL;
            }
            match attempt.result {
                Ok(inspection) if invocation.json => {
                    let document = SuccessDocument {
                        schema_version: 1,
                        kind: "device.inspect.result",
                        nscb_version: env!("CARGO_PKG_VERSION"),
                        result: &inspection,
                    };
                    if write_json(&document, stdout) {
                        EXIT_SUCCESS
                    } else {
                        report_output_failure(stderr)
                    }
                }
                Ok(inspection) => {
                    let output = crate::localization::english::device_inspection(&inspection);
                    if write_copy_record(stdout, &output) {
                        EXIT_SUCCESS
                    } else {
                        report_output_failure(stderr)
                    }
                }
                Err(error) => emit_device_error(error.code(), invocation.json, stdout, stderr),
            }
        }
    }
}

fn write_device_diagnostics(lines: &[String], stderr: &mut dyn Write) -> bool {
    lines
        .iter()
        .all(|line| writeln!(stderr, "device diagnostic: {line}").is_ok())
}

fn emit_device_error(
    code: DeviceDiscoveryErrorCode,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let exit_class = exit_for_device_error(code);
    if json {
        return emit_error(stdout, code.as_str(), exit_class);
    }
    if writeln!(
        stderr,
        "{}",
        crate::localization::english::device_error(code)
    )
    .is_ok()
    {
        exit_class
    } else {
        EXIT_INTERNAL
    }
}

fn exit_for_device_error(code: DeviceDiscoveryErrorCode) -> i32 {
    use DeviceDiscoveryErrorCode as Code;
    match code {
        Code::AdapterUnavailable
        | Code::DiscoveryFailed
        | Code::PermissionDenied
        | Code::DriverUnavailable
        | Code::PrerequisiteUnavailable
        | Code::ProbeUnavailable => EXIT_PROVIDER_DEVICE,
        Code::Cancelled => EXIT_CANCELLED,
        Code::AmbiguousIdentity
        | Code::HostChanged
        | Code::ConnectionChanged
        | Code::DeviceChanged
        | Code::ResponderChanged
        | Code::ResponderContinuityUnknown
        | Code::TransportChanged
        | Code::ProtocolChanged
        | Code::EvidenceChanged
        | Code::CapabilityChanged
        | Code::DeviceNotFound => EXIT_CONFLICT,
        Code::InvalidSelector | Code::CapabilityNotQualified => EXIT_INPUT,
    }
}

#[cfg(test)]
mod device_cli_contract_tests {
    use super::{
        EXIT_CANCELLED, EXIT_PROVIDER_DEVICE, exit_for_device_error, run_with_device_host,
    };
    use nscb::{
        CapabilityEvidence, CapabilityEvidenceKind, ConnectionIdentity, DeviceAdapterError,
        DeviceCapability, DeviceDiscoveryErrorCode, DeviceDiscoveryHost, DeviceIdentityEvidence,
        DeviceObservation, DeviceProtocol, DeviceSelector, DeviceTransportKind, Engine,
        EvidenceProvenance, ResponderIdentity, ResponderInstanceIdentity, StableIdentityProof,
        TransportIdentity,
    };
    use serde_json::Value;
    use std::ffi::OsString;
    use std::io::{self, Write};

    struct FakeHost(Result<Vec<DeviceObservation>, DeviceAdapterError>);

    impl DeviceDiscoveryHost for FakeHost {
        fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
            self.0.clone()
        }

        fn discover_with_context(
            &self,
            context: &nscb::DeviceDiscoveryContext<'_>,
        ) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
            if context.is_cancelled() {
                Err(DeviceAdapterError::Cancelled)
            } else {
                self.0.clone()
            }
        }
    }

    impl super::DeviceCommandHost for FakeHost {
        fn inspect_selected(
            &self,
            engine: &Engine,
            selector: &DeviceSelector,
            context: &nscb::DeviceDiscoveryContext<'_>,
            include_diagnostics: bool,
        ) -> super::DeviceCommandInspection {
            super::DeviceCommandInspection {
                result: engine.inspect_device_with_context(self, selector, context),
                diagnostics: if include_diagnostics {
                    vec!["test=sanitized".to_owned()]
                } else {
                    Vec::new()
                },
            }
        }
    }

    fn fake_host() -> FakeHost {
        FakeHost(Ok(vec![DeviceObservation::new(
            DeviceIdentityEvidence::stable(
                DeviceSelector::parse("fixture-device").unwrap(),
                StableIdentityProof::SyntheticFixture,
            ),
            ConnectionIdentity::new("fixture-connection"),
            ResponderIdentity::new("Fixture responder", Some("test-label".to_owned())),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "fixture-transport"),
            DeviceProtocol::Mtp,
            vec![CapabilityEvidence::new(
                DeviceCapability::Installation,
                CapabilityEvidenceKind::ProbeAcknowledged,
                EvidenceProvenance::Synthetic,
            )],
            ResponderInstanceIdentity::new("fixture-instance"),
        )]))
    }

    #[test]
    fn device_inspect_accepts_opt_in_diagnostics_flag() {
        let parsed = super::parse_device_command(&args(&[
            "device",
            "inspect",
            "--device",
            "fixture-device",
            "--diagnostics",
        ]));

        assert!(parsed.is_ok());
    }

    #[test]
    fn diagnostics_are_written_to_stderr_without_changing_json_stdout() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_with_device_host(
            &args(&[
                "device",
                "inspect",
                "--device",
                "fixture-device",
                "--json",
                "--diagnostics",
            ]),
            &Engine::new(),
            &fake_host(),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 0);
        assert!(String::from_utf8_lossy(&stderr).contains("device diagnostic: test=sanitized"));
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["kind"], "device.inspect.result");
        assert!(!String::from_utf8_lossy(&stdout).contains("test=sanitized"));
    }

    #[test]
    fn diagnostics_flag_is_rejected_for_device_listing() {
        let parsed = super::parse_device_command(&args(&["device", "list", "--diagnostics"]));
        assert!(parsed.is_err());
    }

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[cfg(unix)]
    fn non_utf8_selector_argument() -> OsString {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![0xff])
    }

    #[cfg(windows)]
    fn non_utf8_selector_argument() -> OsString {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0xd800])
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("injected device CLI output failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn fake_device_list_uses_the_cli_runner_and_json_envelope() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&["device", "list", "--json"]),
            &Engine::new(),
            &fake_host(),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["kind"], "device.list.result");
        assert_eq!(document["schema_version"], 1);
        assert_eq!(document["result"][0]["selector"], "fixture-device");
        assert!(document["result"][0].get("responder_continuity").is_none());
        assert_eq!(
            document["result"][0]["capabilities"]["responder_continuity"],
            "known"
        );
        assert_eq!(
            document["result"][0]["capabilities"]["assessments"][0]["state"],
            "qualified"
        );
        assert_eq!(
            document["result"][0]["capabilities"]["assessments"][0]["provenance"],
            "synthetic"
        );
        assert!(
            !String::from_utf8(stdout)
                .unwrap()
                .contains("fixture-instance")
        );
    }

    #[test]
    fn unknown_responder_continuity_is_additive_json_state_and_conflict_error() {
        let host = FakeHost(Ok(vec![DeviceObservation::new(
            DeviceIdentityEvidence::stable(
                DeviceSelector::parse("fixture-device").unwrap(),
                StableIdentityProof::SyntheticFixture,
            ),
            ConnectionIdentity::new("fixture-connection"),
            ResponderIdentity::new("Fixture responder", Some("test-label".to_owned())),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "fixture-transport"),
            DeviceProtocol::Mtp,
            vec![CapabilityEvidence::new(
                DeviceCapability::Installation,
                CapabilityEvidenceKind::ProbeAcknowledged,
                EvidenceProvenance::Synthetic,
            )],
            ResponderInstanceIdentity::new(""),
        )]));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&["device", "list", "--json"]),
            &Engine::new(),
            &host,
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["schema_version"], 1);
        assert!(document["result"][0].get("responder_continuity").is_none());
        assert_eq!(
            document["result"][0]["capabilities"]["responder_continuity"],
            "unknown"
        );
        assert_eq!(
            document["result"][0]["capabilities"]["assessments"][0]["state"],
            "observed"
        );
        assert!(
            !String::from_utf8(stdout)
                .unwrap()
                .contains("fixture-instance")
        );
        assert_eq!(
            exit_for_device_error(DeviceDiscoveryErrorCode::ResponderContinuityUnknown),
            4
        );

        let mut human_stdout = Vec::new();
        let mut human_stderr = Vec::new();
        let human_exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "fixture-device"]),
            &Engine::new(),
            &host,
            &mut human_stdout,
            &mut human_stderr,
        );
        assert_eq!(human_exit, 0);
        assert!(human_stderr.is_empty());
        assert!(
            String::from_utf8(human_stdout)
                .unwrap()
                .contains("responder continuity is unknown")
        );

        let mut inspection_stdout = Vec::new();
        let mut inspection_stderr = Vec::new();
        let inspection_exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "fixture-device", "--json"]),
            &Engine::new(),
            &host,
            &mut inspection_stdout,
            &mut inspection_stderr,
        );
        assert_eq!(inspection_exit, 0);
        assert!(inspection_stderr.is_empty());
        let inspection: Value = serde_json::from_slice(&inspection_stdout).unwrap();
        assert!(inspection["result"].get("responder_continuity").is_none());
        assert_eq!(
            inspection["result"]["capabilities"]["responder_continuity"],
            "unknown"
        );
    }

    #[test]
    fn fake_device_inspection_uses_parser_dispatch_and_localized_human_output() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "fixture-device"]),
            &Engine::new(),
            &fake_host(),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        let output = String::from_utf8(stdout).unwrap();
        assert!(output.contains("fixture-device"));
        assert!(output.contains("Fixture responder (test-label)"));
        assert!(output.contains("responder continuity is known"));
        assert!(output.contains("installation: qualified (synthetic evidence)"));
        assert!(output.contains("storage transfer: unknown"));
    }

    #[test]
    fn cancelled_discovery_keeps_exit_class_six() {
        let host = FakeHost(Err(DeviceAdapterError::Cancelled));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&["device", "list", "--json"]),
            &Engine::new(),
            &host,
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 6);
        assert!(stderr.is_empty());
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["error"]["code"], "cancelled");
    }

    #[test]
    fn invalid_device_selector_uses_input_exit_class() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "bad\nselector", "--json"]),
            &Engine::new(),
            &fake_host(),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 3);
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["error"]["code"], "invalid_selector");
    }

    #[test]
    fn fake_device_list_localizes_human_output_and_empty_results() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_with_device_host(
            &args(&["device", "list"]),
            &Engine::new(),
            &fake_host(),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        let output = String::from_utf8(stdout).unwrap();
        assert!(output.contains(
            "Device fixture-device: stable identity; responder continuity is known; MTP over USB."
        ));
        assert!(output.contains("installation: qualified (synthetic evidence)"));

        let mut stdout = Vec::new();
        let exit = run_with_device_host(
            &args(&["device", "list", "--json"]),
            &Engine::new(),
            &FakeHost(Ok(Vec::new())),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, 0);
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["result"], serde_json::json!([]));
    }

    #[test]
    fn missing_device_uses_conflict_exit_class_four() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "missing-device", "--json"]),
            &Engine::new(),
            &FakeHost(Ok(Vec::new())),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 4);
        assert!(stderr.is_empty());
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["error"]["code"], "device_not_found");
    }

    #[test]
    fn provider_and_cancellation_errors_keep_their_exit_classes() {
        assert_eq!(
            exit_for_device_error(DeviceDiscoveryErrorCode::AdapterUnavailable),
            EXIT_PROVIDER_DEVICE,
        );
        assert_eq!(
            exit_for_device_error(DeviceDiscoveryErrorCode::Cancelled),
            EXIT_CANCELLED,
        );
    }

    #[test]
    fn option_like_selector_uses_invalid_selector_exit_class() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "--json"]),
            &Engine::new(),
            &fake_host(),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 3);
        assert!(stderr.is_empty());
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["error"]["code"], "invalid_selector");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn non_utf8_selector_uses_invalid_selector_exit_class() {
        let mut command = args(&["device", "inspect", "--device"]);
        command.push(non_utf8_selector_argument());
        command.push(OsString::from("--json"));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &command,
            &Engine::new(),
            &fake_host(),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 3);
        assert!(stderr.is_empty());
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["error"]["code"], "invalid_selector");
    }

    #[test]
    fn unicode_selector_round_trips_through_inspection_command() {
        let selector = "é".repeat(128);
        let observation = DeviceObservation::new(
            DeviceIdentityEvidence::stable(
                DeviceSelector::parse(selector.clone()).unwrap(),
                StableIdentityProof::SyntheticFixture,
            ),
            ConnectionIdentity::new("utf8-connection"),
            ResponderIdentity::new("DBI", Some("fixture-version".to_owned())),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "utf8-transport"),
            DeviceProtocol::Mtp,
            vec![CapabilityEvidence::new(
                DeviceCapability::Installation,
                CapabilityEvidenceKind::ProbeAcknowledged,
                EvidenceProvenance::Synthetic,
            )],
            ResponderInstanceIdentity::new("utf8-responder-instance"),
        );
        let host = FakeHost(Ok(vec![observation]));
        let values = ["device", "inspect", "--device", selector.as_str(), "--json"];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&values),
            &Engine::new(),
            &host,
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        let output = String::from_utf8(stdout).unwrap();
        assert!(output.contains(&selector));
    }

    #[test]
    fn global_help_lists_device_commands_and_adapter_status() {
        let help = crate::localization::english::global_help();

        assert!(help.contains("nscb device list [--json]"));
        assert!(help.contains("nscb device inspect --device <selector> [--json]"));
        assert!(help.contains("Native discovery adapters are unavailable in this build."));
    }

    #[test]
    fn duplicate_selectors_are_not_advertised_as_selectable() {
        let first = fake_host().0.unwrap().remove(0);
        let duplicate = DeviceObservation::new(
            DeviceIdentityEvidence::stable(
                DeviceSelector::parse("fixture-device").unwrap(),
                StableIdentityProof::SyntheticFixture,
            ),
            ConnectionIdentity::new("second-connection"),
            ResponderIdentity::new("Other responder", None),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "second-transport"),
            DeviceProtocol::Mtp,
            Vec::new(),
            ResponderInstanceIdentity::new("fixture-instance"),
        );
        let host = FakeHost(Ok(vec![first, duplicate]));

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_with_device_host(
            &args(&["device", "list", "--json"]),
            &Engine::new(),
            &host,
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 0);
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        for device in document["result"].as_array().unwrap() {
            assert!(device["selector"].is_null());
            assert_eq!(device["identity"], "ambiguous");
        }

        let mut stdout = Vec::new();
        let exit = run_with_device_host(
            &args(&["device", "list"]),
            &Engine::new(),
            &host,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, 0);
        let output = String::from_utf8(stdout).unwrap();
        assert!(!output.contains("Device fixture-device"));
        assert!(output.contains("ambiguous identity"));
    }

    #[test]
    fn human_output_preserves_selector_and_responder_placeholder_text() {
        let selector_text = "{identity} {protocol} {responder}";
        let host = FakeHost(Ok(vec![DeviceObservation::new(
            DeviceIdentityEvidence::stable(
                DeviceSelector::parse(selector_text).unwrap(),
                StableIdentityProof::SyntheticFixture,
            ),
            ConnectionIdentity::new("placeholder-connection"),
            ResponderIdentity::new("Responder {protocol}", Some("{transport}".to_owned())),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "placeholder-transport"),
            DeviceProtocol::Mtp,
            vec![CapabilityEvidence::new(
                DeviceCapability::Installation,
                CapabilityEvidenceKind::ProbeAcknowledged,
                EvidenceProvenance::Synthetic,
            )],
            ResponderInstanceIdentity::new("fixture-instance"),
        )]));

        let mut listed = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_with_device_host(
                &args(&["device", "list"]),
                &Engine::new(),
                &host,
                &mut listed,
                &mut stderr,
            ),
            0
        );
        assert!(String::from_utf8(listed).unwrap().contains(selector_text));

        let mut inspected = Vec::new();
        assert_eq!(
            run_with_device_host(
                &args(&["device", "inspect", "--device", selector_text]),
                &Engine::new(),
                &host,
                &mut inspected,
                &mut stderr,
            ),
            0
        );
        let output = String::from_utf8(inspected).unwrap();
        assert!(output.contains(selector_text));
        assert!(output.contains("Responder {protocol} ({transport})"));
        assert!(output.contains("(synthetic evidence)"));
    }

    #[test]
    fn fake_device_inspection_serializes_through_the_shared_runner() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "fixture-device", "--json"]),
            &Engine::new(),
            &fake_host(),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["kind"], "device.inspect.result");
        assert_eq!(document["result"]["selector"], "fixture-device");
        assert_eq!(document["result"]["responder"]["version"], "test-label");
    }

    #[test]
    fn malformed_device_commands_use_the_usage_contract() {
        let malformed = [
            vec!["device", "unknown", "--json"],
            vec!["device", "list", "--device", "fixture-device", "--json"],
            vec!["device", "inspect", "--json"],
            vec![
                "device",
                "inspect",
                "--device",
                "fixture-device",
                "--device",
                "other",
                "--json",
            ],
            vec!["device", "list", "--json", "--json"],
            vec!["device", "list", "extra", "--json"],
        ];
        for values in malformed {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = run_with_device_host(
                &args(&values),
                &Engine::new(),
                &fake_host(),
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(exit, 2, "{values:?}");
            assert!(stderr.is_empty(), "{values:?}");
            let document: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(document["error"]["code"], "usage_error", "{values:?}");
        }

        let mut stderr = Vec::new();
        let exit = run_with_device_host(
            &args(&["device", "inspect"]),
            &Engine::new(),
            &fake_host(),
            &mut Vec::new(),
            &mut stderr,
        );
        assert_eq!(exit, 2);
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("nscb device inspect --device <selector>")
        );

        let mut stderr = Vec::new();
        let exit = run_with_device_host(
            &args(&["device", "inspect", "--device"]),
            &Engine::new(),
            &fake_host(),
            &mut Vec::new(),
            &mut stderr,
        );
        assert_eq!(exit, 2);
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("nscb device inspect --device <selector>")
        );
    }

    #[test]
    fn ambiguous_selection_uses_conflict_exit_class() {
        let first = fake_host().0.unwrap().remove(0);
        let duplicate = DeviceObservation::new(
            DeviceIdentityEvidence::stable(
                DeviceSelector::parse("fixture-device").unwrap(),
                StableIdentityProof::SyntheticFixture,
            ),
            ConnectionIdentity::new("second-connection"),
            ResponderIdentity::new("Other responder", None),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "second-transport"),
            DeviceProtocol::Mtp,
            Vec::new(),
            ResponderInstanceIdentity::new("fixture-instance"),
        );
        let host = FakeHost(Ok(vec![first, duplicate]));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "fixture-device", "--json"]),
            &Engine::new(),
            &host,
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 4);
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["error"]["code"], "ambiguous_identity");
    }

    #[test]
    fn provider_error_is_actionable_and_output_failures_remain_internal() {
        let mut stderr = Vec::new();
        let exit = run_with_device_host(
            &args(&["device", "list"]),
            &Engine::new(),
            &FakeHost(Err(DeviceAdapterError::PermissionDenied)),
            &mut Vec::new(),
            &mut stderr,
        );
        assert_eq!(exit, 5);
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("Grant access and retry")
        );

        let exit = run_with_device_host(
            &args(&["device", "list"]),
            &Engine::new(),
            &fake_host(),
            &mut FailingWriter,
            &mut Vec::new(),
        );
        assert_eq!(exit, 7);

        let exit = run_with_device_host(
            &args(&["device", "list", "--json"]),
            &Engine::new(),
            &FakeHost(Err(DeviceAdapterError::AdapterUnavailable)),
            &mut FailingWriter,
            &mut Vec::new(),
        );
        assert_eq!(exit, 7);
    }

    #[test]
    fn all_device_output_failure_paths_keep_internal_exit_class() {
        let mut stderr = Vec::new();
        let exit = run_with_device_host(
            &args(&["device", "list", "--json"]),
            &Engine::new(),
            &fake_host(),
            &mut FailingWriter,
            &mut stderr,
        );
        assert_eq!(exit, 7);
        assert!(!stderr.is_empty());

        let mut stderr = Vec::new();
        let exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "fixture-device", "--json"]),
            &Engine::new(),
            &fake_host(),
            &mut FailingWriter,
            &mut stderr,
        );
        assert_eq!(exit, 7);
        assert!(!stderr.is_empty());

        let exit = run_with_device_host(
            &args(&["device", "inspect", "--device", "fixture-device"]),
            &Engine::new(),
            &fake_host(),
            &mut FailingWriter,
            &mut Vec::new(),
        );
        assert_eq!(exit, 7);

        let exit = run_with_device_host(
            &args(&["device", "inspect"]),
            &Engine::new(),
            &fake_host(),
            &mut Vec::new(),
            &mut FailingWriter,
        );
        assert_eq!(exit, 7);

        let exit = run_with_device_host(
            &args(&["device", "list"]),
            &Engine::new(),
            &FakeHost(Err(DeviceAdapterError::AdapterUnavailable)),
            &mut Vec::new(),
            &mut FailingWriter,
        );
        assert_eq!(exit, 7);
    }
}

enum MultiContentInvocation {
    Build {
        sources: Vec<PathBuf>,
        destination: PathBuf,
        workspace: PathBuf,
        profile: nscb::MultiContentProfile,
        key_file: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        json: bool,
        jsonl: bool,
    },
    Split {
        source: PathBuf,
        destination_directory: PathBuf,
        workspace: PathBuf,
        profile: nscb::MultiContentProfile,
        key_file: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        json: bool,
        jsonl: bool,
    },
    /// Rebuilds a complete standalone Program manifest into a PFS0 with one Program NCA.
    Repack {
        manifest: PathBuf,
        destination: PathBuf,
        workspace: PathBuf,
        key_file: PathBuf,
        conflict_policy: ConflictPolicy,
        json: bool,
        jsonl: bool,
    },
    XciToNsp {
        source: PathBuf,
        destination: PathBuf,
        workspace: PathBuf,
        key_file: PathBuf,
        conflict_policy: ConflictPolicy,
        json: bool,
        jsonl: bool,
    },
    XciToXcz {
        source: PathBuf,
        destination: PathBuf,
        workspace: PathBuf,
        key_file: PathBuf,
        conflict_policy: ConflictPolicy,
        compression: nscb::NszCompression,
        json: bool,
        jsonl: bool,
    },
    XczToXci {
        source: PathBuf,
        destination: PathBuf,
        workspace: PathBuf,
        key_file: PathBuf,
        conflict_policy: ConflictPolicy,
        json: bool,
        jsonl: bool,
    },
    NspToNsz {
        source: PathBuf,
        destination: PathBuf,
        workspace: PathBuf,
        key_file: PathBuf,
        conflict_policy: ConflictPolicy,
        compression: nscb::NszCompression,
        json: bool,
        jsonl: bool,
    },
    NszToNsp {
        source: PathBuf,
        destination: PathBuf,
        workspace: PathBuf,
        key_file: PathBuf,
        conflict_policy: ConflictPolicy,
        json: bool,
        jsonl: bool,
    },
}

#[derive(Serialize)]
struct MultiContentJobDocument<'a> {
    schema_version: u8,
    kind: &'static str,
    nscb_version: &'static str,
    plan: &'a nscb::OperationPlanSnapshot,
    session: OperationSessionSnapshot,
    result: &'a OperationResult,
}

#[derive(Serialize)]
struct MultiContentEventDocument<'a> {
    schema_version: u8,
    kind: &'static str,
    nscb_version: &'static str,
    sequence: u64,
    snapshot: OperationSessionSnapshot,
    #[serde(flatten)]
    event: &'a OperationEventKind,
}

fn parse_multi_content_invocation(args: &[OsString]) -> Result<MultiContentInvocation, ()> {
    let command = args.first().and_then(|value| value.to_str()).ok_or(())?;
    let is_build = command == "multi-content-build";
    let is_split = command == "multi-content-split";
    let is_repack = command == "repack";
    let is_xci_to_nsp = command == "xci-to-nsp";
    let is_xci_to_xcz = command == "xci-to-xcz";
    let is_xcz_to_xci = command == "xcz-to-xci";
    let is_xci_xcz_conversion = is_xci_to_nsp || is_xci_to_xcz || is_xcz_to_xci;
    let is_nsp_to_nsz = command == "nsp-to-nsz";
    let is_nsz_to_nsp = command == "nsz-to-nsp";
    let is_nsp_nsz = is_nsp_to_nsz || is_nsz_to_nsp;
    let is_compression = is_nsp_to_nsz || is_xci_to_xcz;
    if !is_build && !is_split && !is_repack && !is_xci_xcz_conversion && !is_nsp_nsz {
        return Err(());
    }

    let mut sources = Vec::new();
    let mut manifest = None;
    let mut destination = None;
    let mut destination_directory = None;
    let mut key_file = None;
    let mut profile = nscb::MultiContentProfile::ProgramOnly;
    let mut profile_seen = false;
    let mut workspace = None;
    let mut conflict_policy = ConflictPolicy::Fail;
    let mut conflict_policy_seen = false;
    let mut compression = nscb::NszCompression::default();
    let mut compression_option_seen = false;
    let mut json = false;
    let mut jsonl = false;
    let mut index = 1;
    while index < args.len() {
        let option = args[index].to_str().ok_or(())?;
        index += 1;
        match option {
            "--source" | "--manifest" | "--output" | "--output-directory" | "--workspace"
            | "--keys" | "--key-file" | "--profile" | "--conflict-policy" | "--preset"
            | "--level" => {
                let value = args.get(index).ok_or(())?;
                if value.is_empty() {
                    return Err(());
                }
                index += 1;
                match option {
                    "--source" => sources.push(PathBuf::from(value)),
                    "--manifest" if is_repack && manifest.is_none() => {
                        manifest = Some(PathBuf::from(value));
                    }
                    "--output"
                        if (is_build || is_repack || is_xci_xcz_conversion || is_nsp_nsz)
                            && destination.is_none() =>
                    {
                        destination = Some(PathBuf::from(value));
                    }
                    "--output-directory" if !is_build && destination_directory.is_none() => {
                        destination_directory = Some(PathBuf::from(value));
                    }
                    "--keys"
                        if (is_build || is_split || is_xci_xcz_conversion || is_nsp_nsz)
                            && key_file.is_none() =>
                    {
                        key_file = Some(PathBuf::from(value));
                    }
                    "--key-file" if is_repack && key_file.is_none() => {
                        key_file = Some(PathBuf::from(value));
                    }
                    "--profile" if (is_build || is_split) && !profile_seen => {
                        profile_seen = true;
                        profile = match value.to_str().ok_or(())? {
                            "program-only" => nscb::MultiContentProfile::ProgramOnly,
                            "rights-free-base-application-v1" => {
                                nscb::MultiContentProfile::RightsFreeBaseApplicationV1
                            }
                            _ => return Err(()),
                        };
                    }
                    "--workspace" if workspace.is_none() => {
                        workspace = Some(PathBuf::from(value));
                    }
                    "--conflict-policy" if !conflict_policy_seen => {
                        conflict_policy_seen = true;
                        conflict_policy = match value.to_str().ok_or(())? {
                            "fail" => ConflictPolicy::Fail,
                            "replace" => ConflictPolicy::Replace,
                            "skip" => ConflictPolicy::Skip,
                            _ => return Err(()),
                        };
                    }
                    "--preset" if is_compression && !compression_option_seen => {
                        compression_option_seen = true;
                        compression = match value.to_str().ok_or(())? {
                            "fast" => nscb::NszCompression::Fast,
                            "balanced" => nscb::NszCompression::Balanced,
                            "maximum" => nscb::NszCompression::Maximum,
                            _ => return Err(()),
                        };
                    }
                    "--level" if is_compression && !compression_option_seen => {
                        compression_option_seen = true;
                        let level = value.to_str().ok_or(())?.parse::<i32>().map_err(|_| ())?;
                        compression = nscb::NszCompression::Level(level);
                        if !(1..=19).contains(&level) {
                            return Err(());
                        }
                    }
                    _ => return Err(()),
                }
            }
            "--json" if !json && !jsonl => json = true,
            "--jsonl" if !json && !jsonl => jsonl = true,
            _ => return Err(()),
        }
    }

    let workspace = workspace.ok_or(())?;
    if is_build {
        if sources.is_empty()
            || destination_directory.is_some()
            || (key_file.is_some() && profile == nscb::MultiContentProfile::ProgramOnly)
        {
            return Err(());
        }
        Ok(MultiContentInvocation::Build {
            sources,
            destination: destination.ok_or(())?,
            workspace,
            profile,
            key_file,
            conflict_policy,
            json,
            jsonl,
        })
    } else if is_split {
        if sources.len() != 1
            || destination.is_some()
            || (key_file.is_some() && profile == nscb::MultiContentProfile::ProgramOnly)
        {
            return Err(());
        }
        Ok(MultiContentInvocation::Split {
            source: sources.remove(0),
            destination_directory: destination_directory.ok_or(())?,
            workspace,
            profile,
            key_file,
            conflict_policy,
            json,
            jsonl,
        })
    } else if is_repack {
        if !sources.is_empty() || destination_directory.is_some() || profile_seen {
            return Err(());
        }
        Ok(MultiContentInvocation::Repack {
            manifest: manifest.ok_or(())?,
            destination: destination.ok_or(())?,
            workspace,
            key_file: key_file.ok_or(())?,
            conflict_policy,
            json,
            jsonl,
        })
    } else if is_xci_to_nsp {
        if sources.len() != 1 || destination_directory.is_some() {
            return Err(());
        }
        Ok(MultiContentInvocation::XciToNsp {
            source: sources.remove(0),
            destination: destination.ok_or(())?,
            workspace,
            key_file: key_file.ok_or(())?,
            conflict_policy,
            json,
            jsonl,
        })
    } else if is_xci_to_xcz {
        if sources.len() != 1 || destination_directory.is_some() {
            return Err(());
        }
        Ok(MultiContentInvocation::XciToXcz {
            source: sources.remove(0),
            destination: destination.ok_or(())?,
            workspace,
            key_file: key_file.ok_or(())?,
            conflict_policy,
            compression,
            json,
            jsonl,
        })
    } else if is_xcz_to_xci {
        if sources.len() != 1 || destination_directory.is_some() {
            return Err(());
        }
        Ok(MultiContentInvocation::XczToXci {
            source: sources.remove(0),
            destination: destination.ok_or(())?,
            workspace,
            key_file: key_file.ok_or(())?,
            conflict_policy,
            json,
            jsonl,
        })
    } else if is_nsp_to_nsz {
        if sources.len() != 1 || destination_directory.is_some() {
            return Err(());
        }
        Ok(MultiContentInvocation::NspToNsz {
            source: sources.remove(0),
            destination: destination.ok_or(())?,
            workspace,
            key_file: key_file.ok_or(())?,
            conflict_policy,
            compression,
            json,
            jsonl,
        })
    } else {
        if sources.len() != 1 || destination_directory.is_some() {
            return Err(());
        }
        Ok(MultiContentInvocation::NszToNsp {
            source: sources.remove(0),
            destination: destination.ok_or(())?,
            workspace,
            key_file: key_file.ok_or(())?,
            conflict_policy,
            json,
            jsonl,
        })
    }
}

#[cfg(test)]
mod nsp_nsz_cli_tests {
    use super::{
        MultiContentInvocation, parse_multi_content_invocation, resolve_inspection_key_file,
        resolve_multi_content_key_file,
    };
    use std::ffi::OsString;
    use std::path::PathBuf;

    fn conversion_args(command: &str) -> Vec<OsString> {
        [
            command,
            "--source",
            "input",
            "--output",
            "output",
            "--workspace",
            "workspace",
            "--keys",
            "keys",
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }

    #[test]
    fn conversion_commands_accept_required_paths_and_keys() {
        let invocations = [
            [
                "nsp-to-nsz",
                "--source",
                "input.nsp",
                "--output",
                "output.nsz",
                "--workspace",
                "workspace",
                "--keys",
                "keys.txt",
            ],
            [
                "nsz-to-nsp",
                "--source",
                "input.nsz",
                "--output",
                "output.nsp",
                "--workspace",
                "workspace",
                "--keys",
                "keys.txt",
            ],
            [
                "xci-to-xcz",
                "--source",
                "input.xci",
                "--output",
                "output.xcz",
                "--workspace",
                "workspace",
                "--keys",
                "keys.txt",
            ],
        ];

        for invocation in invocations {
            let args = invocation.map(OsString::from);
            assert!(
                parse_multi_content_invocation(&args).is_ok(),
                "conversion command rejected its required arguments"
            );
        }
    }

    #[test]
    fn multi_content_accepts_application_profile_and_resolves_key_precedence() {
        let mut args = [
            "multi-content-build",
            "--source",
            "input.pfs0",
            "--output",
            "output.pfs0",
            "--workspace",
            "workspace",
        ]
        .into_iter()
        .map(OsString::from)
        .collect::<Vec<_>>();
        let default = parse_multi_content_invocation(&args).expect("default profile");
        assert!(matches!(
            default,
            MultiContentInvocation::Build {
                profile: nscb::MultiContentProfile::ProgramOnly,
                key_file: None,
                ..
            }
        ));

        let mut configured_key_args = args.clone();
        configured_key_args.extend(
            ["--profile", "rights-free-base-application-v1"]
                .into_iter()
                .map(OsString::from),
        );
        assert!(matches!(
            parse_multi_content_invocation(&configured_key_args),
            Ok(MultiContentInvocation::Build {
                profile: nscb::MultiContentProfile::RightsFreeBaseApplicationV1,
                key_file: None,
                ..
            })
        ));

        args.extend(
            [
                "--profile",
                "rights-free-base-application-v1",
                "--keys",
                "explicit.keys",
            ]
            .into_iter()
            .map(OsString::from),
        );
        let explicit = parse_multi_content_invocation(&args).expect("application profile");
        assert!(matches!(
            explicit,
            MultiContentInvocation::Build {
                profile: nscb::MultiContentProfile::RightsFreeBaseApplicationV1,
                key_file: Some(path),
                ..
            } if path == std::path::Path::new("explicit.keys")
        ));

        let explicit = PathBuf::from("explicit.keys");
        let configured = PathBuf::from("configured.keys");
        let home = PathBuf::from("/fake-home");
        assert_eq!(
            resolve_inspection_key_file(
                Some(explicit.clone()),
                Some(configured.clone()),
                Some(home.clone()),
            ),
            Ok(explicit.clone())
        );
        assert_eq!(
            resolve_inspection_key_file(None, Some(configured.clone()), Some(home.clone())),
            Ok(configured.clone())
        );
        assert_eq!(
            resolve_inspection_key_file(None, None, Some(home.clone())),
            Ok(home.join(".switch").join("prod.keys"))
        );
        assert_eq!(
            resolve_multi_content_key_file(
                nscb::MultiContentProfile::RightsFreeBaseApplicationV1,
                Some(explicit.clone()),
                None,
            ),
            Ok(Some(explicit))
        );
    }

    #[test]
    fn multi_content_rejects_keys_without_application_profile() {
        let args = [
            "multi-content-split",
            "--source",
            "input.pfs0",
            "--output-directory",
            "output",
            "--workspace",
            "workspace",
            "--keys",
            "explicit.keys",
        ]
        .into_iter()
        .map(OsString::from)
        .collect::<Vec<_>>();
        assert!(parse_multi_content_invocation(&args).is_err());
    }

    #[test]
    fn compression_selection_is_available_on_compression_commands_only() {
        let cases = [
            ("--preset", "fast", nscb::NszCompression::Fast),
            ("--preset", "balanced", nscb::NszCompression::Balanced),
            ("--preset", "maximum", nscb::NszCompression::Maximum),
            ("--level", "1", nscb::NszCompression::Level(1)),
            ("--level", "19", nscb::NszCompression::Level(19)),
        ];

        for command in ["nsp-to-nsz", "xci-to-xcz"] {
            for (option, value, expected) in cases {
                let mut args = conversion_args(command);
                args.extend([OsString::from(option), OsString::from(value)]);
                let invocation = parse_multi_content_invocation(&args).expect("valid selection");
                let compression = match invocation {
                    MultiContentInvocation::NspToNsz { compression, .. }
                    | MultiContentInvocation::XciToXcz { compression, .. } => compression,
                    _ => panic!("compression command must create a compression invocation"),
                };
                assert_eq!(compression, expected);
            }
        }

        let invocation = parse_multi_content_invocation(&conversion_args("nsp-to-nsz"))
            .expect("default selection");
        let MultiContentInvocation::NspToNsz { compression, .. } = invocation else {
            panic!("compression command must create an NSP-to-NSZ invocation");
        };
        assert_eq!(compression, nscb::NszCompression::Balanced);

        let invocation = parse_multi_content_invocation(&conversion_args("xci-to-xcz"))
            .expect("default selection");
        let MultiContentInvocation::XciToXcz { compression, .. } = invocation else {
            panic!("XCI compression command must create an XCI-to-XCZ invocation");
        };
        assert_eq!(compression, nscb::NszCompression::Balanced);

        for command in ["nsz-to-nsp", "xci-to-nsp", "xcz-to-xci"] {
            for option in ["--preset", "--level"] {
                let mut args = conversion_args(command);
                args.extend([OsString::from(option), OsString::from("3")]);
                assert!(parse_multi_content_invocation(&args).is_err());
            }
        }
    }

    #[test]
    fn compression_selection_rejects_invalid_duplicates_and_conflicts() {
        let mut invalid = Vec::new();
        for value in ["", "abc", "1.5", "0", "20", "2147483648"] {
            invalid.push(vec!["--level", value]);
        }
        invalid.push(vec!["--preset"]);
        invalid.push(vec!["--level"]);
        invalid.push(vec!["--preset", "unknown"]);
        invalid.push(vec!["--preset", "fast", "--preset", "balanced"]);
        invalid.push(vec!["--level", "3", "--level", "4"]);
        invalid.push(vec!["--preset", "fast", "--level", "9"]);
        invalid.push(vec!["--level", "9", "--preset", "fast"]);

        for command in ["nsp-to-nsz", "xci-to-xcz"] {
            for options in &invalid {
                let mut args = conversion_args(command);
                args.extend(options.iter().map(OsString::from));
                assert!(
                    parse_multi_content_invocation(&args).is_err(),
                    "accepted invalid compression options: {args:?}"
                );
            }
        }
    }
}

fn report_multi_content_plan_error(
    stderr: &mut dyn Write,
    operation_label: &str,
    verb: &str,
    code: OperationFailureCode,
) -> i32 {
    // The reporting queue treats each write as a complete record. Formatting
    // directly into the writer could fill several slots with one diagnostic.
    let message = format!("{operation_label} {verb} failed: {code}");
    if write_copy_record(stderr, &message) {
        exit_for_operation_failure(code)
    } else {
        EXIT_INTERNAL
    }
}

fn run_multi_content_command(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let invocation = match parse_multi_content_invocation(args) {
        Ok(invocation) => invocation,
        Err(()) => {
            if machine_output_requested_before_delimiter(args) {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            let _ = writeln!(stderr, "{}", multi_content_usage(args));
            return EXIT_USAGE;
        }
    };
    let (plan, json, jsonl, verb, operation_label, result_kind) = match invocation {
        MultiContentInvocation::Build {
            sources,
            destination,
            workspace,
            profile,
            key_file,
            conflict_policy,
            json,
            jsonl,
        } => {
            let key_file = match resolve_multi_content_key_file(profile, key_file, standalone) {
                Ok(key_file) => key_file,
                Err(_) => return emit_error(stdout, "invalid_key_path", EXIT_USAGE),
            };
            let request = nscb::MultiContentBuildRequest::new(sources, destination, workspace)
                .with_conflict_policy(conflict_policy)
                .with_profile(profile);
            let request = match key_file {
                Some(path) => request.with_key_file(path),
                None => request,
            };
            (
                engine.plan_multi_content_build(request),
                json,
                jsonl,
                "build",
                "multi-content",
                "multi_content.job_result",
            )
        }
        MultiContentInvocation::Split {
            source,
            destination_directory,
            workspace,
            profile,
            key_file,
            conflict_policy,
            json,
            jsonl,
        } => {
            let key_file = match resolve_multi_content_key_file(profile, key_file, standalone) {
                Ok(key_file) => key_file,
                Err(_) => return emit_error(stdout, "invalid_key_path", EXIT_USAGE),
            };
            let request =
                nscb::MultiContentSplitRequest::new(source, destination_directory, workspace)
                    .with_conflict_policy(conflict_policy)
                    .with_profile(profile);
            let request = match key_file {
                Some(path) => request.with_key_file(path),
                None => request,
            };
            (
                engine.plan_multi_content_split(request),
                json,
                jsonl,
                "split",
                "multi-content",
                "multi_content.job_result",
            )
        }
        MultiContentInvocation::Repack {
            manifest,
            destination,
            workspace,
            key_file,
            conflict_policy,
            json,
            jsonl,
        } => (
            engine.plan_repack(
                nscb::RepackRequest::new(manifest, destination, workspace, key_file)
                    .with_conflict_policy(conflict_policy),
            ),
            json,
            jsonl,
            "repack",
            "Program",
            "repack.job_result",
        ),
        MultiContentInvocation::XciToNsp {
            source,
            destination,
            workspace,
            key_file,
            conflict_policy,
            json,
            jsonl,
        } => (
            engine.plan_xci_to_nsp(
                nscb::XciToNspRequest::new(source, destination, workspace, key_file)
                    .with_conflict_policy(conflict_policy),
            ),
            json,
            jsonl,
            "convert",
            "xci-to-nsp",
            "xci_to_nsp.job_result",
        ),
        MultiContentInvocation::XciToXcz {
            source,
            destination,
            workspace,
            key_file,
            conflict_policy,
            compression,
            json,
            jsonl,
        } => (
            engine.plan_xci_to_xcz(
                nscb::XciToXczRequest::new(source, destination, workspace, key_file)
                    .with_conflict_policy(conflict_policy)
                    .with_compression(compression),
            ),
            json,
            jsonl,
            "compress",
            "xci-to-xcz",
            "xci_to_xcz.job_result",
        ),
        MultiContentInvocation::XczToXci {
            source,
            destination,
            workspace,
            key_file,
            conflict_policy,
            json,
            jsonl,
        } => (
            engine.plan_xcz_to_xci(
                nscb::XczToXciRequest::new(source, destination, workspace, key_file)
                    .with_conflict_policy(conflict_policy),
            ),
            json,
            jsonl,
            "decompress",
            "xcz-to-xci",
            "xcz_to_xci.job_result",
        ),
        MultiContentInvocation::NspToNsz {
            source,
            destination,
            workspace,
            key_file,
            conflict_policy,
            compression,
            json,
            jsonl,
        } => (
            engine.plan_nsp_to_nsz(
                nscb::NspToNszRequest::new(source, destination, workspace, key_file)
                    .with_conflict_policy(conflict_policy)
                    .with_compression(compression),
            ),
            json,
            jsonl,
            "compress",
            "nsp-to-nsz",
            "nsp_nsz.job_result",
        ),
        MultiContentInvocation::NszToNsp {
            source,
            destination,
            workspace,
            key_file,
            conflict_policy,
            json,
            jsonl,
        } => (
            engine.plan_nsz_to_nsp(
                nscb::NszToNspRequest::new(source, destination, workspace, key_file)
                    .with_conflict_policy(conflict_policy),
            ),
            json,
            jsonl,
            "decompress",
            "nsz-to-nsp",
            "nsp_nsz.job_result",
        ),
    };
    let machine_requested = json || jsonl;
    let plan = match plan {
        Ok(plan) => plan,
        Err(error) => {
            if machine_requested {
                return emit_error(
                    stdout,
                    error.code().as_str(),
                    exit_for_operation_failure(error.code()),
                );
            }
            return report_multi_content_plan_error(stderr, operation_label, verb, error.code());
        }
    };
    let snapshot = plan.snapshot().clone();
    if machine_requested && serde_json::to_value(&snapshot).is_err() {
        return emit_error(stdout, "unrepresentable_path", EXIT_INPUT);
    }
    let cancellation = match scoped_cancellation() {
        Ok(cancellation) => cancellation,
        Err(_) => {
            if machine_requested {
                return emit_error(stdout, "signal_handler_failed", EXIT_INTERNAL);
            }
            let _ = writeln!(
                stderr,
                "{operation_label} {verb} could not install signal handlers"
            );
            return EXIT_INTERNAL;
        }
    };
    let session = OperationSession::new();
    let consumer = if jsonl {
        match session.subscribe_events() {
            Ok(consumer) => Some(consumer),
            Err(code) => {
                return emit_error(stdout, code.as_str(), exit_for_operation_failure(code));
            }
        }
    } else {
        None
    };
    let result = if let Some(consumer) = consumer {
        let execution_session = session.clone();
        let execution_cancellation = cancellation.handle().clone();
        let worker = match spawn_copy_worker(move || CopyWorkerOutput {
            result: Some(Engine::new().execute_operation_with_cancellation(
                plan,
                &execution_session,
                execution_cancellation,
            )),
            history_error: None,
        }) {
            Ok(worker) => worker,
            Err(_) => return emit_error(stdout, "execution_worker_start_failed", EXIT_INTERNAL),
        };
        let output_ok = stream_multi_content_events(&consumer, stdout, &worker);
        let worker_output = match worker.join() {
            Ok(output) => output,
            Err(_) => return emit_error(stdout, "execution_worker_failed", EXIT_INTERNAL),
        };
        if !output_ok {
            return report_output_failure(stderr);
        }
        let Some(result) = worker_output.result else {
            return emit_error(stdout, "execution_worker_failed", EXIT_INTERNAL);
        };
        result
    } else {
        engine.execute_operation_with_cancellation(plan, &session, cancellation.handle().clone())
    };

    if machine_requested {
        let completion = match session.last_completion() {
            Ok(Some(completion)) => completion,
            _ => return emit_error(stdout, "session_unavailable", EXIT_INTERNAL),
        };
        let document = MultiContentJobDocument {
            schema_version: 1,
            kind: result_kind,
            nscb_version: env!("CARGO_PKG_VERSION"),
            plan: &snapshot,
            session: completion.snapshot(),
            result: &result,
        };
        if !write_json(&document, stdout) {
            return report_output_failure(stderr);
        }
    } else if result.state() == JobState::Succeeded {
        let outcome = match result.outcome() {
            Some(nscb::OperationOutcome::Built) => "built",
            Some(nscb::OperationOutcome::Repacked) => "completed",
            Some(nscb::OperationOutcome::Split) => "split",
            Some(nscb::OperationOutcome::Converted) => "converted",
            Some(nscb::OperationOutcome::Compressed) => "compressed",
            Some(nscb::OperationOutcome::Decompressed) => "decompressed",
            Some(nscb::OperationOutcome::AlreadyUpToDate) => "already up to date",
            Some(nscb::OperationOutcome::Skipped) => "skipped",
            _ => "completed",
        };
        if writeln!(
            stdout,
            "{operation_label} {verb} {outcome}: {}",
            snapshot
                .publication()
                .expect("successful publishing operation has a publication plan")
                .destination()
                .display()
        )
        .is_err()
        {
            return report_output_failure(stderr);
        }
    } else if let Some(failure) = result.failure() {
        let _ = writeln!(
            stderr,
            "{operation_label} {verb} failed: {}",
            failure.code()
        );
    }

    match result.state() {
        JobState::Succeeded => EXIT_SUCCESS,
        JobState::Cancelled => EXIT_CANCELLED,
        JobState::CompletedWithIssues => EXIT_COMPLETED_WITH_ISSUES,
        JobState::Failed => result
            .failure()
            .map(|failure| exit_for_operation_failure(failure.code()))
            .unwrap_or(EXIT_INTERNAL),
        _ => EXIT_INTERNAL,
    }
}

fn multi_content_usage(args: &[OsString]) -> &'static str {
    if args
        .first()
        .is_some_and(|value| value == OsStr::new("repack"))
    {
        "usage: repack --manifest FILE --output PFS0 --workspace DIR --key-file FILE [--conflict-policy fail|replace|skip] [--json|--jsonl]"
    } else if args
        .first()
        .is_some_and(|value| value == OsStr::new("multi-content-build"))
    {
        "usage: multi-content-build --source PACKAGE [--source PACKAGE...] --output PACKAGE --workspace DIR [--profile rights-free-base-application-v1] [--keys FILE] [--conflict-policy fail|replace|skip] [--json|--jsonl]"
    } else if args
        .first()
        .is_some_and(|value| value == OsStr::new("multi-content-split"))
    {
        "usage: multi-content-split --source PACKAGE --output-directory DIR --workspace DIR [--profile rights-free-base-application-v1] [--keys FILE] [--conflict-policy fail|replace|skip] [--json|--jsonl]"
    } else if args
        .first()
        .is_some_and(|value| value == OsStr::new("nsp-to-nsz"))
    {
        "usage: nsp-to-nsz --source NSP --output NSZ --workspace DIR --keys FILE [--preset fast|balanced|maximum | --level 1..19] [--conflict-policy fail|replace|skip] [--json|--jsonl]"
    } else if args
        .first()
        .is_some_and(|value| value == OsStr::new("xci-to-xcz"))
    {
        "usage: xci-to-xcz --source XCI --output XCZ --workspace DIR --keys FILE [--preset fast|balanced|maximum | --level 1..19] [--conflict-policy fail|replace|skip] [--json|--jsonl]"
    } else if args
        .first()
        .is_some_and(|value| value == OsStr::new("nsz-to-nsp"))
    {
        "usage: nsz-to-nsp --source NSZ --output NSP --workspace DIR --keys FILE [--conflict-policy fail|replace|skip] [--json|--jsonl]"
    } else if args
        .first()
        .is_some_and(|value| value == OsStr::new("xcz-to-xci"))
    {
        "usage: xcz-to-xci --source XCZ --output XCI --workspace DIR --keys FILE [--conflict-policy fail|replace|skip] [--json|--jsonl]"
    } else {
        "usage: xci-to-nsp --source XCI --output NSP --workspace DIR --keys FILE [--conflict-policy fail|replace|skip] [--json|--jsonl]"
    }
}

struct ResolveInvocation {
    selections: Vec<ResolveSelection>,
    json: bool,
    recursive: bool,
    follow_symlinks: bool,
}

enum ResolveSelection {
    Path(PathBuf),
    InputList(PathBuf),
}

#[derive(Serialize)]
struct InputResolutionJsonResult {
    inputs: Vec<InputResolutionJsonInput>,
}

#[derive(Serialize)]
struct InputResolutionJsonInput {
    segments: Vec<InputResolutionJsonSegment>,
    provenance: InputResolutionJsonProvenance,
    #[serde(skip_serializing_if = "Option::is_none")]
    qualification: Option<InputResolutionJsonQualification>,
}

#[derive(Serialize)]
struct InputResolutionJsonQualification {
    kind: SplitQualificationKind,
    manifest_schema_version: u16,
    original_size_bytes: u64,
    original_sha256: String,
}

#[derive(Serialize)]
struct InputResolutionJsonSegment {
    path: String,
    size_bytes: u64,
}

#[derive(Serialize)]
struct InputResolutionJsonProvenance {
    selection_index: usize,
    source: InputSelectionSource,
    selection_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_list_entry_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_list_entry_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovered_directory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovered_relative_path: Option<String>,
}

fn input_resolution_json(
    result: &nscb::InputResolutionResult,
) -> Result<InputResolutionJsonResult, nscb::InputResolutionErrorCode> {
    let inputs = result
        .inputs
        .iter()
        .map(|input| {
            let segments = input
                .segments
                .iter()
                .map(|segment| {
                    Ok(InputResolutionJsonSegment {
                        path: json_path(&segment.path)?,
                        size_bytes: segment.size,
                    })
                })
                .collect::<Result<Vec<_>, nscb::InputResolutionErrorCode>>()?;
            Ok(InputResolutionJsonInput {
                segments,
                provenance: InputResolutionJsonProvenance {
                    selection_index: input.provenance.selection_index,
                    source: input.provenance.source,
                    selection_path: json_path(&input.provenance.selection_path)?,
                    input_list_entry_index: input.provenance.input_list_entry_index,
                    input_list_entry_path: input
                        .provenance
                        .input_list_entry_path
                        .as_deref()
                        .map(json_path)
                        .transpose()?,
                    discovered_directory: input
                        .provenance
                        .discovered_directory
                        .as_deref()
                        .map(json_path)
                        .transpose()?,
                    discovered_relative_path: input
                        .provenance
                        .discovered_relative_path
                        .as_deref()
                        .map(json_path)
                        .transpose()?,
                },
                qualification: input.qualification.as_ref().map(|qualification| {
                    InputResolutionJsonQualification {
                        kind: qualification.kind,
                        manifest_schema_version: qualification.manifest_schema_version,
                        original_size_bytes: qualification.original_size_bytes,
                        original_sha256: qualification.original_sha256.to_hex(),
                    }
                }),
            })
        })
        .collect::<Result<Vec<_>, nscb::InputResolutionErrorCode>>()?;
    Ok(InputResolutionJsonResult { inputs })
}

fn json_path(path: &Path) -> Result<String, nscb::InputResolutionErrorCode> {
    path.to_str()
        .map(str::to_owned)
        .ok_or(nscb::InputResolutionErrorCode::UnrepresentablePath)
}

fn run_input_resolution(
    args: &[OsString],
    engine: &Engine,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let trust_store = LocalSplitTrustStore::from_environment();
    run_input_resolution_with(args, engine, &trust_store, None, stdout, stderr)
}

/// Runs one input-resolution invocation with explicit host capabilities.
///
/// Production calls supply the environment-derived trust store and no
/// cancellation handle. Tests use this seam to exercise dispatcher behavior
/// with a controlled store and progress handle instead of adding a
/// user-facing flag that exists only for testing.
fn run_input_resolution_with(
    args: &[OsString],
    engine: &Engine,
    trust_store: &dyn nscb::SplitTrustStore,
    control: Option<&nscb::InputResolutionControl>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let json_requested = args.iter().any(|argument| argument == OsStr::new("--json"));
    let parsed = match parse_input_resolution(args) {
        Ok(parsed) => parsed,
        Err(()) => {
            if json_requested {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            return if writeln!(
                stderr,
                "{}",
                crate::localization::english::input_resolution_usage()
            )
            .is_ok()
            {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let base = match std::env::current_dir() {
        Ok(base) => base,
        Err(_) if parsed.json => {
            return emit_error(
                stdout,
                nscb::InputResolutionErrorCode::InvalidBaseDirectory.as_str(),
                EXIT_INPUT,
            );
        }
        Err(_) => {
            return if writeln!(
                stderr,
                "{}",
                crate::localization::english::input_resolution_error(
                    nscb::InputResolutionErrorCode::InvalidBaseDirectory
                )
            )
            .is_ok()
            {
                EXIT_INPUT
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let mut request = InputResolutionRequest::new(base)
        .with_recursive(parsed.recursive)
        .with_follow_symlinks(parsed.follow_symlinks);
    for selection in parsed.selections {
        request = match selection {
            ResolveSelection::Path(path) => request.with_path(path),
            ResolveSelection::InputList(path) => request.with_input_list(path),
        };
    }

    let mut capabilities = InputResolutionCapabilities::new().with_split_trust_store(trust_store);
    if let Some(control) = control {
        capabilities = capabilities.with_control(control);
    }
    match engine.resolve_inputs_with(request, capabilities) {
        Ok(result) if parsed.json => {
            let result = match input_resolution_json(&result) {
                Ok(result) => result,
                Err(code) => return emit_error(stdout, code.as_str(), EXIT_INPUT),
            };
            if write_json(
                &SuccessDocument {
                    schema_version: 1,
                    kind: "input_resolution.result",
                    nscb_version: env!("CARGO_PKG_VERSION"),
                    result: &result,
                },
                stdout,
            ) {
                EXIT_SUCCESS
            } else {
                report_output_failure(stderr)
            }
        }
        Ok(result) => {
            let message = crate::localization::english::input_resolution_success(&result);
            if writeln!(stdout, "{message}").is_ok() {
                EXIT_SUCCESS
            } else {
                report_output_failure(stderr)
            }
        }
        Err(error) if parsed.json => emit_error(
            stdout,
            error.code().as_str(),
            input_resolution_exit_code(error.code()),
        ),
        Err(error) => {
            if writeln!(
                stderr,
                "{}",
                crate::localization::english::input_resolution_error(error.code())
            )
            .is_ok()
            {
                input_resolution_exit_code(error.code())
            } else {
                EXIT_INTERNAL
            }
        }
    }
}

fn input_resolution_exit_code(code: nscb::InputResolutionErrorCode) -> i32 {
    use nscb::InputResolutionErrorCode as Code;
    match code {
        Code::SplitTrustStoreConfigurationInvalid => EXIT_USAGE,
        Code::SplitStateUnavailable => EXIT_INTERNAL,
        Code::SplitResolutionCancelled => EXIT_CANCELLED,
        _ => EXIT_INPUT,
    }
}

fn parse_input_resolution(args: &[OsString]) -> Result<ResolveInvocation, ()> {
    if args
        .first()
        .is_none_or(|command| command != OsStr::new("resolve"))
    {
        return Err(());
    }

    let mut selections = Vec::new();
    let mut json = false;
    let mut recursive = false;
    let mut follow_symlinks = false;
    let mut positional_only = false;
    let mut index = 1;
    while index < args.len() {
        let argument = &args[index];
        if !positional_only && argument == OsStr::new("--") {
            positional_only = true;
            index += 1;
        } else if !positional_only && argument == OsStr::new("--json") {
            if json {
                return Err(());
            }
            json = true;
            index += 1;
        } else if !positional_only && argument == OsStr::new("--recursive") {
            if recursive {
                return Err(());
            }
            recursive = true;
            index += 1;
        } else if !positional_only && argument == OsStr::new("--follow-symlinks") {
            if follow_symlinks {
                return Err(());
            }
            follow_symlinks = true;
            index += 1;
        } else if !positional_only && argument == OsStr::new("--input-list") {
            let Some(path) = args
                .get(index + 1)
                .filter(|path| !path.to_str().is_some_and(|value| value.starts_with("--")))
            else {
                return Err(());
            };
            selections.push(ResolveSelection::InputList(PathBuf::from(path)));
            index += 2;
        } else if !positional_only
            && argument
                .to_str()
                .is_some_and(|value| value.starts_with("--"))
        {
            return Err(());
        } else {
            selections.push(ResolveSelection::Path(PathBuf::from(argument)));
            index += 1;
        }
    }

    Ok(ResolveInvocation {
        selections,
        json,
        recursive,
        follow_symlinks,
    })
}

fn parse(args: &[OsString]) -> Result<CliInvocation, ()> {
    if args
        .first()
        .is_none_or(|command| command != OsStr::new("probe") && command != OsStr::new("recognize"))
    {
        return Err(());
    }

    let mut path = None;
    let mut json = false;
    for argument in args.iter().skip(1) {
        if argument == OsStr::new("--json") {
            if json {
                return Err(());
            }
            json = true;
        } else if argument
            .to_str()
            .is_some_and(|value| value.starts_with("--"))
        {
            return Err(());
        } else if path.is_none() {
            path = Some(PathBuf::from(argument));
        } else {
            return Err(());
        }
    }

    Ok(CliInvocation {
        path: path.ok_or(())?,
        json,
        recognize: args[0] == OsStr::new("recognize"),
    })
}

fn run_recognition(
    parsed: CliInvocation,
    engine: &Engine,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match engine.recognize_content(nscb::ContentRecognitionRequest::new(parsed.path)) {
        Ok(result) => {
            let exit = if matches!(
                result.recognition,
                nscb::RecognitionOutcome::Recognized { .. }
            ) {
                EXIT_SUCCESS
            } else {
                EXIT_INPUT
            };
            let written = if parsed.json {
                write_json(
                    &SuccessDocument {
                        schema_version: 1,
                        kind: "content_recognition.result",
                        nscb_version: env!("CARGO_PKG_VERSION"),
                        result: &result,
                    },
                    stdout,
                )
            } else {
                writeln!(
                    stdout,
                    "{}",
                    crate::localization::english::recognition(&result)
                )
                .is_ok()
            };
            if written {
                exit
            } else {
                report_output_failure(stderr)
            }
        }
        Err(error) => {
            let exit = if error.code() == nscb::ContentRecognitionErrorCode::ResourceLimitExceeded {
                EXIT_INTERNAL
            } else {
                EXIT_INPUT
            };
            if parsed.json {
                emit_error(stdout, error.code().as_str(), exit)
            } else if writeln!(
                stderr,
                "{}",
                crate::localization::english::recognition_error(error.code())
            )
            .is_ok()
            {
                exit
            } else {
                EXIT_INTERNAL
            }
        }
    }
}

struct InspectionInvocation {
    input: PathBuf,
    key_file: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    allow_download: bool,
    preflight: bool,
    json: bool,
}

/// Arguments for one standalone extraction command.
struct ExtractionInvocation {
    source: PathBuf,
    key_file: Option<PathBuf>,
    output_directory: Option<PathBuf>,
    selection: ExtractionSelection,
    json: bool,
    jsonl: bool,
}

/// Parses one source, one selection mode, and optional machine output flags.
fn parse_extraction(args: &[OsString]) -> Result<ExtractionInvocation, ()> {
    if args
        .first()
        .is_none_or(|argument| argument != OsStr::new("extract"))
    {
        return Err(());
    }

    let mut source = None;
    let mut key_file = None;
    let mut output_directory = None;
    let mut all = false;
    let mut selectors = ExtractionSelectors::new();
    let mut json = false;
    let mut jsonl = false;
    let mut arguments = args.iter().skip(1);

    while let Some(argument) = arguments.next() {
        if argument == OsStr::new("--source") {
            if source.is_some() {
                return Err(());
            }
            source = Some(PathBuf::from(arguments.next().ok_or(())?));
        } else if argument == OsStr::new("--keys") {
            if key_file.is_some() {
                return Err(());
            }
            key_file = Some(PathBuf::from(arguments.next().ok_or(())?));
        } else if argument == OsStr::new("--output-directory") {
            if output_directory.is_some() {
                return Err(());
            }
            output_directory = Some(PathBuf::from(arguments.next().ok_or(())?));
        } else if argument == OsStr::new("--all") {
            if all {
                return Err(());
            }
            all = true;
        } else if argument == OsStr::new("--program-id") {
            if selectors.program_id().is_some() {
                return Err(());
            }
            let value = arguments
                .next()
                .and_then(|value| value.to_str())
                .ok_or(())?;
            let parsed = ProgramId::from_hex(value).map_err(|_| ())?;
            selectors = selectors.with_program_id(parsed);
        } else if argument == OsStr::new("--title-id") {
            if selectors.title_id().is_some() {
                return Err(());
            }
            let value = arguments
                .next()
                .and_then(|value| value.to_str())
                .ok_or(())?;
            let parsed = ProgramId::from_hex(value).map_err(|_| ())?;
            selectors = selectors.with_title_id(parsed);
        } else if argument == OsStr::new("--nca-content-id") {
            if selectors.nca_content_id().is_some() {
                return Err(());
            }
            let value = arguments
                .next()
                .and_then(|value| value.to_str())
                .ok_or(())?;
            let parsed = NcaContentId::from_hex(value).map_err(|_| ())?;
            selectors = selectors.with_nca_content_id(parsed);
        } else if argument == OsStr::new("--nca-type") || argument == OsStr::new("--role") {
            if selectors.nca_type().is_some() {
                return Err(());
            }
            let value = arguments
                .next()
                .and_then(|value| value.to_str())
                .ok_or(())?;
            let parsed = match value {
                "program" => NcaContentType::Program,
                "control" => NcaContentType::Control,
                _ => return Err(()),
            };
            selectors = selectors.with_nca_type(parsed);
        } else if argument == OsStr::new("--partition") {
            let value = arguments
                .next()
                .and_then(|value| value.to_str())
                .ok_or(())?;
            let [digit] = value.as_bytes() else {
                return Err(());
            };
            if !(b'0'..=b'3').contains(digit) {
                return Err(());
            }
            selectors = selectors.with_partition(digit - b'0');
        } else if argument == OsStr::new("--path") {
            let value = arguments
                .next()
                .and_then(|value| value.to_str())
                .ok_or(())?;
            selectors = selectors.with_path(value.to_owned());
        } else if argument == OsStr::new("--json") {
            if json {
                return Err(());
            }
            json = true;
        } else if argument == OsStr::new("--jsonl") {
            if jsonl {
                return Err(());
            }
            jsonl = true;
        } else {
            return Err(());
        }
    }

    if json && jsonl {
        return Err(());
    }
    let has_selector = selectors.program_id().is_some()
        || selectors.title_id().is_some()
        || selectors.nca_content_id().is_some()
        || selectors.nca_type().is_some()
        || !selectors.partitions().is_empty()
        || !selectors.paths().is_empty();
    let selection = match (all, has_selector) {
        (true, false) => ExtractionSelection::all(),
        (false, true) => ExtractionSelection::selectors(selectors),
        _ => return Err(()),
    };

    Ok(ExtractionInvocation {
        source: source.ok_or(())?,
        key_file,
        output_directory,
        selection,
        json,
        jsonl,
    })
}

fn implicit_extraction_destination(source: &Path, output_parent: &Path) -> PathBuf {
    let leaf = source
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(|file_name| {
            let mut candidate = file_name.to_owned();
            candidate.push_str(".extracted");
            nscb::is_portable_bundle_leaf(&candidate).then_some(candidate)
        })
        .unwrap_or_else(|| "nca-extracted".to_owned());
    output_parent.join(leaf)
}

fn run_extraction(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let invocation = match parse_extraction(args) {
        Ok(invocation) => invocation,
        Err(()) => {
            if machine_output_requested_before_delimiter(args) {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            return if writeln!(stderr, "{EXTRACTION_USAGE}").is_ok() {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let machine_requested = invocation.json || invocation.jsonl;
    let key_file =
        match resolve_cli_key_file(invocation.key_file, standalone, inspection_home_directory()) {
            Ok(path) => path,
            Err(_) => {
                return emit_extraction_error(
                    "invalid_key_path",
                    EXIT_INPUT,
                    machine_requested,
                    stdout,
                    stderr,
                );
            }
        };
    let destination = match invocation.output_directory {
        Some(destination) => destination,
        None => {
            let output_parent = match standalone {
                Some(config) => config.extraction_output_parent(),
                None => StandaloneConfig::default_output_parent(),
            };
            match output_parent {
                Ok(parent) => implicit_extraction_destination(&invocation.source, &parent),
                Err(error) => {
                    return emit_extraction_error(
                        error.code(),
                        EXIT_INPUT,
                        machine_requested,
                        stdout,
                        stderr,
                    );
                }
            }
        }
    };
    if machine_requested
        && !paths_are_json_representable([invocation.source.as_path(), destination.as_path()])
    {
        return emit_error(stdout, "unrepresentable_path", EXIT_INPUT);
    }

    let cancellation = match scoped_cancellation() {
        Ok(cancellation) => cancellation,
        Err(_) => {
            return emit_extraction_error(
                "signal_handler_failed",
                EXIT_INTERNAL,
                machine_requested,
                stdout,
                stderr,
            );
        }
    };
    let request = ExtractionRequest::new(
        &invocation.source,
        &destination,
        key_file,
        invocation.selection,
    );
    let plan = match engine.plan_extraction(request, cancellation.handle().clone()) {
        Ok(plan) => plan,
        Err(error) => {
            return emit_extraction_error(
                error.code().as_str(),
                exit_for_operation_failure(error.code()),
                machine_requested,
                stdout,
                stderr,
            );
        }
    };

    let session = OperationSession::new();
    if invocation.jsonl {
        let consumer = match session.subscribe_events() {
            Ok(consumer) => consumer,
            Err(code) => {
                return emit_extraction_error(
                    code.as_str(),
                    exit_for_operation_failure(code),
                    true,
                    stdout,
                    stderr,
                );
            }
        };
        let (output_ok, terminal_written, result) = std::thread::scope(|scope| {
            let execution_session = session.clone();
            let execution_cancellation = cancellation.handle().clone();
            let worker = scope.spawn(move || {
                engine.execute_operation_with_cancellation(
                    plan,
                    &execution_session,
                    execution_cancellation,
                )
            });
            let (output_ok, terminal_written) =
                stream_extraction_job_events(&consumer, stdout, &worker);
            (output_ok, terminal_written, worker.join().ok())
        });
        drop(cancellation);
        let Some(result) = result else {
            return emit_extraction_error(
                "execution_worker_failed",
                EXIT_INTERNAL,
                true,
                stdout,
                stderr,
            );
        };
        let mut output_ok = output_ok;
        if !terminal_written && output_ok {
            output_ok = write_last_job_completion(&session, stdout, None, None);
        }
        if !output_ok {
            return report_output_failure(stderr);
        }
        return exit_for_operation_result(&result);
    }

    let result =
        engine.execute_operation_with_cancellation(plan, &session, cancellation.handle().clone());
    drop(cancellation);
    let output_ok = if invocation.json {
        write_last_job_completion(&session, stdout, None, None)
    } else {
        write_human_extraction_result(&result, stdout, stderr)
    };
    if !output_ok {
        return report_output_failure(stderr);
    }
    exit_for_operation_result(&result)
}

fn emit_extraction_error(
    code: &'static str,
    exit_code: i32,
    machine_requested: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if machine_requested {
        emit_error(stdout, code, exit_code)
    } else if writeln!(stderr, "Extraction failed: {code}.").is_ok() {
        exit_code
    } else {
        EXIT_INTERNAL
    }
}

fn parse_inspection(args: &[OsString]) -> Result<InspectionInvocation, ()> {
    if args.first().is_none_or(|arg| arg != OsStr::new("inspect")) {
        return Err(());
    }
    let mut input = None;
    let mut key_file = None;
    let mut cache_dir = None;
    let mut allow_download = false;
    let mut preflight = false;
    let mut json = false;
    let mut iter = args.iter().skip(1);
    while let Some(argument) = iter.next() {
        if argument == OsStr::new("--json") {
            if json {
                return Err(());
            }
            json = true;
        } else if argument == OsStr::new("--allow-download") {
            if allow_download {
                return Err(());
            }
            allow_download = true;
        } else if argument == OsStr::new("--preflight") {
            if preflight {
                return Err(());
            }
            preflight = true;
        } else if argument == OsStr::new("--keys") {
            if key_file.is_some() {
                return Err(());
            }
            let value = iter.next().ok_or(())?;
            if value.to_str().is_some_and(|value| value.starts_with("--")) {
                return Err(());
            }
            key_file = Some(PathBuf::from(value));
        } else if argument == OsStr::new("--cache-dir") {
            if cache_dir.is_some() {
                return Err(());
            }
            let value = iter.next().ok_or(())?;
            if value.to_str().is_some_and(|value| value.starts_with("--")) {
                return Err(());
            }
            cache_dir = Some(PathBuf::from(value));
        } else if argument
            .to_str()
            .is_some_and(|value| value.starts_with("--"))
        {
            return Err(());
        } else if input.is_none() {
            input = Some(PathBuf::from(argument));
        } else {
            return Err(());
        }
    }
    Ok(InspectionInvocation {
        input: input.ok_or(())?,
        key_file,
        cache_dir,
        allow_download,
        preflight,
        json,
    })
}

#[cfg(all(test, unix))]
type InspectionExecutionCheckpoint = Box<dyn FnOnce(Option<&CancellationHandle>)>;

#[cfg(all(test, unix))]
thread_local! {
    // A thread-local test seam observes signal delivery at the real CLI handoff.
    // Test processes isolate signal dispositions; ordinary tests install no hook.
    static INSPECTION_EXECUTION_CHECKPOINT: std::cell::Cell<Option<InspectionExecutionCheckpoint>> = const { std::cell::Cell::new(None) };
}

fn run_inspection(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let json_requested = args.iter().any(|argument| argument == OsStr::new("--json"));
    let invocation = match parse_inspection(args) {
        Ok(invocation) => invocation,
        Err(()) => {
            if json_requested {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            return if writeln!(
                stderr,
                "{}",
                crate::localization::english::inspection_usage()
            )
            .is_ok()
            {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let key_file =
        match resolve_cli_key_file(invocation.key_file, standalone, inspection_home_directory()) {
            Ok(path) => path,
            Err(_) => {
                return emit_inspection_error(
                    stdout,
                    stderr,
                    InspectionErrorCode::InvalidKeyPath,
                    invocation.json,
                );
            }
        };
    let cache_dir = match invocation.cache_dir {
        Some(cache_dir) => cache_dir,
        None => match default_inspection_cache_dir() {
            Ok(cache_dir) => cache_dir,
            Err(code) => return emit_inspection_error(stdout, stderr, code, invocation.json),
        },
    };
    let cancellation = if invocation.preflight {
        None
    } else {
        match scoped_cancellation() {
            Ok(handle) => Some(handle),
            Err(code) => return emit_inspection_error(stdout, stderr, code, invocation.json),
        }
    };
    #[cfg(all(test, unix))]
    let inspection_cancellation = cancellation.as_ref().map(|guard| guard.handle().clone());
    let mut host = if invocation.allow_download {
        InspectionHost::managed_download(cache_dir)
    } else {
        InspectionHost::cache_only(cache_dir)
    };
    if let Some(cancellation) = &cancellation {
        host = host.with_cancellation(cancellation.handle().clone());
    }
    let request = InspectionRequest::nca(invocation.input, key_file);
    if invocation.preflight {
        return match engine.preflight_inspection(&request, &host) {
            Ok(status) if invocation.json => {
                if write_json(
                    &SuccessDocument {
                        schema_version: 1,
                        kind: "inspection.preflight",
                        nscb_version: env!("CARGO_PKG_VERSION"),
                        result: &status,
                    },
                    stdout,
                ) {
                    EXIT_SUCCESS
                } else {
                    report_output_failure(stderr)
                }
            }
            Ok(status) => {
                let message = match status {
                    InspectionPreflightStatus::Ready => {
                        crate::localization::english::inspection_preflight_ready()
                    }
                    InspectionPreflightStatus::ProvisioningRequired => {
                        crate::localization::english::inspection_preflight_provisioning_required()
                    }
                    _ => crate::localization::english::inspection_preflight_unknown(),
                };
                if writeln!(stdout, "{message}").is_ok() {
                    EXIT_SUCCESS
                } else {
                    report_output_failure(stderr)
                }
            }
            Err(error) => emit_inspection_error(stdout, stderr, error.code(), invocation.json),
        };
    }
    #[cfg(all(test, unix))]
    if let Some(checkpoint) = INSPECTION_EXECUTION_CHECKPOINT.take() {
        checkpoint(inspection_cancellation.as_ref());
    }
    match engine.inspect(request, &host) {
        Ok(result) if invocation.json => {
            if write_json(
                &SuccessDocument {
                    schema_version: 1,
                    kind: "inspection.result",
                    nscb_version: env!("CARGO_PKG_VERSION"),
                    result: &result,
                },
                stdout,
            ) {
                EXIT_SUCCESS
            } else {
                report_output_failure(stderr)
            }
        }
        Ok(result) => {
            let message = match result {
                InspectionResult::Nca(inspection) => {
                    crate::localization::english::inspection_result(&inspection)
                }
                _ => crate::localization::english::inspection_unsupported_result().to_owned(),
            };
            if writeln!(stdout, "{message}").is_ok() {
                EXIT_SUCCESS
            } else {
                report_output_failure(stderr)
            }
        }
        Err(error) => emit_inspection_error(stdout, stderr, error.code(), invocation.json),
    }
}

fn resolve_inspection_key_file(
    explicit: Option<PathBuf>,
    configured: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Result<PathBuf, InspectionErrorCode> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Some(path) = configured {
        return Ok(path);
    }
    let home = home.ok_or(InspectionErrorCode::InvalidKeyPath)?;
    Ok(home.join(".switch").join("prod.keys"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CliKeyFileResolutionError {
    InvalidPath,
}

fn resolve_cli_key_file(
    explicit: Option<PathBuf>,
    standalone: Option<&StandaloneConfig>,
    home: Option<PathBuf>,
) -> Result<PathBuf, CliKeyFileResolutionError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let configured = standalone
        .map(|config| config.effective_key_file())
        .transpose()
        .map_err(|_| CliKeyFileResolutionError::InvalidPath)?;
    resolve_inspection_key_file(None, configured, home)
        .map_err(|_| CliKeyFileResolutionError::InvalidPath)
}

fn resolve_multi_content_key_file(
    profile: nscb::MultiContentProfile,
    explicit: Option<PathBuf>,
    standalone: Option<&StandaloneConfig>,
) -> Result<Option<PathBuf>, CliKeyFileResolutionError> {
    match profile {
        nscb::MultiContentProfile::ProgramOnly => {
            if explicit.is_some() {
                Err(CliKeyFileResolutionError::InvalidPath)
            } else {
                Ok(None)
            }
        }
        nscb::MultiContentProfile::RightsFreeBaseApplicationV1 => {
            resolve_cli_key_file(explicit, standalone, inspection_home_directory()).map(Some)
        }
        _ => Err(CliKeyFileResolutionError::InvalidPath),
    }
}

fn resolve_home_directory(
    home: Option<PathBuf>,
    user_profile: Option<PathBuf>,
    is_windows: bool,
) -> Option<PathBuf> {
    home.or(if is_windows { user_profile } else { None })
}

fn inspection_home_directory() -> Option<PathBuf> {
    resolve_home_directory(
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("USERPROFILE").map(PathBuf::from),
        cfg!(windows),
    )
}

fn emit_inspection_error(
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    code: InspectionErrorCode,
    json: bool,
) -> i32 {
    let exit = code.exit_class().code();
    if json {
        return emit_error(stdout, code.as_str(), exit);
    }
    if writeln!(
        stderr,
        "{}",
        crate::localization::english::inspection_error(code)
    )
    .is_ok()
    {
        exit
    } else {
        EXIT_INTERNAL
    }
}

struct VerificationInvocation {
    input: PathBuf,
    key_file: Option<PathBuf>,
    profile: VerificationProfile,
    trust_anchor: Option<PathBuf>,
    anchor_generation: Option<u8>,
    json: bool,
}

fn parse_verification(args: &[OsString]) -> Result<VerificationInvocation, ()> {
    if args.first().is_none_or(|arg| arg != OsStr::new("verify")) {
        return Err(());
    }
    let mut input = None;
    let mut key_file = None;
    let mut profile = VerificationProfile::Full;
    let mut profile_set = false;
    let mut trust_anchor = None;
    let mut anchor_generation = None;
    let mut json = false;
    let mut iter = args.iter().skip(1);
    while let Some(argument) = iter.next() {
        if argument == OsStr::new("--json") {
            if json {
                return Err(());
            }
            json = true;
        } else if argument == OsStr::new("--profile") {
            if profile_set {
                return Err(());
            }
            let value = iter.next().ok_or(())?;
            profile = match value.to_str() {
                Some("full") => VerificationProfile::Full,
                Some("structural") => VerificationProfile::Structural,
                _ => return Err(()),
            };
            profile_set = true;
        } else if argument == OsStr::new("--keys") {
            if key_file.is_some() {
                return Err(());
            }
            let value = iter.next().ok_or(())?;
            if value.to_str().is_some_and(|value| value.starts_with("--")) {
                return Err(());
            }
            key_file = Some(PathBuf::from(value));
        } else if argument == OsStr::new("--trust-anchor") {
            if trust_anchor.is_some() {
                return Err(());
            }
            let value = iter.next().ok_or(())?;
            if value.to_str().is_some_and(|value| value.starts_with("--")) {
                return Err(());
            }
            trust_anchor = Some(PathBuf::from(value));
        } else if argument == OsStr::new("--anchor-generation") {
            if anchor_generation.is_some() {
                return Err(());
            }
            let value = iter.next().ok_or(())?;
            anchor_generation = Some(value.to_str().ok_or(())?.parse::<u8>().map_err(|_| ())?);
        } else if argument
            .to_str()
            .is_some_and(|value| value.starts_with("--"))
        {
            return Err(());
        } else if input.is_none() {
            input = Some(PathBuf::from(argument));
        } else {
            return Err(());
        }
    }
    Ok(VerificationInvocation {
        input: input.ok_or(())?,
        key_file,
        profile,
        trust_anchor,
        anchor_generation,
        json,
    })
}

fn run_verification(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let json_requested = args.iter().any(|argument| argument == OsStr::new("--json"));
    let invocation = match parse_verification(args) {
        Ok(invocation) => invocation,
        Err(()) => {
            if json_requested {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            return if writeln!(
                stderr,
                "{}",
                crate::localization::english::verification_usage()
            )
            .is_ok()
            {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
    };
    if invocation.profile == VerificationProfile::Structural
        && (invocation.trust_anchor.is_some() || invocation.anchor_generation.is_some())
    {
        if invocation.json {
            return emit_error(stdout, "usage_error", EXIT_USAGE);
        }
        return if writeln!(
            stderr,
            "{}",
            crate::localization::english::verification_usage()
        )
        .is_ok()
        {
            EXIT_USAGE
        } else {
            EXIT_INTERNAL
        };
    }
    let key_file =
        match resolve_cli_key_file(invocation.key_file, standalone, inspection_home_directory()) {
            Ok(path) => path,
            Err(_) => {
                return emit_verification_error(
                    stdout,
                    stderr,
                    VerificationErrorCode::InvalidKeyPath,
                    invocation.json,
                );
            }
        };
    let cancellation = match scoped_cancellation() {
        Ok(handle) => handle,
        Err(_) => {
            return emit_verification_error(
                stdout,
                stderr,
                VerificationErrorCode::SignalHandlerFailed,
                invocation.json,
            );
        }
    };
    let request = match invocation.profile {
        VerificationProfile::Full => {
            let Some(trust_anchor) = invocation.trust_anchor else {
                return emit_verification_error(
                    stdout,
                    stderr,
                    VerificationErrorCode::MissingTrustAnchor,
                    invocation.json,
                );
            };
            let Some(anchor_generation) = invocation.anchor_generation else {
                return emit_verification_error(
                    stdout,
                    stderr,
                    VerificationErrorCode::MissingAnchorGeneration,
                    invocation.json,
                );
            };
            VerificationRequest::full_nca(
                invocation.input,
                key_file,
                trust_anchor,
                anchor_generation,
            )
        }
        _ => VerificationRequest::structural_nca(invocation.input, key_file),
    }
    .with_cancellation(cancellation.handle().clone());
    match engine.verify(request) {
        Ok(result) if invocation.json => {
            let exit = verification_exit(&result);
            if write_json(
                &SuccessDocument {
                    schema_version: 1,
                    kind: "verification.result",
                    nscb_version: env!("CARGO_PKG_VERSION"),
                    result: &result,
                },
                stdout,
            ) {
                exit
            } else {
                report_output_failure(stderr)
            }
        }
        Ok(result) => {
            let exit = verification_exit(&result);
            if writeln!(
                stdout,
                "{}",
                crate::localization::english::verification_result(&result)
            )
            .is_ok()
            {
                exit
            } else {
                report_output_failure(stderr)
            }
        }
        Err(error) => emit_verification_error(stdout, stderr, error.code(), invocation.json),
    }
}

fn verification_exit(result: &nscb::VerificationResult) -> i32 {
    match result.outcome {
        nscb::VerificationOutcome::Passed => EXIT_SUCCESS,
        nscb::VerificationOutcome::Failed => EXIT_INPUT,
        _ => EXIT_INPUT,
    }
}

fn emit_verification_error(
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    code: VerificationErrorCode,
    json: bool,
) -> i32 {
    let exit = code.exit_code();
    if json {
        return emit_error(stdout, code.as_str(), exit);
    }
    if writeln!(
        stderr,
        "{}",
        crate::localization::english::verification_error(code)
    )
    .is_ok()
    {
        exit
    } else {
        EXIT_INTERNAL
    }
}

/// Signal registrations owned by one command invocation.
///
/// Dropping the guard unregisters the signal-hook actions it created.
/// Signal-hook 0.3 does not restore the process's previous signal disposition
/// when its final action is unregistered, so this type deliberately does not
/// claim process-global restoration. Long-lived hosts should run commands in an
/// isolated process and must not rely on a later default-disposition signal.
struct ScopedCancellation {
    handle: CancellationHandle,
    #[cfg(unix)]
    registrations: Vec<signal_hook::SigId>,
}

impl ScopedCancellation {
    fn handle(&self) -> &CancellationHandle {
        &self.handle
    }
}

#[cfg(unix)]
impl Drop for ScopedCancellation {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

#[cfg(unix)]
fn register_cancellation_signal(
    signal: i32,
    flag: &Arc<AtomicBool>,
) -> std::io::Result<signal_hook::SigId> {
    #[cfg(test)]
    if signal == signal_hook::consts::SIGTERM {
        let fail = SIGNAL_REGISTRATION_TEST_STATE.with(|state| {
            let mut state = state.borrow_mut();
            std::mem::take(&mut state.fail_next_sigterm)
        });
        if fail {
            return Err(std::io::Error::other(
                "injected signal registration failure",
            ));
        }
    }

    let registration = signal_hook::flag::register(signal, Arc::clone(flag))?;
    #[cfg(test)]
    SIGNAL_REGISTRATION_TEST_STATE.with(|state| {
        state.borrow_mut().last_registration = Some(registration);
    });
    Ok(registration)
}

#[cfg(all(unix, test))]
#[derive(Default)]
struct SignalRegistrationTestState {
    fail_next_sigterm: bool,
    last_registration: Option<signal_hook::SigId>,
}

#[cfg(all(unix, test))]
thread_local! {
    static SIGNAL_REGISTRATION_TEST_STATE: std::cell::RefCell<SignalRegistrationTestState> =
        std::cell::RefCell::new(SignalRegistrationTestState::default());
}

#[cfg(unix)]
fn scoped_cancellation() -> Result<ScopedCancellation, InspectionErrorCode> {
    let flag = Arc::new(AtomicBool::new(false));
    let mut registrations = Vec::new();
    let interrupt = register_cancellation_signal(signal_hook::consts::SIGINT, &flag)
        .map_err(|_| InspectionErrorCode::SignalHandlerFailed)?;
    registrations.push(interrupt);
    match register_cancellation_signal(signal_hook::consts::SIGTERM, &flag) {
        Ok(registration) => registrations.push(registration),
        Err(_) => {
            signal_hook::low_level::unregister(interrupt);
            return Err(InspectionErrorCode::SignalHandlerFailed);
        }
    }
    Ok(ScopedCancellation {
        handle: CancellationHandle::from_flag(flag),
        registrations,
    })
}

#[cfg(not(unix))]
fn scoped_cancellation() -> Result<ScopedCancellation, InspectionErrorCode> {
    Ok(ScopedCancellation {
        handle: CancellationHandle::new(),
    })
}

fn default_inspection_cache_dir() -> Result<PathBuf, InspectionErrorCode> {
    #[cfg(target_os = "macos")]
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or(InspectionErrorCode::InvalidCacheDirectory)?
        .join("Library/Caches");
    #[cfg(all(unix, not(target_os = "macos")))]
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
        .ok_or(InspectionErrorCode::InvalidCacheDirectory)?;
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or(InspectionErrorCode::InvalidCacheDirectory)?;
    Ok(base.join("nscb").join("providers"))
}

fn write_json(document: &impl Serialize, stdout: &mut dyn Write) -> bool {
    let Ok(mut document) = serde_json::to_vec(document) else {
        return false;
    };
    document.push(b'\n');
    stdout.write_all(&document).is_ok()
}

#[derive(Serialize)]
struct JobsListResult {
    retention_limit: usize,
    jobs: Vec<JobSummary>,
}

#[derive(Serialize)]
struct JobsShowResult {
    job: JobDetail,
}

#[derive(Serialize)]
struct JobsClearResult {
    deleted: usize,
}

fn run_jobs_command(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    let machine_requested = args
        .iter()
        .any(|argument| argument == OsStr::new("--json") || argument == OsStr::new("--jsonl"));
    let Some(action) = args.get(1).and_then(|argument| argument.to_str()) else {
        return emit_jobs_usage(machine_requested, stdout, stderr);
    };
    let parsed = match action {
        "list" => parse_jobs_single_action(&args[2..], false),
        "show" => parse_jobs_single_action(&args[2..], true),
        "clear" => parse_jobs_single_action(&args[2..], false),
        "retry" => parse_jobs_retry(&args[2..]),
        _ => Err(()),
    };
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(()) => return emit_jobs_usage(machine_requested, stdout, stderr),
    };
    match action {
        "list" => run_jobs_list(parsed.json, stdout, stderr),
        "show" => run_jobs_show(
            parsed.positional.first().expect("show parser requires ID"),
            parsed.json,
            stdout,
            stderr,
        ),
        "clear" => run_jobs_clear(parsed.json, stdout, stderr),
        "retry" => {
            let Some(config) = standalone else {
                return emit_jobs_usage(machine_requested, stdout, stderr);
            };
            run_jobs_retry(
                parsed.positional.first().expect("retry parser requires ID"),
                JobsRetryOptions {
                    replace: parsed.replace,
                    skip: parsed.skip,
                    failed_items: parsed.failed_items,
                    json: parsed.json,
                    jsonl: parsed.jsonl,
                },
                engine,
                config,
                stdout,
                stderr,
                #[cfg(target_os = "macos")]
                reporting,
            )
        }
        _ => unreachable!(),
    }
}

#[derive(Default)]
struct ParsedJobsCommand {
    skip: bool,
    positional: Vec<OsString>,
    json: bool,
    jsonl: bool,
    replace: bool,
    failed_items: bool,
}

#[derive(Clone, Copy)]
struct JobsRetryOptions {
    skip: bool,
    replace: bool,
    failed_items: bool,
    json: bool,
    jsonl: bool,
}

fn parse_jobs_single_action(args: &[OsString], require_id: bool) -> Result<ParsedJobsCommand, ()> {
    let mut parsed = ParsedJobsCommand::default();
    for argument in args {
        if argument == OsStr::new("--json") {
            if parsed.json || parsed.jsonl {
                return Err(());
            }
            parsed.json = true;
        } else if argument
            .to_str()
            .is_some_and(|value| value.starts_with("--"))
        {
            return Err(());
        } else {
            parsed.positional.push(argument.clone());
        }
    }
    let expected = usize::from(require_id);
    if parsed.positional.len() != expected {
        return Err(());
    }
    Ok(parsed)
}

fn parse_jobs_retry(args: &[OsString]) -> Result<ParsedJobsCommand, ()> {
    let mut parsed = ParsedJobsCommand::default();
    for argument in args {
        if argument == OsStr::new("--replace") {
            if parsed.replace {
                return Err(());
            }
            parsed.replace = true;
        } else if argument == OsStr::new("--failed-items") {
            if parsed.failed_items {
                return Err(());
            }
            parsed.failed_items = true;
        } else if argument == OsStr::new("--skip") {
            if parsed.skip {
                return Err(());
            }
            parsed.skip = true;
        } else if argument == OsStr::new("--json") {
            if parsed.json || parsed.jsonl {
                return Err(());
            }
            parsed.json = true;
        } else if argument == OsStr::new("--jsonl") {
            if parsed.json || parsed.jsonl {
                return Err(());
            }
            parsed.jsonl = true;
        } else if argument
            .to_str()
            .is_some_and(|value| value.starts_with("--"))
        {
            return Err(());
        } else {
            parsed.positional.push(argument.clone());
        }
    }
    if parsed.positional.len() != 1 {
        return Err(());
    }
    if parsed.replace && parsed.skip {
        return Err(());
    }
    Ok(parsed)
}

fn emit_jobs_usage(machine_requested: bool, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    if machine_requested {
        return emit_error(stdout, "usage_error", EXIT_USAGE);
    }
    if writeln!(stderr, "{}", crate::localization::english::jobs_usage()).is_ok() {
        EXIT_USAGE
    } else {
        EXIT_INTERNAL
    }
}

fn emit_jobs_error(
    error: HistoryError,
    machine_requested: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let exit = match error {
        HistoryError::UnknownJob
        | HistoryError::ActiveJob
        | HistoryError::IneligibleJob
        | HistoryError::UnsupportedFailedItems
        | HistoryError::NoFailedItems => EXIT_INPUT,
        _ => EXIT_INTERNAL,
    };
    if machine_requested {
        return emit_error(stdout, error.code(), exit);
    }
    if writeln!(
        stderr,
        "{}",
        crate::localization::english::jobs_error(error)
    )
    .is_ok()
    {
        exit
    } else {
        EXIT_INTERNAL
    }
}

fn open_job_history() -> Result<HistoryStore, HistoryError> {
    let store = HistoryStore::open_default()?;
    store.reconcile_interrupted()?;
    Ok(store)
}

fn run_jobs_list(json: bool, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let store = match open_job_history() {
        Ok(store) => store,
        Err(error) => return emit_jobs_error(error, json, stdout, stderr),
    };
    let jobs = match store.list() {
        Ok(jobs) => jobs,
        Err(error) => return emit_jobs_error(error, json, stdout, stderr),
    };
    if json {
        let result = JobsListResult {
            retention_limit: crate::standalone::history::RETENTION_LIMIT,
            jobs,
        };
        let document = SuccessDocument {
            schema_version: 1,
            kind: "jobs.list",
            nscb_version: env!("CARGO_PKG_VERSION"),
            result: &result,
        };
        return if write_json(&document, stdout) {
            EXIT_SUCCESS
        } else {
            EXIT_INTERNAL
        };
    }
    if jobs.is_empty() {
        return if writeln!(
            stdout,
            "{}",
            crate::localization::english::jobs_list_empty()
        )
        .is_ok()
        {
            EXIT_SUCCESS
        } else {
            EXIT_INTERNAL
        };
    }
    for job in jobs {
        if writeln!(
            stdout,
            "{}",
            crate::localization::english::jobs_list_row(&job)
        )
        .is_err()
        {
            return EXIT_INTERNAL;
        }
    }
    EXIT_SUCCESS
}

fn run_jobs_show(
    job_id: &OsStr,
    json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let Some(job_id) = job_id.to_str() else {
        return emit_jobs_error(HistoryError::UnknownJob, json, stdout, stderr);
    };
    let store = match open_job_history() {
        Ok(store) => store,
        Err(error) => return emit_jobs_error(error, json, stdout, stderr),
    };
    let job = match store.load(job_id) {
        Ok(job) => job,
        Err(error) => return emit_jobs_error(error, json, stdout, stderr),
    };
    if json {
        let result = JobsShowResult { job };
        let document = SuccessDocument {
            schema_version: 1,
            kind: "jobs.show",
            nscb_version: env!("CARGO_PKG_VERSION"),
            result: &result,
        };
        return if write_json(&document, stdout) {
            EXIT_SUCCESS
        } else {
            EXIT_INTERNAL
        };
    }
    let Ok(_) = writeln!(stdout, "{}", crate::localization::english::jobs_show(&job)) else {
        return EXIT_INTERNAL;
    };
    for item in job.items {
        if writeln!(
            stdout,
            "{}",
            crate::localization::english::jobs_show_item(&item)
        )
        .is_err()
        {
            return EXIT_INTERNAL;
        }
    }
    EXIT_SUCCESS
}

fn run_jobs_clear(json: bool, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let mut store = match open_job_history() {
        Ok(store) => store,
        Err(error) => return emit_jobs_error(error, json, stdout, stderr),
    };
    let deleted = match store.clear_terminal() {
        Ok(deleted) => deleted,
        Err(error) => return emit_jobs_error(error, json, stdout, stderr),
    };
    if json {
        let result = JobsClearResult { deleted };
        let document = SuccessDocument {
            schema_version: 1,
            kind: "jobs.clear",
            nscb_version: env!("CARGO_PKG_VERSION"),
            result: &result,
        };
        return if write_json(&document, stdout) {
            EXIT_SUCCESS
        } else {
            EXIT_INTERNAL
        };
    }
    if writeln!(
        stdout,
        "{}",
        crate::localization::english::jobs_clear_result(deleted)
    )
    .is_ok()
    {
        EXIT_SUCCESS
    } else {
        EXIT_INTERNAL
    }
}

fn run_jobs_retry(
    job_id: &OsStr,
    options: JobsRetryOptions,
    engine: &Engine,
    config: &StandaloneConfig,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    let machine_requested = options.json || options.jsonl;
    let Some(job_id) = job_id.to_str() else {
        return emit_jobs_error(HistoryError::UnknownJob, machine_requested, stdout, stderr);
    };
    let store = match open_job_history() {
        Ok(store) => store,
        Err(error) => return emit_jobs_error(error, machine_requested, stdout, stderr),
    };
    if options.failed_items {
        let intent = match store.failed_items_retry_intent(job_id) {
            Ok(intent) => intent,
            Err(error) => return emit_jobs_error(error, machine_requested, stdout, stderr),
        };
        return execute_copy_batch_failed_items_retry(
            intent,
            options,
            engine,
            stdout,
            stderr,
            #[cfg(target_os = "macos")]
            reporting,
        );
    }
    let intent = match store.retry_intent(job_id) {
        Ok(intent) => intent,
        Err(error) => return emit_jobs_error(error, machine_requested, stdout, stderr),
    };
    let retry_invocation_cwd = match std::env::current_dir() {
        Ok(path) => path,
        Err(_) => {
            return emit_jobs_error(
                HistoryError::DirectoryUnavailable,
                machine_requested,
                stdout,
                stderr,
            );
        }
    };
    if let Err(exit) =
        validate_invocation_cwd(&retry_invocation_cwd, machine_requested, stdout, stderr)
    {
        return exit;
    }
    let source = anchored_retry_path(&intent.invocation_cwd, &intent.source);
    let (destination, destination_selection) = match intent.destination_selection {
        DestinationSelection::Explicit => (
            anchored_retry_path(&intent.invocation_cwd, &intent.destination),
            DestinationSelection::Explicit,
        ),
        DestinationSelection::ConfiguredOutputDirectory
        | DestinationSelection::NativeDocumentsOutput => {
            match config.copy_destination_with_selection(&source) {
                Ok((destination, current)) => (destination, history_destination_selection(current)),
                Err(error) => {
                    if machine_requested {
                        return emit_error(stdout, error.code(), EXIT_INPUT);
                    }
                    return if write_copy_record(
                        stderr,
                        crate::localization::english::copy_error_message(error.code()),
                    ) {
                        EXIT_INPUT
                    } else {
                        EXIT_INTERNAL
                    };
                }
            }
        }
    };
    let (workspace, workspace_selection) = match intent.workspace_selection {
        WorkspaceSelection::Explicit => (
            anchored_retry_path(&intent.invocation_cwd, &intent.workspace),
            WorkspaceSelection::Explicit,
        ),
        WorkspaceSelection::HostDefault => {
            (default_copy_workspace(), WorkspaceSelection::HostDefault)
        }
    };
    let retry = ResolvedCopyJob {
        invocation_cwd: retry_invocation_cwd,
        source,
        destination,
        destination_selection,
        workspace,
        workspace_selection,
        conflict_policy: if options.replace {
            ConflictPolicy::Replace
        } else if options.skip {
            ConflictPolicy::Skip
        } else {
            ConflictPolicy::Fail
        },
        conflict_policy_provenance: if options.replace {
            ConflictPolicyProvenance::RetryExplicitReplace
        } else if options.skip {
            ConflictPolicyProvenance::RetryExplicitSkip
        } else {
            ConflictPolicyProvenance::RetryDefault
        },
        parent_job_id: Some(intent.job_id),
        parent_conflict_policy: Some(intent.conflict_policy),
        parent_conflict_policy_provenance: Some(intent.conflict_policy_provenance),
    };
    execute_copy_job(
        retry,
        CopyExecutionMode {
            json: options.json,
            jsonl: options.jsonl,
            history_enabled: true,
        },
        engine,
        stdout,
        stderr,
        #[cfg(target_os = "macos")]
        reporting,
    )
}

struct CopyInvocation {
    source: PathBuf,
    destination: Option<PathBuf>,
    workspace: Option<PathBuf>,
    replace: bool,
    json: bool,
    jsonl: bool,
}

struct SplitInvocation {
    source: PathBuf,
    bundle_directory: Option<PathBuf>,
    conflict_policy: ConflictPolicy,
    layout: SplitLayout,
    json: bool,
    jsonl: bool,
}

fn execute_copy_batch_failed_items_retry(
    intent: BatchFailedItemsRetryIntent,
    options: JobsRetryOptions,
    engine: &Engine,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    let machine_requested = options.json || options.jsonl;
    let retry_invocation_cwd = match std::env::current_dir() {
        Ok(path) => path,
        Err(_) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            return emit_jobs_error(
                HistoryError::DirectoryUnavailable,
                machine_requested,
                stdout,
                stderr,
            );
        }
    };
    if let Err(exit) =
        validate_invocation_cwd(&retry_invocation_cwd, machine_requested, stdout, stderr)
    {
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.pre_admission_complete();
        }
        return exit;
    }
    let cancellation = match scoped_cancellation() {
        Ok(cancellation) => cancellation,
        Err(_) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            return if machine_requested {
                emit_error(stdout, "signal_handler_failed", EXIT_INTERNAL)
            } else {
                let _ =
                    write_copy_record(stderr, crate::localization::english::copy_signal_failure());
                EXIT_INTERNAL
            };
        }
    };
    let workspace = match intent.workspace_selection {
        WorkspaceSelection::Explicit => intent.workspace.clone(),
        WorkspaceSelection::HostDefault => default_copy_workspace(),
    };
    if machine_requested {
        let mut paths = intent
            .items
            .iter()
            .flat_map(|item| {
                std::iter::once(item.source.as_path()).chain(item.destination.as_deref())
            })
            .collect::<Vec<_>>();
        paths.push(intent.destination.as_path());
        paths.push(workspace.as_path());
        if !paths_are_json_representable(paths) {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            return emit_error(stdout, "unrepresentable_path", EXIT_INPUT);
        }
    }
    let resolution_control =
        InputResolutionControl::new().with_cancellation(cancellation.handle().clone());
    let revalidated_split_qualifications =
        match revalidate_failed_items_split_inputs(&intent, engine, &resolution_control) {
            Ok(qualifications) => qualifications,
            Err(error) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                let code = match error {
                    FailedItemsSplitRevalidationError::Changed => {
                        return emit_jobs_error(
                            HistoryError::UnsupportedFailedItems,
                            machine_requested,
                            stdout,
                            stderr,
                        );
                    }
                    FailedItemsSplitRevalidationError::Resolver(code) => code,
                };
                let exit = input_resolution_exit_code(code);
                return if machine_requested {
                    emit_error(stdout, code.as_str(), exit)
                } else if write_copy_record(
                    stderr,
                    crate::localization::english::input_resolution_error(code),
                ) {
                    exit
                } else {
                    EXIT_INTERNAL
                };
            }
        };
    let (conflict_policy, conflict_policy_provenance) = if options.replace {
        (
            ConflictPolicy::Replace,
            ConflictPolicyProvenance::RetryExplicitReplace,
        )
    } else if options.skip {
        (
            ConflictPolicy::Skip,
            ConflictPolicyProvenance::RetryExplicitSkip,
        )
    } else {
        (ConflictPolicy::Fail, ConflictPolicyProvenance::RetryDefault)
    };
    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.begin_planning();
    }
    let mut request = if intent.workspace_selection == WorkspaceSelection::HostDefault {
        CopyBatchRequest::with_host_default_workspace(&intent.destination, &workspace)
    } else {
        CopyBatchRequest::new(&intent.destination, &workspace)
    }
    .with_conflict_policy(conflict_policy);
    for item in &intent.items {
        let Some(destination) = item.destination.clone() else {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            return emit_jobs_error(
                HistoryError::UnsupportedFailedItems,
                machine_requested,
                stdout,
                stderr,
            );
        };
        let qualification = revalidated_split_qualifications
            .iter()
            .find(|(item_key, _)| item_key == &item.item_key)
            .map(|(_, qualification)| qualification.clone());
        request = if let Some(qualification) = qualification {
            request.with_keyed_qualified_split_input_unsupported(
                item.item_key.clone(),
                item.source.clone(),
                destination,
                qualification,
            )
        } else {
            request.with_keyed_item(item.item_key.clone(), item.source.clone(), destination)
        };
    }
    let plan = match engine.plan_copy_batch(request) {
        Ok(plan) => plan,
        Err(error) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            let exit = exit_for_operation_failure(error.code());
            if machine_requested {
                return emit_error(stdout, error.code().as_str(), exit);
            }
            return if write_copy_record(
                stderr,
                crate::localization::english::copy_error(error.code()),
            ) {
                exit
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let items = intent.items.clone();
    let batch_intent = serde_json::json!({
        "schema_version": 1,
        "kind": "nscb.copy_batch_intent",
        "parent_job_id": intent.job_id,
        "retry_scope": "failed_items",
        "plan": plan.snapshot(),
        "selections": items
            .iter()
            .map(|item| item.provenance.clone())
            .collect::<Vec<_>>(),
    });
    let history_input = AdmissionInput {
        kind: JobKind::CopyThrough,
        submission_kind: SubmissionKind::IndependentBatch,
        invocation_cwd: retry_invocation_cwd,
        source: AdmissionSource::IndependentBatch,
        publication_applicability: PublicationApplicability::Publishing,
        publication: Some(PublicationMetadata {
            destination: intent.destination,
            destination_selection: intent.destination_selection,
            workspace,
            workspace_selection: intent.workspace_selection,
            conflict_policy: history_conflict_policy(conflict_policy),
            conflict_policy_provenance,
        }),
        parent_conflict_policy: Some(intent.conflict_policy),
        parent_conflict_policy_provenance: Some(intent.conflict_policy_provenance),
        parent_job_id: Some(intent.job_id),
        retry_scope: RetryScope::FailedItems,
        required_providers: Vec::new(),
        required_keys: Vec::new(),
        items,
        batch_intent: Some(batch_intent),
    };
    execute_copy_batch_prepared(
        engine,
        PreparedCopyBatch {
            plan,
            history_input: Some(history_input),
            json: options.json,
            jsonl: options.jsonl,
        },
        cancellation,
        stdout,
        stderr,
        #[cfg(target_os = "macos")]
        reporting,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FailedItemsSplitRevalidationError {
    /// Persisted evidence no longer matches the current Split selection.
    Changed,
    /// Input resolution stopped with a stable operational error.
    Resolver(nscb::InputResolutionErrorCode),
}

/// Revalidates saved Split selections in order before a failed-items retry.
///
/// One batch resolver receives only the saved logical paths under their recorded
/// bases. It rechecks current trust, manifest, and member state while sharing
/// duplicate detection and resource limits across every saved Split item.
fn revalidate_failed_items_split_inputs(
    intent: &BatchFailedItemsRetryIntent,
    engine: &Engine,
    control: &InputResolutionControl,
) -> Result<Vec<(String, SplitQualification)>, FailedItemsSplitRevalidationError> {
    let trust_store = LocalSplitTrustStore::from_environment();
    let capabilities = InputResolutionCapabilities::new()
        .with_split_trust_store(&trust_store)
        .with_control(control);
    revalidate_failed_item_split_selections(&intent.items, engine, capabilities)
}

fn revalidate_failed_item_split_selections(
    items: &[AdmissionItem],
    engine: &Engine,
    capabilities: InputResolutionCapabilities<'_>,
) -> Result<Vec<(String, SplitQualification)>, FailedItemsSplitRevalidationError> {
    let mut request = nscb::InputResolutionBatchRequest::new();
    let mut expected = Vec::new();
    for item in items {
        let qualification = item.split_qualification.as_ref();
        let Some(expected_manifest_sha256) = item.split_manifest_sha256 else {
            if qualification.is_some() {
                return Err(FailedItemsSplitRevalidationError::Changed);
            }
            continue;
        };
        let Some(base_directory) = item
            .provenance
            .as_ref()
            .and_then(|provenance| provenance.get("base_directory"))
            .and_then(serde_json::Value::as_str)
            .map(PathBuf::from)
        else {
            return Err(FailedItemsSplitRevalidationError::Changed);
        };
        if !base_directory.is_absolute() || !item.source.is_absolute() {
            return Err(FailedItemsSplitRevalidationError::Changed);
        }
        let canonical_base_directory = std::fs::canonicalize(&base_directory).map_err(|_| {
            FailedItemsSplitRevalidationError::Resolver(
                nscb::InputResolutionErrorCode::InvalidBaseDirectory,
            )
        })?;
        if canonical_base_directory != base_directory {
            return Err(FailedItemsSplitRevalidationError::Resolver(
                nscb::InputResolutionErrorCode::InvalidBaseDirectory,
            ));
        }
        let expected_source = std::fs::canonicalize(&item.source).map_err(|_| {
            FailedItemsSplitRevalidationError::Resolver(
                nscb::InputResolutionErrorCode::InputUnavailable,
            )
        })?;
        request = request.with_path(base_directory, item.source.clone());
        expected.push((
            item.item_key.clone(),
            expected_source,
            qualification,
            expected_manifest_sha256,
        ));
    }
    if expected.is_empty() {
        return Ok(Vec::new());
    }

    let resolved = engine
        .resolve_inputs_batch_request_with(request, capabilities)
        .map_err(|error| FailedItemsSplitRevalidationError::Resolver(error.code()))?;
    if resolved.entries.len() != expected.len() {
        return Err(FailedItemsSplitRevalidationError::Changed);
    }
    let mut revalidated = Vec::with_capacity(expected.len());
    for ((item_key, expected_source, qualification, expected_manifest_sha256), entry) in
        expected.into_iter().zip(resolved.entries)
    {
        let current = match entry {
            nscb::InputResolutionBatchEntry::Resolved(current) => current,
            nscb::InputResolutionBatchEntry::Failed(failure) => {
                return Err(FailedItemsSplitRevalidationError::Resolver(failure.code()));
            }
            _ => return Err(FailedItemsSplitRevalidationError::Changed),
        };
        let current_source =
            std::fs::canonicalize(current.logical_selection_path()).map_err(|_| {
                FailedItemsSplitRevalidationError::Resolver(
                    nscb::InputResolutionErrorCode::InputUnavailable,
                )
            })?;
        let Some(current_qualification) = current.qualification.as_ref() else {
            return Err(FailedItemsSplitRevalidationError::Changed);
        };
        if current_source != expected_source
            || qualification
                .is_some_and(|expected| current.qualification.as_ref() != Some(expected))
            || current.split_manifest_sha256() != Some(&expected_manifest_sha256)
        {
            return Err(FailedItemsSplitRevalidationError::Changed);
        }
        revalidated.push((item_key, current_qualification.clone()));
    }
    Ok(revalidated)
}

#[derive(Clone, Debug)]
struct ResolvedCopyJob {
    invocation_cwd: PathBuf,
    source: PathBuf,
    destination: PathBuf,
    destination_selection: DestinationSelection,
    workspace: PathBuf,
    workspace_selection: WorkspaceSelection,
    conflict_policy: ConflictPolicy,
    conflict_policy_provenance: ConflictPolicyProvenance,
    parent_job_id: Option<String>,
    parent_conflict_policy: Option<ConflictPolicyRecord>,
    parent_conflict_policy_provenance: Option<ConflictPolicyProvenance>,
}

#[derive(Clone, Copy)]
struct CopyExecutionMode {
    json: bool,
    jsonl: bool,
    history_enabled: bool,
}

/// Holds paths as supplied so Engine planning can return AlreadyTrimmed before
/// it resolves the output or workspace.
struct XciTrimInvocation {
    source: PathBuf,
    output: PathBuf,
    workspace: PathBuf,
    verification_key: PathBuf,
    json: bool,
    jsonl: bool,
}

fn parse_xci_trim(args: &[OsString]) -> Result<XciTrimInvocation, ()> {
    if !is_xci_trim_command(args) {
        return Err(());
    }

    let mut source = None;
    let mut output = None;
    let mut workspace = None;
    let mut verification_key = None;
    let mut json = false;
    let mut jsonl = false;
    let mut index = 1;

    while index < args.len() {
        let argument = &args[index];
        let path = if argument == OsStr::new("--source") {
            Some(&mut source)
        } else if argument == OsStr::new("--output") {
            Some(&mut output)
        } else if argument == OsStr::new("--workspace") {
            Some(&mut workspace)
        } else if argument == OsStr::new("--xci-verification-key") {
            Some(&mut verification_key)
        } else {
            None
        };

        if let Some(path) = path {
            if path.is_some() {
                return Err(());
            }
            index += 1;
            let value = args.get(index).ok_or(())?;
            if value
                .to_str()
                .is_some_and(|argument| argument.starts_with("--"))
            {
                return Err(());
            }
            *path = Some(PathBuf::from(value));
        } else if argument == OsStr::new("--json") {
            if json || jsonl {
                return Err(());
            }
            json = true;
        } else if argument == OsStr::new("--jsonl") {
            if jsonl || json {
                return Err(());
            }
            jsonl = true;
        } else {
            return Err(());
        }

        index += 1;
    }

    Ok(XciTrimInvocation {
        source: source.ok_or(())?,
        output: output.ok_or(())?,
        workspace: workspace.ok_or(())?,
        verification_key: verification_key.ok_or(())?,
        json,
        jsonl,
    })
}

fn parse_copy(args: &[OsString]) -> Result<CopyInvocation, ()> {
    if args
        .first()
        .is_none_or(|argument| argument != OsStr::new("copy"))
    {
        return Err(());
    }
    let mut positionals = Vec::new();
    let mut workspace = None;
    let mut replace = false;
    let mut json = false;
    let mut jsonl = false;
    let mut index = 1;
    while index < args.len() {
        let argument = &args[index];
        if argument == OsStr::new("--workspace") {
            if workspace.is_some() {
                return Err(());
            }
            index += 1;
            let value = args.get(index).ok_or(())?;
            if value
                .to_str()
                .is_some_and(|argument| argument.starts_with("--"))
            {
                return Err(());
            }
            workspace = Some(PathBuf::from(value));
        } else if argument == OsStr::new("--replace") {
            if replace {
                return Err(());
            }
            replace = true;
        } else if argument == OsStr::new("--json") {
            if json {
                return Err(());
            }
            json = true;
        } else if argument == OsStr::new("--jsonl") {
            if jsonl {
                return Err(());
            }
            jsonl = true;
        } else if argument
            .to_str()
            .is_some_and(|value| value.starts_with("--"))
        {
            return Err(());
        } else {
            positionals.push(PathBuf::from(argument));
        }
        index += 1;
    }
    if json && jsonl {
        return Err(());
    }
    if !(1..=2).contains(&positionals.len()) {
        return Err(());
    }
    let destination = if positionals.len() == 2 {
        Some(positionals.pop().ok_or(())?)
    } else {
        None
    };
    let source = positionals.pop().ok_or(())?;
    Ok(CopyInvocation {
        source,
        destination,
        workspace,
        replace,
        json,
        jsonl,
    })
}

fn parse_split(args: &[OsString]) -> Result<SplitInvocation, ()> {
    if !is_split_command(args) {
        return Err(());
    }
    let mut positionals = Vec::new();
    let mut conflict_policy = ConflictPolicy::Fail;
    let mut conflict_selected = false;
    let mut layout = SplitLayout::Canonical;
    let mut layout_selected = false;
    let mut json = false;
    let mut jsonl = false;
    let mut arguments = args.iter().skip(1).peekable();
    while let Some(argument) = arguments.next() {
        if argument == OsStr::new("--replace") {
            if conflict_selected {
                return Err(());
            }
            conflict_selected = true;
            conflict_policy = ConflictPolicy::Replace;
        } else if argument == OsStr::new("--skip") {
            if conflict_selected {
                return Err(());
            }
            conflict_selected = true;
            conflict_policy = ConflictPolicy::Skip;
        } else if argument == OsStr::new("--layout") {
            if layout_selected {
                return Err(());
            }
            layout_selected = true;
            layout = match arguments.next().and_then(|value| value.to_str()) {
                Some("canonical") => SplitLayout::Canonical,
                Some("legacy-xc") => SplitLayout::LegacyXc,
                Some("legacy-ns") => SplitLayout::LegacyNs,
                _ => return Err(()),
            };
        } else if argument == OsStr::new("--json") {
            if json {
                return Err(());
            }
            json = true;
        } else if argument == OsStr::new("--jsonl") {
            if jsonl {
                return Err(());
            }
            jsonl = true;
        } else if argument
            .to_str()
            .is_some_and(|value| value.starts_with("--"))
        {
            return Err(());
        } else {
            positionals.push(PathBuf::from(argument));
        }
    }
    if json && jsonl || !(1..=2).contains(&positionals.len()) {
        return Err(());
    }
    let bundle_directory = if positionals.len() == 2 {
        Some(positionals.pop().ok_or(())?)
    } else {
        None
    };
    let source = positionals.pop().ok_or(())?;
    Ok(SplitInvocation {
        source,
        bundle_directory,
        conflict_policy,
        layout,
        json,
        jsonl,
    })
}

impl ResolvedCopyJob {
    fn admission_input(&self, plan: &OperationPlan) -> AdmissionInput {
        let snapshot = plan.snapshot();
        let publication_applicability = plan.publication_applicability();
        let publication = match publication_applicability {
            PublicationApplicability::Publishing => Some(PublicationMetadata {
                destination: self.destination.clone(),
                destination_selection: self.destination_selection,
                workspace: self.workspace.clone(),
                workspace_selection: self.workspace_selection,
                conflict_policy: history_conflict_policy(self.conflict_policy),
                conflict_policy_provenance: self.conflict_policy_provenance,
            }),
            PublicationApplicability::NotApplicable => None,
            _ => None,
        };
        let item_evidence = match publication_applicability {
            PublicationApplicability::NotApplicable => {
                Some(serde_json::to_value(snapshot).expect("typed plan snapshot serializes"))
            }
            PublicationApplicability::Publishing => None,
            _ => None,
        };
        AdmissionInput {
            kind: JobKind::CopyThrough,
            submission_kind: SubmissionKind::Single,
            invocation_cwd: self.invocation_cwd.clone(),
            source: AdmissionSource::Single(self.source.clone()),
            publication_applicability,
            publication,
            parent_conflict_policy: self.parent_conflict_policy,
            parent_conflict_policy_provenance: self.parent_conflict_policy_provenance,
            parent_job_id: self.parent_job_id.clone(),
            retry_scope: RetryScope::All,
            required_providers: snapshot.required_providers().to_vec(),
            required_keys: snapshot.required_keys().to_vec(),
            batch_intent: None,
            items: vec![AdmissionItem {
                item_key: "copy-through".to_owned(),
                source: self.source.clone(),
                destination: (publication_applicability == PublicationApplicability::Publishing)
                    .then(|| self.destination.clone()),
                provenance: None,
                evidence: item_evidence,
                split_qualification: None,
                split_manifest_sha256: None,
            }],
        }
    }
}

struct CopyBatchInvocation {
    output_directory: PathBuf,
    selections: Vec<InputSelection>,
    workspace: Option<PathBuf>,
    recursive: bool,
    follow_symlinks: bool,
    conflict_policy: ConflictPolicy,
    json: bool,
    jsonl: bool,
}

struct ResolvedCopyBatchItem {
    source: PathBuf,
    destination: Option<PathBuf>,
    provenance: serde_json::Value,
    forced_failure: Option<OperationFailureCode>,
    qualified_split: Option<nscb::ResolvedInput>,
    resolver_failure: Option<nscb::InputResolutionFailure>,
}

struct PreparedCopyBatch {
    plan: CopyBatchPlan,
    history_input: Option<AdmissionInput>,
    json: bool,
    jsonl: bool,
}

#[derive(Serialize)]
struct CopyBatchJobEventDocument {
    schema_version: u8,
    kind: &'static str,
    nscb_version: &'static str,
    submission_kind: &'static str,
    sequence: u64,
    snapshot: CopyBatchSessionSnapshot,
    #[serde(flatten)]
    event: CopyBatchEventKind,
}

#[derive(Serialize)]
struct CopyBatchJobResultDocument<'a> {
    schema_version: u8,
    kind: &'static str,
    nscb_version: &'static str,
    submission_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    job_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_error: Option<&'static str>,
    sequence: u64,
    snapshot: CopyBatchSessionSnapshot,
    result: &'a CopyBatchResult,
}

fn parse_copy_batch(args: &[OsString]) -> Result<CopyBatchInvocation, ()> {
    if args
        .first()
        .is_none_or(|argument| argument != OsStr::new("copy-batch"))
    {
        return Err(());
    }
    let mut output_directory = None;
    let mut selections = Vec::new();
    let mut workspace = None;
    let mut recursive = false;
    let mut follow_symlinks = false;
    let mut conflict_policy = None;
    let mut json = false;
    let mut jsonl = false;
    let mut positional_only = false;
    let mut index = 1;
    while index < args.len() {
        let argument = &args[index];
        if !positional_only && argument == OsStr::new("--") {
            positional_only = true;
        } else if !positional_only && argument == OsStr::new("--output-dir") {
            if output_directory.is_some() {
                return Err(());
            }
            index += 1;
            let value = args.get(index).ok_or(())?;
            if value.to_str().is_some_and(|value| value.starts_with("--")) {
                return Err(());
            }
            output_directory = Some(PathBuf::from(value));
        } else if !positional_only && argument == OsStr::new("--workspace") {
            if workspace.is_some() {
                return Err(());
            }
            index += 1;
            let value = args.get(index).ok_or(())?;
            if value.to_str().is_some_and(|value| value.starts_with("--")) {
                return Err(());
            }
            workspace = Some(PathBuf::from(value));
        } else if !positional_only && argument == OsStr::new("--input-list") {
            index += 1;
            let value = args.get(index).ok_or(())?;
            if value.to_str().is_some_and(|value| value.starts_with("--")) {
                return Err(());
            }
            selections.push(InputSelection::InputList(PathBuf::from(value)));
        } else if !positional_only && argument == OsStr::new("--conflict") {
            if conflict_policy.is_some() {
                return Err(());
            }
            index += 1;
            conflict_policy = Some(match args.get(index).and_then(|value| value.to_str()) {
                Some("fail") => ConflictPolicy::Fail,
                Some("replace") => ConflictPolicy::Replace,
                Some("skip") => ConflictPolicy::Skip,
                _ => return Err(()),
            });
        } else if !positional_only && argument == OsStr::new("--replace") {
            if conflict_policy.replace(ConflictPolicy::Replace).is_some() {
                return Err(());
            }
        } else if !positional_only && argument == OsStr::new("--skip") {
            if conflict_policy.replace(ConflictPolicy::Skip).is_some() {
                return Err(());
            }
        } else if !positional_only && argument == OsStr::new("--recursive") {
            if recursive {
                return Err(());
            }
            recursive = true;
        } else if !positional_only && argument == OsStr::new("--follow-symlinks") {
            if follow_symlinks {
                return Err(());
            }
            follow_symlinks = true;
        } else if !positional_only && argument == OsStr::new("--json") {
            if json || jsonl {
                return Err(());
            }
            json = true;
        } else if !positional_only && argument == OsStr::new("--jsonl") {
            if json || jsonl {
                return Err(());
            }
            jsonl = true;
        } else if !positional_only
            && argument
                .to_str()
                .is_some_and(|value| value.starts_with("--"))
        {
            return Err(());
        } else {
            selections.push(InputSelection::Path(PathBuf::from(argument)));
        }
        index += 1;
    }
    let output_directory = output_directory.ok_or(())?;
    if selections.is_empty() {
        return Err(());
    }
    Ok(CopyBatchInvocation {
        output_directory,
        selections,
        workspace,
        recursive,
        follow_symlinks,
        conflict_policy: conflict_policy.unwrap_or(ConflictPolicy::Fail),
        json,
        jsonl,
    })
}

fn history_conflict_policy(policy: ConflictPolicy) -> ConflictPolicyRecord {
    match policy {
        ConflictPolicy::Fail => ConflictPolicyRecord::Fail,
        ConflictPolicy::Replace => ConflictPolicyRecord::Replace,
        ConflictPolicy::Skip => ConflictPolicyRecord::Skip,
        _ => ConflictPolicyRecord::Fail,
    }
}

fn copy_batch_admission_input(
    plan: &CopyBatchPlan,
    mapped: &[ResolvedCopyBatchItem],
    invocation_cwd: &Path,
    workspace_selection: WorkspaceSelection,
) -> AdmissionInput {
    let snapshot = plan.snapshot();
    let items = snapshot
        .items()
        .iter()
        .zip(mapped)
        .map(|(item, selection)| AdmissionItem {
            item_key: item.item_key().to_owned(),
            source: item.source().to_path_buf(),
            destination: item.destination().map(Path::to_path_buf),
            provenance: Some(copy_batch_selection_provenance(selection)),
            evidence: None,
            split_qualification: None,
            split_manifest_sha256: None,
        })
        .collect::<Vec<_>>();
    let batch_intent = serde_json::json!({
        "schema_version": 1,
        "kind": "nscb.copy_batch_intent",
        "plan": snapshot,
        "selections": mapped
            .iter()
            .map(copy_batch_selection_provenance)
            .collect::<Vec<_>>(),
    });
    AdmissionInput {
        kind: JobKind::CopyThrough,
        submission_kind: SubmissionKind::IndependentBatch,
        invocation_cwd: invocation_cwd.to_path_buf(),
        source: AdmissionSource::IndependentBatch,
        publication_applicability: PublicationApplicability::Publishing,
        publication: Some(PublicationMetadata {
            destination: snapshot.destination_directory().to_path_buf(),
            destination_selection: DestinationSelection::Explicit,
            workspace: snapshot.workspace().to_path_buf(),
            workspace_selection,
            conflict_policy: history_conflict_policy(snapshot.conflict_policy()),
            conflict_policy_provenance: match snapshot.conflict_policy() {
                ConflictPolicy::Replace => ConflictPolicyProvenance::CliReplace,
                ConflictPolicy::Skip => ConflictPolicyProvenance::CliSkip,
                _ => ConflictPolicyProvenance::Default,
            },
        }),
        parent_conflict_policy: None,
        parent_conflict_policy_provenance: None,
        parent_job_id: None,
        retry_scope: RetryScope::FailedItems,
        required_providers: Vec::new(),
        required_keys: Vec::new(),
        items,
        batch_intent: Some(batch_intent),
    }
}

fn execute_copy_batch_prepared(
    engine: &Engine,
    prepared: PreparedCopyBatch,
    cancellation: ScopedCancellation,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    let machine_requested = prepared.json || prepared.jsonl;
    let session = CopyBatchSession::new();
    let consumer = if prepared.jsonl {
        let event_capacity = prepared
            .plan
            .snapshot()
            .items()
            .len()
            .saturating_mul(2)
            .saturating_add(8);
        match session.subscribe_events_with_capacity(event_capacity) {
            Ok(consumer) => Some(consumer),
            Err(code) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                return emit_error(stdout, code.as_str(), exit_for_operation_failure(code));
            }
        }
    } else {
        None
    };
    let (history_job_id, _history_admission, mut batch_history_store) =
        if let Some(history_input) = prepared.history_input {
            let (pending, lease) = match prepare_copy_batch_history(history_input) {
                Ok(history) => history,
                Err(error) => {
                    #[cfg(target_os = "macos")]
                    if let Some(reporting) = reporting {
                        reporting.pre_admission_complete();
                    }
                    return emit_copy_history_error(error, machine_requested, stdout, stderr);
                }
            };
            let admitted = match pending.commit() {
                Ok(admitted) => admitted,
                Err(error) => {
                    #[cfg(target_os = "macos")]
                    if let Some(reporting) = reporting {
                        reporting.pre_admission_complete();
                    }
                    return emit_copy_history_error(error, machine_requested, stdout, stderr);
                }
            };
            let job_id = admitted.job_id.clone();
            let store = match HistoryStore::open_default() {
                Ok(store) => store,
                Err(error) => {
                    drop(admitted);
                    drop(lease);
                    return emit_copy_history_error(error, machine_requested, stdout, stderr);
                }
            };
            if let Err(error) = store.begin_running(&job_id) {
                drop(admitted);
                drop(lease);
                return emit_copy_history_error(error, machine_requested, stdout, stderr);
            }
            (Some(job_id), Some((admitted, lease)), Some(store))
        } else {
            (None, None, None)
        };
    let execution = if let (Some(job_id), Some(store)) =
        (history_job_id.as_deref(), batch_history_store.as_ref())
    {
        engine.execute_copy_batch_with_checkpoint(
            prepared.plan,
            &session,
            cancellation.handle().clone(),
            |checkpoint| {
                store
                    .checkpoint_batch_item(job_id, &checkpoint)
                    .map_err(|_| CopyBatchCheckpointError)
            },
        )
    } else {
        engine.execute_copy_batch_with_checkpoint(
            prepared.plan,
            &session,
            cancellation.handle().clone(),
            |_| Ok(()),
        )
    };
    let history_error = match (history_job_id.as_deref(), batch_history_store.as_mut()) {
        (Some(job_id), Some(store)) => match session.last_completion() {
            Ok(Some(completion)) => store
                .complete_batch(job_id, &completion, execution.failed_checkpoint())
                .err(),
            Ok(None) | Err(_) => Some(HistoryError::CompletionFailed),
        },
        _ => None,
    };
    drop(cancellation);
    let result = execution.result();
    let mut output_ok = true;
    if let Some(consumer) = consumer {
        output_ok &= write_copy_batch_events(&consumer, stdout);
    }
    if output_ok && machine_requested {
        output_ok &=
            write_copy_batch_completion(&session, stdout, history_job_id.as_deref(), history_error);
    } else if output_ok && history_error.is_none() {
        output_ok =
            write_copy_batch_human_result(result, history_job_id.as_deref(), stdout, stderr);
    }
    if !machine_requested
        && output_ok
        && let Some(error) = history_error
    {
        let message = if error == HistoryError::CompletionFailed {
            crate::localization::english::jobs_error(error)
        } else {
            crate::localization::english::copy_history_error(error.code())
        };
        output_ok = write_copy_record(stderr, message);
    }
    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.job_complete();
        if !output_ok || exit_for_copy_batch_result(result) == EXIT_INTERNAL {
            reporting.fail();
        }
    }
    if !output_ok || history_error.is_some() {
        #[cfg(not(target_os = "macos"))]
        if !output_ok {
            let _ = write_copy_record(stderr, crate::localization::english::output_failure());
        }
        return EXIT_INTERNAL;
    }
    exit_for_copy_batch_result(result)
}

#[cfg(target_os = "macos")]
fn run_copy_batch_with_control(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    reporting: Option<&ReportingControl>,
) -> i32 {
    run_copy_batch_impl(args, engine, standalone, stdout, stderr, reporting)
}

#[cfg(not(target_os = "macos"))]
fn run_copy_batch(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    run_copy_batch_impl(args, engine, standalone, stdout, stderr)
}

fn run_copy_batch_impl(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    let invocation = match parse_copy_batch(args) {
        Ok(invocation) => invocation,
        Err(()) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_output_requested_before_delimiter(args) {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            return if write_copy_record(stderr, crate::localization::english::copy_batch_usage()) {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let machine_requested = invocation.json || invocation.jsonl;
    let cancellation = match scoped_cancellation() {
        Ok(cancellation) => cancellation,
        Err(_) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            return if machine_requested {
                emit_error(stdout, "signal_handler_failed", EXIT_INTERNAL)
            } else {
                let _ =
                    write_copy_record(stderr, crate::localization::english::copy_signal_failure());
                EXIT_INTERNAL
            };
        }
    };
    let output_metadata = match std::fs::symlink_metadata(&invocation.output_directory) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => metadata,
        _ => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_requested {
                return emit_error(stdout, "output_directory_unavailable", EXIT_INPUT);
            }
            return if write_copy_record(
                stderr,
                crate::localization::english::copy_batch_output_directory_unavailable(),
            ) {
                EXIT_INPUT
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let _ = output_metadata;
    let output_directory = match std::fs::canonicalize(&invocation.output_directory) {
        Ok(path) => path,
        Err(_) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_requested {
                return emit_error(stdout, "output_directory_unavailable", EXIT_INPUT);
            }
            return if write_copy_record(
                stderr,
                crate::localization::english::copy_batch_output_directory_unavailable(),
            ) {
                EXIT_INPUT
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let invocation_cwd = match std::env::current_dir() {
        Ok(path) => path,
        Err(_) => {
            return emit_copy_history_error(
                HistoryError::DirectoryUnavailable,
                machine_requested,
                stdout,
                stderr,
            );
        }
    };
    if let Err(exit) = validate_invocation_cwd(&invocation_cwd, machine_requested, stdout, stderr) {
        return exit;
    }
    let mut resolution = InputResolutionRequest::new(&invocation_cwd)
        .with_recursive(invocation.recursive)
        .with_follow_symlinks(invocation.follow_symlinks);
    for selection in invocation.selections {
        resolution = resolution.with_selection(selection);
    }
    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.begin_planning();
    }
    copy_batch_resolution_entry_for_cli();
    let split_trust_store = LocalSplitTrustStore::from_environment();
    let resolution_control =
        InputResolutionControl::new().with_cancellation(cancellation.handle().clone());
    let resolved = match engine.resolve_inputs_batch_with(
        resolution,
        InputResolutionCapabilities::new()
            .with_split_trust_store(&split_trust_store)
            .with_control(&resolution_control),
    ) {
        Ok(resolved) => resolved,
        Err(error) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            let exit = input_resolution_exit_code(error.code());
            if machine_requested {
                return emit_error(stdout, error.code().as_str(), exit);
            }
            return if write_copy_record(
                stderr,
                crate::localization::english::input_resolution_error(error.code()),
            ) {
                exit
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let workspace = invocation
        .workspace
        .as_deref()
        .map(|path| anchored_retry_path(&invocation_cwd, path))
        .unwrap_or_else(default_copy_workspace);
    if !copy_batch_resolution_paths_are_json_representable(&resolved, &output_directory, &workspace)
    {
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.pre_admission_complete();
        }
        return emit_unrepresentable_path_error(machine_requested, stdout, stderr);
    }
    let mut mapped = Vec::with_capacity(resolved.entries.len());
    for entry in resolved.entries {
        let (source, provenance, forced_failure, qualified_split, resolver_failure) = match entry {
            nscb::InputResolutionBatchEntry::Resolved(input) => {
                let source = if input.qualification.is_some() || input.segments.len() != 1 {
                    input.logical_selection_path()
                } else {
                    input
                        .segments
                        .first()
                        .map(|segment| segment.path.clone())
                        .unwrap_or_else(|| input.provenance.selection_path.clone())
                };
                let qualified_split = input.qualification.is_some().then(|| input.clone());
                let forced_failure = (input.qualification.is_some() || input.segments.len() != 1)
                    .then_some(OperationFailureCode::SplitInputUnsupported);
                (
                    source,
                    copy_batch_provenance(&input.provenance),
                    forced_failure,
                    qualified_split,
                    None,
                )
            }
            nscb::InputResolutionBatchEntry::Failed(failure) => {
                let forced_failure = Some(match failure.code() {
                    nscb::InputResolutionErrorCode::EmptySelection => {
                        OperationFailureCode::EmptySelection
                    }
                    _ => OperationFailureCode::SourceUnavailable,
                });
                (
                    failure.requested_path().to_path_buf(),
                    copy_batch_failure_provenance(&failure),
                    forced_failure,
                    None,
                    Some(failure),
                )
            }
            _ => (
                output_directory.clone(),
                serde_json::json!({"source": "future_resolution_entry"}),
                Some(OperationFailureCode::UnsupportedCapability),
                None,
                None,
            ),
        };
        let destination = if forced_failure == Some(OperationFailureCode::EmptySelection) {
            None
        } else {
            Some(
                source
                    .file_name()
                    .map(|name| output_directory.join(name))
                    .unwrap_or_else(|| output_directory.clone()),
            )
        };
        mapped.push(ResolvedCopyBatchItem {
            source,
            destination,
            provenance,
            forced_failure,
            qualified_split,
            resolver_failure,
        });
    }
    if machine_requested {
        let mut paths = mapped
            .iter()
            .flat_map(|item| {
                std::iter::once(item.source.as_path()).chain(item.destination.as_deref())
            })
            .collect::<Vec<_>>();
        paths.push(output_directory.as_path());
        paths.push(workspace.as_path());
        if !paths_are_json_representable(paths) {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            return emit_error(stdout, "unrepresentable_path", EXIT_INPUT);
        }
    }
    let mut request = if invocation.workspace.is_some() {
        CopyBatchRequest::new(&output_directory, &workspace)
    } else {
        CopyBatchRequest::with_host_default_workspace(&output_directory, &workspace)
    }
    .with_conflict_policy(invocation.conflict_policy);
    for item in &mapped {
        request = if let Some(input) = item.qualified_split.clone() {
            let Some(destination) = item.destination.as_deref() else {
                return emit_error(stdout, "destination_unavailable", EXIT_INPUT);
            };
            request.with_qualified_split_input_unsupported(input, destination)
        } else if item.forced_failure == Some(OperationFailureCode::EmptySelection) {
            let Some(failure) = item.resolver_failure.clone() else {
                return emit_error(stdout, "empty_selection", EXIT_INPUT);
            };
            match request.with_resolved_empty_selection_failure(failure) {
                Ok(request) => request,
                Err(failure) => {
                    return emit_error(
                        stdout,
                        failure.code().as_str(),
                        input_resolution_exit_code(failure.code()),
                    );
                }
            }
        } else if let Some(failure) = item.forced_failure {
            let Some(destination) = item.destination.as_deref() else {
                return emit_error(stdout, "destination_unavailable", EXIT_INPUT);
            };
            request.with_preflight_failure(&item.source, destination, failure)
        } else {
            let Some(destination) = item.destination.as_deref() else {
                return emit_error(stdout, "destination_unavailable", EXIT_INPUT);
            };
            request.with_item(&item.source, destination)
        };
    }
    let plan = match engine.plan_copy_batch(request) {
        Ok(plan) => plan,
        Err(error) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            let exit = exit_for_operation_failure(error.code());
            if machine_requested {
                return emit_error(stdout, error.code().as_str(), exit);
            }
            return if write_copy_record(
                stderr,
                crate::localization::english::copy_error(error.code()),
            ) {
                exit
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let workspace_selection = if invocation.workspace.is_some() {
        WorkspaceSelection::Explicit
    } else {
        WorkspaceSelection::HostDefault
    };
    let history_input = standalone
        .is_some()
        .then(|| copy_batch_admission_input(&plan, &mapped, &invocation_cwd, workspace_selection));
    execute_copy_batch_prepared(
        engine,
        PreparedCopyBatch {
            plan,
            history_input,
            json: invocation.json,
            jsonl: invocation.jsonl,
        },
        cancellation,
        stdout,
        stderr,
        #[cfg(target_os = "macos")]
        reporting,
    )
}

fn copy_batch_provenance(provenance: &nscb::InputProvenance) -> serde_json::Value {
    serde_json::json!({
        "schema_version": COPY_BATCH_ITEM_PROVENANCE_SCHEMA_VERSION,
        "kind": COPY_BATCH_ITEM_PROVENANCE_KIND,
        "selection_index": provenance.selection_index,
        "source": provenance.source,
        "selection_path": provenance.selection_path,
        "base_directory": provenance.base_directory,
        "input_list_entry_index": provenance.input_list_entry_index,
        "input_list_entry_path": provenance.input_list_entry_path,
        "discovered_directory": provenance.discovered_directory,
        "discovered_relative_path": provenance.discovered_relative_path,
    })
}

fn copy_batch_selection_provenance(selection: &ResolvedCopyBatchItem) -> serde_json::Value {
    let mut provenance = selection.provenance.clone();
    if let Some(input) = selection.qualified_split.as_ref()
        && let Some(qualification) = input.qualification.as_ref()
        && let Some(manifest_sha256) = input.split_manifest_sha256()
    {
        provenance["split_qualification"] = serde_json::json!({
            "kind": qualification.kind,
            "manifest_schema_version": qualification.manifest_schema_version,
            "original_size_bytes": qualification.original_size_bytes,
            "original_sha256": qualification.original_sha256.to_hex(),
            "manifest_sha256": manifest_sha256.to_hex(),
        });
    }
    provenance
}

fn copy_batch_failure_provenance(failure: &nscb::InputResolutionFailure) -> serde_json::Value {
    serde_json::json!({
        "schema_version": COPY_BATCH_ITEM_PROVENANCE_SCHEMA_VERSION,
        "kind": COPY_BATCH_ITEM_PROVENANCE_KIND,
        "selection_index": failure.selection_index(),
        "source": failure.source(),
        "selection_path": failure.selection_path(),
        "base_directory": failure.base_directory(),
        "input_list_entry_index": failure.input_list_entry_index(),
        "input_list_entry_path": failure.input_list_entry_path(),
        "discovered_directory": failure.discovered_directory(),
        "discovered_relative_path": failure.discovered_relative_path(),
        "requested_path": failure.requested_path(),
        "failure_code": failure.code(),
        "phase": "resolution",
    })
}

fn write_copy_batch_events(consumer: &CopyBatchEventConsumer, stdout: &mut dyn Write) -> bool {
    let mut ok = true;
    let mut events = Vec::new();
    while let Ok(event) = consumer.try_recv() {
        events.push(event);
    }
    for event in events {
        if matches!(event.event(), CopyBatchEventKind::Completed { .. }) {
            continue;
        }
        ok &= write_json(
            &CopyBatchJobEventDocument {
                schema_version: 2,
                kind: "job.event",
                nscb_version: env!("CARGO_PKG_VERSION"),
                submission_kind: "independent_batch",
                sequence: event.sequence(),
                snapshot: event.snapshot(),
                event: event.event().clone(),
            },
            stdout,
        );
        ok &= stdout.flush().is_ok();
    }
    ok
}

fn write_copy_batch_completion(
    session: &CopyBatchSession,
    stdout: &mut dyn Write,
    job_id: Option<&str>,
    history_error: Option<HistoryError>,
) -> bool {
    let Ok(Some(completion)) = session.last_completion() else {
        return false;
    };
    write_json(
        &CopyBatchJobResultDocument {
            schema_version: 2,
            kind: "job.result",
            nscb_version: env!("CARGO_PKG_VERSION"),
            submission_kind: "independent_batch",
            job_id,
            history_error: history_error.map(HistoryError::code),
            sequence: completion.sequence(),
            snapshot: completion.snapshot(),
            result: completion.result(),
        },
        stdout,
    )
}

fn write_copy_batch_human_result(
    result: &CopyBatchResult,
    job_id: Option<&str>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> bool {
    let message = crate::localization::english::copy_batch_human_result(result, job_id);
    if result.state() == JobState::Succeeded {
        write_copy_record(stdout, &message)
    } else {
        write_copy_record(stderr, &message)
    }
}

fn exit_for_copy_batch_result(result: &CopyBatchResult) -> i32 {
    let item_exit = result
        .items()
        .iter()
        .filter_map(|item| item.failure().map(|failure| failure.code()))
        .map(exit_for_operation_failure)
        .max_by_key(|exit| batch_exit_precedence(*exit));
    match result.state() {
        JobState::Succeeded => EXIT_SUCCESS,
        JobState::CompletedWithIssues if item_exit == Some(EXIT_INTERNAL) => EXIT_INTERNAL,
        JobState::CompletedWithIssues => EXIT_COMPLETED_WITH_ISSUES,
        JobState::Cancelled if item_exit == Some(EXIT_INTERNAL) => EXIT_INTERNAL,
        JobState::Cancelled => EXIT_CANCELLED,
        JobState::Failed => result
            .failure()
            .map(|failure| exit_for_operation_failure(failure.code()))
            .into_iter()
            .chain(item_exit)
            .max_by_key(|exit| batch_exit_precedence(*exit))
            .unwrap_or(EXIT_INTERNAL),
        _ => EXIT_INTERNAL,
    }
}

fn batch_exit_precedence(exit: i32) -> u8 {
    match exit {
        EXIT_INTERNAL => 4,
        EXIT_CANCELLED => 3,
        EXIT_CONFLICT => 2,
        EXIT_INPUT => 1,
        _ => 0,
    }
}

fn history_destination_selection(selection: CopyDestinationSelection) -> DestinationSelection {
    match selection {
        CopyDestinationSelection::ConfiguredOutputDirectory => {
            DestinationSelection::ConfiguredOutputDirectory
        }
        CopyDestinationSelection::NativeDocumentsOutput => {
            DestinationSelection::NativeDocumentsOutput
        }
    }
}

fn default_copy_workspace() -> PathBuf {
    std::env::temp_dir().join("nscb-copy-through")
}

fn anchored_retry_path(invocation_cwd: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        invocation_cwd.join(path)
    }
}

fn copy_plan_paths_are_json_representable(plan: &OperationPlan) -> bool {
    let snapshot = plan.snapshot();
    let publication = snapshot.publication();
    paths_are_json_representable(std::iter::once(snapshot.source().path()).chain(
        publication.into_iter().flat_map(|publication| {
            std::iter::once(publication.destination())
                .chain(std::iter::once(publication.workspace()))
                .chain(std::iter::once(publication.destination_lock_path()))
                .chain(
                    publication
                        .planned_artifacts()
                        .iter()
                        .map(|artifact| artifact.path()),
                )
        }),
    ))
}

fn paths_are_json_representable<'a>(paths: impl IntoIterator<Item = &'a Path>) -> bool {
    paths.into_iter().all(|path| path.to_str().is_some())
}

fn copy_batch_resolution_paths_are_json_representable(
    resolved: &nscb::InputResolutionBatchResult,
    output_directory: &Path,
    workspace: &Path,
) -> bool {
    let mut paths = vec![output_directory, workspace];
    for entry in &resolved.entries {
        match entry {
            nscb::InputResolutionBatchEntry::Resolved(input) => {
                paths.extend(input.segments.iter().map(|segment| segment.path.as_path()));
                paths.push(input.provenance.selection_path.as_path());
                if let Some(path) = input.provenance.input_list_entry_path.as_deref() {
                    paths.push(path);
                }
                if let Some(path) = input.provenance.discovered_directory.as_deref() {
                    paths.push(path);
                }
                if let Some(path) = input.provenance.discovered_relative_path.as_deref() {
                    paths.push(path);
                }
            }
            nscb::InputResolutionBatchEntry::Failed(failure) => {
                paths.push(failure.selection_path());
                if let Some(path) = failure.input_list_entry_path() {
                    paths.push(path);
                }
                if let Some(path) = failure.discovered_directory() {
                    paths.push(path);
                }
                if let Some(path) = failure.discovered_relative_path() {
                    paths.push(path);
                }
                paths.push(failure.requested_path());
            }
            _ => {}
        }
    }
    paths_are_json_representable(paths)
}

fn prepare_copy_history(
    job: &ResolvedCopyJob,
    plan: &OperationPlan,
) -> Result<(PendingAdmission, JobLease), HistoryError> {
    let store = HistoryStore::open_default()?;
    store.reconcile_interrupted()?;
    let pending = store.begin_admission(job.admission_input(plan))?;
    let lease = pending.acquire_lease()?;
    debug_assert_eq!(lease.job_id(), pending.job_id());
    Ok((pending, lease))
}

fn xci_trim_admission_input(plan: &OperationPlan) -> Result<AdmissionInput, HistoryError> {
    if plan.snapshot().operation_kind() != nscb::OperationKind::XciTrim {
        return Err(HistoryError::AdmissionFailed);
    }

    let source = plan.snapshot().source().path().to_path_buf();
    let publication = match plan.publication_applicability() {
        PublicationApplicability::Publishing => {
            let publication = plan
                .snapshot()
                .publication()
                .ok_or(HistoryError::AdmissionFailed)?;
            Some(PublicationMetadata {
                destination: publication.destination().to_path_buf(),
                destination_selection: DestinationSelection::Explicit,
                workspace: publication.workspace().to_path_buf(),
                workspace_selection: WorkspaceSelection::Explicit,
                conflict_policy: history_conflict_policy(ConflictPolicy::Fail),
                conflict_policy_provenance: ConflictPolicyProvenance::Default,
            })
        }
        PublicationApplicability::NotApplicable if plan.snapshot().publication().is_none() => None,
        PublicationApplicability::NotApplicable => {
            return Err(HistoryError::AdmissionFailed);
        }
        _ => return Err(HistoryError::AdmissionFailed),
    };
    let evidence =
        serde_json::to_value(plan.snapshot()).map_err(|_| HistoryError::AdmissionFailed)?;
    let destination = publication
        .as_ref()
        .map(|publication| publication.destination.clone());
    let invocation_cwd = std::env::current_dir().map_err(|_| HistoryError::DirectoryUnavailable)?;

    Ok(AdmissionInput {
        kind: JobKind::XciTrim,
        submission_kind: SubmissionKind::Single,
        invocation_cwd,
        source: AdmissionSource::Single(source.clone()),
        publication_applicability: plan.publication_applicability(),
        publication,
        parent_conflict_policy: None,
        parent_conflict_policy_provenance: None,
        parent_job_id: None,
        retry_scope: RetryScope::All,
        required_providers: plan.snapshot().required_providers().to_vec(),
        required_keys: plan.snapshot().required_keys().to_vec(),
        batch_intent: None,
        items: vec![AdmissionItem {
            item_key: "xci-trim".to_owned(),
            source,
            destination,
            provenance: None,
            evidence: Some(evidence),
            split_qualification: None,
            split_manifest_sha256: None,
        }],
    })
}

fn prepare_xci_trim_history(
    plan: &OperationPlan,
) -> Result<(PendingAdmission, JobLease), HistoryError> {
    let store = HistoryStore::open_default()?;
    store.reconcile_interrupted()?;
    let pending = store.begin_admission(xci_trim_admission_input(plan)?)?;
    let lease = pending.acquire_lease()?;
    debug_assert_eq!(lease.job_id(), pending.job_id());
    Ok((pending, lease))
}

fn prepare_copy_batch_history(
    input: AdmissionInput,
) -> Result<(PendingAdmission, JobLease), HistoryError> {
    let store = HistoryStore::open_default()?;
    store.reconcile_interrupted()?;
    let pending = store.begin_admission(input)?;
    let lease = pending.acquire_lease()?;
    debug_assert_eq!(lease.job_id(), pending.job_id());
    Ok((pending, lease))
}

fn emit_copy_history_error(
    error: HistoryError,
    machine_requested: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if error == HistoryError::PathUnrepresentable {
        // Input paths must be UTF-8 to fit the standalone history schema.
        return emit_unrepresentable_path_error(machine_requested, stdout, stderr);
    }
    if machine_requested {
        emit_error(stdout, error.code(), EXIT_INTERNAL)
    } else {
        let _ = write_copy_record(
            stderr,
            crate::localization::english::copy_history_error(error.code()),
        );
        EXIT_INTERNAL
    }
}

fn emit_xci_trim_history_error(
    error: HistoryError,
    machine_requested: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if error == HistoryError::PathUnrepresentable {
        return emit_unrepresentable_path_error(machine_requested, stdout, stderr);
    }
    if machine_requested {
        emit_error(stdout, error.code(), EXIT_INTERNAL)
    } else {
        let _ = write_copy_record(
            stderr,
            crate::localization::english::xci_trim_history_error(error.code()),
        );
        EXIT_INTERNAL
    }
}

fn emit_unrepresentable_path_error(
    machine_requested: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let code = nscb::InputResolutionErrorCode::UnrepresentablePath;
    if machine_requested {
        emit_error(stdout, code.as_str(), EXIT_INPUT)
    } else if writeln!(
        stderr,
        "{}",
        crate::localization::english::input_resolution_error(code)
    )
    .is_ok()
    {
        EXIT_INPUT
    } else {
        EXIT_INTERNAL
    }
}

fn validate_invocation_cwd(
    path: &Path,
    machine_requested: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<(), i32> {
    if path.to_str().is_some() {
        Ok(())
    } else {
        Err(emit_unrepresentable_path_error(
            machine_requested,
            stdout,
            stderr,
        ))
    }
}

fn exit_for_operation_failure(code: OperationFailureCode) -> i32 {
    match code {
        OperationFailureCode::DestinationBusy
        | OperationFailureCode::DestinationConflict
        | OperationFailureCode::SplitReplacementUnsupported
        | OperationFailureCode::DestinationChanged => EXIT_CONFLICT,
        OperationFailureCode::DuplicateInput
        | OperationFailureCode::DestinationCollision
        | OperationFailureCode::EmptySelection
        | OperationFailureCode::SourceUnavailable
        | OperationFailureCode::SplitInputUnsupported
        | OperationFailureCode::SplitSourceSizeUnsupported
        | OperationFailureCode::SourceChanged
        | OperationFailureCode::StalePlan
        | OperationFailureCode::WorkspaceUnavailable
        | OperationFailureCode::DestinationUnavailable
        | OperationFailureCode::UnsafePath
        | OperationFailureCode::UnsupportedCapability
        | OperationFailureCode::InsufficientStorage
        | OperationFailureCode::DuplicateContentMember
        | OperationFailureCode::InvalidContentPackage
        | OperationFailureCode::InvalidCompressionLevel
        | OperationFailureCode::UnsupportedContentProfile
        | OperationFailureCode::AmbiguousContentGrouping
        | OperationFailureCode::InvalidXciImage
        | OperationFailureCode::UnsupportedXciProfile
        | OperationFailureCode::KeyFileUnavailable
        | OperationFailureCode::KeyFileMalformed
        | OperationFailureCode::RequiredKeyMissing
        | OperationFailureCode::KeyFileChanged
        | OperationFailureCode::KeyOrSectionIntegrityFailure
        | OperationFailureCode::InsufficientContentEvidence
        | OperationFailureCode::ResourceLimitExceeded => EXIT_INPUT,
        OperationFailureCode::Cancelled => EXIT_CANCELLED,
        _ => EXIT_INTERNAL,
    }
}

fn exit_for_operation_result(result: &OperationResult) -> i32 {
    match result.state() {
        JobState::Succeeded => EXIT_SUCCESS,
        JobState::Cancelled => EXIT_CANCELLED,
        JobState::Failed => result
            .failure()
            .map(|failure| exit_for_operation_failure(failure.code()))
            .unwrap_or(EXIT_INTERNAL),
        _ => EXIT_INTERNAL,
    }
}

#[derive(Serialize)]
struct JobEventDocument<'a> {
    schema_version: u8,
    kind: &'static str,
    nscb_version: &'static str,
    sequence: u64,
    snapshot: OperationSessionSnapshot,
    #[serde(flatten)]
    event: &'a OperationEventKind,
}

#[derive(Serialize)]
struct JobResultDocument<'a> {
    schema_version: u8,
    kind: &'static str,
    nscb_version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    job_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_error: Option<&'static str>,
    sequence: u64,
    snapshot: OperationSessionSnapshot,
    result: &'a OperationResult,
}

#[derive(Debug)]
struct CopyWorkerOutput {
    result: Option<OperationResult>,
    history_error: Option<HistoryError>,
}

fn stream_multi_content_events(
    consumer: &OperationEventConsumer,
    stdout: &mut dyn Write,
    worker: &std::thread::JoinHandle<CopyWorkerOutput>,
) -> bool {
    let mut output_ok = true;
    let mut write_event = |event: nscb::OperationEvent| {
        write_json(
            &MultiContentEventDocument {
                schema_version: 1,
                kind: "job.event",
                nscb_version: env!("CARGO_PKG_VERSION"),
                sequence: event.sequence(),
                snapshot: event.snapshot(),
                event: event.event(),
            },
            stdout,
        ) && stdout.flush().is_ok()
    };
    loop {
        let event = match consumer.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(event) => event,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !worker.is_finished() {
                    continue;
                }
                match consumer.try_recv() {
                    Ok(event) => event,
                    Err(_) => break,
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if output_ok {
            output_ok = write_event(event);
        }
    }
    output_ok
}

#[derive(Debug, Default)]
struct CompletionPersistence {
    state: std::sync::Mutex<Option<Option<HistoryError>>>,
    ready: std::sync::Condvar,
}

impl CompletionPersistence {
    fn complete(&self, error: Option<HistoryError>) {
        if let Ok(mut state) = self.state.lock() {
            *state = Some(error);
            self.ready.notify_all();
        }
    }

    fn wait_for(
        &self,
        worker: &std::thread::JoinHandle<CopyWorkerOutput>,
    ) -> Option<Option<HistoryError>> {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        loop {
            if let Some(value) = *state {
                return Some(value);
            }
            if worker.is_finished() {
                return None;
            }
            let Ok((next, _)) = self
                .ready
                .wait_timeout(state, std::time::Duration::from_millis(50))
            else {
                return None;
            };
            state = next;
        }
    }
}

fn stream_job_events(
    consumer: &OperationEventConsumer,
    stdout: &mut dyn Write,
    worker: &std::thread::JoinHandle<CopyWorkerOutput>,
    job_id: Option<&str>,
    completion_persistence: Option<&CompletionPersistence>,
) -> (bool, bool, Option<HistoryError>) {
    let mut output_ok = true;
    let mut terminal_written = false;
    let mut persisted_error = None;
    loop {
        let event = match consumer.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(event) => event,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !worker.is_finished() {
                    continue;
                }
                match consumer.try_recv() {
                    Ok(event) => event,
                    Err(_) => break,
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let wrote = match event.event() {
            OperationEventKind::Completed { result } => {
                if let Some(gate) = completion_persistence {
                    let Some(gate_result) = gate.wait_for(worker) else {
                        break;
                    };
                    persisted_error = gate_result;
                }
                terminal_written = true;
                write_json(
                    &JobResultDocument {
                        schema_version: 1,
                        kind: "job.result",
                        nscb_version: env!("CARGO_PKG_VERSION"),
                        job_id,
                        history_error: persisted_error.map(HistoryError::code),
                        sequence: event.sequence(),
                        snapshot: event.snapshot(),
                        result,
                    },
                    stdout,
                )
            }
            _ => write_json(
                &JobEventDocument {
                    schema_version: 1,
                    kind: "job.event",
                    nscb_version: env!("CARGO_PKG_VERSION"),
                    sequence: event.sequence(),
                    snapshot: event.snapshot(),
                    event: event.event(),
                },
                stdout,
            ),
        };
        output_ok &= wrote && stdout.flush().is_ok();
    }
    (output_ok, terminal_written, persisted_error)
}

fn stream_split_job_events(
    consumer: &OperationEventConsumer,
    stdout: &mut dyn Write,
    worker: &std::thread::ScopedJoinHandle<'_, CopyWorkerOutput>,
) -> (bool, bool) {
    let mut output_ok = true;
    let mut terminal_written = false;
    loop {
        let event = match consumer.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(event) => event,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !worker.is_finished() {
                    continue;
                }
                match consumer.try_recv() {
                    Ok(event) => event,
                    Err(_) => break,
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let wrote = match event.event() {
            OperationEventKind::Completed { result } => {
                terminal_written = true;
                write_json(
                    &JobResultDocument {
                        schema_version: 1,
                        kind: "job.result",
                        nscb_version: env!("CARGO_PKG_VERSION"),
                        job_id: None,
                        history_error: None,
                        sequence: event.sequence(),
                        snapshot: event.snapshot(),
                        result,
                    },
                    stdout,
                )
            }
            _ => write_json(
                &JobEventDocument {
                    schema_version: 1,
                    kind: "job.event",
                    nscb_version: env!("CARGO_PKG_VERSION"),
                    sequence: event.sequence(),
                    snapshot: event.snapshot(),
                    event: event.event(),
                },
                stdout,
            ),
        };
        output_ok &= wrote && stdout.flush().is_ok();
    }
    (output_ok, terminal_written)
}

fn write_last_job_completion(
    session: &OperationSession,
    stdout: &mut dyn Write,
    job_id: Option<&str>,
    history_error: Option<HistoryError>,
) -> bool {
    let Ok(Some(completion)) = session.last_completion() else {
        return false;
    };
    write_json(
        &JobResultDocument {
            schema_version: 1,
            kind: "job.result",
            nscb_version: env!("CARGO_PKG_VERSION"),
            job_id,
            history_error: history_error.map(HistoryError::code),
            sequence: completion.sequence(),
            snapshot: completion.snapshot(),
            result: completion.result(),
        },
        stdout,
    )
}

fn stream_extraction_job_events(
    consumer: &OperationEventConsumer,
    stdout: &mut dyn Write,
    worker: &std::thread::ScopedJoinHandle<'_, OperationResult>,
) -> (bool, bool) {
    let mut output_ok = true;
    let mut terminal_written = false;
    loop {
        let event = match consumer.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(event) => event,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !worker.is_finished() {
                    continue;
                }
                match consumer.try_recv() {
                    Ok(event) => event,
                    Err(_) => break,
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let wrote = match event.event() {
            OperationEventKind::Completed { result } => {
                terminal_written = true;
                write_json(
                    &JobResultDocument {
                        schema_version: 1,
                        kind: "job.result",
                        nscb_version: env!("CARGO_PKG_VERSION"),
                        job_id: None,
                        history_error: None,
                        sequence: event.sequence(),
                        snapshot: event.snapshot(),
                        result,
                    },
                    stdout,
                )
            }
            _ => write_json(
                &JobEventDocument {
                    schema_version: 1,
                    kind: "job.event",
                    nscb_version: env!("CARGO_PKG_VERSION"),
                    sequence: event.sequence(),
                    snapshot: event.snapshot(),
                    event: event.event(),
                },
                stdout,
            ),
        };
        output_ok &= wrote && stdout.flush().is_ok();
    }
    (output_ok, terminal_written)
}

fn write_human_extraction_result(
    result: &OperationResult,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> bool {
    match result.state() {
        JobState::Succeeded => writeln!(stdout, "Extraction completed.").is_ok(),
        JobState::Cancelled => writeln!(stderr, "Extraction cancelled.").is_ok(),
        JobState::Failed => {
            let code = result
                .failure()
                .map(|failure| failure.code().as_str())
                .unwrap_or("operation_failed");
            writeln!(stderr, "Extraction failed: {code}.").is_ok()
        }
        _ => writeln!(stderr, "Extraction did not complete.").is_ok(),
    }
}

#[cfg(test)]
std::thread_local! {
    static DIRECT_SPLIT_TEST_ARCHIVE_ATTRIBUTE_READ_FAILURE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "macos"))]
fn with_direct_split_archive_attribute_read_failure<T>(
    enabled: bool,
    operation: impl FnOnce() -> T,
) -> T {
    if !enabled {
        return operation();
    }

    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            DIRECT_SPLIT_TEST_ARCHIVE_ATTRIBUTE_READ_FAILURE.with(|value| value.set(self.0));
        }
    }

    let previous =
        DIRECT_SPLIT_TEST_ARCHIVE_ATTRIBUTE_READ_FAILURE.with(|value| value.replace(true));
    let _reset = Reset(previous);
    operation()
}

#[cfg(all(test, target_os = "macos"))]
fn run_split_with_trust_store(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    trust_store: &dyn SplitTrustWriter,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    #[cfg(target_os = "macos")]
    {
        run_split_impl(args, engine, standalone, trust_store, stdout, stderr, None)
    }
    #[cfg(not(target_os = "macos"))]
    {
        run_split_impl(args, engine, standalone, trust_store, stdout, stderr)
    }
}

#[cfg(not(target_os = "macos"))]
fn run_split_with_standalone_config(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let trust_store = LocalSplitTrustStore::from_environment();
    run_split_impl(args, engine, standalone, &trust_store, stdout, stderr)
}

#[cfg(target_os = "macos")]
fn run_split_with_control(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    reporting: Option<&ReportingControl>,
) -> i32 {
    let trust_store = LocalSplitTrustStore::from_environment();
    run_split_impl(
        args,
        engine,
        standalone,
        &trust_store,
        stdout,
        stderr,
        reporting,
    )
}

fn run_split_impl(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    trust_store: &dyn SplitTrustWriter,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    let invocation = match parse_split(args) {
        Ok(invocation) => invocation,
        Err(()) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_output_requested_before_delimiter(args) {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            return if write_copy_record(stderr, crate::localization::english::split_usage()) {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let machine_requested = invocation.json || invocation.jsonl;
    let (bundle_directory, implicit_destination) = match &invocation.bundle_directory {
        Some(path) => (path.clone(), false),
        None => {
            let Some(config) = standalone else {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                if machine_requested {
                    return emit_error(stdout, "usage_error", EXIT_USAGE);
                }
                return if write_copy_record(stderr, crate::localization::english::split_usage()) {
                    EXIT_USAGE
                } else {
                    EXIT_INTERNAL
                };
            };
            match config.split_bundle_destination_with_selection(&invocation.source) {
                Ok((path, _selection)) => (path, true),
                Err(error) => {
                    #[cfg(target_os = "macos")]
                    if let Some(reporting) = reporting {
                        reporting.pre_admission_complete();
                    }
                    return emit_split_preflight_error(
                        error.code(),
                        EXIT_INPUT,
                        machine_requested,
                        stdout,
                        stderr,
                    );
                }
            }
        }
    };

    if implicit_destination {
        let volume_check = bundle_directory
            .parent()
            .ok_or(OperationFailureCode::UnsafePath)
            .and_then(|path| engine.validate_split_output_parent(path));
        if let Err(code) = volume_check {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            return emit_split_preflight_error(
                code.as_str(),
                exit_for_operation_failure(code),
                machine_requested,
                stdout,
                stderr,
            );
        }
    }

    if implicit_destination
        && standalone.is_some_and(|config| {
            config
                .validate_split_output_directory(&bundle_directory)
                .is_err()
        })
    {
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.pre_admission_complete();
        }
        return emit_split_preflight_error(
            "output_directory_unavailable",
            EXIT_INPUT,
            machine_requested,
            stdout,
            stderr,
        );
    }

    let cancellation = match scoped_cancellation() {
        Ok(cancellation) => cancellation,
        Err(_) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_requested {
                return emit_error(stdout, "signal_handler_failed", EXIT_INTERNAL);
            }
            let _ = write_copy_record(stderr, crate::localization::english::split_signal_failure());
            return EXIT_INTERNAL;
        }
    };
    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.begin_planning();
    }
    let request = SplitRequest::new(&invocation.source, &bundle_directory)
        .with_conflict_policy(invocation.conflict_policy)
        .with_layout(invocation.layout);
    let plan = match engine.plan_split_with_cancellation(
        request,
        trust_store,
        cancellation.handle().clone(),
    ) {
        Ok(plan) => plan,
        Err(error) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            return emit_split_preflight_error(
                error.code().as_str(),
                exit_for_operation_failure(error.code()),
                machine_requested,
                stdout,
                stderr,
            );
        }
    };
    #[cfg(test)]
    let plan = {
        if DIRECT_SPLIT_TEST_ARCHIVE_ATTRIBUTE_READ_FAILURE.with(std::cell::Cell::get) {
            let mut plan = plan;
            plan.inject_archive_attribute_read_failure_for_test();
            plan
        } else {
            plan
        }
    };
    let snapshot = plan.snapshot();
    if machine_requested
        && !paths_are_json_representable([
            invocation.source.as_path(),
            snapshot.bundle_directory(),
            snapshot.canonical_directory(),
            snapshot.manifest_path(),
        ])
    {
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.pre_admission_complete();
        }
        return emit_error(stdout, "unrepresentable_path", EXIT_INPUT);
    }

    let session = OperationSession::new();
    if invocation.jsonl {
        let consumer = match session.subscribe_events() {
            Ok(consumer) => consumer,
            Err(code) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                return emit_error(stdout, code.as_str(), exit_for_operation_failure(code));
            }
        };
        let (output_ok, terminal_written, worker_output) = std::thread::scope(|scope| {
            let execution_session = session.clone();
            let execution_cancellation = cancellation.handle().clone();
            #[cfg(target_os = "macos")]
            let execution_reporting = reporting.cloned();
            let worker = scope.spawn(move || {
                let result = engine.execute_split_with_cancellation(
                    plan,
                    &execution_session,
                    execution_cancellation,
                );
                #[cfg(target_os = "macos")]
                if let Some(reporting) = execution_reporting {
                    reporting.job_complete();
                }
                CopyWorkerOutput {
                    result: Some(result),
                    history_error: None,
                }
            });
            let (output_ok, terminal_written) = stream_split_job_events(&consumer, stdout, &worker);
            let worker_output = worker.join().ok();
            (output_ok, terminal_written, worker_output)
        });
        drop(cancellation);
        let Some(worker_output) = worker_output else {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.job_complete();
            }
            let _ = write_copy_record(
                stderr,
                crate::localization::english::split_internal_failure(),
            );
            return EXIT_INTERNAL;
        };
        let Some(result) = worker_output.result else {
            return emit_error(stdout, "execution_worker_failed", EXIT_INTERNAL);
        };
        let mut output_ok = output_ok;
        if !terminal_written && output_ok {
            output_ok = write_last_job_completion(&session, stdout, None, None);
        }
        if !output_ok {
            #[cfg(target_os = "macos")]
            let managed = reporting.is_some();
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.fail();
            }
            #[cfg(not(target_os = "macos"))]
            let managed = false;
            if !managed {
                let _ = write_copy_record(stderr, crate::localization::english::output_failure());
            }
            return EXIT_INTERNAL;
        }
        return exit_for_operation_result(&result);
    }

    let result =
        engine.execute_split_with_cancellation(plan, &session, cancellation.handle().clone());
    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.job_complete();
    }
    drop(cancellation);
    let output_failed = if invocation.json {
        !write_last_job_completion(&session, stdout, None, None)
    } else {
        !write_human_split_result(&result, stdout, stderr)
    };
    if output_failed {
        #[cfg(target_os = "macos")]
        let managed = reporting.is_some();
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.fail();
        }
        #[cfg(not(target_os = "macos"))]
        let managed = false;
        if !managed {
            let _ = write_copy_record(stderr, crate::localization::english::output_failure());
        }
        return EXIT_INTERNAL;
    }
    exit_for_operation_result(&result)
}

fn emit_split_preflight_error(
    code: &'static str,
    exit_code: i32,
    machine_requested: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if machine_requested {
        emit_error(stdout, code, exit_code)
    } else if write_copy_record(
        stderr,
        crate::localization::english::split_error_message(code),
    ) {
        exit_code
    } else {
        EXIT_INTERNAL
    }
}

fn write_human_split_result(
    result: &OperationResult,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> bool {
    let message = crate::localization::english::split_result(result);
    if result.state() == JobState::Succeeded {
        write_copy_record(stdout, &message)
    } else {
        write_copy_record(stderr, &message)
    }
}

fn run_xci_trim_impl(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    let invocation = match parse_xci_trim(args) {
        Ok(invocation) => invocation,
        Err(()) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_output_requested_before_delimiter(args) {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            return if write_copy_record(stderr, crate::localization::english::xci_trim_usage()) {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let machine_requested = invocation.json || invocation.jsonl;
    let cancellation = match scoped_cancellation() {
        Ok(cancellation) => cancellation,
        Err(_) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_requested {
                return emit_error(stdout, "signal_handler_failed", EXIT_INTERNAL);
            }
            let _ = write_copy_record(
                stderr,
                crate::localization::english::xci_trim_signal_failure(),
            );
            return EXIT_INTERNAL;
        }
    };
    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.begin_planning();
    }

    let request = XciTrimRequest::new(
        invocation.source,
        invocation.output,
        invocation.workspace,
        invocation.verification_key,
    );
    let plan = match engine.plan_xci_trim(request, cancellation.handle().clone()) {
        Ok(plan) => plan,
        Err(error) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_requested {
                return emit_error(
                    stdout,
                    error.code().as_str(),
                    exit_for_operation_failure(error.code()),
                );
            }
            return if write_copy_record(
                stderr,
                crate::localization::english::xci_trim_error(error.code()),
            ) {
                exit_for_operation_failure(error.code())
            } else {
                EXIT_INTERNAL
            };
        }
    };
    if machine_requested && !copy_plan_paths_are_json_representable(&plan) {
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.pre_admission_complete();
        }
        return emit_error(stdout, "unrepresentable_path", EXIT_INPUT);
    }

    let history = if standalone.is_some() {
        match prepare_xci_trim_history(&plan) {
            Ok(history) => Some(history),
            Err(error) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                drop(cancellation);
                return emit_xci_trim_history_error(error, machine_requested, stdout, stderr);
            }
        }
    } else {
        None
    };
    let job_id = history
        .as_ref()
        .map(|(pending, _)| pending.job_id().to_owned());
    let session = OperationSession::new();
    if invocation.jsonl {
        let consumer = match session.subscribe_events() {
            Ok(consumer) => consumer,
            Err(code) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                return emit_error(stdout, code.as_str(), exit_for_operation_failure(code));
            }
        };
        let (lease, pending) = match history {
            Some((pending, lease)) => (Some(lease), Some(pending)),
            None => (None, None),
        };
        let completion_persistence = Arc::new(CompletionPersistence::default());
        let worker_gate = Arc::clone(&completion_persistence);
        let worker_job_id = job_id.clone();
        let execution_session = session.clone();
        let execution_cancellation = cancellation.handle().clone();
        #[cfg(target_os = "macos")]
        let execution_reporting = reporting.cloned();
        let (admission_sender, admission_receiver) = std::sync::mpsc::channel();
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.pre_admission_complete();
        }
        let worker = match spawn_copy_worker(move || {
            if admission_receiver.recv().is_err() {
                let output = CopyWorkerOutput {
                    result: None,
                    history_error: Some(HistoryError::AdmissionFailed),
                };
                worker_gate.complete(output.history_error);
                return output;
            }
            let output = (|| {
                let mut history_store = if let Some(job_id) = worker_job_id.as_deref() {
                    let store = HistoryStore::open_default()?;
                    store.begin_running(job_id)?;
                    Some(store)
                } else {
                    None
                };
                let _lease = lease;
                let result = Engine::new().execute_operation_with_cancellation(
                    plan,
                    &execution_session,
                    execution_cancellation,
                );
                let history_error = if let (Some(store), Some(job_id)) =
                    (history_store.as_mut(), worker_job_id.as_deref())
                {
                    match execution_session.last_completion() {
                        Ok(Some(completion)) => store.complete(job_id, &completion).err(),
                        Ok(None) | Err(_) => Some(HistoryError::CompletionFailed),
                    }
                } else {
                    None
                };
                Ok(CopyWorkerOutput {
                    result: Some(result),
                    history_error,
                })
            })()
            .unwrap_or_else(|error| CopyWorkerOutput {
                result: None,
                history_error: Some(error),
            });
            worker_gate.complete(output.history_error);
            #[cfg(target_os = "macos")]
            if let Some(reporting) = execution_reporting {
                reporting.job_complete();
            }
            output
        }) {
            Ok(worker) => worker,
            Err(_) => {
                drop(consumer);
                drop(session);
                drop(cancellation);
                return emit_error(stdout, "execution_worker_start_failed", EXIT_INTERNAL);
            }
        };
        if let Some(pending) = pending
            && pending.commit().is_err()
        {
            drop(admission_sender);
            let _ = worker.join();
            drop(consumer);
            drop(session);
            drop(cancellation);
            return emit_xci_trim_history_error(
                HistoryError::AdmissionFailed,
                true,
                stdout,
                stderr,
            );
        }
        if admission_sender.send(()).is_err() {
            if let Some(job_id) = job_id.as_deref() {
                let _ = HistoryStore::open_default()
                    .and_then(|store| store.discard_unstarted_admission(job_id));
            }
            let _ = worker.join();
            drop(consumer);
            drop(session);
            drop(cancellation);
            return emit_xci_trim_history_error(
                HistoryError::AdmissionFailed,
                true,
                stdout,
                stderr,
            );
        }
        let (mut output_ok, terminal_written, event_history_error) = stream_job_events(
            &consumer,
            stdout,
            &worker,
            job_id.as_deref(),
            Some(&completion_persistence),
        );
        let worker_output = match worker.join() {
            Ok(output) => output,
            Err(_) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.job_complete();
                }
                let _ = write_copy_record(
                    stderr,
                    crate::localization::english::xci_trim_internal_failure(),
                );
                return EXIT_INTERNAL;
            }
        };
        drop(cancellation);
        let history_error = worker_output.history_error.or(event_history_error);
        let Some(result) = worker_output.result else {
            return emit_xci_trim_history_error(
                history_error.unwrap_or(HistoryError::CompletionFailed),
                true,
                stdout,
                stderr,
            );
        };
        if !terminal_written && output_ok {
            output_ok =
                write_last_job_completion(&session, stdout, job_id.as_deref(), history_error);
        }
        if !output_ok {
            #[cfg(target_os = "macos")]
            let managed = reporting.is_some();
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.fail();
            }
            #[cfg(not(target_os = "macos"))]
            let managed = false;
            if !managed {
                let _ = write_copy_record(stderr, crate::localization::english::output_failure());
            }
            return EXIT_INTERNAL;
        }
        return if history_error.is_some() || !output_ok {
            EXIT_INTERNAL
        } else {
            exit_for_operation_result(&result)
        };
    }

    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.pre_admission_complete();
    }
    let history = if let Some((pending, lease)) = history {
        match pending.commit() {
            Ok(admitted) => Some((admitted.job_id, lease)),
            Err(error) => {
                drop(cancellation);
                return emit_xci_trim_history_error(error, machine_requested, stdout, stderr);
            }
        }
    } else {
        None
    };
    let job_id = history.as_ref().map(|(job_id, _)| job_id.clone());
    if let Some(job_id) = job_id.as_deref() {
        let store = match HistoryStore::open_default()
            .and_then(|store| store.begin_running(job_id).map(|()| store))
        {
            Ok(store) => store,
            Err(error) => {
                drop(history);
                drop(cancellation);
                return emit_xci_trim_history_error(error, machine_requested, stdout, stderr);
            }
        };
        drop(store);
    }
    let result =
        engine.execute_operation_with_cancellation(plan, &session, cancellation.handle().clone());
    let history_error = if let Some(job_id) = job_id.as_deref() {
        match session.last_completion() {
            Ok(Some(completion)) => HistoryStore::open_default()
                .and_then(|mut store| store.complete(job_id, &completion))
                .err(),
            Ok(None) | Err(_) => Some(HistoryError::CompletionFailed),
        }
    } else {
        None
    };
    drop(history);
    drop(cancellation);
    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.job_complete();
    }
    let output_ok = write_xci_trim_terminal_output(
        invocation.json,
        &result,
        &session,
        job_id.as_deref(),
        history_error,
        stdout,
        stderr,
    );
    if !output_ok {
        report_output_failure(stderr)
    } else if history_error.is_some() {
        EXIT_INTERNAL
    } else {
        exit_for_operation_result(&result)
    }
}

#[cfg(test)]
fn run_copy(
    args: &[OsString],
    engine: &Engine,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    #[cfg(target_os = "macos")]
    {
        run_copy_with_control(args, engine, None, stdout, stderr, None)
    }
    #[cfg(not(target_os = "macos"))]
    {
        run_copy_impl(args, engine, None, stdout, stderr)
    }
}

#[cfg(not(target_os = "macos"))]
fn run_copy_with_standalone_config(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    run_copy_impl(args, engine, standalone, stdout, stderr)
}

#[cfg(target_os = "macos")]
fn run_copy_with_control(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    reporting: Option<&ReportingControl>,
) -> i32 {
    run_copy_impl(args, engine, standalone, stdout, stderr, reporting)
}

fn run_copy_impl(
    args: &[OsString],
    engine: &Engine,
    standalone: Option<&StandaloneConfig>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    let invocation = match parse_copy(args) {
        Ok(invocation) => invocation,
        Err(()) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_output_requested_before_delimiter(args) {
                return emit_error(stdout, "usage_error", EXIT_USAGE);
            }
            return if write_copy_record(stderr, crate::localization::english::copy_usage()) {
                EXIT_USAGE
            } else {
                EXIT_INTERNAL
            };
        }
    };
    let machine_requested = invocation.json || invocation.jsonl;
    let (destination, destination_selection) = match invocation.destination {
        Some(destination) => (destination, DestinationSelection::Explicit),
        None => {
            let Some(config) = standalone else {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                if machine_requested {
                    return emit_error(stdout, "usage_error", EXIT_USAGE);
                }
                return if write_copy_record(stderr, crate::localization::english::copy_usage()) {
                    EXIT_USAGE
                } else {
                    EXIT_INTERNAL
                };
            };
            match config.copy_destination_with_selection(&invocation.source) {
                Ok((destination, selection)) => {
                    (destination, history_destination_selection(selection))
                }
                Err(error) => {
                    #[cfg(target_os = "macos")]
                    if let Some(reporting) = reporting {
                        reporting.pre_admission_complete();
                    }
                    if machine_requested {
                        return emit_error(stdout, error.code(), EXIT_INPUT);
                    }
                    return if write_copy_record(
                        stderr,
                        crate::localization::english::copy_error_message(error.code()),
                    ) {
                        EXIT_INPUT
                    } else {
                        EXIT_INTERNAL
                    };
                }
            }
        }
    };
    let invocation_cwd = match std::env::current_dir() {
        Ok(path) => path,
        Err(_) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            return emit_copy_history_error(
                HistoryError::DirectoryUnavailable,
                machine_requested,
                stdout,
                stderr,
            );
        }
    };
    if let Err(exit) = validate_invocation_cwd(&invocation_cwd, machine_requested, stdout, stderr) {
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.pre_admission_complete();
        }
        return exit;
    }
    let (workspace, workspace_selection) = match invocation.workspace.clone() {
        Some(workspace) => (workspace, WorkspaceSelection::Explicit),
        None => (default_copy_workspace(), WorkspaceSelection::HostDefault),
    };
    if machine_requested
        && !paths_are_json_representable([
            invocation.source.as_path(),
            destination.as_path(),
            workspace.as_path(),
        ])
    {
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.pre_admission_complete();
        }
        return emit_error(stdout, "unrepresentable_path", EXIT_INPUT);
    }
    let job = ResolvedCopyJob {
        invocation_cwd,
        source: invocation.source.clone(),
        destination: destination.clone(),
        destination_selection,
        workspace,
        workspace_selection,
        conflict_policy: if invocation.replace {
            ConflictPolicy::Replace
        } else {
            ConflictPolicy::Fail
        },
        conflict_policy_provenance: if invocation.replace {
            ConflictPolicyProvenance::CliReplace
        } else {
            ConflictPolicyProvenance::Default
        },
        parent_job_id: None,
        parent_conflict_policy: None,
        parent_conflict_policy_provenance: None,
    };
    execute_copy_job(
        job,
        CopyExecutionMode {
            json: invocation.json,
            jsonl: invocation.jsonl,
            history_enabled: standalone.is_some(),
        },
        engine,
        stdout,
        stderr,
        #[cfg(target_os = "macos")]
        reporting,
    )
}

/// Builds an operation request without losing how the CLI selected its workspace.
fn copy_through_request(
    source: &Path,
    destination: &Path,
    workspace: &Path,
    workspace_selection: WorkspaceSelection,
) -> CopyThroughRequest {
    match workspace_selection {
        WorkspaceSelection::Explicit => CopyThroughRequest::new(source, destination, workspace),
        WorkspaceSelection::HostDefault => {
            CopyThroughRequest::with_host_default_workspace(source, destination, workspace)
        }
    }
}

fn execute_copy_job(
    job: ResolvedCopyJob,
    mode: CopyExecutionMode,
    engine: &Engine,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    #[cfg(target_os = "macos")] reporting: Option<&ReportingControl>,
) -> i32 {
    let machine_requested = mode.json || mode.jsonl;
    let request = copy_through_request(
        &job.source,
        &job.destination,
        &job.workspace,
        job.workspace_selection,
    );
    let request = request.with_conflict_policy(job.conflict_policy);
    let cancellation = match scoped_cancellation() {
        Ok(cancellation) => cancellation,
        Err(_) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_requested {
                return emit_error(stdout, "signal_handler_failed", EXIT_INTERNAL);
            }
            let _ = write_copy_record(stderr, crate::localization::english::copy_signal_failure());
            return EXIT_INTERNAL;
        }
    };
    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.begin_planning();
    }
    let plan = match plan_copy_through_for_cli(|| engine.plan_copy_through(request)) {
        Ok(plan) => plan,
        Err(error) => {
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.pre_admission_complete();
            }
            if machine_requested {
                return emit_error(
                    stdout,
                    error.code().as_str(),
                    exit_for_operation_failure(error.code()),
                );
            }
            return if write_copy_record(
                stderr,
                crate::localization::english::copy_error(error.code()),
            ) {
                exit_for_operation_failure(error.code())
            } else {
                EXIT_INTERNAL
            };
        }
    };
    if machine_requested && !copy_plan_paths_are_json_representable(&plan) {
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.pre_admission_complete();
        }
        return emit_error(stdout, "unrepresentable_path", EXIT_INPUT);
    }

    let session = OperationSession::new();
    if mode.jsonl {
        let consumer = match session.subscribe_events() {
            Ok(consumer) => consumer,
            Err(code) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                return emit_error(stdout, code.as_str(), exit_for_operation_failure(code));
            }
        };
        let history = if mode.history_enabled {
            match prepare_copy_history(&job, &plan) {
                Ok(history) => Some(history),
                Err(error) => {
                    #[cfg(target_os = "macos")]
                    if let Some(reporting) = reporting {
                        reporting.pre_admission_complete();
                    }
                    drop(consumer);
                    drop(session);
                    drop(cancellation);
                    return emit_copy_history_error(error, true, stdout, stderr);
                }
            }
        } else {
            None
        };
        let job_id = history
            .as_ref()
            .map(|(pending, _)| pending.job_id().to_owned());
        let (lease, pending) = match history {
            Some((pending, lease)) => (Some(lease), Some(pending)),
            None => (None, None),
        };
        let completion_persistence = Arc::new(CompletionPersistence::default());
        let worker_gate = Arc::clone(&completion_persistence);
        let worker_job_id = job_id.clone();
        let execution_session = session.clone();
        let execution_cancellation = cancellation.handle().clone();
        #[cfg(target_os = "macos")]
        let execution_reporting = reporting.cloned();
        let (admission_sender, admission_receiver) = std::sync::mpsc::channel();
        let worker = match spawn_copy_worker(move || {
            if admission_receiver.recv().is_err() {
                let output = CopyWorkerOutput {
                    result: None,
                    history_error: Some(HistoryError::AdmissionFailed),
                };
                worker_gate.complete(output.history_error);
                return output;
            }
            let output = (|| {
                let mut history_store = if let Some(job_id) = worker_job_id.as_deref() {
                    let store = HistoryStore::open_default()?;
                    store.begin_running(job_id)?;
                    Some(store)
                } else {
                    None
                };
                let _lease = lease;
                let result = Engine::new().execute_operation_with_cancellation(
                    plan,
                    &execution_session,
                    execution_cancellation,
                );
                let history_error = if let (Some(store), Some(job_id)) =
                    (history_store.as_mut(), worker_job_id.as_deref())
                {
                    match execution_session.last_completion() {
                        Ok(Some(completion)) => store.complete(job_id, &completion).err(),
                        Ok(None) | Err(_) => Some(HistoryError::CompletionFailed),
                    }
                } else {
                    None
                };
                Ok(CopyWorkerOutput {
                    result: Some(result),
                    history_error,
                })
            })()
            .unwrap_or_else(|error| CopyWorkerOutput {
                result: None,
                history_error: Some(error),
            });
            worker_gate.complete(output.history_error);
            #[cfg(target_os = "macos")]
            if let Some(reporting) = execution_reporting {
                reporting.job_complete();
            }
            output
        }) {
            Ok(worker) => worker,
            Err(_) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                drop(admission_sender);
                drop(pending);
                drop(consumer);
                drop(session);
                drop(cancellation);
                return emit_error(stdout, "execution_worker_start_failed", EXIT_INTERNAL);
            }
        };
        if let Some(pending) = pending
            && pending.commit().is_err()
        {
            drop(admission_sender);
            let _ = worker.join();
            drop(consumer);
            drop(session);
            drop(cancellation);
            return emit_copy_history_error(HistoryError::AdmissionFailed, true, stdout, stderr);
        }
        if admission_sender.send(()).is_err() {
            if let Some(job_id) = job_id.as_deref() {
                let _ = HistoryStore::open_default()
                    .and_then(|store| store.discard_unstarted_admission(job_id));
            }
            let _ = worker.join();
            drop(consumer);
            drop(session);
            drop(cancellation);
            return emit_copy_history_error(HistoryError::AdmissionFailed, true, stdout, stderr);
        }
        let (output_ok, terminal_written, event_history_error) = stream_job_events(
            &consumer,
            stdout,
            &worker,
            job_id.as_deref(),
            Some(&completion_persistence),
        );
        let worker_output = match worker.join() {
            Ok(output) => output,
            Err(_) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.job_complete();
                }
                let _ = write_copy_record(
                    stderr,
                    crate::localization::english::copy_internal_failure(),
                );
                return EXIT_INTERNAL;
            }
        };
        drop(cancellation);
        let history_error = worker_output.history_error.or(event_history_error);
        let Some(result) = worker_output.result else {
            return emit_copy_history_error(
                history_error.unwrap_or(HistoryError::CompletionFailed),
                true,
                stdout,
                stderr,
            );
        };
        let mut output_ok = output_ok;
        if !terminal_written && output_ok {
            output_ok =
                write_last_job_completion(&session, stdout, job_id.as_deref(), history_error);
        }
        if !output_ok {
            #[cfg(target_os = "macos")]
            let managed = reporting.is_some();
            #[cfg(target_os = "macos")]
            if let Some(reporting) = reporting {
                reporting.fail();
            }
            #[cfg(not(target_os = "macos"))]
            let managed = false;
            if !managed {
                let _ = write_copy_record(stderr, crate::localization::english::output_failure());
            }
        }
        return if history_error.is_some() || !output_ok {
            EXIT_INTERNAL
        } else {
            exit_for_operation_result(&result)
        };
    }

    let history = if mode.history_enabled {
        match prepare_copy_history(&job, &plan) {
            Ok((pending, lease)) => match pending.commit() {
                Ok(admitted) => Some((admitted.job_id, lease)),
                Err(error) => {
                    #[cfg(target_os = "macos")]
                    if let Some(reporting) = reporting {
                        reporting.pre_admission_complete();
                    }
                    drop(cancellation);
                    return emit_copy_history_error(error, machine_requested, stdout, stderr);
                }
            },
            Err(error) => {
                #[cfg(target_os = "macos")]
                if let Some(reporting) = reporting {
                    reporting.pre_admission_complete();
                }
                drop(cancellation);
                return emit_copy_history_error(error, machine_requested, stdout, stderr);
            }
        }
    } else {
        None
    };
    let job_id = history.as_ref().map(|(job_id, _)| job_id.clone());
    if let Some(job_id) = job_id.as_deref() {
        let store = match HistoryStore::open_default()
            .and_then(|store| store.begin_running(job_id).map(|()| store))
        {
            Ok(store) => store,
            Err(error) => {
                drop(history);
                drop(cancellation);
                return emit_copy_history_error(error, machine_requested, stdout, stderr);
            }
        };
        drop(store);
    }
    let result =
        engine.execute_operation_with_cancellation(plan, &session, cancellation.handle().clone());
    let history_error = if let Some(job_id) = job_id.as_deref() {
        match session.last_completion() {
            Ok(Some(completion)) => HistoryStore::open_default()
                .and_then(|mut store| store.complete(job_id, &completion))
                .err(),
            Ok(None) | Err(_) => Some(HistoryError::CompletionFailed),
        }
    } else {
        None
    };
    drop(history);
    #[cfg(target_os = "macos")]
    if let Some(reporting) = reporting {
        reporting.job_complete();
    }
    drop(cancellation);

    let output_failed = if mode.json {
        !write_last_job_completion(&session, stdout, job_id.as_deref(), history_error)
    } else if history_error.is_some() {
        false
    } else {
        !write_human_copy_result(&result, stdout, stderr)
    };
    if output_failed {
        #[cfg(target_os = "macos")]
        let managed = reporting.is_some();
        #[cfg(target_os = "macos")]
        if let Some(reporting) = reporting {
            reporting.fail();
        }
        #[cfg(not(target_os = "macos"))]
        let managed = false;
        if !managed {
            let _ = write_copy_record(stderr, crate::localization::english::output_failure());
        }
    }
    if let Some(error) = history_error {
        let _ = write_copy_record(
            stderr,
            crate::localization::english::copy_history_error(error.code()),
        );
        return EXIT_INTERNAL;
    }
    if output_failed {
        return EXIT_INTERNAL;
    }
    exit_for_operation_result(&result)
}

#[cfg(all(test, target_os = "macos"))]
type CopyPlanHandoffCheckpoint = Box<dyn FnOnce()>;

#[cfg(all(test, target_os = "macos"))]
type CopyPlanEntryCheckpoint = Box<dyn FnOnce()>;

#[cfg(all(test, target_os = "macos"))]
type CopyBatchResolutionEntryCheckpoint = Box<dyn FnOnce()>;

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static COPY_PLAN_HANDOFF_CHECKPOINT: std::cell::Cell<Option<CopyPlanHandoffCheckpoint>> = const { std::cell::Cell::new(None) };
    static COPY_PLAN_ENTRY_CHECKPOINT: std::cell::Cell<Option<CopyPlanEntryCheckpoint>> = const { std::cell::Cell::new(None) };
    static COPY_BATCH_RESOLUTION_ENTRY_CHECKPOINT: std::cell::Cell<Option<CopyBatchResolutionEntryCheckpoint>> = const { std::cell::Cell::new(None) };
}

/// Runs synchronous copy planning before the CLI admits an operation.
///
/// The macOS-only test checkpoint at entry runs after the invocation's signal
/// guard is installed and immediately before the Engine begins planning. It
/// verifies that the invocation-local guard is live before synchronous
/// planning starts.
/// The macOS-only test checkpoint runs after the Engine planner returns and
/// before the CLI admits the plan. It verifies that an invocation-local signal
/// received at this handoff cancels before staging. A separate operation test
/// pauses inside the Engine planner to verify signal delivery during planning.
fn plan_copy_through_for_cli<T>(planner: impl FnOnce() -> T) -> T {
    #[cfg(all(test, target_os = "macos"))]
    if let Some(checkpoint) = COPY_PLAN_ENTRY_CHECKPOINT.take() {
        checkpoint();
    }
    let plan = planner();
    #[cfg(all(test, target_os = "macos"))]
    if let Some(checkpoint) = COPY_PLAN_HANDOFF_CHECKPOINT.take() {
        checkpoint();
    }
    plan
}

fn copy_batch_resolution_entry_for_cli() {
    #[cfg(all(test, target_os = "macos"))]
    if let Some(checkpoint) = COPY_BATCH_RESOLUTION_ENTRY_CHECKPOINT.take() {
        checkpoint();
    }
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static COPY_WORKER_START_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn spawn_copy_worker<T: Send + 'static>(
    worker: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<T>> {
    #[cfg(all(test, target_os = "macos"))]
    if COPY_WORKER_START_FAILURE.with(|failure| failure.replace(false)) {
        return Err(std::io::Error::other("injected worker startup failure"));
    }
    std::thread::Builder::new().spawn(worker)
}

fn write_copy_record(writer: &mut dyn Write, message: &str) -> bool {
    let mut record = message.as_bytes().to_vec();
    record.push(b'\n');
    writer.write_all(&record).is_ok()
}

/// Writes successful human results to stdout and failed or cancelled results to stderr.
fn write_human_copy_result(
    result: &OperationResult,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> bool {
    let message = crate::localization::english::copy_result(result);
    if result.state() == JobState::Succeeded {
        write_copy_record(stdout, &message)
    } else {
        write_copy_record(stderr, &message)
    }
}

fn write_human_xci_trim_result(
    result: &OperationResult,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> bool {
    let message = crate::localization::english::xci_trim_result(result);
    if result.state() == JobState::Succeeded {
        write_copy_record(stdout, &message)
    } else {
        write_copy_record(stderr, &message)
    }
}

fn write_xci_trim_terminal_output(
    json: bool,
    result: &OperationResult,
    session: &OperationSession,
    job_id: Option<&str>,
    history_error: Option<HistoryError>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> bool {
    if json {
        write_last_job_completion(session, stdout, job_id, history_error)
    } else if let Some(error) = history_error {
        write_copy_record(
            stderr,
            crate::localization::english::xci_trim_history_error(error.code()),
        )
    } else {
        write_human_xci_trim_result(result, stdout, stderr)
    }
}

fn emit_error(stdout: &mut dyn Write, code: &'static str, exit_code: i32) -> i32 {
    let document = ErrorDocument {
        schema_version: 1,
        kind: "error",
        nscb_version: env!("CARGO_PKG_VERSION"),
        error: ErrorDetail { code },
    };
    if write_json(&document, stdout) {
        exit_code
    } else {
        EXIT_INTERNAL
    }
}

fn exit_for(error: &ContainerProbeError) -> i32 {
    match error.code() {
        ContainerProbeErrorCode::ResourceLimitExceeded => EXIT_INTERNAL,
        _ => EXIT_INPUT,
    }
}

fn report_output_failure(stderr: &mut dyn Write) -> i32 {
    let _ = writeln!(stderr, "{}", crate::localization::english::output_failure());
    EXIT_INTERNAL
}

#[cfg(test)]
#[path = "../tests/support/synthetic_pfs0.rs"]
mod synthetic_fixtures;

#[cfg(test)]
mod tests {
    use super::run;
    use super::run_input_resolution_with;
    use super::synthetic_fixtures::{self, TempInput};
    use super::{
        EXIT_CANCELLED, EXIT_CONFLICT, EXIT_INPUT, EXIT_INTERNAL, EXIT_SUCCESS,
        batch_exit_precedence,
    };
    use crate::localization::english;
    use nscb::{
        Engine, InputResolutionControl, LocalSplitTrustStore, Sha256Digest, SplitTrustReceipt,
        SplitTrustWriter,
    };
    use serde_json::Value;
    use std::ffi::OsString;
    use std::fs;
    use std::io::{self, Write};

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "test output failure",
            ))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn compression_plan_error_submits_one_complete_diagnostic() {
        #[derive(Default)]
        struct Records(Vec<Vec<u8>>);

        impl Write for Records {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.push(bytes.to_vec());
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let report = |stderr: &mut dyn Write| {
            super::report_multi_content_plan_error(
                stderr,
                "xci-to-xcz",
                "compress",
                nscb::OperationFailureCode::UnsupportedContentProfile,
            )
        };
        let mut stderr = Records::default();
        assert_eq!(report(&mut stderr), EXIT_INPUT);
        assert_eq!(stderr.0.len(), 1);
        assert_eq!(
            stderr.0[0],
            b"xci-to-xcz compress failed: unsupported_content_profile\n"
        );
        assert_eq!(report(&mut FailingWriter), EXIT_INTERNAL);
    }

    fn json_args(path: &std::path::Path) -> Vec<OsString> {
        vec![
            OsString::from("probe"),
            path.as_os_str().to_owned(),
            OsString::from("--json"),
        ]
    }

    #[test]
    fn batch_exit_precedence_keeps_internal_failures_above_item_failures() {
        assert!(batch_exit_precedence(EXIT_INTERNAL) > batch_exit_precedence(EXIT_CANCELLED));
        assert!(batch_exit_precedence(EXIT_CANCELLED) > batch_exit_precedence(EXIT_CONFLICT));
        assert!(batch_exit_precedence(EXIT_CONFLICT) > batch_exit_precedence(EXIT_INPUT));
        assert!(batch_exit_precedence(EXIT_INPUT) > batch_exit_precedence(EXIT_SUCCESS));
    }

    #[test]
    fn json_success_matches_the_facade_for_the_same_synthetic_container() {
        let input = TempInput::new(&synthetic_fixtures::valid_container_probe_fixture());
        let engine = Engine::new();
        let expected = engine
            .probe_container(nscb::ContainerProbeRequest::new(input.path()))
            .expect("facade probes a deterministic container without keys");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run(&json_args(input.path()), &engine, &mut stdout, &mut stderr);

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let document: Value = serde_json::from_slice(&stdout).expect("one success JSON document");
        assert_eq!(document["schema_version"], 1);
        assert_eq!(document["kind"], "container_probe.result");
        assert_eq!(document["result"]["format"], "pfs0");
        assert_eq!(document["result"]["file_size"], 52);
        assert_eq!(document["result"]["payload_offset"], 46);
        assert_eq!(document["result"]["entries"][0]["offset"], 2);
        assert_eq!(document["result"]["entries"][0]["file_offset"], 48);
        assert_eq!(document["result"]["entries"][0]["name"], "a\"\n\\b");
        assert_eq!(document["result"], serde_json::to_value(expected).unwrap());
        let output = String::from_utf8(stdout).expect("JSON output is UTF-8");
        assert!(output.contains("a\\\"\\n\\\\b"));
    }

    #[test]
    fn json_handled_error_is_one_sanitized_document_with_input_exit_class() {
        let input = TempInput::new(b"not a PFS0 container");
        let engine = Engine::new();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run(&json_args(input.path()), &engine, &mut stdout, &mut stderr);

        assert_eq!(exit, 3);
        assert!(stderr.is_empty());
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let document: Value = serde_json::from_slice(&stdout).expect("one error JSON document");
        assert_eq!(document["kind"], "error");
        assert_eq!(document["error"]["code"], "unsupported_format");
        assert!(
            !String::from_utf8_lossy(&stdout).contains(input.path().to_string_lossy().as_ref())
        );
        assert!(!String::from_utf8_lossy(&stdout).contains("not a PFS0"));
    }

    #[test]
    fn json_truncated_payload_is_one_handled_error_document() {
        let mut bytes = synthetic_fixtures::valid_container_probe_fixture();
        bytes.pop();
        let input = TempInput::new(&bytes);
        let engine = Engine::new();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run(&json_args(input.path()), &engine, &mut stdout, &mut stderr);

        assert_eq!(exit, 3);
        assert!(stderr.is_empty());
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let document: Value =
            serde_json::from_slice(&stdout).expect("one truncated-input document");
        assert_eq!(document["error"]["code"], "truncated_input");
    }

    #[test]
    fn json_usage_error_has_the_usage_exit_class() {
        let engine = Engine::new();
        let args = [OsString::from("probe"), OsString::from("--json")];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run(&args, &engine, &mut stdout, &mut stderr);

        assert_eq!(exit, 2);
        assert!(stderr.is_empty());
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let document: Value = serde_json::from_slice(&stdout).expect("one usage JSON document");
        assert_eq!(document["error"]["code"], "usage_error");
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_invocation_cwd_uses_input_path_error_for_human_and_json() {
        use std::os::unix::ffi::OsStringExt;

        let cwd = std::path::PathBuf::from(OsString::from_vec(b"cwd-\xff".to_vec()));
        let mut json_stdout = Vec::new();
        let mut json_stderr = Vec::new();
        let json_exit =
            super::validate_invocation_cwd(&cwd, true, &mut json_stdout, &mut json_stderr)
                .unwrap_err();
        assert_eq!(json_exit, 3);
        assert!(json_stderr.is_empty());
        let json: Value = serde_json::from_slice(&json_stdout).unwrap();
        assert_eq!(json["error"]["code"], "unrepresentable_path");

        let mut human_stdout = Vec::new();
        let mut human_stderr = Vec::new();
        let human_exit =
            super::validate_invocation_cwd(&cwd, false, &mut human_stdout, &mut human_stderr)
                .unwrap_err();
        assert_eq!(human_exit, 3);
        assert!(human_stdout.is_empty());
        assert_eq!(
            String::from_utf8(human_stderr).unwrap(),
            format!(
                "{}\n",
                english::input_resolution_error(
                    nscb::InputResolutionErrorCode::UnrepresentablePath
                )
            )
        );
    }

    #[test]
    fn human_success_reports_outer_container_structure() {
        let input = TempInput::new(&synthetic_fixtures::valid_container_probe_fixture());
        let engine = Engine::new();
        let args = [OsString::from("probe"), input.path().as_os_str().to_owned()];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run(&args, &engine, &mut stdout, &mut stderr);

        assert_eq!(exit, 0);
        assert_eq!(
            String::from_utf8(stdout).expect("human output is UTF-8"),
            "PFS0 container probe found one entry; payload begins at byte 46.\n"
        );
        assert!(stderr.is_empty());
    }

    #[test]
    fn human_input_error_uses_stderr_and_the_input_exit_class() {
        let input = TempInput::new(b"not a PFS0 container");
        let engine = Engine::new();
        let args = [OsString::from("probe"), input.path().as_os_str().to_owned()];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run(&args, &engine, &mut stdout, &mut stderr);

        assert_eq!(exit, 3);
        assert!(stdout.is_empty());
        assert_eq!(
            String::from_utf8(stderr).expect("error output is UTF-8"),
            "The outer-container format is not supported.\n"
        );
    }

    #[test]
    fn human_usage_error_uses_stderr_and_the_usage_exit_class() {
        let engine = Engine::new();
        let args = [OsString::from("probe")];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run(&args, &engine, &mut stdout, &mut stderr);

        assert_eq!(exit, 2);
        assert!(stdout.is_empty());
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("{}\n", english::usage())
        );
    }

    #[test]
    fn human_usage_error_stderr_failure_uses_the_internal_exit_class() {
        let engine = Engine::new();
        let args = [OsString::from("probe")];
        let mut stdout = Vec::new();

        let exit = run(&args, &engine, &mut stdout, &mut FailingWriter);

        assert_eq!(exit, 7);
        assert!(stdout.is_empty());
    }

    #[test]
    fn stdout_write_failure_uses_the_internal_exit_class() {
        let input = TempInput::new(&synthetic_fixtures::valid_container_probe_fixture());
        let engine = Engine::new();
        let mut stderr = Vec::new();

        let exit = run(
            &json_args(input.path()),
            &engine,
            &mut FailingWriter,
            &mut stderr,
        );

        assert_eq!(exit, 7);
        assert_eq!(
            String::from_utf8(stderr).expect("localized output failure is UTF-8"),
            format!("{}\n", english::output_failure())
        );
    }

    #[test]
    fn handled_error_output_failure_uses_the_internal_exit_class() {
        let engine = Engine::new();
        let args = [OsString::from("probe"), OsString::from("--json")];
        let mut stderr = Vec::new();

        let exit = run(&args, &engine, &mut FailingWriter, &mut stderr);

        assert_eq!(exit, 7);
    }

    #[cfg(unix)]
    #[test]
    fn input_resolution_json_does_not_lossily_encode_non_unicode_paths() {
        use std::os::unix::ffi::OsStringExt;

        let baseline = Engine::new()
            .resolve_inputs(
                nscb::InputResolutionRequest::new(std::env::current_dir().unwrap())
                    .with_path("Cargo.toml"),
            )
            .expect("resolve an existing file for the serialization fixture");
        let path = std::path::PathBuf::from(std::ffi::OsString::from_vec(
            b"non-unicode-\xff.nsp".to_vec(),
        ));

        for path_field in 0..5 {
            let mut result = baseline.clone();
            let input = &mut result.inputs[0];
            match path_field {
                0 => input.segments[0].path = path.clone(),
                1 => input.provenance.selection_path = path.clone(),
                2 => input.provenance.input_list_entry_path = Some(path.clone()),
                3 => input.provenance.discovered_directory = Some(path.clone()),
                _ => input.provenance.discovered_relative_path = Some(path.clone()),
            }

            let error = match super::input_resolution_json(&result) {
                Ok(_) => panic!("path field {path_field} must not be silently replaced"),
                Err(error) => error,
            };
            assert_eq!(error.as_str(), "unrepresentable_path");
        }
    }

    #[test]
    fn cancelled_split_resolution_emits_one_json_error_and_exits_six() {
        let base = std::env::temp_dir().join(format!(
            "nscb-cli-cancelled-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        fs::create_dir_all(&base).unwrap();
        let directory = base.join("Game.nsp");
        fs::create_dir_all(&directory).unwrap();
        let parts = [b"abcdef".as_slice(), b"ghijkl".as_slice()];
        let mut segments = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            fs::write(directory.join(format!("{index:02}")), part).unwrap();
            segments.push(serde_json::json!({
                "name": format!("{index:02}"),
                "size_bytes": part.len(),
                "sha256": Sha256Digest::digest(part).to_hex(),
            }));
        }
        let source = parts.concat();
        let manifest = serde_json::json!({
            "schema_version": 1,
            "kind": "nscb.split_manifest",
            "required_features": [],
            "source": {
                "size_bytes": source.len(),
                "sha256": Sha256Digest::digest(&source).to_hex(),
            },
            "segments": segments,
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        fs::write(
            directory.with_file_name("Game.nsp.nscb-split.json"),
            &manifest_bytes,
        )
        .unwrap();
        let store = LocalSplitTrustStore::new(base.join("state").join("split-trust"));
        store
            .issue(SplitTrustReceipt::new(
                Sha256Digest::digest(&manifest_bytes),
                source.len() as u64,
                Sha256Digest::digest(&source),
            ))
            .unwrap();

        let control = InputResolutionControl::new();
        control.cancel();
        let args = vec![
            OsString::from("resolve"),
            OsString::from("--json"),
            directory.as_os_str().to_owned(),
        ];
        let engine = Engine::new();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_input_resolution_with(
            &args,
            &engine,
            &store,
            Some(&control),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, 6);
        assert!(stderr.is_empty());
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let document: Value = serde_json::from_slice(&stdout).expect("one JSON error document");
        assert_eq!(document["error"]["code"], "split_resolution_cancelled");
        let _ = fs::remove_dir_all(base);
    }
}

#[cfg(test)]
mod split_cli_tests {
    use super::parse_split;
    #[cfg(target_os = "macos")]
    use super::run_split_with_trust_store;
    use nscb::{ConflictPolicy, SplitLayout};
    #[cfg(target_os = "macos")]
    use nscb::{Engine, LocalSplitTrustStore};
    #[cfg(target_os = "macos")]
    use serde_json::Value;
    use std::ffi::OsString;
    #[cfg(target_os = "macos")]
    use std::fs;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn split_parser_keeps_source_destination_and_conflict_choice_explicit() {
        let invocation = parse_split(&args(&[
            "split",
            "source.nca",
            "bundle",
            "--replace",
            "--json",
        ]))
        .expect("valid Split invocation");
        assert_eq!(invocation.source, std::path::Path::new("source.nca"));
        assert_eq!(
            invocation.bundle_directory.as_deref(),
            Some(std::path::Path::new("bundle"))
        );
        assert_eq!(invocation.conflict_policy, ConflictPolicy::Replace);
        assert_eq!(invocation.layout, SplitLayout::Canonical);
        assert!(invocation.json);
        assert!(!invocation.jsonl);

        let skipped = parse_split(&args(&["split", "source.nca", "--skip"])).unwrap();
        assert_eq!(skipped.conflict_policy, ConflictPolicy::Skip);

        let legacy_xc =
            parse_split(&args(&["split", "source.xci", "--layout", "legacy-xc"])).unwrap();
        assert_eq!(legacy_xc.layout, SplitLayout::LegacyXc);
        let legacy_ns =
            parse_split(&args(&["split", "source.nsp", "--layout", "legacy-ns"])).unwrap();
        assert_eq!(legacy_ns.layout, SplitLayout::LegacyNs);
    }

    #[test]
    fn split_parser_rejects_duplicate_and_conflicting_options() {
        for invalid in [
            &["split", "source.nca", "bundle", "--replace", "--replace"][..],
            &["split", "source.nca", "--replace", "--skip"][..],
            &["split", "source.nca", "--json", "--jsonl"][..],
            &["split", "source.nca", "bundle", "extra"][..],
            &["split", "--json"][..],
            &["split", "source.nca", "--layout"][..],
            &["split", "source.nca", "--layout", "legacy-xci"][..],
            &[
                "split",
                "source.nca",
                "--layout",
                "legacy-xc",
                "--layout",
                "legacy-ns",
            ][..],
        ] {
            assert!(parse_split(&args(invalid)).is_err(), "accepted {invalid:?}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn split_cli_json_returns_outer_and_canonical_paths() {
        let root = std::env::temp_dir().join(format!(
            "nscb-cli-split-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let source = root.join("selected.nca");
        let bundle = root.join("selected.nca.split");
        fs::write(&source, b"arbitrary regular-file bytes").unwrap();
        let store = LocalSplitTrustStore::new(root.join("state").join("split-trust"));
        let invocation = vec![
            OsString::from("split"),
            OsString::from("--json"),
            source.as_os_str().to_owned(),
            bundle.as_os_str().to_owned(),
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_split_with_trust_store(
            &invocation,
            &Engine::new(),
            None,
            &store,
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["kind"], "job.result");
        assert_eq!(
            document["result"]["split_output"]["bundle_directory"],
            bundle.to_str().unwrap()
        );
        assert_eq!(
            document["result"]["split_output"]["canonical_directory"],
            bundle.join("selected.nca").to_str().unwrap()
        );
        assert!(bundle.join("selected.nca").join("00").is_file());
        assert!(bundle.join("selected.nca.nscb-split.json").is_file());
        assert!(source.is_file(), "Split must preserve the selected source");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn split_cli_jsonl_streams_job_events_and_one_terminal_result() {
        let root = std::env::temp_dir().join(format!(
            "nscb-cli-split-jsonl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let source = root.join("streamed.bin");
        let bundle = root.join("streamed.bin.split");
        fs::write(&source, vec![0x5a; 128 * 1024]).unwrap();
        let store = LocalSplitTrustStore::new(root.join("state").join("split-trust"));
        let invocation = vec![
            OsString::from("split"),
            OsString::from("--jsonl"),
            source.as_os_str().to_owned(),
            bundle.as_os_str().to_owned(),
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = run_split_with_trust_store(
            &invocation,
            &Engine::new(),
            None,
            &store,
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        let records = stdout
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(
            records.len() > 1,
            "progress and terminal records are streamed"
        );
        assert!(
            records
                .iter()
                .all(|record| record["kind"] == "job.event" || record["kind"] == "job.result")
        );
        assert_eq!(
            records
                .iter()
                .filter(|record| record["kind"] == "job.result")
                .count(),
            1
        );
        assert_eq!(records.last().unwrap()["kind"], "job.result");
        assert_eq!(
            records.last().unwrap()["result"]["split_output"]["bundle_directory"],
            bundle.to_str().unwrap()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires an authorized native FAT32 fixture"]
    fn split_cli_json_preserves_attribute_read_failed() {
        let source = std::path::PathBuf::from(
            std::env::var_os("NSCB_TEST_DIRECT_SPLIT_JSON_SOURCE")
                .expect("native JSON source fixture must be configured"),
        );
        let bundle = std::path::PathBuf::from(
            std::env::var_os("NSCB_TEST_DIRECT_SPLIT_JSON_BUNDLE")
                .expect("native JSON output bundle must be configured"),
        );
        assert!(source.is_file());
        assert!(!bundle.exists(), "native JSON destination must be unused");

        let state = tempfile::tempdir().unwrap();
        let store = LocalSplitTrustStore::new(state.path().join("split-trust"));
        let invocation = vec![
            OsString::from("split"),
            OsString::from("--json"),
            source.as_os_str().to_owned(),
            bundle.as_os_str().to_owned(),
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = super::with_direct_split_archive_attribute_read_failure(true, || {
            run_split_with_trust_store(
                &invocation,
                &Engine::new(),
                None,
                &store,
                &mut stdout,
                &mut stderr,
            )
        });

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        let document: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(document["kind"], "job.result");
        assert_eq!(
            document["result"]["split_archive_attribute_status"],
            "attribute_read_failed"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires an authorized native FAT32 fixture"]
    fn split_cli_jsonl_preserves_native_archive_attribute_status() {
        let source = std::path::PathBuf::from(
            std::env::var_os("NSCB_TEST_DIRECT_SPLIT_JSONL_SOURCE")
                .expect("native JSONL source fixture must be configured"),
        );
        let bundle = std::path::PathBuf::from(
            std::env::var_os("NSCB_TEST_DIRECT_SPLIT_JSONL_BUNDLE")
                .expect("native JSONL output bundle must be configured"),
        );
        let expected_status = std::env::var_os("NSCB_TEST_DIRECT_SPLIT_JSONL_ARCHIVE_STATUS")
            .expect("native JSONL archive status must be configured");
        let expected_status = expected_status.to_string_lossy();
        let inject_failure = expected_status.as_ref() == "attribute_read_failed";
        assert!(source.is_file());
        assert!(!bundle.exists(), "native JSONL destination must be unused");

        let state = tempfile::tempdir().unwrap();
        let store = LocalSplitTrustStore::new(state.path().join("split-trust"));
        let invocation = vec![
            OsString::from("split"),
            OsString::from("--jsonl"),
            source.as_os_str().to_owned(),
            bundle.as_os_str().to_owned(),
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = super::with_direct_split_archive_attribute_read_failure(inject_failure, || {
            run_split_with_trust_store(
                &invocation,
                &Engine::new(),
                None,
                &store,
                &mut stdout,
                &mut stderr,
            )
        });

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        let records = stdout
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        let terminal = records.last().expect("JSONL stream has terminal result");
        assert_eq!(terminal["kind"], "job.result");
        assert_eq!(
            terminal["result"]["split_archive_attribute_status"],
            expected_status.as_ref()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires an authorized native FAT32 fixture"]
    fn split_cli_human_output_preserves_native_archive_attribute_status() {
        let source = std::path::PathBuf::from(
            std::env::var_os("NSCB_TEST_DIRECT_SPLIT_HUMAN_SOURCE")
                .expect("native human-output source fixture must be configured"),
        );
        let bundle = std::path::PathBuf::from(
            std::env::var_os("NSCB_TEST_DIRECT_SPLIT_HUMAN_BUNDLE")
                .expect("native human-output bundle must be configured"),
        );
        let expected_status = std::env::var_os("NSCB_TEST_DIRECT_SPLIT_HUMAN_ARCHIVE_STATUS")
            .expect("native human-output archive status must be configured");
        let expected_status = expected_status.to_string_lossy();
        let inject_failure = expected_status.as_ref() == "attribute_read_failed";
        assert!(source.is_file());
        assert!(
            !bundle.exists(),
            "native human-output destination must be unused"
        );

        let state = tempfile::tempdir().unwrap();
        let store = LocalSplitTrustStore::new(state.path().join("split-trust"));
        let invocation = vec![
            OsString::from("split"),
            source.as_os_str().to_owned(),
            bundle.as_os_str().to_owned(),
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let exit = super::with_direct_split_archive_attribute_read_failure(inject_failure, || {
            run_split_with_trust_store(
                &invocation,
                &Engine::new(),
                None,
                &store,
                &mut stdout,
                &mut stderr,
            )
        });

        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        let human = String::from_utf8(stdout).unwrap();
        assert!(
            human.contains(&format!("archive attribute: {expected_status}")),
            "human output omitted the native archive status: {human}"
        );
    }
}

#[cfg(test)]
mod copy_cli_tests {
    #[cfg(unix)]
    use super::SIGNAL_REGISTRATION_TEST_STATE;
    use super::{
        Engine, exit_for_operation_failure, parse_copy, paths_are_json_representable, run_copy,
        scoped_cancellation, write_json,
    };
    #[cfg(target_os = "macos")]
    use super::{
        exit_for_copy_batch_result, exit_for_operation_result, write_copy_batch_human_result,
        write_human_copy_result,
    };
    use nscb::OperationFailureCode;
    #[cfg(target_os = "macos")]
    use nscb::{
        CancellationHandle, CopyBatchCheckpointError, CopyBatchRequest, CopyBatchSession,
        CopyThroughRequest, JobState, OperationSession,
    };
    use std::ffi::OsString;
    use std::fs;
    #[cfg(target_os = "macos")]
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    #[cfg(target_os = "macos")]
    use std::sync::mpsc;
    #[cfg(target_os = "macos")]
    use std::time::{Duration, Instant};

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[cfg(target_os = "macos")]
    fn signal_at_plan_handoff(signal: i32) -> std::thread::JoinHandle<()> {
        let (entered_sender, entered_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        super::COPY_PLAN_HANDOFF_CHECKPOINT.set(Some(Box::new(move || {
            entered_sender
                .send(())
                .expect("signal thread waits for the plan handoff");
            resume_receiver
                .recv()
                .expect("signal thread releases the plan handoff");
        })));

        std::thread::spawn(move || {
            entered_receiver
                .recv()
                .expect("copy planner reaches the synchronized result handoff");
            signal_hook::low_level::raise(signal).expect("deliver signal during planning");
            resume_sender
                .send(())
                .expect("copy plan handoff waits for signal delivery");
        })
    }

    #[cfg(target_os = "macos")]
    fn signal_at_plan_entry(signal: i32) -> std::thread::JoinHandle<()> {
        let (entered_sender, entered_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        super::COPY_PLAN_ENTRY_CHECKPOINT.set(Some(Box::new(move || {
            entered_sender
                .send(())
                .expect("signal thread waits for CLI planning entry");
            resume_receiver
                .recv()
                .expect("signal thread releases CLI planning");
        })));

        std::thread::spawn(move || {
            entered_receiver
                .recv()
                .expect("CLI reaches the synchronous planning entry");
            signal_hook::low_level::raise(signal).expect("deliver signal while CLI guard is live");
            resume_sender
                .send(())
                .expect("CLI planning waits for signal delivery");
        })
    }

    #[cfg(target_os = "macos")]
    fn signal_at_copy_batch_resolution_entry(signal: i32) -> std::thread::JoinHandle<()> {
        let (entered_sender, entered_receiver) = mpsc::channel();
        let (resume_sender, resume_receiver) = mpsc::channel();
        super::COPY_BATCH_RESOLUTION_ENTRY_CHECKPOINT.set(Some(Box::new(move || {
            entered_sender
                .send(())
                .expect("signal thread waits for batch resolution entry");
            resume_receiver
                .recv()
                .expect("signal thread releases batch resolution");
        })));

        std::thread::spawn(move || {
            entered_receiver
                .recv()
                .expect("copy batch reaches the synchronized resolution entry");
            signal_hook::low_level::raise(signal).expect("deliver signal before batch resolution");
            resume_sender
                .send(())
                .expect("batch resolution waits for signal delivery");
        })
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn copy_batch_cancellation_is_latched_before_resolution() {
        const CHILD_SIGNAL: &str = "NSCB_TEST_COPY_BATCH_RESOLUTION_SIGNAL";
        if let Some(signal) = std::env::var_os(CHILD_SIGNAL) {
            let signal = signal
                .to_string_lossy()
                .parse::<i32>()
                .expect("test signal number");
            let root = tempfile::tempdir().expect("copy batch signal fixture");
            let output = root.path().join("output");
            let workspace = root.path().join("workspace");
            let source = root.path().join("source.bin");
            fs::create_dir(&output).expect("create output directory");
            fs::create_dir(&workspace).expect("create workspace");
            fs::write(&source, b"signal before batch resolution").expect("write source");
            let signal_thread = signal_at_copy_batch_resolution_entry(signal);
            let mut stdout = Vec::new();
            let code = super::run_copy_batch_with_control(
                &args(&[
                    "copy-batch",
                    "--output-dir",
                    output.to_str().unwrap(),
                    "--workspace",
                    workspace.to_str().unwrap(),
                    "--json",
                    source.to_str().unwrap(),
                ]),
                &Engine::new(),
                None,
                &mut stdout,
                &mut Vec::new(),
                None,
            );
            signal_thread
                .join()
                .expect("deliver signal at batch resolution entry");
            assert_eq!(code, 6);
            let result: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(result["kind"], "error");
            assert_eq!(result["error"]["code"], "split_resolution_cancelled");
            assert!(!output.join("source.bin").exists());

            let later_code = super::run_copy_batch_with_control(
                &args(&[
                    "copy-batch",
                    "--output-dir",
                    output.to_str().unwrap(),
                    "--workspace",
                    workspace.to_str().unwrap(),
                    "--json",
                    source.to_str().unwrap(),
                ]),
                &Engine::new(),
                None,
                &mut Vec::new(),
                &mut Vec::new(),
                None,
            );
            assert_eq!(later_code, 0, "a signal cannot cancel a later invocation");
            assert_eq!(
                fs::read(output.join("source.bin")).unwrap(),
                b"signal before batch resolution"
            );
            return;
        }

        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::copy_cli_tests::copy_batch_cancellation_is_latched_before_resolution",
                    "--nocapture",
                ])
                .env(CHILD_SIGNAL, signal.to_string())
                .output()
                .expect("run batch planning signal case in an isolated subprocess");
            assert!(
                output.status.success(),
                "signal {signal}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        }
    }

    #[test]
    fn copy_parser_accepts_explicit_destination_and_options_in_any_order() {
        let parsed = parse_copy(&args(&[
            "copy",
            "--replace",
            "source.bin",
            "--workspace",
            "staging",
            "destination.bin",
            "--jsonl",
        ]))
        .expect("valid copy invocation");
        assert_eq!(parsed.source, std::path::Path::new("source.bin"));
        assert_eq!(
            parsed.destination.as_deref(),
            Some(std::path::Path::new("destination.bin"))
        );
        assert_eq!(
            parsed.workspace.as_deref(),
            Some(std::path::Path::new("staging"))
        );
        assert!(parsed.replace);
        assert!(parsed.jsonl);
        assert!(!parsed.json);
    }

    #[test]
    fn copy_parser_allows_an_omitted_destination() {
        let parsed = parse_copy(&args(&["copy", "source.bin", "--json"])).unwrap();
        assert_eq!(parsed.source, std::path::Path::new("source.bin"));
        assert!(parsed.destination.is_none());
        assert!(parsed.json);
    }

    #[test]
    fn copy_parser_rejects_ambiguous_and_incomplete_invocations() {
        for invalid in [
            &["copy"][..],
            &["copy", "source", "destination", "extra"][..],
            &["copy", "source", "destination", "--json", "--jsonl"][..],
            &["copy", "source", "destination", "--json", "--json"][..],
            &["copy", "source", "destination", "--workspace"][..],
            &[
                "copy",
                "source",
                "destination",
                "--workspace",
                "a",
                "--workspace",
                "b",
            ][..],
            &["copy", "source", "destination", "--workspace", "--json"][..],
            &["copy", "source", "destination", "--workspace", "--jsonl"][..],
            &["copy", "source", "destination", "--force"][..],
        ] {
            assert!(parse_copy(&args(invalid)).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn signal_guards_use_independent_cancellation_flags() {
        let first = scoped_cancellation().expect("first signal guard");
        first.handle().cancel();
        drop(first);

        let second = scoped_cancellation().expect("second signal guard");
        assert!(!second.handle().is_cancelled());
    }

    #[cfg(unix)]
    #[test]
    fn signal_guard_unregisters_both_actions_on_drop() {
        let guard = scoped_cancellation().expect("signal guard");
        let registrations = guard.registrations.clone();
        assert_eq!(registrations.len(), 2);

        drop(guard);

        for registration in registrations {
            assert!(
                !signal_hook::low_level::unregister(registration),
                "signal guard left a registered action behind"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_second_signal_registration_unregisters_first_action() {
        SIGNAL_REGISTRATION_TEST_STATE.with(|state| {
            let mut state = state.borrow_mut();
            state.fail_next_sigterm = true;
            state.last_registration = None;
        });

        let result = scoped_cancellation();
        assert!(matches!(
            result,
            Err(super::InspectionErrorCode::SignalHandlerFailed)
        ));

        let first_registration = SIGNAL_REGISTRATION_TEST_STATE
            .with(|state| state.borrow_mut().last_registration.take())
            .expect("first registration");
        assert!(
            !signal_hook::low_level::unregister(first_registration),
            "failed second registration left the first action registered"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn copy_plan_handoff_signals_are_latched_without_leaking_to_the_next_invocation() {
        const CHILD_SIGNAL: &str = "NSCB_TEST_COPY_PLAN_HANDOFF_SIGNAL";
        if let Ok(signal) = std::env::var(CHILD_SIGNAL) {
            let signal = signal.parse::<i32>().expect("test signal number");
            let root = tempfile::tempdir().expect("copy signal fixture");
            let source = root.path().join("source.bin");
            let destination = root.path().join("destination.bin");
            let workspace = root.path().join("workspace");
            fs::write(&source, b"pending signal source").expect("write source");
            let signal_thread = signal_at_plan_handoff(signal);

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let cancelled = run_copy(
                &args(&[
                    "copy",
                    source.to_str().unwrap(),
                    destination.to_str().unwrap(),
                    "--workspace",
                    workspace.to_str().unwrap(),
                    "--json",
                ]),
                &Engine::new(),
                &mut stdout,
                &mut stderr,
            );
            signal_thread
                .join()
                .expect("deliver signal during planning");
            assert_eq!(cancelled, 6);
            assert!(stderr.is_empty());
            let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(document["kind"], "job.result");
            assert_eq!(document["result"]["state"], "cancelled");
            assert!(!destination.exists());
            assert!(!workspace.exists());

            let next_destination = root.path().join("next-destination.bin");
            let next_workspace = root.path().join("next-workspace");
            let next = run_copy(
                &args(&[
                    "copy",
                    source.to_str().unwrap(),
                    next_destination.to_str().unwrap(),
                    "--workspace",
                    next_workspace.to_str().unwrap(),
                    "--json",
                ]),
                &Engine::new(),
                &mut Vec::new(),
                &mut Vec::new(),
            );
            assert_eq!(next, 0, "a prior invocation cannot cancel a later one");
            assert_eq!(
                fs::read(next_destination).unwrap(),
                b"pending signal source"
            );
            return;
        }

        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::copy_cli_tests::copy_plan_handoff_signals_are_latched_without_leaking_to_the_next_invocation",
                    "--nocapture",
                ])
                .env(CHILD_SIGNAL, signal.to_string())
                .output()
                .expect("run isolated planning-signal test");
            assert!(
                output.status.success(),
                "signal {signal}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn planning_entry_signals_use_the_invocation_guard_and_preserve_pre_admission_errors() {
        const CHILD_SIGNAL: &str = "NSCB_TEST_COPY_PLAN_ENTRY_SIGNAL";
        if let Ok(signal) = std::env::var(CHILD_SIGNAL) {
            let signal = signal.parse::<i32>().expect("test signal number");
            let root = tempfile::tempdir().expect("copy planning-entry fixture");
            let source = root.path().join("source.bin");
            let destination = root.path().join("destination.bin");
            let workspace = root.path().join("workspace");
            let source_bytes = b"signal at CLI planning entry";
            fs::write(&source, source_bytes).expect("write source fixture");

            let signal_thread = signal_at_plan_entry(signal);
            let mut stdout = Vec::new();
            let code = run_copy(
                &args(&[
                    "copy",
                    source.to_str().unwrap(),
                    destination.to_str().unwrap(),
                    "--workspace",
                    workspace.to_str().unwrap(),
                    "--json",
                ]),
                &Engine::new(),
                &mut stdout,
                &mut Vec::new(),
            );
            signal_thread
                .join()
                .expect("deliver signal at CLI planning entry");
            assert_eq!(code, 6);
            let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(document["kind"], "job.result");
            assert_eq!(document["result"]["state"], "cancelled");
            assert_eq!(fs::read(&source).unwrap(), source_bytes);
            assert!(!destination.exists());
            assert!(!workspace.exists());

            let later_destination = root.path().join("later-destination.bin");
            let later_workspace = root.path().join("later-workspace");
            let later = run_copy(
                &args(&[
                    "copy",
                    source.to_str().unwrap(),
                    later_destination.to_str().unwrap(),
                    "--workspace",
                    later_workspace.to_str().unwrap(),
                    "--json",
                ]),
                &Engine::new(),
                &mut Vec::new(),
                &mut Vec::new(),
            );
            assert_eq!(later, 0, "a cancelled invocation cannot cancel a later one");
            assert_eq!(fs::read(later_destination).unwrap(), source_bytes);

            let missing = root.path().join("missing-source.bin");
            let failed_destination = root.path().join("failed-destination.bin");
            let failed_workspace = root.path().join("failed-workspace");
            let signal_thread = signal_at_plan_entry(signal);
            let mut failure_stdout = Vec::new();
            let failed = run_copy(
                &args(&[
                    "copy",
                    missing.to_str().unwrap(),
                    failed_destination.to_str().unwrap(),
                    "--workspace",
                    failed_workspace.to_str().unwrap(),
                    "--json",
                ]),
                &Engine::new(),
                &mut failure_stdout,
                &mut Vec::new(),
            );
            signal_thread
                .join()
                .expect("deliver signal during failed CLI planning");
            assert_eq!(failed, 3);
            let error: serde_json::Value = serde_json::from_slice(&failure_stdout).unwrap();
            assert_eq!(error["kind"], "error");
            assert_eq!(error["error"]["code"], "source_unavailable");
            assert!(!failed_destination.exists());
            assert!(!failed_workspace.exists());

            let after_failure_destination = root.path().join("after-failure-destination.bin");
            let after_failure_workspace = root.path().join("after-failure-workspace");
            let after_failure = run_copy(
                &args(&[
                    "copy",
                    source.to_str().unwrap(),
                    after_failure_destination.to_str().unwrap(),
                    "--workspace",
                    after_failure_workspace.to_str().unwrap(),
                    "--json",
                ]),
                &Engine::new(),
                &mut Vec::new(),
                &mut Vec::new(),
            );
            assert_eq!(
                after_failure, 0,
                "failed planning cannot cancel a later invocation"
            );
            assert_eq!(fs::read(after_failure_destination).unwrap(), source_bytes);
            return;
        }

        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::copy_cli_tests::planning_entry_signals_use_the_invocation_guard_and_preserve_pre_admission_errors",
                    "--nocapture",
                ])
                .env(CHILD_SIGNAL, signal.to_string())
                .output()
                .expect("run isolated CLI planning-entry signal test");
            assert!(
                output.status.success(),
                "signal {signal}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn plan_handoff_signal_preserves_the_pre_admission_error() {
        const CHILD_SIGNAL: &str = "NSCB_TEST_COPY_PLAN_HANDOFF_FAILURE_SIGNAL";
        if let Some(signal) = std::env::var_os(CHILD_SIGNAL) {
            let signal = signal
                .to_string_lossy()
                .parse::<i32>()
                .expect("test signal number");
            let root = tempfile::tempdir().expect("copy planning failure fixture");
            let missing = root.path().join("missing-source.bin");
            let destination = root.path().join("destination.bin");
            let workspace = root.path().join("workspace");
            let signal_thread = signal_at_plan_handoff(signal);

            let mut stdout = Vec::new();
            let code = run_copy(
                &args(&[
                    "copy",
                    missing.to_str().unwrap(),
                    destination.to_str().unwrap(),
                    "--workspace",
                    workspace.to_str().unwrap(),
                    "--json",
                ]),
                &Engine::new(),
                &mut stdout,
                &mut Vec::new(),
            );
            signal_thread
                .join()
                .expect("deliver signal during planning");
            assert_eq!(code, 3);
            let error: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(error["kind"], "error");
            assert_eq!(error["error"]["code"], "source_unavailable");
            assert!(!workspace.exists());
            let source = root.path().join("later-source.bin");
            let later_destination = root.path().join("later-destination.bin");
            let later_workspace = root.path().join("later-workspace");
            fs::write(&source, b"later invocation source").expect("write later source");
            let later = run_copy(
                &args(&[
                    "copy",
                    source.to_str().unwrap(),
                    later_destination.to_str().unwrap(),
                    "--workspace",
                    later_workspace.to_str().unwrap(),
                    "--json",
                ]),
                &Engine::new(),
                &mut Vec::new(),
                &mut Vec::new(),
            );
            assert_eq!(later, 0, "failed planning cannot cancel a later invocation");
            assert_eq!(
                fs::read(later_destination).unwrap(),
                b"later invocation source"
            );
            return;
        }

        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::copy_cli_tests::plan_handoff_signal_preserves_the_pre_admission_error",
                    "--nocapture",
                ])
                .env(CHILD_SIGNAL, signal.to_string())
                .output()
                .expect("run isolated planning failure test");
            assert!(
                output.status.success(),
                "signal {signal}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn jsonl_worker_start_failure_is_a_sanitized_pre_admission_error() {
        let root = tempfile::tempdir().expect("worker startup fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let workspace = root.path().join("workspace");
        let bytes = b"worker startup failure preserves filesystem state";
        fs::write(&source, bytes).expect("write source");
        super::COPY_WORKER_START_FAILURE.set(true);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_copy(
            &args(&[
                "copy",
                source.to_str().unwrap(),
                destination.to_str().unwrap(),
                "--workspace",
                workspace.to_str().unwrap(),
                "--jsonl",
            ]),
            &Engine::new(),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 7);
        assert!(stderr.is_empty());
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let error: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(error["kind"], "error");
        assert_eq!(error["error"]["code"], "execution_worker_start_failed");
        assert!(!String::from_utf8_lossy(&stdout).contains(root.path().to_str().unwrap()));
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert!(!destination.exists());
        assert!(!workspace.exists());

        let next_destination = root.path().join("next-destination.bin");
        let next_workspace = root.path().join("next-workspace");
        assert_eq!(
            run_copy(
                &args(&[
                    "copy",
                    source.to_str().unwrap(),
                    next_destination.to_str().unwrap(),
                    "--workspace",
                    next_workspace.to_str().unwrap(),
                    "--json",
                ]),
                &Engine::new(),
                &mut Vec::new(),
                &mut Vec::new(),
            ),
            0,
            "a failed worker start releases invocation state"
        );
        assert_eq!(fs::read(next_destination).unwrap(), bytes);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_default_workspace_provenance_allows_cross_volume_fallback() {
        use std::os::unix::fs::MetadataExt;

        let root = tempfile::tempdir().expect("cross-volume copy fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let workspace = std::path::Path::new("/System/Volumes/Preboot");
        fs::write(&source, b"host-default workspace provenance").expect("write source");

        assert_ne!(
            fs::metadata(root.path())
                .expect("temporary volume metadata")
                .dev(),
            fs::metadata(workspace)
                .expect("Preboot volume metadata")
                .dev(),
            "the test requires distinct destination and host-workspace volumes"
        );

        let plan = Engine::new()
            .plan_copy_through(super::copy_through_request(
                &source,
                &destination,
                workspace,
                super::WorkspaceSelection::HostDefault,
            ))
            .expect("host-default workspace falls back across volumes");

        assert_eq!(
            plan.snapshot()
                .publication()
                .expect("copy-through plan publishes")
                .staging_strategy(),
            nscb::StagingStrategy::DestinationLocalFallback
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn copy_human_cancelled_result_uses_stderr() {
        let root = tempfile::tempdir().expect("copy fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let workspace = root.path().join("workspace");
        let bytes = b"cancelled copy source bytes";
        fs::write(&source, bytes).expect("write source");
        let engine = Engine::new();
        let plan = engine
            .plan_copy_through(CopyThroughRequest::new(&source, &destination, &workspace))
            .expect("plan copy");
        let session = OperationSession::new();
        let cancellation = CancellationHandle::new();
        // Cancellation is bound to the admitted invocation without a signal or scheduling race.
        cancellation.cancel();
        let result = engine.execute_operation_with_cancellation(plan, &session, cancellation);
        assert_eq!(result.state(), JobState::Cancelled);
        assert_eq!(exit_for_operation_result(&result), 6);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        write_human_copy_result(&result, &mut stdout, &mut stderr);

        assert!(
            stdout.is_empty(),
            "cancelled copy diagnostics must use stderr; stdout: {}",
            String::from_utf8_lossy(&stdout)
        );
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "Copy-through was cancelled before publication. No destination change was made.\n"
        );
        assert_eq!(
            session.last_result().expect("admitted result"),
            Some(result)
        );
        assert!(!destination.exists());
        assert!(!workspace.exists());
        assert_eq!(fs::read(&source).unwrap(), bytes);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn xci_trim_terminal_output_preserves_result_on_history_persistence_failure() {
        let root = tempfile::tempdir().expect("copy result fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let workspace = root.path().join("workspace");
        fs::write(&source, b"terminal result survives history failure").expect("write source");
        let engine = Engine::new();
        let plan = engine
            .plan_copy_through(nscb::CopyThroughRequest::new(
                &source,
                &destination,
                &workspace,
            ))
            .expect("plan terminal result fixture");
        let session = nscb::OperationSession::new();
        let result = engine.execute_operation_with_cancellation(
            plan,
            &session,
            nscb::CancellationHandle::new(),
        );
        assert_eq!(result.state(), nscb::JobState::Succeeded);

        let mut json_stdout = Vec::new();
        let mut json_stderr = Vec::new();
        assert!(super::write_xci_trim_terminal_output(
            true,
            &result,
            &session,
            Some("fixture-job"),
            Some(super::HistoryError::CompletionFailed),
            &mut json_stdout,
            &mut json_stderr,
        ));
        let document: serde_json::Value =
            serde_json::from_slice(&json_stdout).expect("terminal JSON document");
        assert_eq!(document["kind"], "job.result");
        assert_eq!(document["job_id"], "fixture-job");
        assert_eq!(
            document["history_error"],
            super::HistoryError::CompletionFailed.code()
        );
        assert_eq!(document["result"], serde_json::to_value(&result).unwrap());
        assert!(json_stderr.is_empty());

        let mut human_stdout = Vec::new();
        let mut human_stderr = Vec::new();
        assert!(super::write_xci_trim_terminal_output(
            false,
            &result,
            &session,
            Some("fixture-job"),
            Some(super::HistoryError::CompletionFailed),
            &mut human_stdout,
            &mut human_stderr,
        ));
        assert!(human_stdout.is_empty());
        assert_eq!(
            String::from_utf8(human_stderr).unwrap(),
            format!(
                "{}\n",
                crate::localization::english::xci_trim_history_error(
                    super::HistoryError::CompletionFailed.code()
                )
            )
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn copy_batch_human_failure_reports_job_and_aggregate_cause() {
        let root = tempfile::tempdir().expect("batch fixture");
        let output = root.path().join("output");
        let workspace = root.path().join("workspace");
        let source = root.path().join("source.bin");
        let pending = root.path().join("pending.bin");
        fs::create_dir(&output).unwrap();
        fs::create_dir(&workspace).unwrap();
        fs::write(&source, b"checkpoint diagnostic bytes").unwrap();
        fs::write(&pending, b"not started after the checkpoint failure").unwrap();
        let engine = Engine::new();
        let plan = engine
            .plan_copy_batch(
                CopyBatchRequest::new(&output, &workspace)
                    .with_item(&source, output.join("source.bin"))
                    .with_item(&pending, output.join("pending.bin")),
            )
            .unwrap();
        let session = CopyBatchSession::new();
        let execution = engine.execute_copy_batch_with_checkpoint(
            plan,
            &session,
            CancellationHandle::new(),
            |_| Err(CopyBatchCheckpointError),
        );
        assert_eq!(exit_for_copy_batch_result(execution.result()), 7);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert!(write_copy_batch_human_result(
            execution.result(),
            Some("job-batch-test"),
            &mut stdout,
            &mut stderr,
        ));

        assert!(stdout.is_empty());
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            concat!(
                "Copy batch failed: 2 items, 1 succeeded or skipped, 0 failed, 1 not started, 0 cancelled.\n",
                "Job ID: job-batch-test.\n",
                "Reason: The host could not durably record an item result.\n",
            )
        );
    }

    #[test]
    fn operation_failure_exit_classes_are_stable() {
        assert_eq!(
            OperationFailureCode::InvalidCompressionLevel.as_str(),
            "invalid_compression_level"
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::InvalidCompressionLevel),
            3
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::DestinationConflict),
            4
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::SplitReplacementUnsupported),
            4
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::DestinationBusy),
            4
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::DestinationChanged),
            4
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::SourceUnavailable),
            3
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::SplitSourceSizeUnsupported),
            3
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::EmptySelection),
            3
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::DuplicateInput),
            3
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::DestinationCollision),
            3
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::UnsupportedCapability),
            3
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::Cancelled),
            6
        );
        assert_eq!(
            exit_for_operation_failure(OperationFailureCode::PublicationUncertain),
            7
        );
    }

    const EXIT_PROVIDER_DEVICE: i32 = 5;
    const EXIT_COMPLETED_WITH_ISSUES: i32 = 8;

    #[test]
    fn reserved_exit_classes_are_not_fabricated() {
        assert_eq!(EXIT_PROVIDER_DEVICE, 5);
        assert_eq!(EXIT_COMPLETED_WITH_ISSUES, 8);
        let codes = [
            OperationFailureCode::SourceUnavailable,
            OperationFailureCode::SplitInputUnsupported,
            OperationFailureCode::SourceChanged,
            OperationFailureCode::StalePlan,
            OperationFailureCode::WorkspaceUnavailable,
            OperationFailureCode::DestinationUnavailable,
            OperationFailureCode::DestinationConflict,
            OperationFailureCode::SplitReplacementUnsupported,
            OperationFailureCode::DestinationChanged,
            OperationFailureCode::UnsafePath,
            OperationFailureCode::UnsupportedCapability,
            OperationFailureCode::InsufficientStorage,
            OperationFailureCode::EventConsumerUnavailable,
            OperationFailureCode::SessionUnavailable,
            OperationFailureCode::Cancelled,
            OperationFailureCode::WriteFailed,
            OperationFailureCode::ValidationFailed,
            OperationFailureCode::PublicationFailed,
            OperationFailureCode::PublicationUncertain,
            OperationFailureCode::CleanupIncomplete,
        ];
        for code in codes {
            let exit = exit_for_operation_failure(code);
            assert_ne!(exit, EXIT_PROVIDER_DEVICE, "{code:?}");
            assert_ne!(exit, EXIT_COMPLETED_WITH_ISSUES, "{code:?}");
        }
    }

    #[cfg(target_os = "macos")]
    struct BlockingWriter {
        started: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
        blocked: bool,
    }

    #[cfg(target_os = "macos")]
    impl Write for BlockingWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if !self.blocked {
                self.blocked = true;
                let _ = self.started.send(());
                let _ = self.release.recv();
            }
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn stalled_jsonl_writer_does_not_block_filesystem_execution() {
        let root = tempfile::tempdir().expect("copy fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        let workspace = root.path().join("workspace");
        let bytes = vec![0x11_u8; 256 * 1024];
        fs::write(&source, &bytes).expect("write source");
        let args = args(&[
            "copy",
            source.to_str().unwrap(),
            destination.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--jsonl",
        ]);
        let (started_sender, started_receiver) = mpsc::channel();
        let (release_sender, release_receiver) = mpsc::channel();
        let expected_destination = destination.clone();
        let expected_bytes = bytes.clone();

        let worker = std::thread::spawn(move || {
            let mut writer = BlockingWriter {
                started: started_sender,
                release: release_receiver,
                blocked: false,
            };
            let mut stderr = Vec::new();
            run_copy(&args, &Engine::new(), &mut writer, &mut stderr)
        });

        started_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("writer receives the first record");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !expected_destination.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            expected_destination.exists(),
            "filesystem execution must finish while stdout is stalled"
        );
        assert_eq!(fs::read(&expected_destination).unwrap(), expected_bytes);

        release_sender.send(()).expect("release the stalled writer");
        assert_eq!(worker.join().expect("writer thread"), 0);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn copy_fails_closed_with_one_typed_error_on_unqualified_hosts() {
        let root = tempfile::tempdir().expect("copy fixture");
        let source = root.path().join("source.bin");
        let destination = root.path().join("destination.bin");
        fs::write(&source, b"unqualified host source").expect("write source");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_copy(
            &args(&[
                "copy",
                source.to_str().unwrap(),
                destination.to_str().unwrap(),
                "--json",
            ]),
            &Engine::new(),
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(exit, 3);
        assert!(stderr.is_empty());
        assert!(!destination.exists());
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let document: serde_json::Value =
            serde_json::from_slice(&stdout).expect("one JSON error document");
        assert_eq!(document["kind"], "error");
        assert_eq!(document["error"]["code"], "unsupported_capability");
    }

    #[cfg(unix)]
    #[test]
    fn machine_copy_rejects_unrepresentable_arguments_before_planning() {
        use std::os::unix::ffi::OsStringExt;

        let source = PathBuf::from(OsString::from_vec(b"source-\xff.bin".to_vec()));
        let destination = PathBuf::from("destination.bin");
        for mode in ["--json", "--jsonl"] {
            let invocation = [
                OsString::from("copy"),
                source.as_os_str().to_owned(),
                destination.as_os_str().to_owned(),
                OsString::from(mode),
            ];
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = run_copy(&invocation, &Engine::new(), &mut stdout, &mut stderr);

            assert_eq!(exit, 3, "{mode}");
            assert!(stderr.is_empty(), "{mode}");
            assert_eq!(
                stdout.iter().filter(|byte| **byte == b'\n').count(),
                1,
                "{mode}"
            );
            let document: serde_json::Value =
                serde_json::from_slice(&stdout).expect("one JSON error document");
            assert_eq!(document["kind"], "error");
            assert_eq!(document["error"]["code"], "unrepresentable_path");
        }
        assert!(!destination.exists());
    }

    #[cfg(unix)]
    #[derive(serde::Serialize)]
    struct PathDocument {
        path: PathBuf,
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_paths_are_rejected_without_truncating_a_json_document() {
        use std::os::unix::ffi::OsStringExt;

        let path = PathBuf::from(OsString::from_vec(b"non-unicode-\xff.bin".to_vec()));
        assert!(!paths_are_json_representable([path.as_path()]));
        assert!(paths_are_json_representable([Path::new(
            "representable.bin"
        )]));

        let mut stdout = Vec::new();
        assert!(!write_json(&PathDocument { path }, &mut stdout));
        assert!(
            stdout.is_empty(),
            "serialization failure must not emit a partial JSON document"
        );
    }
}
