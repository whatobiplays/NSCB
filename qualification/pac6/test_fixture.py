import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fixture import (
    CASE_LENGTHS,
    SEGMENT_SIZE,
    generate_fixture,
    rename_layout,
    required_free_bytes,
)
from run_matrix import (
    EXPECTED_FIREWALL_RULE,
    EXPECTED_LAUNCHER_FIREWALL_RULE,
    TOKEN_ENV_NAMES,
    clean_consumer_environment,
    fail_without_execution,
    hash_member_set,
    inspect_output_files,
    verify_isolation_evidence,
    verify_firewall_program_environment,
)
from wfp_audit import classify_wfp_events, has_matching_wfp_block


def matched_wfp_query(event, *, prior_query_error=False):
    attempts = 2 if prior_query_error else 1
    query_results = []
    query_errors = []
    if prior_query_error:
        query_results.append(
            {
                "attempt": 1,
                "status": "query_error",
                "query_succeeded": False,
                "query_error_count": 1,
                "event_count": None,
                "candidate_event_count": 0,
            }
        )
        query_errors.append(
            {
                "attempt": 1,
                "stage": "Get-WinEvent",
                "error_type": "System.Exception",
                "error_id": "TransientReadFailure",
                "category": "ResourceUnavailable",
            }
        )
    query_results.append(
        {
            "attempt": attempts,
            "status": "matched",
            "query_succeeded": True,
            "query_error_count": 0,
            "event_count": 1,
            "candidate_event_count": 1,
        }
    )
    return {
        "status": "matched",
        "attempt_count": attempts,
        "successful_query_count": 1,
        "observed_event_count": 1,
        "omitted_query_result_count": 0,
        "query_results": query_results,
        "query_errors": query_errors,
        "omitted_query_error_count": 0,
        "candidate_events": [event],
    }


class FixtureTests(unittest.TestCase):
    def test_clean_environment_rejects_credentials_from_parent_process(self):
        for name in sorted(TOKEN_ENV_NAMES):
            with self.subTest(name=name):
                with patch.dict("os.environ", {name: "credential-sentinel"}, clear=True):
                    with self.assertRaisesRegex(ValueError, "credential variable"):
                        clean_consumer_environment()

    def test_case_sizes_include_production_split_boundary(self):
        self.assertEqual(CASE_LENGTHS["production-boundary"], (0xFFFF0000, 1))
        self.assertEqual(SEGMENT_SIZE, 0xFFFF0000)
        self.assertEqual(len(CASE_LENGTHS["ten-members"]), 10)

    def test_generated_members_reconstruct_the_recorded_stream(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = generate_fixture(root / "input", "small-multipart", "xc")
            joined = hashlib.sha256()
            length = 0
            for member in result["ordered_members"]:
                data = (root / "input" / member["name"]).read_bytes()
                self.assertEqual(len(data), member["length"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), member["sha256"])
                joined.update(data)
                length += len(data)
            self.assertEqual(length, result["input_length"])
            self.assertEqual(joined.hexdigest(), result["input_sha256"])

    def test_fixture_hashes_repeat_for_the_same_case(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = generate_fixture(root / "first", "small-multipart", "xc")
            second = generate_fixture(root / "second", "small-multipart", "xc")
            self.assertEqual(first["input_sha256"], second["input_sha256"])
            self.assertEqual(
                [member["sha256"] for member in first["ordered_members"]],
                [member["sha256"] for member in second["ordered_members"]],
            )

    def test_production_boundary_storage_check_stops_before_generation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            total_length = sum(CASE_LENGTHS["production-boundary"])
            with self.assertRaises(OSError):
                generate_fixture(
                    root / "production-boundary",
                    "production-boundary",
                    "xc",
                    available_free_bytes=required_free_bytes(total_length) - 1,
                )
            self.assertFalse((root / "production-boundary").exists())

    def test_layout_rename_preserves_member_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "input"
            result = generate_fixture(directory, "ten-members", "xc")
            before = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in directory.iterdir()}
            rename_layout(directory, "xc", "ns")
            after = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in directory.iterdir()}
            self.assertEqual(
                {name.replace(".xc", ".ns"): digest for name, digest in before.items()},
                after,
            )
            snapshot = hash_member_set(directory, result["ordered_members"], "ns")
            self.assertEqual(snapshot["input_length"], result["input_length"])
            self.assertEqual(snapshot["input_sha256"], result["input_sha256"])
            self.assertEqual(
                [member["sha256"] for member in snapshot["ordered_members"]],
                [member["sha256"] for member in result["ordered_members"]],
            )

    def test_member_snapshot_hashes_persisted_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "input"
            result = generate_fixture(directory, "small-multipart", "xc")
            first_member = directory / result["ordered_members"][0]["name"]
            data = bytearray(first_member.read_bytes())
            data[0] ^= 0xFF
            first_member.write_bytes(data)

            snapshot = hash_member_set(directory, result["ordered_members"], "xc")
            self.assertEqual(snapshot["input_length"], result["input_length"])
            self.assertNotEqual(snapshot["input_sha256"], result["input_sha256"])
            self.assertNotEqual(
                snapshot["ordered_members"][0]["sha256"],
                result["ordered_members"][0]["sha256"],
            )

    def test_pre_generation_failure_separates_expected_from_observed_bytes(self):
        result = fail_without_execution(
            "small-multipart",
            "LegacyNs",
            "fixture generation failed",
            python_exe=Path("python.exe"),
            source_root=Path("source"),
            work_dir=Path("work"),
        )
        self.assertIsNone(result["input_length"])
        self.assertEqual(
            result["expected_input_length"],
            sum(CASE_LENGTHS["small-multipart"]),
        )
        self.assertEqual(result["output_name"], "pac6-small-multipart.nsp")
        self.assertFalse(result["consumer_invocation"]["invoked"])
        self.assertFalse(result["output_matches_input"])
        self.assertEqual(
            [member["expected_length"] for member in result["ordered_members"]],
            list(CASE_LENGTHS["small-multipart"]),
        )

    def test_output_inventory_records_an_unexpected_basename(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            output.mkdir()
            (output / "unexpected.nsp").write_bytes(b"synthetic output")
            self.assertEqual(
                inspect_output_files(output),
                [
                    {
                        "name": "unexpected.nsp",
                        "type": "file",
                        "length": len(b"synthetic output"),
                        "sha256": hashlib.sha256(b"synthetic output").hexdigest(),
                    }
                ],
            )

    def test_block_preflight_requires_a_matching_wfp_event_before_verification(self):
        script = Path(__file__).with_name("block-python-egress.ps1").read_text(
            encoding="utf-8"
        )
        self.assertIn("$auditSubcategory = '{0CCE9226-69AE-11D9-BED3-505054503030}'", script)
        self.assertIn("Get-WinEvent -FilterHashtable", script)
        self.assertIn("wfp_audit.py", script)
        self.assertIn("[string]$fields['FilterOrigin'] -ieq $ruleName", script)
        self.assertIn("--firewall-rule-name $ruleName", script)
        verification_query_start = script.index("$eventDeadline = [DateTime]::UtcNow.AddSeconds(5)")
        verification_query_end = script.index("} while", verification_query_start)
        verification_query = script[verification_query_start:verification_query_end]
        self.assertIn("EndTime = $verificationEnded", verification_query)
        self.assertIn("-MaxEvents 256", verification_query)
        self.assertIn("-ErrorAction Stop", verification_query)
        self.assertIn("NoMatchingEventsFound", verification_query)
        self.assertIn("query_errors", verification_query)
        self.assertIn("query_results", verification_query)
        self.assertIn("omitted_query_error_count", verification_query)
        self.assertIn("candidate_events", verification_query)
        self.assertIn("wfp_query = $wfpQuery", script)
        self.assertIn("query_succeeded = $false", verification_query)
        self.assertIn("query_succeeded = $true", verification_query)
        self.assertIn("query_error_count = $attemptQueryErrorCount", verification_query)
        self.assertEqual(verification_query.count("$attemptQueryErrorCount++"), 4)
        self.assertIn("attempt = $wfpQuery.attempt_count", verification_query)
        self.assertIn("^0[xX]([0-9a-fA-F]+)$", verification_query)
        self.assertIn("[Globalization.NumberStyles]::HexNumber", verification_query)
        self.assertIn("$eventProcessId -ne $probeProcessId", verification_query)
        self.assertIn("$safeAddress -ne $expectedProbeAddress.ToString()", verification_query)
        self.assertIn("$safePort -ne [int]$probePort", verification_query)
        self.assertIn("} elseif ($eventApplication -ieq $launcherNtPath)", verification_query)
        self.assertIn("} elseif ([string]$fields['FilterOrigin'] -ieq $launcherRuleName)", verification_query)
        self.assertIn("application_identity = $applicationIdentity", verification_query)
        self.assertNotIn("$applicationIdentity -eq 'other' -or", verification_query)
        self.assertIn("$parsedAddress.IsIPv4MappedToIPv6", verification_query)
        self.assertIn("$parsedAddress.MapToIPv4()", verification_query)
        self.assertIn("$wfpQuery.status = $reportedStatus", verification_query)
        self.assertIn("$reportedStatus -in @('empty', 'unmatched')", verification_query)
        self.assertNotIn("Select-Object -First 16", verification_query)
        evidence_write = script.index("Set-Content -LiteralPath $EvidencePath")
        failure_throw = script.index("throw $isolationFailure")
        verified_marker = script.index("PAC6_ISOLATION_VERIFIED=1")
        self.assertIn("Id = 5157", verification_query)
        self.assertIn("$wfpQuery.observed_event_count = $rawEvents.Count", verification_query)
        self.assertLess(evidence_write, failure_throw)
        self.assertLess(failure_throw, verified_marker)
        fallback_write = script.index("Set-Content -LiteralPath $fallbackEvidencePath")
        self.assertLess(evidence_write, fallback_write)
        self.assertLess(fallback_write, failure_throw)
        self.assertIn("evidence_write_error = [ordered]@", script)
        self.assertIn("$fallbackEvidencePath = Join-Path $env:GITHUB_WORKSPACE", script)
        self.assertIn("PAC6_ISOLATION_EVIDENCE_FALLBACK_FAILED", script)
        self.assertIn("PAC6_ISOLATION_EVIDENCE_JSON=", script)
        self.assertNotIn("$_.Exception.Message", verification_query)
        self.assertNotIn("$wfpEvent.Message", verification_query)

    def test_wfp_event_classifier_distinguishes_empty_unmatched_and_matched(self):
        expected = {
            "process_id": 4242,
            "python_nt_path": r"\device\harddiskvolume4\hostedtoolcache\Python\3.12.10\x64\python.exe",
            "destination_address": "1.1.1.1",
            "destination_port": 443,
            "firewall_rule_name": EXPECTED_FIREWALL_RULE,
        }
        event = {
            "event_id": 5157,
            "process_id": "4242",
            "application": expected["python_nt_path"],
            "destination_address": "1.1.1.1",
            "destination_port": "443",
            "protocol": "6",
            "filter_origin": EXPECTED_FIREWALL_RULE,
        }

        self.assertEqual(classify_wfp_events([], observed_event_count=0, **expected), ("empty", None))
        self.assertEqual(
            classify_wfp_events(
                [event | {"filter_origin": "Other-Rule"}],
                observed_event_count=1,
                **expected,
            ),
            ("unmatched", None),
        )
        self.assertEqual(
            classify_wfp_events([event], observed_event_count=1, **expected),
            ("matched", event),
        )
        launcher_event = event | {
            "application": r"\device\harddiskvolume4\a\_temp\pac6-venv\Scripts\python.exe",
            "filter_origin": EXPECTED_LAUNCHER_FIREWALL_RULE,
        }
        self.assertEqual(
            classify_wfp_events([launcher_event], observed_event_count=1, **expected),
            ("unmatched", None),
        )
        non_tcp_event = event | {"protocol": "17"}
        self.assertEqual(
            classify_wfp_events([non_tcp_event], observed_event_count=1, **expected),
            ("unmatched", None),
        )
        preceding_events = [event | {"filter_origin": "Other-Rule"}] * 16
        self.assertEqual(
            classify_wfp_events(
                [*preceding_events, event], observed_event_count=17, **expected
            ),
            ("matched", event),
        )
        with self.assertRaisesRegex(ValueError, "smaller than its candidate rows"):
            classify_wfp_events([event], observed_event_count=0, **expected)

    def test_failure_artifact_upload_runs_after_failure_and_reports_missing_evidence(self):
        workflow = Path(__file__).parents[2] / ".github/workflows/pac6-legacy-consumer.yml"
        source = workflow.read_text(encoding="utf-8")
        upload_start = source.index("- name: Upload compact PAC-6 evidence")
        upload_step = source[upload_start:]
        self.assertIn("if: always()", upload_step)
        self.assertIn("pac6-isolation.json", upload_step)
        self.assertIn("pac6-isolation-fallback.json", upload_step)
        self.assertIn("if-no-files-found: warn", upload_step)

    def test_firewall_preflight_targets_the_process_image_and_venv_launcher(self):
        script = Path(__file__).with_name("block-python-egress.ps1").read_text(
            encoding="utf-8"
        )
        image_probe = script.index("QueryFullProcessImageNameW")
        first_rule = script.index("New-NetFirewallRule")
        self.assertLess(image_probe, first_rule)
        self.assertIn("$pythonPath = [IO.Path]::GetFullPath($Python)", script)
        self.assertIn(
            "$actualPythonPath = [IO.Path]::GetFullPath([string]$processImageReport.process_image_path)",
            script,
        )
        self.assertIn("-Program $actualPythonPath", script)
        self.assertIn("-Program $pythonPath", script)
        self.assertIn("launcher_program = $pythonPath", script)
        self.assertIn("launcher_firewall_rule", script)
        self.assertIn("--python-nt-path $actualPythonNtPath", script)
        self.assertIn(
            "$processImageCode.TrimEnd() + [Environment]::NewLine",
            script,
        )
        self.assertIn(
            "Get-NetFirewallRule -PolicyStore ActiveStore -Name $ruleName -ErrorAction SilentlyContinue",
            script,
        )
        self.assertIn(
            "Get-NetFirewallRule -PolicyStore ActiveStore -Name $launcherRuleName -ErrorAction SilentlyContinue",
            script,
        )
        self.assertNotIn(
            "Get-NetFirewallRule -Name @($ruleName, $launcherRuleName)",
            script,
        )

    def test_matrix_runner_rejects_the_launcher_as_the_wfp_process_image(self):
        launcher_program = r"D:\a\_temp\pac6-venv\Scripts\python.exe"
        actual_program = (
            r"C:\hostedtoolcache\windows\Python\3.12.10\x64\python.exe"
        )
        actual_nt_path = (
            r"\device\harddiskvolume3\hostedtoolcache\windows\Python\3.12.10\x64\python.exe"
        )
        event = {
            "event_id": 5157,
            "process_id": "4242",
            "application": actual_nt_path,
            "destination_address": "1.1.1.1",
            "destination_port": "443",
            "protocol": "6",
            "filter_origin": EXPECTED_FIREWALL_RULE,
        }
        evidence = {
            "rule_name": EXPECTED_FIREWALL_RULE,
            "program": launcher_program,
            "program_nt_path": actual_nt_path,
            "process_image_path": actual_program,
            "primary_firewall_rule": {
                "name": EXPECTED_FIREWALL_RULE,
                "program": actual_program,
                "direction": "Outbound",
                "action": "Block",
                "enabled": True,
            },
            "launcher_program": launcher_program,
            "launcher_program_nt_path": r"\device\harddiskvolume4\a\_temp\pac6-venv\Scripts\python.exe",
            "direction": "Outbound",
            "action": "Block",
            "enabled": True,
            "audit_subcategory": "{0CCE9226-69AE-11D9-BED3-505054503030}",
            "probe_process_id": 4242,
            "probe_address": "1.1.1.1",
            "probe_port": 443,
            "network_probe_exit_status": 1,
            "isolation_status": "verified",
            "audit_restore_status": "not-required",
            "network_probe_result": "blocked-by-matching-wfp-event",
            "wfp_query": matched_wfp_query(event),
            "wfp_block_event": event,
        }
        with tempfile.TemporaryDirectory() as temporary:
            evidence_path = Path(temporary) / "isolation.json"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "process image differs"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )


    def test_successful_probe_emits_wfp_diagnostics_before_failing_closed(self):
        script = Path(__file__).with_name("block-python-egress.ps1").read_text(
            encoding="utf-8"
        )
        self.assertIn("/success:enable", script)
        self.assertIn("Id = 5156", script)
        self.assertIn("EndTime = $diagnosticEnded", script)
        self.assertIn("-MaxEvents 256", script)
        self.assertIn("diagnostic_collection_error_type", script)
        diagnostic = script.index("PAC6_PREFLIGHT_DIAGNOSTIC=")
        successful_probe_branch = script.index("if ($probeExit -eq 0) {")
        failure_record = script.index(
            "$isolationFailure = 'The Python network probe succeeded"
        )
        self.assertLess(diagnostic, failure_record)
        diagnostic_block = script[successful_probe_branch:failure_record]
        self.assertIn("catch {", diagnostic_block)
        self.assertIn("-ErrorAction Stop", diagnostic_block)
        self.assertIn("NoMatchingEventsFound,", diagnostic_block)
        self.assertIn(
            "if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {\n"
            "                    throw\n"
            "                }",
            diagnostic_block,
        )
        self.assertIn("diagnostic_collection_error_type", diagnostic_block)
        self.assertIn("diagnostic_collection_command", diagnostic_block)
        self.assertIn("diagnostic_collection_error_id", diagnostic_block)
        self.assertIn("$diagnosticCommand -notin $allowedDiagnosticCommands", diagnostic_block)
        self.assertIn("$diagnosticErrorId = 'Other'", diagnostic_block)
        self.assertNotIn("Exception.Message", diagnostic_block)
        self.assertNotIn("throw ", diagnostic_block)
        self.assertEqual(
            diagnostic_block.count("{") - diagnostic_block.count("}"),
            1,
        )
        verifier = script.index(
            "$eventDeadline = [DateTime]::UtcNow.AddSeconds(5)", failure_record
        )
        self.assertLess(failure_record, script.index("Id = 5157", failure_record))
        evidence_write = script.index("Set-Content -LiteralPath $EvidencePath")
        failed_isolation = script.index("throw $isolationFailure")
        verified_marker = script.index("PAC6_ISOLATION_VERIFIED=1")
        self.assertLess(failure_record, verifier)
        self.assertLess(evidence_write, failed_isolation)
        self.assertLess(failed_isolation, verified_marker)
        self.assertNotIn(
            "throw 'The Python network probe succeeded after the firewall rule was installed.'",
            script,
        )
        self.assertIn("restoreSuccessAudit", script)

    def test_matrix_runner_reuses_verified_evidence_instead_of_reprobing(self):
        source = Path(__file__).with_name("run_matrix.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("socket.create_connection", source)
        self.assertIn('parser.add_argument("--isolation-evidence"', source)
        verification_call = source.index(
            "isolation_evidence = verify_isolation_evidence("
        )
        extraction_call = source.index(
            "safe_extract_source(\n            args.bundle", verification_call
        )
        self.assertLess(verification_call, extraction_call)
        workflow = Path(__file__).parents[2] / ".github" / "workflows" / "pac6-legacy-consumer.yml"
        self.assertIn("--isolation-evidence", workflow.read_text(encoding="utf-8"))

    def test_matrix_runner_compares_firewall_environment_to_verified_image(self):
        source = Path(__file__).with_name("run_matrix.py").read_text(
            encoding="utf-8"
        )
        guard_start = source.index('expected_program = os.environ.get("PAC6_EGRESS_PROGRAM", "")')
        guard_end = source.index("manifest = verify_bundle(args.bundle.resolve())", guard_start)
        guard = source[guard_start:guard_end]
        self.assertIn("verify_firewall_program_environment(", guard)
        self.assertIn('isolation_evidence["program"]', guard)
        evidence_check = guard.index(
            "isolation_evidence = verify_isolation_evidence("
        )
        environment_check = guard.index(
            "verify_firewall_program_environment("
        )
        self.assertLess(evidence_check, environment_check)
        self.assertIn("python_path=args.python.resolve()", guard)
        self.assertNotIn(
            "os.path.normcase(os.path.normpath(expected_program))",
            guard,
        )

    def test_firewall_environment_must_match_the_os_process_image(self):
        actual_program = (
            r"C:\hostedtoolcache\windows\Python\3.12.10\x64\python.exe"
        )
        launcher_program = r"D:\a\_temp\pac6-venv\Scripts\python.exe"
        verify_firewall_program_environment(actual_program, actual_program)
        with self.assertRaisesRegex(RuntimeError, "process image differs"):
            verify_firewall_program_environment(launcher_program, actual_program)

    def test_matrix_runner_requires_process_image_and_launcher_rule_evidence(self):
        actual_program = (
            r"C:\hostedtoolcache\windows\Python\3.12.10\x64\python.exe"
        )
        actual_nt_path = (
            r"\device\harddiskvolume3\hostedtoolcache\windows\Python\3.12.10\x64\python.exe"
        )
        launcher_program = r"D:\a\_temp\pac6-venv\Scripts\python.exe"
        launcher_nt_path = (
            r"\device\harddiskvolume4\a\_temp\pac6-venv\Scripts\python.exe"
        )
        event = {
            "event_id": 5157,
            "process_id": "4242",
            "application": actual_nt_path,
            "destination_address": "1.1.1.1",
            "destination_port": "443",
            "protocol": "6",
            "filter_origin": EXPECTED_FIREWALL_RULE,
        }
        evidence = {
            "rule_name": EXPECTED_FIREWALL_RULE,
            "program": actual_program,
            "program_nt_path": actual_nt_path,
            "process_image_path": actual_program,
            "primary_firewall_rule": {
                "name": EXPECTED_FIREWALL_RULE,
                "program": actual_program,
                "direction": "Outbound",
                "action": "Block",
                "enabled": True,
            },
            "launcher_program": launcher_program,
            "launcher_program_nt_path": launcher_nt_path,
            "direction": "Outbound",
            "action": "Block",
            "enabled": True,
            "audit_subcategory": "{0CCE9226-69AE-11D9-BED3-505054503030}",
            "probe_process_id": 4242,
            "probe_address": "1.1.1.1",
            "probe_port": 443,
            "network_probe_exit_status": 1,
            "isolation_status": "verified",
            "audit_restore_status": "not-required",
            "network_probe_result": "blocked-by-matching-wfp-event",
            "wfp_query": matched_wfp_query(event),
            "wfp_block_event": event,
            "launcher_firewall_rule": {
                "name": EXPECTED_LAUNCHER_FIREWALL_RULE,
                "program": launcher_program,
                "program_nt_path": launcher_nt_path,
                "direction": "Outbound",
                "action": "Block",
                "enabled": True,
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            evidence_path = Path(temporary) / "isolation.json"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            accepted = verify_isolation_evidence(
                evidence_path,
                python_path=launcher_program,
                firewall_rule_name=EXPECTED_FIREWALL_RULE,
            )
            self.assertEqual(accepted["wfp_block_event"], event)

            for field, value in (
                ("name", "Other-Rule"),
                ("program", launcher_program),
                ("direction", "Inbound"),
                ("action", "Allow"),
                ("enabled", False),
            ):
                bad_primary_rule = evidence["primary_firewall_rule"] | {field: value}
                evidence_path.write_text(
                    json.dumps(evidence | {"primary_firewall_rule": bad_primary_rule}),
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(RuntimeError, "primary firewall rule evidence"):
                    verify_isolation_evidence(
                        evidence_path,
                        python_path=launcher_program,
                        firewall_rule_name=EXPECTED_FIREWALL_RULE,
                    )

            recovered_query_evidence = evidence | {
                "wfp_query": matched_wfp_query(event, prior_query_error=True)
            }
            evidence_path.write_text(json.dumps(recovered_query_evidence), encoding="utf-8")
            recovered = verify_isolation_evidence(
                evidence_path,
                python_path=launcher_program,
                firewall_rule_name=EXPECTED_FIREWALL_RULE,
            )
            self.assertEqual(recovered["wfp_query"]["query_errors"][0]["error_id"], "TransientReadFailure")
            self.assertEqual(
                [result["status"] for result in recovered["wfp_query"]["query_results"]],
                ["query_error", "matched"],
            )

            bounded_error_evidence = matched_wfp_query(event, prior_query_error=True)
            bounded_error_evidence["query_results"][0]["query_error_count"] = 2
            bounded_error_evidence["omitted_query_error_count"] = 1
            evidence_path.write_text(
                json.dumps(evidence | {"wfp_query": bounded_error_evidence}), encoding="utf-8"
            )
            verified_bounded_errors = verify_isolation_evidence(
                evidence_path,
                python_path=launcher_program,
                firewall_rule_name=EXPECTED_FIREWALL_RULE,
            )
            self.assertEqual(
                verified_bounded_errors["wfp_query"]["omitted_query_error_count"], 1
            )

            parse_error_evidence = matched_wfp_query(event)
            parse_error_evidence["query_results"][0]["query_error_count"] = 1
            parse_error_evidence["query_errors"] = [
                {
                    "attempt": 1,
                    "stage": "event-parse",
                    "error_type": "System.Exception",
                    "error_id": "InvalidEventRecord",
                    "category": "Other",
                }
            ]
            evidence_path.write_text(
                json.dumps(evidence | {"wfp_query": parse_error_evidence}),
                encoding="utf-8",
            )
            accepted_with_parse_error = verify_isolation_evidence(
                evidence_path,
                python_path=launcher_program,
                firewall_rule_name=EXPECTED_FIREWALL_RULE,
            )
            self.assertEqual(
                accepted_with_parse_error["wfp_query"]["query_errors"][0]["stage"],
                "event-parse",
            )

            inconsistent_query = matched_wfp_query(event)
            inconsistent_query["query_results"][0]["query_succeeded"] = False
            evidence_path.write_text(
                json.dumps(evidence | {"wfp_query": inconsistent_query}), encoding="utf-8"
            )
            with self.assertRaisesRegex(RuntimeError, "failed WFP query attempt"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )

            missing_error_record = matched_wfp_query(event, prior_query_error=True)
            missing_error_record["query_errors"] = []
            evidence_path.write_text(
                json.dumps(evidence | {"wfp_query": missing_error_record}), encoding="utf-8"
            )
            with self.assertRaisesRegex(RuntimeError, "retained and omitted errors"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )

            contradictory_error_count = matched_wfp_query(event)
            contradictory_error_count["query_errors"] = [
                {
                    "attempt": 1,
                    "stage": "Get-WinEvent",
                    "error_type": "System.Exception",
                    "error_id": "UnreportedError",
                    "category": "ResourceUnavailable",
                }
            ]
            evidence_path.write_text(
                json.dumps(evidence | {"wfp_query": contradictory_error_count}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "smaller than its retained records"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )

            for field, value in (
                ("isolation_status", "failed"),
                ("audit_restore_status", "failed"),
            ):
                evidence_path.write_text(
                    json.dumps(evidence | {field: value}), encoding="utf-8"
                )
                with self.assertRaisesRegex(RuntimeError, "preflight did not complete"):
                    verify_isolation_evidence(
                        evidence_path,
                        python_path=launcher_program,
                        firewall_rule_name=EXPECTED_FIREWALL_RULE,
                    )

            for query_status in ("empty", "unmatched", "query_error"):
                evidence_path.write_text(
                    json.dumps(evidence | {"wfp_query": {"status": query_status}}),
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(RuntimeError, "WFP query did not confirm"):
                    verify_isolation_evidence(
                        evidence_path,
                        python_path=launcher_program,
                        firewall_rule_name=EXPECTED_FIREWALL_RULE,
                    )

            device_path = (
                r"\\Device\HarddiskVolume3\hostedtoolcache\windows\Python\3.12.10\x64\python.exe"
            )
            device_path_evidence = evidence | {
                "program": device_path,
                "process_image_path": device_path,
            }
            evidence_path.write_text(
                json.dumps(device_path_evidence), encoding="utf-8"
            )
            with self.assertRaisesRegex(RuntimeError, "process image differs"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )

            shared_path = evidence | {
                "program": launcher_program,
                "program_nt_path": launcher_nt_path,
                "process_image_path": launcher_program,
                "primary_firewall_rule": evidence["primary_firewall_rule"]
                | {"program": launcher_program},
                "launcher_program_nt_path": launcher_nt_path,
                "launcher_firewall_rule": None,
                "wfp_block_event": event | {"application": launcher_nt_path},
                "wfp_query": matched_wfp_query(event | {"application": launcher_nt_path}),
            }
            evidence_path.write_text(json.dumps(shared_path), encoding="utf-8")
            verify_isolation_evidence(
                evidence_path,
                python_path=launcher_program,
                firewall_rule_name=EXPECTED_FIREWALL_RULE,
            )

            evidence["wfp_block_event"] = event | {"filter_origin": "Other-Rule"}
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "matching WFP block event"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )

            evidence["wfp_block_event"] = event
            evidence["program_nt_path"] = (
                r"\device\harddiskvolume3\hostedtoolcache\windows\Python\3.12.10\x64\other\python.exe"
            )
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "matching WFP block event"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )

            evidence["wfp_block_event"] = event
            evidence["program_nt_path"] = actual_nt_path
            evidence["launcher_firewall_rule"] = None
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "launcher firewall rule"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )

            evidence["launcher_firewall_rule"] = {
                "name": EXPECTED_LAUNCHER_FIREWALL_RULE,
                "program": launcher_program,
                "program_nt_path": launcher_nt_path,
                "direction": "Outbound",
                "action": "Block",
                "enabled": True,
            }
            evidence["wfp_block_event"] = event | {
                "application": launcher_nt_path
            }
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "matching WFP block event"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )

            evidence["wfp_block_event"] = event
            evidence["launcher_program"] = r"D:\a\other-venv\Scripts\python.exe"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "venv launcher differs"):
                verify_isolation_evidence(
                    evidence_path,
                    python_path=launcher_program,
                    firewall_rule_name=EXPECTED_FIREWALL_RULE,
                )

    def test_wfp_block_event_must_match_probe_process_and_endpoint(self):
        event = {
            "event_id": "5157",
            "process_id": "4242",
            "application": r"\device\harddiskvolume4\hostedtoolcache\Python\3.12.10\x64\python.exe",
            "destination_address": "1.1.1.1",
            "destination_port": "443",
            "protocol": "6",
            "filter_origin": "NSCB-PAC6-Python-Egress-Block",
        }
        expected = {
            "process_id": 4242,
            "python_nt_path": r"\device\harddiskvolume4\hostedtoolcache\Python\3.12.10\x64\python.exe",
            "destination_address": "1.1.1.1",
            "destination_port": 443,
            "firewall_rule_name": "NSCB-PAC6-Python-Egress-Block",
        }
        self.assertTrue(has_matching_wfp_block([event], **expected))
        self.assertTrue(
            has_matching_wfp_block(
                [event | {"process_id": "0x1092"}], **expected
            )
        )
        for field, value in (
            ("event_id", "5156"),
            ("process_id", "4243"),
            ("application", r"\device\harddiskvolume4\actions\runner\other.exe"),
            (
                "application",
                r"\device\harddiskvolume4\actions\runner\different\python.exe",
            ),
            (
                "application",
                r"\device\harddiskvolume5\hostedtoolcache\Python\3.12.10\x64\python.exe",
            ),
            ("destination_address", "1.1.1.2"),
            ("destination_port", "444"),
            ("protocol", "17"),
            ("filter_origin", "Other-Block-Rule"),
        ):
            with self.subTest(field=field):
                self.assertFalse(
                    has_matching_wfp_block([event | {field: value}], **expected)
                )

    def test_missing_or_malformed_wfp_events_do_not_verify(self):
        expected = {
            "process_id": 4242,
            "python_nt_path": r"\device\harddiskvolume4\hostedtoolcache\Python\3.12.10\x64\python.exe",
            "destination_address": "1.1.1.1",
            "destination_port": 443,
            "firewall_rule_name": "NSCB-PAC6-Python-Egress-Block",
        }
        self.assertFalse(has_matching_wfp_block([], **expected))
        self.assertFalse(has_matching_wfp_block([{}], **expected))

    def test_wfp_verifier_cli_requires_the_installed_firewall_rule(self):
        event = {
            "event_id": 5157,
            "process_id": "4242",
            "application": r"\device\harddiskvolume4\hostedtoolcache\Python\3.12.10\x64\python.exe",
            "destination_address": "1.1.1.1",
            "destination_port": "443",
            "protocol": "6",
            "filter_origin": "NSCB-PAC6-Python-Egress-Block",
        }
        with tempfile.TemporaryDirectory() as temporary:
            events_path = Path(temporary) / "wfp-events.json"
            command = [
                sys.executable,
                "-E",
                "-s",
                str(Path(__file__).with_name("wfp_audit.py")),
                "--events",
                str(events_path),
                "--observed-event-count",
                "1",
                "--process-id",
                "4242",
                "--python-nt-path",
                r"\device\harddiskvolume4\hostedtoolcache\Python\3.12.10\x64\python.exe",
                "--destination-address",
                "1.1.1.1",
                "--destination-port",
                "443",
                "--firewall-rule-name",
                "NSCB-PAC6-Python-Egress-Block",
            ]
            events_path.write_text(json.dumps([event]), encoding="utf-8")
            matching = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(matching.returncode, 0, matching.stderr)
            self.assertEqual(json.loads(matching.stdout)["status"], "matched")

            events_path.write_text("[]", encoding="utf-8")
            command[command.index("--observed-event-count") + 1] = "0"
            empty = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(empty.returncode, 1, empty.stderr)
            self.assertEqual(json.loads(empty.stdout)["status"], "empty")

            command[command.index("--observed-event-count") + 1] = "1"

            events_path.write_text(
                json.dumps([event | {"filter_origin": "Unrelated-Rule"}]),
                encoding="utf-8",
            )
            unrelated = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(unrelated.returncode, 1, unrelated.stderr)
            self.assertEqual(json.loads(unrelated.stdout)["status"], "unmatched")


if __name__ == "__main__":
    unittest.main()
