#![cfg(feature = "standalone-job-history")]

//! Public CLI rejection contracts for production XCI trimming.

#[path = "support/mod.rs"]
mod support;

use rsa::pkcs8::{EncodePublicKey, LineEnding};
use serde_json::Value;
use std::fs;
use std::process::Command;
use support::process::isolated_command_with_home;
use tempfile::TempDir;

fn command(root: &TempDir) -> Command {
    isolated_command_with_home(&root.path().join("home"))
}

fn synthetic_public_key() -> Vec<u8> {
    support::synthetic_verification::keys()
        .anchor
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .expect("encode synthetic public key")
        .as_bytes()
        .to_vec()
}

#[test]
fn xci_trim_cli_rejects_combined_machine_modes_before_planning() {
    let root = tempfile::tempdir().expect("create CLI test root");
    let source = root.path().join("private-source.xci");
    let destination = root.path().join("ignored-output.xci");
    let workspace = root.path().join("ignored-workspace");
    let key_path = root.path().join("synthetic-public.pem");
    fs::write(&key_path, synthetic_public_key()).expect("write synthetic public key");

    let output = command(&root)
        .args([
            "xci-trim",
            "--source",
            source.to_str().unwrap(),
            "--output",
            destination.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--xci-verification-key",
            key_path.to_str().unwrap(),
            "--json",
            "--jsonl",
        ])
        .output()
        .expect("run malformed XCI trim invocation");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).expect("usage error JSON");
    assert_eq!(document["kind"], "error");
    assert_eq!(document["error"]["code"], "usage_error");
    assert!(!destination.exists());
    assert!(!workspace.exists());
}

#[test]
fn xci_trim_cli_rejects_partition_exclusion_before_planning() {
    let root = tempfile::tempdir().expect("create CLI test root");
    let source = root.path().join("private-source.xci");
    let destination = root.path().join("ignored-output.xci");
    let workspace = root.path().join("ignored-workspace");
    let key_path = root.path().join("synthetic-public.pem");
    fs::write(&key_path, synthetic_public_key()).expect("write synthetic public key");

    let output = command(&root)
        .args([
            "xci-trim",
            "--source",
            source.to_str().unwrap(),
            "--output",
            destination.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--xci-verification-key",
            key_path.to_str().unwrap(),
            "--exclude-partition",
            "update",
            "--json",
        ])
        .output()
        .expect("run combined XCI operation request");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).expect("usage error JSON");
    assert_eq!(document["kind"], "error");
    assert_eq!(document["error"]["code"], "usage_error");
    assert!(!destination.exists());
    assert!(!workspace.exists());
}

#[test]
fn xci_trim_cli_rejects_synthetic_identity_without_disclosing_paths() {
    let root = tempfile::tempdir().expect("create CLI test root");
    let source = root.path().join("private-source.xci");
    let destination = root.path().join("ignored-output.xci");
    let workspace = root.path().join("ignored-workspace");
    let key_path = root.path().join("synthetic-public.pem");
    fs::write(&key_path, synthetic_public_key()).expect("write synthetic public key");

    for output_mode in [Some("--json"), Some("--jsonl"), None] {
        let mut invocation = command(&root);
        invocation.args([
            "xci-trim",
            "--source",
            source.to_str().unwrap(),
            "--output",
            destination.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--xci-verification-key",
            key_path.to_str().unwrap(),
        ]);
        if let Some(mode) = output_mode {
            invocation.arg(mode);
        }
        let output = invocation.output().expect("run XCI trim invocation");

        assert_ne!(output.status.code(), Some(0), "{output:?}");
        let diagnostic = if output_mode.is_some() {
            let document: Value =
                serde_json::from_slice(&output.stdout).expect("machine error JSON");
            assert_eq!(document["kind"], "error");
            document["error"]["code"]
                .as_str()
                .expect("typed error code")
                .to_owned()
        } else {
            assert!(output.stdout.is_empty(), "{output:?}");
            String::from_utf8(output.stderr.clone()).expect("human diagnostic is UTF-8")
        };

        #[cfg(target_os = "macos")]
        assert!(
            diagnostic.contains("xci_verification_key_identity_mismatch")
                || diagnostic.contains("does not match the required verification identity")
        );
        #[cfg(not(target_os = "macos"))]
        if output_mode.is_some() {
            assert!(
                diagnostic.contains("unsupported_capability"),
                "{output_mode:?} returned {diagnostic:?}"
            );
        } else {
            assert!(
                diagnostic.contains(
                    "This host filesystem cannot provide the required publication guarantees."
                ),
                "human output returned {diagnostic:?}"
            );
        }

        assert!(!diagnostic.contains(source.to_string_lossy().as_ref()));
        assert!(!diagnostic.contains(key_path.to_string_lossy().as_ref()));
        assert!(!destination.exists());
        assert!(!workspace.exists());
    }
}
