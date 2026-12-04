use nscb::{Engine, LocalSplitTrustStore, OperationOutcome, OperationSession, SplitRequest};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 4 {
        eprintln!(
            "usage: direct_fat32_qualification <source> <bundle-directory> <trust-store-root>"
        );
        return ExitCode::from(2);
    }

    let trust_store = LocalSplitTrustStore::new(args[3].clone());
    let plan = match Engine::new().plan_split(
        SplitRequest::new(args[1].clone(), args[2].clone()),
        &trust_store,
    ) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("plan failed: {error:?}");
            return ExitCode::from(1);
        }
    };
    eprintln!("plan snapshot: {:#?}", plan.snapshot());

    let result = Engine::new().execute_split(plan, &OperationSession::new());
    let report = serde_json::json!({
        "state": format!("{:?}", result.state()),
        "outcome": result.outcome().map(|value| format!("{value:?}")),
        "failure": result.failure().map(|value| format!("{value:?}")),
        "cleanup_warning": result.cleanup_warning().map(|value| format!("{value:?}")),
        "cleanup_artifact_retained": result.cleanup_artifact_retained(),
        "milestones": result.milestones().iter().map(|value| format!("{value:?}")).collect::<Vec<_>>(),
        "publication_state": result.split_publication_state().map(|value| format!("{value:?}")),
        "receipt_commit_state": result.split_receipt_commit_state().map(|value| format!("{value:?}")),
        "receipt_attribution": result.split_receipt_attribution().map(|value| format!("{value:?}")),
        "archive_attribute_status": result.split_archive_attribute_status().map(|value| value.as_str()),
        "artifacts": result.artifacts().iter().map(|value| format!("{value:?}")).collect::<Vec<_>>(),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("serialize result")
    );

    if result.outcome() == Some(OperationOutcome::SplitCreated) && result.failure().is_none() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
