#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nusb_mtp_qualification::lifecycle::{
    CancellationToken, INVOCATION_DEADLINE, InvocationContext, MonotonicClock, SystemClock,
};

#[cfg(target_os = "macos")]
use nusb_mtp_qualification::native::load_profile;
#[cfg(target_os = "macos")]
use nusb_mtp_qualification::native::{self, NativeError};

fn main() -> ExitCode {
    match parse_args(std::env::args().skip(1)) {
        Ok(Arguments::Help) => {
            print_usage();
            ExitCode::SUCCESS
        }
        Ok(Arguments::Run(arguments)) => run(arguments),
        Err(message) => {
            eprintln!("FAIL status=invalid_invocation reason={message}");
            print_usage();
            ExitCode::from(2)
        }
    }
}

struct RunArguments {
    profile_path: PathBuf,
    contention_control: bool,
    pause_before_first_input: bool,
}

enum Arguments {
    Help,
    Run(RunArguments),
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Arguments, &'static str> {
    let mut run_read_only = false;
    let mut confirmation = false;
    let mut contention_control = false;
    let mut pause_before_first_input = false;
    let mut profile_path = None;
    let mut args = args.peekable();

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--help" | "-h" => return Ok(Arguments::Help),
            "--run-read-only" => run_read_only = true,
            "--confirm-read-only" => confirmation = true,
            "--contention-control" => contention_control = true,
            "--hold-first-input" => pause_before_first_input = true,
            "--profile" => {
                let value = args.next().ok_or("missing profile path")?;
                profile_path = Some(PathBuf::from(value));
            }
            _ => return Err("unrecognized argument"),
        }
    }

    if !run_read_only || !confirmation {
        return Err("explicit read-only run and confirmation flags are required");
    }
    if contention_control && pause_before_first_input {
        return Err("contention control and first-input hold cannot be combined");
    }
    let profile_path = profile_path.ok_or("profile path is required")?;
    Ok(Arguments::Run(RunArguments {
        profile_path,
        contention_control,
        pause_before_first_input,
    }))
}

fn run(arguments: RunArguments) -> ExitCode {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = arguments;
        eprintln!("NOT RUN status=macOS_only_instrument");
        return ExitCode::from(3);
    }

    #[cfg(target_os = "macos")]
    {
        if arguments.pause_before_first_input && !std::io::stdin().is_terminal() {
            eprintln!("FAIL status=interactive_terminal_required");
            return ExitCode::from(2);
        }
        let profile = match load_profile(&arguments.profile_path) {
            Ok(profile) => profile,
            Err(_) => {
                eprintln!("FAIL status=profile_invalid_or_unreadable");
                return ExitCode::from(2);
            }
        };

        let cancellation = CancellationToken::default();
        let signal_printed = Arc::new(AtomicBool::new(false));
        let handler_token = cancellation.clone();
        let handler_printed = Arc::clone(&signal_printed);
        if ctrlc::set_handler(move || {
            handler_token.cancel();
            if !handler_printed.swap(true, Ordering::AcqRel) {
                eprintln!("CANCEL_REQUESTED source=owner_signal");
            }
        })
        .is_err()
        {
            eprintln!("FAIL status=signal_handler_unavailable");
            return ExitCode::from(2);
        }

        let clock = SystemClock::new();
        let deadline = clock.now().saturating_add(INVOCATION_DEADLINE);
        let context = InvocationContext::new(deadline, cancellation);
        let result = if arguments.contention_control {
            native::run_contention_control(&profile, &context, &clock)
        } else if arguments.pause_before_first_input {
            native::run_probe_with_options(
                &profile,
                &context,
                &clock,
                native::NativeOptions {
                    pause_before_first_input: true,
                },
            )
        } else {
            native::run_probe(&profile, &context, &clock)
        };

        match result {
            Ok(report) => {
                eprintln!(
                    "PASS status=read_only_probe_complete capacity_bytes={} free_space_bytes={} storage_count={} session=closed",
                    report.sd_card_capacity_bytes,
                    report.sd_card_free_space_bytes,
                    report.storage_count,
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                let status = status_for(&error, arguments.pause_before_first_input);
                if let NativeError::Probe(failure) = &error {
                    if status == "PASS" {
                        eprintln!(
                            "PASS status=local_transfer_cancellation_settled remote_session={:?} transaction={:?}",
                            failure.session_state, failure.transaction_state,
                        );
                    } else {
                        eprintln!(
                            "{status} status={} kind={:?} session={:?} transaction={:?} close_attempted={} settlement_threshold_exceeded={}",
                            error.label(),
                            failure.kind,
                            failure.session_state,
                            failure.transaction_state,
                            failure.close_attempted,
                            failure.settlement_threshold_exceeded,
                        );
                    }
                } else {
                    eprintln!("{status} status={}", error.label());
                }
                ExitCode::from(match status {
                    "PASS" => 0,
                    "INCONCLUSIVE" => 4,
                    _ => 1,
                })
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn status_for(error: &NativeError, cancellation_trial: bool) -> &'static str {
    match error {
        NativeError::Probe(failure) if failure.settlement_threshold_exceeded => "FAIL",
        NativeError::Probe(failure) if cancellation_trial && failure.cancelled_transfer_settled => {
            "PASS"
        }
        NativeError::Cancelled
        | NativeError::DeadlineExpired
        | NativeError::Probe(nusb_mtp_qualification::lifecycle::ProbeFailure {
            kind:
                nusb_mtp_qualification::lifecycle::ProbeFailureKind::CallerCancelled
                | nusb_mtp_qualification::lifecycle::ProbeFailureKind::InvocationDeadline,
            ..
        }) => "INCONCLUSIVE",
        _ => "FAIL",
    }
}

fn print_usage() {
    println!(
        "Usage: nusb-mtp-qualification --run-read-only --confirm-read-only --profile <private-profile> [--contention-control] [--hold-first-input]\n\
         --help prints this text without USB enumeration.\n\
         The contention control verifies the in-process lease only; it does not claim cross-process exclusion.\n\
         --hold-first-input requires a terminal and pauses before the first bulk-IN request."
    );
}

#[cfg(test)]
mod tests {
    use super::{Arguments, parse_args};
    #[cfg(target_os = "macos")]
    use super::{NativeError, status_for};

    #[test]
    fn no_arguments_do_not_select_a_device_or_authorize_a_run() {
        assert!(parse_args(std::iter::empty()).is_err());
    }

    #[test]
    fn explicit_opt_in_requires_read_only_confirmation_and_profile() {
        assert!(
            parse_args(
                ["--run-read-only", "--confirm-read-only"]
                    .map(str::to_owned)
                    .into_iter()
            )
            .is_err()
        );
        let parsed = parse_args(
            [
                "--run-read-only",
                "--confirm-read-only",
                "--profile",
                "/private/profile.ini",
                "--contention-control",
            ]
            .map(str::to_owned)
            .into_iter(),
        )
        .unwrap();
        assert!(matches!(parsed, Arguments::Run(_)));

        let held = parse_args(
            [
                "--run-read-only",
                "--confirm-read-only",
                "--profile",
                "/private/profile.ini",
                "--hold-first-input",
            ]
            .map(str::to_owned)
            .into_iter(),
        );
        assert!(matches!(held, Ok(Arguments::Run(_))));
    }

    #[test]
    fn help_short_circuits_other_arguments() {
        let parsed = parse_args(["--help", "--run-read-only"].map(str::to_owned).into_iter());
        assert!(matches!(parsed, Ok(Arguments::Help)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn settlement_threshold_failure_precedes_local_cancellation_pass() {
        use nusb_mtp_qualification::lifecycle::{
            ProbeFailure, ProbeFailureKind, SessionState, TransactionState,
        };

        let failure = NativeError::Probe(ProbeFailure {
            kind: ProbeFailureKind::CallerCancelled,
            session_state: SessionState::Unknown,
            transaction_state: TransactionState::Unknown,
            close_attempted: false,
            settlement_threshold_exceeded: true,
            cancelled_transfer_settled: true,
        });
        assert_eq!(status_for(&failure, true), "FAIL");

        let settled = NativeError::Probe(ProbeFailure {
            kind: ProbeFailureKind::CallerCancelled,
            session_state: SessionState::Unknown,
            transaction_state: TransactionState::Unknown,
            close_attempted: false,
            settlement_threshold_exceeded: false,
            cancelled_transfer_settled: true,
        });
        assert_eq!(status_for(&settled, false), "INCONCLUSIVE");
        assert_eq!(status_for(&settled, true), "PASS");
    }
}
