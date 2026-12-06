#[path = "support/synthetic_mtp_lifecycle.rs"]
mod synthetic_mtp_lifecycle;

use nscb::{CancellationHandle, DeviceDiscoveryContext, DeviceDiscoveryErrorCode, Engine};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const LIFECYCLE_TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct ReleaseGateOnDrop(CompletionGate);

impl Drop for ReleaseGateOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}
use synthetic_mtp_lifecycle::{
    Candidate, CompletionGate, INVOCATION_DEADLINE, LeaseCoordinator, LifecycleDriver,
    LifecycleEvent, LifecycleHost, LifecycleOutcome, LifecycleStage, MAX_CONTAINER_DATA,
    ResourceKind, SETTLEMENT_OBSERVATION_THRESHOLD, Scenario, TRANSFER_TIMEOUT, Trace,
    TransactionResult,
};

fn run(scenario: Scenario) -> (LifecycleOutcome, Vec<LifecycleEvent>) {
    let (outcome, trace) = LifecycleDriver::default().run(scenario);
    (outcome, trace.snapshot())
}

fn transfer_count(events: &[LifecycleEvent], stage: LifecycleStage) -> usize {
    events
        .iter()
        .filter(|event| matches!(event, LifecycleEvent::TransferSubmitted { stage: found, .. } if *found == stage))
        .count()
}

fn position(events: &[LifecycleEvent], expected: LifecycleEvent) -> usize {
    events
        .iter()
        .position(|event| *event == expected)
        .unwrap_or_else(|| panic!("missing lifecycle event: {expected:?}"))
}

fn assert_cancel_return_follows_release(events: &[LifecycleEvent]) {
    let returned = position(events, LifecycleEvent::ReturnedCancelled);
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::ReturnedCancelled)
            .count(),
        1,
        "cancellation must be returned exactly once"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::LeaseReleased)
            .count(),
        1,
        "the invocation lease must be released exactly once"
    );
    let lease_released = position(events, LifecycleEvent::LeaseReleased);
    assert!(lease_released < returned);
    for kind in [ResourceKind::Interface, ResourceKind::Device] {
        let acquired = events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| {
                (*event == LifecycleEvent::ResourceAcquired(kind)).then_some(index)
            })
            .collect::<Vec<_>>();
        let released = events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| {
                (*event == LifecycleEvent::ResourceReleased(kind)).then_some(index)
            })
            .collect::<Vec<_>>();
        assert!(acquired.len() <= 1, "{kind:?} acquired more than once");
        assert_eq!(
            released.len(),
            acquired.len(),
            "every acquired {kind:?} must be released exactly once"
        );
        if let (Some(acquired), Some(released)) =
            (acquired.first().copied(), released.first().copied())
        {
            assert!(acquired < released, "{kind:?} released before acquisition");
            assert!(
                released < lease_released,
                "{kind:?} released after the lease"
            );
            assert!(released < returned);
        }
    }
    let interface_release = events
        .iter()
        .position(|event| *event == LifecycleEvent::ResourceReleased(ResourceKind::Interface));
    let device_release = events
        .iter()
        .position(|event| *event == LifecycleEvent::ResourceReleased(ResourceKind::Device));
    if let (Some(interface), Some(device)) = (interface_release, device_release) {
        assert!(
            interface < device,
            "interface must be released before device"
        );
    }
}

fn assert_pending_transfer_retains_lease_until_settlement(
    scenario: Scenario,
    expected_trigger: LifecycleEvent,
) {
    let gate = CompletionGate::new();
    let _release_gate_on_exit = ReleaseGateOnDrop(gate.clone());
    let coordinator = LeaseCoordinator::default();
    let driver = LifecycleDriver::new(coordinator.clone());
    let trace = Trace::default();
    let first_trace = trace.clone();
    let first_gate = gate.clone();
    let (sent, received) = mpsc::channel();
    let worker = thread::spawn(move || {
        let outcome = driver.run_observed(scenario.blocked_settlement(first_gate), first_trace);
        sent.send(outcome).expect("test receiver remains available");
    });

    assert!(
        gate.wait_until_pending(LIFECYCLE_TEST_TIMEOUT),
        "lifecycle worker did not reach blocked transfer settlement"
    );
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    let pending_events = trace.snapshot();
    assert!(pending_events.contains(&expected_trigger));
    assert!(pending_events.contains(&LifecycleEvent::SettlementThresholdExceeded));
    assert_eq!(
        transfer_count(&pending_events, LifecycleStage::DeviceInfo),
        1
    );
    assert_eq!(
        transfer_count(&pending_events, LifecycleStage::CloseSession),
        0
    );
    assert!(!pending_events.contains(&LifecycleEvent::TransferTerminal(
        LifecycleStage::DeviceInfo
    )));
    assert!(!pending_events.iter().any(|event| matches!(
        event,
        LifecycleEvent::ResourceReleased(_)
            | LifecycleEvent::LeaseReleased
            | LifecycleEvent::ReturnedCancelled
    )));

    let second_trace = Trace::default();
    let second = LifecycleDriver::new(coordinator).run_observed(
        Scenario::default().candidates(vec![Candidate {
            physical_selector: "switch-oled-serial-1".to_owned(),
            connection_id: "attachment-2".to_owned(),
        }]),
        second_trace.clone(),
    );
    assert_eq!(second, LifecycleOutcome::Contended);
    assert_eq!(
        second_trace.snapshot(),
        vec![LifecycleEvent::Contended, LifecycleEvent::ReturnedContended,]
    );
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));

    gate.release();
    assert_eq!(
        received
            .recv_timeout(LIFECYCLE_TEST_TIMEOUT)
            .expect("first invocation completes after settlement"),
        LifecycleOutcome::Cancelled
    );
    worker
        .join()
        .expect("lifecycle worker exits after settlement");
    let completed_events = trace.snapshot();
    let terminal = position(
        &completed_events,
        LifecycleEvent::TransferTerminal(LifecycleStage::DeviceInfo),
    );
    assert_eq!(
        completed_events
            .iter()
            .filter(|event| {
                **event == LifecycleEvent::TransferTerminal(LifecycleStage::DeviceInfo)
            })
            .count(),
        1,
        "device-info transfer must settle exactly once"
    );
    let release = position(
        &completed_events,
        LifecycleEvent::ResourceReleased(ResourceKind::Interface),
    );
    assert!(terminal < release);
    assert_cancel_return_follows_release(&completed_events);
}

#[test]
fn engine_returns_cancelled_only_after_host_cleanup_finishes() {
    let cancellation = CancellationHandle::new();
    let (host, trace) = LifecycleHost::cancelled_at(LifecycleStage::Claim, cancellation.clone());
    let context =
        DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(60));

    let error = Engine::new()
        .discover_devices_with_context(&host, &context)
        .expect_err("cancellation during claim must stop discovery");

    assert_eq!(error.code(), DeviceDiscoveryErrorCode::Cancelled);
    let events = trace.snapshot();
    let interface_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Interface),
    );
    let device_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Device),
    );
    assert!(interface_release < device_release);
    assert!(!events.contains(&LifecycleEvent::FunctionalWorkStarted));
}

#[test]
fn cancellation_before_each_acquisition_stage_stops_before_entering_it() {
    for stage in [
        LifecycleStage::Enumerate,
        LifecycleStage::Open,
        LifecycleStage::Claim,
        LifecycleStage::OpenSession,
    ] {
        let (outcome, events) = run(Scenario::default().cancel_before(stage));

        assert_eq!(outcome, LifecycleOutcome::Cancelled, "stage {stage:?}");
        assert!(
            !events.contains(&LifecycleEvent::StageEntered(stage)),
            "entered {stage:?} after cancellation"
        );
        if stage == LifecycleStage::OpenSession {
            assert_eq!(transfer_count(&events, LifecycleStage::OpenSession), 0);
        }
        assert_cancel_return_follows_release(&events);
    }
}

#[test]
fn cancellation_during_each_acquisition_stage_settles_before_return() {
    for stage in [
        LifecycleStage::Enumerate,
        LifecycleStage::Open,
        LifecycleStage::Claim,
        LifecycleStage::OpenSession,
    ] {
        let (outcome, events) = run(Scenario::default().cancel_during(stage));

        assert_eq!(outcome, LifecycleOutcome::Cancelled, "stage {stage:?}");
        assert!(events.contains(&LifecycleEvent::CancellationSignalled));
        if stage == LifecycleStage::Claim {
            let interface = position(
                &events,
                LifecycleEvent::ResourceReleased(ResourceKind::Interface),
            );
            let device = position(
                &events,
                LifecycleEvent::ResourceReleased(ResourceKind::Device),
            );
            assert!(interface < device);
        }
        assert_eq!(transfer_count(&events, LifecycleStage::DeviceInfo), 0);
        assert_cancel_return_follows_release(&events);
    }
}

#[test]
fn cancellation_during_open_session_transfer_keeps_session_ownership_unknown() {
    let (outcome, events) = run(Scenario::default()
        .cancel_during_transfer(LifecycleStage::OpenSession)
        .late_settlement());

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(events.contains(&LifecycleEvent::SettlementThresholdExceeded));
    assert!(events.contains(&LifecycleEvent::QualificationFailed));
    assert!(!events.contains(&LifecycleEvent::SessionOwned));
    assert!(events.contains(&LifecycleEvent::TransactionAmbiguous(
        LifecycleStage::OpenSession
    )));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert_eq!(transfer_count(&events, LifecycleStage::DeviceInfo), 0);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    assert_cancel_return_follows_release(&events);
}

#[test]
fn failed_interface_claim_releases_the_open_device_without_retry() {
    let (outcome, events) = run(Scenario::default().fail_at(LifecycleStage::Claim));

    assert_eq!(outcome, LifecycleOutcome::Failed);
    assert!(events.contains(&LifecycleEvent::ResourceAcquired(ResourceKind::Device)));
    assert!(events.contains(&LifecycleEvent::ResourceReleased(ResourceKind::Device)));
    assert!(!events.contains(&LifecycleEvent::ResourceAcquired(ResourceKind::Interface)));
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::StageEntered(LifecycleStage::Claim))
            .count(),
        1
    );
}

#[test]
fn deadline_during_discovery_prevents_opening_a_device() {
    let (outcome, events) = run(Scenario::default().expire_during(LifecycleStage::Enumerate));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(events.contains(&LifecycleEvent::DeadlineExpired));
    assert!(!events.contains(&LifecycleEvent::StageEntered(LifecycleStage::Open)));
    assert_cancel_return_follows_release(&events);
}

#[test]
fn deadline_during_transfer_settles_and_keeps_remote_state_unknown() {
    let (outcome, events) =
        run(Scenario::default().expire_during_transfer(LifecycleStage::DeviceInfo));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(events.contains(&LifecycleEvent::TransferCancelRequested));
    let terminal = position(
        &events,
        LifecycleEvent::TransferTerminal(LifecycleStage::DeviceInfo),
    );
    let release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Device),
    );
    assert!(terminal < release);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert_cancel_return_follows_release(&events);
}

#[test]
fn transfer_timeout_is_bounded_and_does_not_start_more_functional_work() {
    let (outcome, events) = run(Scenario::default().timeout_transfer(LifecycleStage::DeviceInfo));

    assert_eq!(outcome, LifecycleOutcome::Failed);
    assert!(events.contains(&LifecycleEvent::TransferTimedOut));
    assert!(events.contains(&LifecycleEvent::TransferCancelRequested));
    assert!(events.contains(&LifecycleEvent::TransactionAmbiguous(
        LifecycleStage::DeviceInfo
    )));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert_eq!(transfer_count(&events, LifecycleStage::StorageIds), 0);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    let terminal = position(
        &events,
        LifecycleEvent::TransferTerminal(LifecycleStage::DeviceInfo),
    );
    let device_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Device),
    );
    assert!(terminal < device_release);
}

#[test]
fn open_session_transfer_timeout_leaves_remote_ownership_unknown() {
    let (outcome, events) = run(Scenario::default().timeout_transfer(LifecycleStage::OpenSession));

    assert_eq!(outcome, LifecycleOutcome::Failed);
    assert!(events.contains(&LifecycleEvent::TransferTimedOut));
    assert!(events.contains(&LifecycleEvent::TransactionAmbiguous(
        LifecycleStage::OpenSession
    )));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert!(!events.contains(&LifecycleEvent::SessionOwned));
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    assert_eq!(transfer_count(&events, LifecycleStage::DeviceInfo), 0);
}

#[test]
fn open_session_timeout_preserves_a_late_positive_response_for_cleanup() {
    let (outcome, events) = run(Scenario::default()
        .timeout_transfer(LifecycleStage::OpenSession)
        .response(LifecycleStage::OpenSession, TransactionResult::Complete));

    assert_eq!(outcome, LifecycleOutcome::Failed);
    assert!(events.contains(&LifecycleEvent::TransferTimedOut));
    assert!(events.contains(&LifecycleEvent::TransactionComplete(
        LifecycleStage::OpenSession
    )));
    assert!(events.contains(&LifecycleEvent::SessionOwned));
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert!(events.contains(&LifecycleEvent::SessionClosed));
    assert_eq!(transfer_count(&events, LifecycleStage::DeviceInfo), 0);
    assert!(!events.contains(&LifecycleEvent::RemoteSessionUnknown));
}

#[test]
fn late_transfer_completion_fails_settlement_threshold_then_cleans_up_safely() {
    let (outcome, events) = run(Scenario::default()
        .cancel_during_transfer(LifecycleStage::DeviceInfo)
        .response(LifecycleStage::DeviceInfo, TransactionResult::Complete)
        .late_settlement());

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(events.contains(&LifecycleEvent::SettlementThresholdExceeded));
    assert_eq!(SETTLEMENT_OBSERVATION_THRESHOLD, Duration::from_secs(5));
    let threshold = position(&events, LifecycleEvent::SettlementThresholdExceeded);
    let terminal = events
        .iter()
        .enumerate()
        .find(|(index, event)| {
            *index > threshold
                && **event == LifecycleEvent::TransferTerminal(LifecycleStage::DeviceInfo)
        })
        .map(|(index, _)| index)
        .expect("cancelled device-info transfer must eventually settle");
    let close = events
        .iter()
        .position(|event| {
            matches!(
                event,
                LifecycleEvent::TransferSubmitted {
                    stage: LifecycleStage::CloseSession,
                    ..
                }
            )
        })
        .expect("known transaction completion permits one cleanup close");
    assert!(threshold < terminal && terminal < close);
    assert_eq!(transfer_count(&events, LifecycleStage::StorageIds), 0);
    assert_cancel_return_follows_release(&events);
}

#[test]
fn settlement_at_exactly_five_seconds_does_not_fail_the_threshold() {
    let (outcome, events) = run(Scenario::default()
        .cancel_during_transfer(LifecycleStage::DeviceInfo)
        .response(LifecycleStage::DeviceInfo, TransactionResult::Complete)
        .settlement_at_threshold());

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(!events.contains(&LifecycleEvent::SettlementThresholdExceeded));
    assert!(!events.contains(&LifecycleEvent::QualificationFailed));
    assert!(events.contains(&LifecycleEvent::TransactionComplete(
        LifecycleStage::DeviceInfo
    )));
    assert!(events.contains(&LifecycleEvent::SessionClosed));
}

#[test]
fn pending_transfer_retains_device_lease_and_resources_until_terminal_completion() {
    assert_pending_transfer_retains_lease_until_settlement(
        Scenario::default().cancel_during_transfer(LifecycleStage::DeviceInfo),
        LifecycleEvent::CancellationSignalled,
    );
}

#[test]
fn expired_deadline_retains_resources_and_lease_until_transfer_settlement() {
    assert_pending_transfer_retains_lease_until_settlement(
        Scenario::default().expire_during_transfer(LifecycleStage::DeviceInfo),
        LifecycleEvent::DeadlineExpired,
    );
}

#[test]
fn cancellation_after_completed_transaction_closes_only_the_owned_session() {
    let (outcome, events) = run(Scenario::default().cancel_before(LifecycleStage::StorageIds));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert!(events.contains(&LifecycleEvent::SessionOwned));
    assert!(events.contains(&LifecycleEvent::SessionClosed));
    assert_eq!(transfer_count(&events, LifecycleStage::StorageIds), 0);
    let signal = position(&events, LifecycleEvent::CancellationSignalled);
    let close = events
        .iter()
        .position(|event| {
            matches!(
                event,
                LifecycleEvent::TransferSubmitted {
                    stage: LifecycleStage::CloseSession,
                    ..
                }
            )
        })
        .expect("one cleanup close is required");
    assert!(signal < close);
    assert_cancel_return_follows_release(&events);
}

#[test]
fn ambiguous_open_session_response_is_never_closed_or_reused() {
    let (outcome, events) = run(
        Scenario::default().response(LifecycleStage::OpenSession, TransactionResult::Ambiguous)
    );

    assert_eq!(outcome, LifecycleOutcome::Failed);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert!(events.contains(&LifecycleEvent::TransferTerminal(
        LifecycleStage::OpenSession
    )));
    assert!(events.contains(&LifecycleEvent::ResourceReleased(ResourceKind::Interface)));
    assert!(events.contains(&LifecycleEvent::ResourceReleased(ResourceKind::Device)));
}

#[test]
fn ambiguous_metadata_transaction_prevents_session_close_and_recovery() {
    let (outcome, events) =
        run(Scenario::default().response(LifecycleStage::DeviceInfo, TransactionResult::Ambiguous));

    assert_eq!(outcome, LifecycleOutcome::Failed);
    assert!(events.contains(&LifecycleEvent::SessionOwned));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    assert_eq!(transfer_count(&events, LifecycleStage::StorageIds), 0);
}

#[test]
fn expired_functional_deadline_does_not_block_authorized_cleanup_close() {
    let (outcome, events) = run(Scenario::default().expire_during(LifecycleStage::DeviceInfo));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(events.contains(&LifecycleEvent::DeadlineExpired));
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert!(events.contains(&LifecycleEvent::SessionClosed));
    assert_cancel_return_follows_release(&events);
}

#[test]
fn cleanup_close_transfer_timeout_is_applied_and_settled_once() {
    let (outcome, events) = run(Scenario::default()
        .cancel_before(LifecycleStage::StorageIds)
        .timeout_transfer(LifecycleStage::CloseSession));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert!(events.contains(&LifecycleEvent::TransferTimedOut));
    assert!(events.contains(&LifecycleEvent::TransferTerminal(
        LifecycleStage::CloseSession
    )));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert!(events.contains(&LifecycleEvent::TransferSubmitted {
        stage: LifecycleStage::CloseSession,
        timeout: TRANSFER_TIMEOUT,
    }));
    assert_cancel_return_follows_release(&events);
}

#[test]
fn failed_cleanup_close_is_not_retried_and_remote_state_stays_unknown() {
    let (outcome, events) = run(Scenario::default()
        .cancel_before(LifecycleStage::StorageIds)
        .response(LifecycleStage::CloseSession, TransactionResult::Failed));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert!(!events.contains(&LifecycleEvent::SessionClosed));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert_cancel_return_follows_release(&events);
}

#[test]
fn cancelled_cleanup_close_is_settled_once_without_claiming_remote_closure() {
    let (outcome, events) = run(Scenario::default()
        .cancel_before(LifecycleStage::StorageIds)
        .cancel_close_transfer());

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert!(events.contains(&LifecycleEvent::TransferCancelRequested));
    assert!(events.contains(&LifecycleEvent::TransferTerminal(
        LifecycleStage::CloseSession
    )));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert!(!events.contains(&LifecycleEvent::SessionClosed));
    assert_cancel_return_follows_release(&events);
}

#[test]
fn cancellation_during_normal_close_settles_before_returning_cancelled() {
    let (outcome, events) =
        run(Scenario::default().cancel_during_transfer(LifecycleStage::CloseSession));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(!events.contains(&LifecycleEvent::SessionClosed));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert!(events.contains(&LifecycleEvent::TransferCancelRequested));
    let terminal = events
        .iter()
        .enumerate()
        .find(|(_, event)| {
            **event == LifecycleEvent::TransferTerminal(LifecycleStage::CloseSession)
        })
        .map(|(index, _)| index)
        .expect("close transfer must settle before returning");
    let returned = position(&events, LifecycleEvent::ReturnedCancelled);
    assert!(terminal < returned);
    assert_cancel_return_follows_release(&events);
}

#[test]
fn disconnect_prevents_cleanup_close_but_local_resources_settle() {
    let (outcome, events) = run(Scenario::default().disconnect_after(LifecycleStage::DeviceInfo));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(events.contains(&LifecycleEvent::ConnectionDisconnected));
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert!(events.contains(&LifecycleEvent::ResourceReleased(ResourceKind::Interface)));
    assert!(events.contains(&LifecycleEvent::ResourceReleased(ResourceKind::Device)));
    assert_cancel_return_follows_release(&events);
}

#[test]
fn explicit_profile_selection_rejects_ambiguous_or_missing_candidates() {
    let duplicate = Candidate {
        physical_selector: "switch-oled-serial-1".to_owned(),
        connection_id: "attachment-2".to_owned(),
    };
    let (ambiguous_outcome, ambiguous_events) = run(Scenario::default().candidates(vec![
        Candidate {
            physical_selector: "switch-oled-serial-1".to_owned(),
            connection_id: "attachment-1".to_owned(),
        },
        duplicate,
    ]));
    assert_eq!(ambiguous_outcome, LifecycleOutcome::Failed);
    assert!(ambiguous_events.contains(&LifecycleEvent::SelectionAmbiguous));
    assert!(!ambiguous_events.contains(&LifecycleEvent::StageEntered(LifecycleStage::Open)));

    let (missing_outcome, missing_events) = run(Scenario::default().candidates(vec![]));
    assert_eq!(missing_outcome, LifecycleOutcome::Failed);
    assert!(!missing_events.contains(&LifecycleEvent::StageEntered(LifecycleStage::Open)));
}

#[test]
fn metadata_container_limit_is_enforced_without_testing_storage_transfer() {
    let (over_limit, over_events) =
        run(Scenario::default().container_size(LifecycleStage::DeviceInfo, MAX_CONTAINER_DATA + 1));
    assert_eq!(over_limit, LifecycleOutcome::Failed);
    assert!(over_events.contains(&LifecycleEvent::ContainerDataRejected(
        MAX_CONTAINER_DATA + 1
    )));
    assert_eq!(transfer_count(&over_events, LifecycleStage::StorageIds), 0);

    let (at_limit, at_events) =
        run(Scenario::default().container_size(LifecycleStage::DeviceInfo, MAX_CONTAINER_DATA));
    assert_eq!(at_limit, LifecycleOutcome::Completed);
    assert_eq!(transfer_count(&at_events, LifecycleStage::StorageInfo), 1);
    assert_eq!(
        at_events
            .iter()
            .filter(|event| matches!(event, LifecycleEvent::TransferSubmitted { .. }))
            .count(),
        5,
        "the sequence ends with storage-capacity metadata and does not model storage transfer"
    );
}

#[test]
fn successful_read_only_metadata_sequence_uses_bounded_transfers() {
    let (outcome, events) = run(Scenario::default());

    assert_eq!(outcome, LifecycleOutcome::Completed);
    assert_eq!(INVOCATION_DEADLINE, Duration::from_secs(60));
    for stage in [
        LifecycleStage::OpenSession,
        LifecycleStage::DeviceInfo,
        LifecycleStage::StorageIds,
        LifecycleStage::StorageInfo,
        LifecycleStage::CloseSession,
    ] {
        assert_eq!(transfer_count(&events, stage), 1, "stage {stage:?}");
        assert!(events.contains(&LifecycleEvent::TransferSubmitted {
            stage,
            timeout: TRANSFER_TIMEOUT,
        }));
    }
    assert!(events.contains(&LifecycleEvent::SessionClosed));
}
