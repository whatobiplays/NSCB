#[path = "support/synthetic_mtp_lifecycle.rs"]
mod synthetic_mtp_lifecycle;

use nscb::{CancellationHandle, DeviceDiscoveryContext, DeviceDiscoveryErrorCode, Engine};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const LIFECYCLE_TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct ReleaseGateOnDrop(LifecycleGate);

impl Drop for ReleaseGateOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}
use synthetic_mtp_lifecycle::{
    Candidate, INVOCATION_DEADLINE, LeaseCoordinator, LifecycleControl, LifecycleDriver,
    LifecycleEvent, LifecycleGate, LifecycleHost, LifecycleOutcome, LifecycleStage,
    MAX_CONTAINER_DATA, ResourceKind, SETTLEMENT_OBSERVATION_THRESHOLD, Scenario, TRANSFER_TIMEOUT,
    Trace, TransactionResult, TransferCancelReason,
};

fn run(scenario: Scenario) -> (LifecycleOutcome, Vec<LifecycleEvent>) {
    let (outcome, trace) = LifecycleDriver::default().run(scenario);
    (outcome, trace.snapshot())
}

fn run_externally_stopped_failed_acquisition(
    stage: LifecycleStage,
    expire_deadline: bool,
) -> (LifecycleOutcome, Vec<LifecycleEvent>) {
    let gate = LifecycleGate::new();
    let _release_gate_on_exit = ReleaseGateOnDrop(gate.clone());
    let trace = Trace::default();
    let worker_trace = trace.clone();
    let control = LifecycleControl::new(trace.clone());
    let external_control = control.clone();
    let worker_gate = gate.clone();
    let (sent, received) = mpsc::channel();
    let worker = thread::spawn(move || {
        let scenario = Scenario::default()
            .fail_at(stage)
            .gate_acquisition(stage, worker_gate);
        let outcome =
            LifecycleDriver::default().run_observed_with_control(scenario, worker_trace, control);
        sent.send(outcome).expect("test receiver remains available");
    });

    assert!(gate.wait_until_blocked(LIFECYCLE_TEST_TIMEOUT));
    if expire_deadline {
        external_control.expire_deadline();
    } else {
        external_control.cancel();
    }
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    gate.release();
    let outcome = received
        .recv_timeout(LIFECYCLE_TEST_TIMEOUT)
        .expect("acquisition returns after releasing its test gate");
    worker.join().expect("acquisition worker exits");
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
    let gate = LifecycleGate::new();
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
        gate.wait_until_blocked(LIFECYCLE_TEST_TIMEOUT),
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
        assert_eq!(
            transfer_count(&events, LifecycleStage::DeviceInfo),
            usize::from(stage == LifecycleStage::OpenSession)
        );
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
    assert_eq!(transfer_count(&events, LifecycleStage::DeviceInfo), 1);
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
fn external_cancellation_during_failed_open_and_claim_wins_after_return() {
    for stage in [LifecycleStage::Open, LifecycleStage::Claim] {
        let (outcome, events) = run_externally_stopped_failed_acquisition(stage, false);

        assert_eq!(outcome, LifecycleOutcome::Cancelled, "stage {stage:?}");
        assert!(events.contains(&LifecycleEvent::AcquisitionReturned {
            stage,
            succeeded: false,
        }));
        assert!(events.contains(&LifecycleEvent::CancellationSignalled));
        assert_cancel_return_follows_release(&events);
    }
}

#[test]
fn external_deadline_during_failed_open_and_claim_wins_after_return() {
    for stage in [LifecycleStage::Open, LifecycleStage::Claim] {
        let (outcome, events) = run_externally_stopped_failed_acquisition(stage, true);

        assert_eq!(outcome, LifecycleOutcome::Cancelled, "stage {stage:?}");
        assert!(events.contains(&LifecycleEvent::AcquisitionReturned {
            stage,
            succeeded: false,
        }));
        assert!(events.contains(&LifecycleEvent::DeadlineExpired));
        assert_cancel_return_follows_release(&events);
    }
}

#[test]
fn cancellation_wins_over_failed_open_and_claim_acquisitions() {
    for stage in [LifecycleStage::Open, LifecycleStage::Claim] {
        let (outcome, events) = run(Scenario::default().fail_at(stage).cancel_during(stage));

        assert_eq!(outcome, LifecycleOutcome::Cancelled, "stage {stage:?}");
        assert!(events.contains(&LifecycleEvent::CancellationSignalled));
        assert_cancel_return_follows_release(&events);
    }
}

#[test]
fn deadline_wins_over_failed_open_and_claim_acquisitions() {
    for stage in [LifecycleStage::Open, LifecycleStage::Claim] {
        let (outcome, events) = run(Scenario::default().fail_at(stage).expire_during(stage));

        assert_eq!(outcome, LifecycleOutcome::Cancelled, "stage {stage:?}");
        assert!(events.contains(&LifecycleEvent::DeadlineExpired));
        assert_cancel_return_follows_release(&events);
    }
}

#[test]
fn busy_interface_does_not_become_a_generic_claim_failure() {
    let (outcome, events) = run(Scenario::default().busy_interface());

    assert_eq!(outcome, LifecycleOutcome::InterfaceBusy);
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::StageEntered(LifecycleStage::Claim))
            .count(),
        1
    );
    assert!(!events.contains(&LifecycleEvent::ResourceAcquired(ResourceKind::Interface)));
    assert!(events.contains(&LifecycleEvent::InterfaceBusy));
    assert!(events.contains(&LifecycleEvent::CompetingInterfaceHolderActive));
    assert!(!events.contains(&LifecycleEvent::InterfaceClaimed(3)));
    assert!(!events.contains(&LifecycleEvent::ResourceReleased(ResourceKind::Interface)));
    assert_eq!(transfer_count(&events, LifecycleStage::OpenSession), 0);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, LifecycleEvent::StageEntered(_)))
            .count(),
        3,
        "busy claim must not retry enumeration, opening, or claiming"
    );
    assert!(!events.contains(&LifecycleEvent::ConnectionDisconnected));
    assert!(!events.contains(&LifecycleEvent::FunctionalWorkStarted));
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
    let (outcome, events) = run(Scenario::default()
        .pending_observations(LifecycleStage::DeviceInfo, 2)
        .expire_after_pending_observations(LifecycleStage::DeviceInfo, 2));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(events.contains(&LifecycleEvent::TransferCancelRequested));
    assert!(events.contains(&LifecycleEvent::TransferCancellationReason(
        TransferCancelReason::Deadline
    )));
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::TransferPending)
            .count(),
        2
    );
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
    let (outcome, events) = run(Scenario::default()
        .pending_observations(LifecycleStage::DeviceInfo, 2)
        .timeout_transfer(LifecycleStage::DeviceInfo));

    assert_eq!(outcome, LifecycleOutcome::Failed);
    assert!(events.contains(&LifecycleEvent::TransferTimedOut));
    assert!(events.contains(&LifecycleEvent::TransferCancelRequested));
    assert!(events.contains(&LifecycleEvent::TransferCancellationReason(
        TransferCancelReason::TransferTimeout
    )));
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::TransferPending)
            .count(),
        3
    );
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
fn ordinary_pending_transfer_waits_for_successful_terminal_completion() {
    let (outcome, events) =
        run(Scenario::default().pending_observations(LifecycleStage::DeviceInfo, 2));

    assert_eq!(outcome, LifecycleOutcome::Completed);
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::TransferPending)
            .count(),
        2
    );
    assert!(!events.contains(&LifecycleEvent::TransferCancelRequested));
    assert!(events.contains(&LifecycleEvent::TransactionComplete(
        LifecycleStage::DeviceInfo
    )));
}

#[test]
fn caller_cancellation_after_multiple_pending_observations_settles_transfer() {
    let (outcome, events) = run(Scenario::default()
        .pending_observations(LifecycleStage::DeviceInfo, 4)
        .cancel_after_pending_observations(LifecycleStage::DeviceInfo, 3));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::TransferPending)
            .count(),
        3
    );
    assert!(events.contains(&LifecycleEvent::TransferCancellationReason(
        TransferCancelReason::CallerCancellation
    )));
    let signalled = position(&events, LifecycleEvent::CancellationSignalled);
    let terminal = position(
        &events,
        LifecycleEvent::TransferTerminal(LifecycleStage::DeviceInfo),
    );
    assert!(signalled < terminal);
    assert_eq!(transfer_count(&events, LifecycleStage::StorageIds), 0);
    assert_cancel_return_follows_release(&events);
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
    assert_eq!(transfer_count(&events, LifecycleStage::DeviceInfo), 1);
}

#[test]
fn failed_storage_ids_transaction_marks_owned_session_unknown_without_close() {
    let (outcome, events) =
        run(Scenario::default().response(LifecycleStage::StorageIds, TransactionResult::Failed));

    assert_eq!(outcome, LifecycleOutcome::Failed);
    assert!(events.contains(&LifecycleEvent::SessionOwned));
    assert!(events.contains(&LifecycleEvent::TransactionFailed(
        LifecycleStage::StorageIds
    )));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert!(!events.contains(&LifecycleEvent::SessionClosed));
    assert_eq!(transfer_count(&events, LifecycleStage::StorageInfo), 0);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);

    let failure = position(
        &events,
        LifecycleEvent::TransactionFailed(LifecycleStage::StorageIds),
    );
    let unknown = position(&events, LifecycleEvent::RemoteSessionUnknown);
    let interface_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Interface),
    );
    let device_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Device),
    );
    let lease_release = position(&events, LifecycleEvent::LeaseReleased);
    let returned = position(&events, LifecycleEvent::ReturnedFailed);
    assert!(failure < unknown && unknown < interface_release);
    assert!(interface_release < device_release && device_release < lease_release);
    assert!(lease_release < returned);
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
    assert_eq!(transfer_count(&events, LifecycleStage::DeviceInfo), 1);
    assert!(!events.contains(&LifecycleEvent::RemoteSessionUnknown));
}

#[test]
fn late_transfer_completion_fails_settlement_threshold_then_cleans_up_safely() {
    let (outcome, events) = run(Scenario::default()
        .cancel_during_transfer(LifecycleStage::StorageIds)
        .response(LifecycleStage::StorageIds, TransactionResult::Complete)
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
                && **event == LifecycleEvent::TransferTerminal(LifecycleStage::StorageIds)
        })
        .map(|(index, _)| index)
        .expect("cancelled device-info transfer must eventually settle");
    let cancellation = position(&events, LifecycleEvent::TransferCancelRequested);
    assert!(
        !events[cancellation + 1..terminal].contains(&LifecycleEvent::TransferPending),
        "the provider may report terminal completion directly after a late wait"
    );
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
    assert_eq!(transfer_count(&events, LifecycleStage::StorageInfo), 0);
    assert_cancel_return_follows_release(&events);
}

#[test]
fn settlement_at_exactly_five_seconds_does_not_fail_the_threshold() {
    let (outcome, events) = run(Scenario::default()
        .cancel_during_transfer(LifecycleStage::StorageIds)
        .response(LifecycleStage::StorageIds, TransactionResult::Complete)
        .settlement_at_threshold());

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert!(!events.contains(&LifecycleEvent::SettlementThresholdExceeded));
    assert!(!events.contains(&LifecycleEvent::QualificationFailed));
    assert!(events.contains(&LifecycleEvent::TransactionComplete(
        LifecycleStage::StorageIds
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
fn cancellation_while_waiting_before_submission_prevents_functional_work() {
    let gate = LifecycleGate::new();
    let _release_gate_on_exit = ReleaseGateOnDrop(gate.clone());
    let trace = Trace::default();
    let worker_trace = trace.clone();
    let control = LifecycleControl::new(trace.clone());
    let external_control = control.clone();
    let worker_gate = gate.clone();
    let (sent, received) = mpsc::channel();
    let worker = thread::spawn(move || {
        let scenario =
            Scenario::default().gate_transfer_submission(LifecycleStage::DeviceInfo, worker_gate);
        let outcome =
            LifecycleDriver::default().run_observed_with_control(scenario, worker_trace, control);
        sent.send(outcome).expect("test receiver remains available");
    });

    assert!(gate.wait_until_blocked(LIFECYCLE_TEST_TIMEOUT));
    external_control.cancel();
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    gate.release();
    assert_eq!(
        received
            .recv_timeout(LIFECYCLE_TEST_TIMEOUT)
            .expect("cancellation returns after the submission gate is released"),
        LifecycleOutcome::Cancelled
    );
    worker.join().expect("lifecycle worker completes");

    let events = trace.snapshot();
    assert!(
        !events.iter().any(|event| matches!(
            event,
            LifecycleEvent::TransferSubmitted {
                stage: LifecycleStage::DeviceInfo,
                ..
            }
        )),
        "no transfer is submitted after cancellation is observed"
    );
    assert!(!events.contains(&LifecycleEvent::FunctionalWorkStarted));
    assert!(!events.contains(&LifecycleEvent::TransferCancelRequested));
    assert!(!events.contains(&LifecycleEvent::TransactionComplete(
        LifecycleStage::DeviceInfo
    )));
    assert_cancel_return_follows_release(&events);
}

#[test]
fn cancellation_before_storage_info_submission_closes_owned_session_once() {
    let gate = LifecycleGate::new();
    let _release_gate_on_exit = ReleaseGateOnDrop(gate.clone());
    let trace = Trace::default();
    let worker_trace = trace.clone();
    let control = LifecycleControl::new(trace.clone());
    let external_control = control.clone();
    let worker_gate = gate.clone();
    let (sent, received) = mpsc::channel();
    let worker = thread::spawn(move || {
        let scenario =
            Scenario::default().gate_transfer_submission(LifecycleStage::StorageInfo, worker_gate);
        let outcome =
            LifecycleDriver::default().run_observed_with_control(scenario, worker_trace, control);
        sent.send(outcome).expect("test receiver remains available");
    });

    assert!(gate.wait_until_blocked(LIFECYCLE_TEST_TIMEOUT));
    external_control.cancel();
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    gate.release();
    assert_eq!(
        received
            .recv_timeout(LIFECYCLE_TEST_TIMEOUT)
            .expect("cancellation returns after the cleanup close settles"),
        LifecycleOutcome::Cancelled
    );
    worker.join().expect("lifecycle worker completes");

    let events = trace.snapshot();
    let submitted_stages: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            LifecycleEvent::TransferSubmitted { stage, .. } => Some(*stage),
            _ => None,
        })
        .collect();
    assert_eq!(
        submitted_stages,
        vec![
            LifecycleStage::DeviceInfo,
            LifecycleStage::OpenSession,
            LifecycleStage::StorageIds,
            LifecycleStage::CloseSession,
        ]
    );
    assert!(events.contains(&LifecycleEvent::SessionOwned));
    assert!(events.contains(&LifecycleEvent::TransactionComplete(
        LifecycleStage::StorageIds
    )));
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert!(events.contains(&LifecycleEvent::TransferTerminal(
        LifecycleStage::CloseSession
    )));
    assert!(events.contains(&LifecycleEvent::TransactionComplete(
        LifecycleStage::CloseSession
    )));
    assert!(events.contains(&LifecycleEvent::SessionClosed));
    assert!(!events.contains(&LifecycleEvent::RemoteSessionUnknown));
    let cancellation = position(&events, LifecycleEvent::CancellationSignalled);
    let cleanup_submit = position(
        &events,
        LifecycleEvent::TransferSubmitted {
            stage: LifecycleStage::CloseSession,
            timeout: TRANSFER_TIMEOUT,
        },
    );
    let cleanup_terminal = position(
        &events,
        LifecycleEvent::TransferTerminal(LifecycleStage::CloseSession),
    );
    let cleanup_complete = position(
        &events,
        LifecycleEvent::TransactionComplete(LifecycleStage::CloseSession),
    );
    let session_closed = position(&events, LifecycleEvent::SessionClosed);
    let interface_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Interface),
    );
    let device_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Device),
    );
    assert!(cancellation < cleanup_submit && cleanup_submit < cleanup_terminal);
    assert!(cleanup_terminal < cleanup_complete && cleanup_complete < session_closed);
    assert!(session_closed < interface_release && interface_release < device_release);
    assert_cancel_return_follows_release(&events);
}

#[test]
fn externally_signalled_cancellation_settles_a_gated_transfer_before_return() {
    let gate = LifecycleGate::new();
    let _release_gate_on_exit = ReleaseGateOnDrop(gate.clone());
    let trace = Trace::default();
    let worker_trace = trace.clone();
    let control = LifecycleControl::new(trace.clone());
    let external_control = control.clone();
    let worker_gate = gate.clone();
    let (sent, received) = mpsc::channel();
    let worker = thread::spawn(move || {
        let scenario = Scenario::default().gate_transfer(LifecycleStage::DeviceInfo, worker_gate);
        let outcome =
            LifecycleDriver::default().run_observed_with_control(scenario, worker_trace, control);
        sent.send(outcome).expect("test receiver remains available");
    });

    assert!(gate.wait_until_blocked(LIFECYCLE_TEST_TIMEOUT));
    external_control.cancel();
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    gate.release();
    assert_eq!(
        received
            .recv_timeout(LIFECYCLE_TEST_TIMEOUT)
            .expect("transfer settles before cancellation returns"),
        LifecycleOutcome::Cancelled
    );
    worker
        .join()
        .expect("transfer worker exits after settlement");

    let events = trace.snapshot();
    assert!(events.contains(&LifecycleEvent::TransferCancellationReason(
        TransferCancelReason::CallerCancellation
    )));
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    assert_cancel_return_follows_release(&events);
}

#[test]
fn expired_deadline_retains_resources_and_lease_until_transfer_settlement() {
    assert_pending_transfer_retains_lease_until_settlement(
        Scenario::default().expire_during_transfer(LifecycleStage::DeviceInfo),
        LifecycleEvent::DeadlineExpired,
    );
}

#[test]
fn cancellation_at_close_boundary_runs_one_settlement_cleanup_close() {
    let (outcome, events) = run(Scenario::default().cancel_before(LifecycleStage::CloseSession));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert!(events.contains(&LifecycleEvent::SessionOwned));
    assert!(events.contains(&LifecycleEvent::SessionClosed));

    let cancellation = position(&events, LifecycleEvent::CancellationSignalled);
    let submitted = position(
        &events,
        LifecycleEvent::TransferSubmitted {
            stage: LifecycleStage::CloseSession,
            timeout: TRANSFER_TIMEOUT,
        },
    );
    let terminal = position(
        &events,
        LifecycleEvent::TransferTerminal(LifecycleStage::CloseSession),
    );
    let completed = position(
        &events,
        LifecycleEvent::TransactionComplete(LifecycleStage::CloseSession),
    );
    let closed = position(&events, LifecycleEvent::SessionClosed);
    let interface_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Interface),
    );
    let device_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Device),
    );
    assert!(cancellation < submitted && submitted < terminal);
    assert!(terminal < completed && completed < closed);
    assert!(closed < interface_release && interface_release < device_release);
    assert_cancel_return_follows_release(&events);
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
        run(Scenario::default().response(LifecycleStage::StorageIds, TransactionResult::Ambiguous));

    assert_eq!(outcome, LifecycleOutcome::Failed);
    assert!(events.contains(&LifecycleEvent::SessionOwned));
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    assert_eq!(transfer_count(&events, LifecycleStage::StorageIds), 1);
    assert_eq!(transfer_count(&events, LifecycleStage::StorageInfo), 0);
}

#[test]
fn expired_functional_deadline_does_not_block_authorized_cleanup_close() {
    let (outcome, events) = run(Scenario::default().expire_during(LifecycleStage::StorageIds));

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
        .pending_observations(LifecycleStage::CloseSession, 2)
        .timeout_transfer(LifecycleStage::CloseSession));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert!(events.contains(&LifecycleEvent::TransferTimedOut));
    assert!(events.contains(&LifecycleEvent::TransferCancellationReason(
        TransferCancelReason::TransferTimeout
    )));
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
fn cleanup_close_waits_for_terminal_after_invocation_cancellation() {
    let (outcome, events) = run(Scenario::default()
        .cancel_before(LifecycleStage::StorageIds)
        .pending_observations(LifecycleStage::CloseSession, 2));

    assert_eq!(outcome, LifecycleOutcome::Cancelled);
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::TransferPending)
            .count(),
        2
    );
    assert!(!events.contains(&LifecycleEvent::TransferCancelRequested));
    assert!(events.contains(&LifecycleEvent::TransferTerminal(
        LifecycleStage::CloseSession
    )));
    assert!(events.contains(&LifecycleEvent::SessionClosed));
    assert!(!events.contains(&LifecycleEvent::RemoteSessionUnknown));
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
    let (outcome, events) = run(Scenario::default()
        .disconnect_during_transfer(LifecycleStage::StorageInfo)
        .late_settlement());

    assert_eq!(outcome, LifecycleOutcome::Disconnected);
    assert!(events.contains(&LifecycleEvent::ConnectionDisconnected));
    assert!(!events.contains(&LifecycleEvent::CancellationSignalled));
    assert!(events.contains(&LifecycleEvent::TransferCancellationReason(
        TransferCancelReason::Disconnect
    )));
    assert!(events.contains(&LifecycleEvent::SettlementThresholdExceeded));
    assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 0);
    assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
    let terminal = position(
        &events,
        LifecycleEvent::TransferTerminal(LifecycleStage::StorageInfo),
    );
    let interface_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Interface),
    );
    let device_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Device),
    );
    let lease_release = position(&events, LifecycleEvent::LeaseReleased);
    let returned = position(&events, LifecycleEvent::ReturnedDisconnected);
    assert!(terminal < interface_release && interface_release < device_release);
    assert!(device_release < lease_release && lease_release < returned);
    for stage in [
        LifecycleStage::Enumerate,
        LifecycleStage::Open,
        LifecycleStage::Claim,
    ] {
        assert_eq!(
            events
                .iter()
                .filter(|event| **event == LifecycleEvent::StageEntered(stage))
                .count(),
            1,
            "disconnect must not trigger automatic recovery at {stage:?}"
        );
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == LifecycleEvent::FunctionalWorkStarted)
            .count(),
        4,
        "no functional work follows the disconnected storage-info transfer"
    );
    assert!(!events.contains(&LifecycleEvent::ReturnedCancelled));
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
fn synthetic_metadata_container_size_policy_rejects_oversize_metadata() {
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
fn failed_cleanup_on_a_failure_path_marks_remote_session_state_unknown() {
    for cleanup_result in [TransactionResult::Failed, TransactionResult::Ambiguous] {
        let (outcome, events) = run(Scenario::default()
            .container_size(LifecycleStage::StorageInfo, MAX_CONTAINER_DATA + 1)
            .response(LifecycleStage::CloseSession, cleanup_result));

        assert_eq!(outcome, LifecycleOutcome::Failed);
        assert_eq!(transfer_count(&events, LifecycleStage::CloseSession), 1);
        assert!(events.contains(&LifecycleEvent::RemoteSessionUnknown));
        assert!(!events.contains(&LifecycleEvent::SessionClosed));
        assert!(events.contains(&LifecycleEvent::TransactionComplete(
            LifecycleStage::StorageInfo
        )));
        assert!(events.contains(&LifecycleEvent::ContainerDataRejected(
            MAX_CONTAINER_DATA + 1
        )));
    }
}

#[test]
fn successful_read_only_metadata_sequence_uses_bounded_transfers() {
    let (outcome, events) = run(Scenario::default());

    assert_eq!(outcome, LifecycleOutcome::Completed);
    assert_eq!(INVOCATION_DEADLINE, Duration::from_secs(60));
    let submitted = events
        .iter()
        .filter_map(|event| match event {
            LifecycleEvent::TransferSubmitted { stage, .. } => Some(*stage),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        submitted,
        [
            LifecycleStage::DeviceInfo,
            LifecycleStage::OpenSession,
            LifecycleStage::StorageIds,
            LifecycleStage::StorageInfo,
            LifecycleStage::CloseSession,
        ],
        "read-only metadata operations must follow the approved MTP order"
    );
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
    for stage in [
        LifecycleStage::DeviceInfo,
        LifecycleStage::OpenSession,
        LifecycleStage::StorageIds,
        LifecycleStage::StorageInfo,
    ] {
        let terminal = position(&events, LifecycleEvent::TransferTerminal(stage));
        let transaction = position(&events, LifecycleEvent::TransactionComplete(stage));
        assert!(
            terminal < transaction,
            "USB settles before {stage:?} response"
        );
    }
    let close_terminal = position(
        &events,
        LifecycleEvent::TransferTerminal(LifecycleStage::CloseSession),
    );
    let close_transaction = position(
        &events,
        LifecycleEvent::TransactionComplete(LifecycleStage::CloseSession),
    );
    let session_closed = position(&events, LifecycleEvent::SessionClosed);
    assert!(close_terminal < close_transaction && close_transaction < session_closed);
    let interface_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Interface),
    );
    let device_release = position(
        &events,
        LifecycleEvent::ResourceReleased(ResourceKind::Device),
    );
    let lease_release = position(&events, LifecycleEvent::LeaseReleased);
    let returned = position(&events, LifecycleEvent::ReturnedCompleted);
    assert!(session_closed < interface_release && interface_release < device_release);
    assert!(device_release < lease_release && lease_release < returned);
    assert!(events.contains(&LifecycleEvent::SessionClosed));
}
