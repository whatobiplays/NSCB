use nusb_mtp_qualification::lifecycle::{
    CancellationToken, ExecutionMode, InvocationContext, MonotonicClock, TransferCompletion,
    TransferFailureCause, TransferQueue, TransferQueueError, TransferRequest, TransferStatus,
    execute_transfer,
};
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::Duration;

#[derive(Clone, Default)]
struct FakeClock(Rc<Cell<Duration>>);

impl FakeClock {
    fn advance(&self, amount: Duration) {
        self.0.set(self.0.get() + amount);
    }
}

impl MonotonicClock for FakeClock {
    fn now(&self) -> Duration {
        self.0.get()
    }
}

enum Step {
    Pending(Duration),
    Complete {
        after: Duration,
        status: TransferStatus,
        bytes: Vec<u8>,
        allow_wait_overrun: bool,
    },
}

struct FakeQueue {
    clock: FakeClock,
    steps: VecDeque<Step>,
    pending: usize,
    cancel_count: usize,
    observations: usize,
    cancel_at_observation: Option<usize>,
    cancel_delay: Duration,
    threshold_reports: usize,
    pending_at_threshold_report: usize,
    signal_on_submit: bool,
    signal_on_completion: bool,
    cancellation: Option<CancellationToken>,
}

impl FakeQueue {
    fn new(clock: FakeClock, steps: impl IntoIterator<Item = Step>) -> Self {
        Self {
            clock,
            steps: steps.into_iter().collect(),
            pending: 0,
            cancel_count: 0,
            observations: 0,
            cancel_at_observation: None,
            cancel_delay: Duration::ZERO,
            threshold_reports: 0,
            pending_at_threshold_report: 0,
            signal_on_submit: false,
            signal_on_completion: false,
            cancellation: None,
        }
    }
}

impl TransferQueue for FakeQueue {
    fn submit(&mut self, _: TransferRequest) -> Result<(), TransferQueueError> {
        assert_eq!(
            self.pending, 0,
            "the test provider allows one queued transfer"
        );
        self.pending = 1;
        if self.signal_on_submit {
            self.cancellation.as_ref().unwrap().cancel();
        }
        Ok(())
    }

    fn pending(&self) -> usize {
        self.pending
    }

    fn cancel_all(&mut self) -> bool {
        let requested = self.pending != 0;
        if requested {
            self.cancel_count += 1;
            self.clock.advance(self.cancel_delay);
        }
        requested
    }

    fn settlement_threshold_exceeded(&mut self) {
        self.threshold_reports += 1;
        self.pending_at_threshold_report = self.pending;
    }

    fn wait_next_complete(&mut self, timeout: Duration) -> Option<TransferCompletion> {
        let step = self.steps.pop_front().expect("scripted completion step");
        match step {
            Step::Pending(mut remaining) => {
                let waited = remaining.min(timeout);
                self.clock.advance(waited);
                remaining -= waited;
                if !remaining.is_zero() {
                    self.steps.push_front(Step::Pending(remaining));
                } else {
                    self.observations += 1;
                    if self.cancel_at_observation == Some(self.observations) {
                        self.cancellation.as_ref().unwrap().cancel();
                    }
                }
                None
            }
            Step::Complete {
                mut after,
                status,
                bytes,
                allow_wait_overrun,
            } => {
                if !allow_wait_overrun && after > timeout {
                    self.clock.advance(timeout);
                    after -= timeout;
                    self.steps.push_front(Step::Complete {
                        after,
                        status,
                        bytes,
                        allow_wait_overrun,
                    });
                    return None;
                }
                self.clock.advance(after);
                if self.signal_on_completion {
                    self.cancellation.as_ref().unwrap().cancel();
                }
                self.pending = 0;
                Some(TransferCompletion { status, bytes })
            }
        }
    }
}

#[test]
fn settlement_time_includes_a_delayed_cancel_request() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [Step::Complete {
            after: Duration::ZERO,
            status: TransferStatus::Cancelled,
            bytes: Vec::new(),
            allow_wait_overrun: true,
        }],
    );
    queue.cancel_delay = Duration::from_secs(6);
    queue.signal_on_submit = true;
    queue.cancellation = Some(cancellation.clone());

    let failure = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap_err();
    let settlement = failure.settlement.expect("pending transfer was settled");

    assert_eq!(settlement.elapsed, Duration::from_secs(6));
    assert!(!settlement.within_threshold);
    assert!(settlement.cancellation_requested_against_pending);
    assert_eq!(queue.threshold_reports, 1);
    assert_eq!(queue.pending_at_threshold_report, 1);
}

fn context(deadline: Duration, cancellation: CancellationToken) -> InvocationContext {
    InvocationContext::new(deadline, cancellation)
}

fn complete_after(delay: Duration) -> Step {
    Step::Complete {
        after: delay,
        status: TransferStatus::Completed,
        bytes: vec![7],
        allow_wait_overrun: false,
    }
}

#[test]
fn ordinary_pending_observations_do_not_cancel_successful_transfer() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [
            Step::Pending(Duration::from_millis(200)),
            Step::Pending(Duration::from_millis(300)),
            complete_after(Duration::from_millis(50)),
        ],
    );

    let result = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap();

    assert_eq!(result.bytes, [7]);
    assert_eq!(queue.cancel_count, 0);
    assert_eq!(queue.pending(), 0);
}

#[test]
fn caller_cancellation_after_multiple_pending_observations_settles() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [
            Step::Pending(Duration::from_millis(100)),
            Step::Pending(Duration::from_millis(100)),
            Step::Complete {
                after: Duration::from_millis(200),
                status: TransferStatus::Cancelled,
                bytes: Vec::new(),
                allow_wait_overrun: false,
            },
        ],
    );
    queue.cancel_at_observation = Some(2);
    queue.cancellation = Some(cancellation.clone());

    let error = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap_err();

    assert_eq!(error.cause, TransferFailureCause::CallerCancelled);
    assert_eq!(
        error.settlement.unwrap().elapsed,
        Duration::from_millis(200)
    );
    assert!(error.settlement.unwrap().within_threshold);
    assert_eq!(
        error.settlement.unwrap().terminal_status,
        Some(TransferStatus::Cancelled)
    );
    assert_eq!(queue.cancel_count, 1);
    assert_eq!(queue.pending(), 0);
}

#[test]
fn transfer_timeout_during_pending_observation_cancels_then_settles() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    let mut steps = vec![Step::Pending(Duration::from_secs(5))];
    steps.push(Step::Complete {
        after: Duration::from_millis(100),
        status: TransferStatus::Cancelled,
        bytes: Vec::new(),
        allow_wait_overrun: false,
    });
    let mut queue = FakeQueue::new(clock.clone(), steps);

    let error = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap_err();

    assert_eq!(error.cause, TransferFailureCause::TransferTimeout);
    assert_eq!(
        error.settlement.unwrap().elapsed,
        Duration::from_millis(100)
    );
    assert_eq!(queue.pending(), 0);
}

#[test]
fn invocation_deadline_during_pending_observation_cancels_then_settles() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [
            Step::Pending(Duration::from_millis(100)),
            Step::Pending(Duration::from_millis(100)),
            Step::Pending(Duration::from_millis(50)),
            Step::Complete {
                after: Duration::from_millis(100),
                status: TransferStatus::Cancelled,
                bytes: Vec::new(),
                allow_wait_overrun: false,
            },
        ],
    );

    let error = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_millis(250), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap_err();

    assert_eq!(error.cause, TransferFailureCause::InvocationDeadline);
    assert_eq!(
        error.settlement.unwrap().elapsed,
        Duration::from_millis(100)
    );
    assert_eq!(queue.pending(), 0);
}

#[test]
fn settlement_threshold_is_checked_on_a_direct_late_completion() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [Step::Complete {
            after: Duration::from_millis(5_100),
            status: TransferStatus::Cancelled,
            bytes: Vec::new(),
            allow_wait_overrun: true,
        }],
    );
    queue.signal_on_submit = true;
    queue.cancellation = Some(cancellation.clone());

    let error = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap_err();

    let settlement = error.settlement.unwrap();
    assert_eq!(settlement.elapsed, Duration::from_millis(5_100));
    assert!(!settlement.within_threshold);
    assert_eq!(settlement.terminal_status, Some(TransferStatus::Cancelled));
    assert_eq!(queue.pending(), 0);
}

#[test]
fn terminal_response_racing_cancellation_is_preserved_without_cancel_request() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [Step::Complete {
            after: Duration::from_millis(20),
            status: TransferStatus::Completed,
            bytes: vec![7],
            allow_wait_overrun: false,
        }],
    );
    queue.signal_on_completion = true;
    queue.cancellation = Some(cancellation.clone());

    let receipt = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap();

    assert_eq!(receipt.bytes, [7]);
    assert_eq!(queue.cancel_count, 0);
    assert_eq!(queue.pending_at_threshold_report, 0);
    assert_eq!(queue.pending(), 0);
}

#[test]
fn terminal_response_racing_invocation_deadline_is_preserved() {
    let clock = FakeClock::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [Step::Complete {
            after: Duration::from_millis(20),
            status: TransferStatus::Completed,
            bytes: vec![7],
            allow_wait_overrun: true,
        }],
    );

    let receipt = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_millis(10), CancellationToken::default()),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap();

    assert_eq!(receipt.bytes, [7]);
    assert_eq!(queue.cancel_count, 0);
}

#[test]
fn late_terminal_success_does_not_override_transfer_timeout() {
    let clock = FakeClock::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [Step::Complete {
            after: Duration::from_millis(5_100),
            status: TransferStatus::Completed,
            bytes: vec![7],
            allow_wait_overrun: true,
        }],
    );

    let failure = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), CancellationToken::default()),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap_err();

    assert_eq!(failure.cause, TransferFailureCause::TransferTimeout);
    assert_eq!(queue.pending(), 0);
    assert_eq!(queue.cancel_count, 0);
}

#[test]
fn cancelled_completion_racing_signal_does_not_claim_a_cancel_request() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [Step::Complete {
            after: Duration::from_millis(20),
            status: TransferStatus::Cancelled,
            bytes: Vec::new(),
            allow_wait_overrun: false,
        }],
    );
    queue.signal_on_completion = true;
    queue.cancellation = Some(cancellation.clone());

    let failure = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap_err();

    assert_eq!(failure.cause, TransferFailureCause::CallerCancelled);
    let settlement = failure
        .settlement
        .expect("terminal cancellation is observed");
    assert!(!settlement.cancellation_requested_against_pending);
    assert_eq!(queue.cancel_count, 0);
}

#[test]
fn cleanup_ignores_functional_cancel_and_deadline_until_transfer_timeout() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [
            Step::Pending(Duration::from_millis(200)),
            complete_after(Duration::from_millis(100)),
        ],
    );

    let result = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_millis(50), cancellation),
        TransferRequest::Out(vec![1, 2, 3]),
        Duration::from_secs(5),
        ExecutionMode::Cleanup,
    )
    .unwrap();

    assert_eq!(result.bytes, [7]);
    assert_eq!(queue.cancel_count, 0);
    assert_eq!(queue.pending(), 0);
}

#[test]
fn cleanup_has_its_own_five_second_transfer_timeout() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [
            Step::Pending(Duration::from_secs(5)),
            Step::Complete {
                after: Duration::from_millis(100),
                status: TransferStatus::Cancelled,
                bytes: Vec::new(),
                allow_wait_overrun: false,
            },
        ],
    );

    let error = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_millis(50), cancellation),
        TransferRequest::Out(vec![1, 2, 3]),
        Duration::from_secs(5),
        ExecutionMode::Cleanup,
    )
    .unwrap_err();

    assert_eq!(error.cause, TransferFailureCause::TransferTimeout);
    assert_eq!(
        error.settlement.unwrap().elapsed,
        Duration::from_millis(100)
    );
    assert_eq!(queue.cancel_count, 1);
    assert_eq!(queue.pending(), 0);
}

#[test]
fn exact_five_second_settlement_boundary_passes() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [
            Step::Pending(Duration::from_secs(5)),
            Step::Complete {
                after: Duration::ZERO,
                status: TransferStatus::Cancelled,
                bytes: Vec::new(),
                allow_wait_overrun: false,
            },
        ],
    );
    queue.signal_on_submit = true;
    queue.cancellation = Some(cancellation.clone());

    let error = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap_err();

    let settlement = error.settlement.unwrap();
    assert_eq!(settlement.elapsed, Duration::from_secs(5));
    assert!(settlement.within_threshold);
}

#[test]
fn pre_cancelled_functional_work_is_never_submitted() {
    let clock = FakeClock::default();
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let mut queue = FakeQueue::new(clock.clone(), []);

    let error = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(60), cancellation),
        TransferRequest::In(64),
        Duration::from_secs(5),
        ExecutionMode::Functional,
    )
    .unwrap_err();

    assert_eq!(error.cause, TransferFailureCause::CallerCancelled);
    assert_eq!(queue.pending(), 0);
    assert_eq!(queue.cancel_count, 0);
}

#[test]
fn disconnect_is_terminal_during_cleanup() {
    let clock = FakeClock::default();
    let mut queue = FakeQueue::new(
        clock.clone(),
        [Step::Complete {
            after: Duration::from_millis(10),
            status: TransferStatus::Disconnected,
            bytes: Vec::new(),
            allow_wait_overrun: false,
        }],
    );

    let error = execute_transfer(
        &mut queue,
        &clock,
        &context(Duration::from_secs(1), CancellationToken::default()),
        TransferRequest::Out(vec![1]),
        Duration::from_secs(5),
        ExecutionMode::Cleanup,
    )
    .unwrap_err();

    assert_eq!(error.cause, TransferFailureCause::Disconnected);
    assert_eq!(queue.pending(), 0);
}
