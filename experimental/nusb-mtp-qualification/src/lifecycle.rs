//! Polls native transfers and retains endpoint ownership through settlement.

use crate::profile::DeviceProfile;
use crate::protocol::{
    MAX_AGGREGATE_DATA_BYTES, OP_CLOSE_SESSION, OP_GET_DEVICE_INFO, OP_GET_STORAGE_IDS,
    OP_GET_STORAGE_INFO, OP_OPEN_SESSION, ParseBudget, ProtocolError, RESPONSE_OK,
    TRANSACTION_ID_INVALID, decode_container, decode_response, encode_command, parse_device_info,
    parse_storage_ids, parse_storage_info, validate_data_container,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const INVOCATION_DEADLINE: Duration = Duration::from_secs(60);
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(5);
pub const SETTLEMENT_OBSERVATION_THRESHOLD: Duration = Duration::from_secs(5);
pub const TRANSFER_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// A runtime-neutral cancellation flag shared by the signal handler and driver.
#[derive(Clone, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    /// Requests cancellation. The active transfer owner observes this between waits.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Reports whether a caller has requested cancellation.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Holds the functional deadline and cancellation signal for one invocation.
#[derive(Clone)]
pub struct InvocationContext {
    deadline_at: Duration,
    cancellation: CancellationToken,
}

impl InvocationContext {
    /// Creates a context whose deadline is relative to the invocation clock's zero point.
    pub fn new(deadline: Duration, cancellation: CancellationToken) -> Self {
        Self {
            deadline_at: deadline,
            cancellation,
        }
    }

    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    pub fn deadline_at(&self) -> Duration {
        self.deadline_at
    }
}

/// A monotonic time source used by the transfer driver and deterministic tests.
pub trait MonotonicClock {
    fn now(&self) -> Duration;
}

/// A system clock that measures elapsed time from its creation.
pub struct SystemClock(Instant);

impl SystemClock {
    pub fn new() -> Self {
        Self(Instant::now())
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for SystemClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// One transfer request on a single endpoint.
pub enum TransferRequest {
    In(usize),
    Out(Vec<u8>),
}

/// The terminal state returned for a submitted USB transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferStatus {
    Completed,
    Cancelled,
    Disconnected,
    Failed,
}

/// A transfer completion and its received bytes, if any.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferCompletion {
    pub status: TransferStatus,
    pub bytes: Vec<u8>,
}

/// The queue rejected an invalid direction or request shape before submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferQueueError {
    InvalidRequest,
    AlreadyPending,
}

/// One endpoint queue with explicit submission, cancellation, and completion ownership.
///
/// Implementations keep a submitted request pending until `wait_next_complete` returns its
/// terminal completion. The qualification driver submits at most one request to an endpoint.
pub trait TransferQueue {
    fn submit(&mut self, request: TransferRequest) -> Result<(), TransferQueueError>;
    fn pending(&self) -> usize;
    /// Requests cancellation and reports whether a transfer was pending at request time.
    fn cancel_all(&mut self) -> bool;
    /// Called when settlement first exceeds its observation threshold.
    /// Implementations record the failure while keeping the transfer resources owned.
    fn settlement_threshold_exceeded(&mut self) {}
    fn wait_next_complete(&mut self, timeout: Duration) -> Option<TransferCompletion>;
}

/// Chooses whether an invocation signal can stop the transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionMode {
    Functional,
    Cleanup,
}

/// The cause that ended a transfer after its native request reached terminal completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferFailureCause {
    CallerCancelled,
    InvocationDeadline,
    TransferTimeout,
    Disconnected,
    CancelledUnexpectedly,
    TransportFailed,
    QueueInvariant,
    SubmitFailed,
}

/// Time from just before the cancellation call until terminal completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settlement {
    pub elapsed: Duration,
    pub within_threshold: bool,
    /// True only when cancellation was requested while this queue had a pending transfer.
    pub cancellation_requested_against_pending: bool,
    /// Status observed when the submitted transfer reached terminal completion.
    pub terminal_status: Option<TransferStatus>,
}

/// A terminal success. The driver returns the transfer buffer only after completion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferReceipt {
    pub bytes: Vec<u8>,
}

/// A failure reported only after any submitted transfer has settled.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferFailure {
    pub cause: TransferFailureCause,
    pub settlement: Option<Settlement>,
    pub submitted: bool,
}

/// Runs one transfer while retaining its queue until terminal completion.
pub fn execute_transfer<Q, C>(
    queue: &mut Q,
    clock: &C,
    context: &InvocationContext,
    request: TransferRequest,
    transfer_timeout: Duration,
    mode: ExecutionMode,
) -> Result<TransferReceipt, TransferFailure>
where
    Q: TransferQueue,
    C: MonotonicClock,
{
    let started_at = clock.now();
    if let Some(cause) = current_cause(context, started_at, started_at, transfer_timeout, mode) {
        return Err(failure(cause, None, false));
    }
    if queue.pending() != 0 {
        return Err(failure(TransferFailureCause::QueueInvariant, None, false));
    }

    if queue.submit(request).is_err() {
        let cause = current_cause(context, clock.now(), started_at, transfer_timeout, mode)
            .unwrap_or(TransferFailureCause::SubmitFailed);
        return Err(failure(cause, None, false));
    }

    if let Some(cause) = current_cause(context, clock.now(), started_at, transfer_timeout, mode) {
        return Err(settle(queue, clock, cause));
    }

    loop {
        let now = clock.now();
        if let Some(cause) = current_cause(context, now, started_at, transfer_timeout, mode) {
            return Err(settle(queue, clock, cause));
        }
        if queue.pending() == 0 {
            return Err(failure(TransferFailureCause::QueueInvariant, None, true));
        }

        let wait = next_wait(now, started_at, transfer_timeout, context, mode);
        let completion = queue.wait_next_complete(wait);
        let after_wait = clock.now();

        if let Some(completion) = completion {
            if completion.status == TransferStatus::Disconnected {
                return Err(failure(TransferFailureCause::Disconnected, None, true));
            }
            if completion.status == TransferStatus::Completed {
                if after_wait.saturating_sub(started_at) >= transfer_timeout {
                    return Err(failure(TransferFailureCause::TransferTimeout, None, true));
                }
                return Ok(TransferReceipt {
                    bytes: completion.bytes,
                });
            }
            if let Some(cause) =
                current_cause(context, after_wait, started_at, transfer_timeout, mode)
            {
                return Err(failure(
                    cause,
                    Some(Settlement {
                        elapsed: Duration::ZERO,
                        within_threshold: true,
                        cancellation_requested_against_pending: false,
                        terminal_status: Some(completion.status),
                    }),
                    true,
                ));
            }
            return match completion.status {
                TransferStatus::Completed => unreachable!(),
                TransferStatus::Cancelled => Err(failure(
                    TransferFailureCause::CancelledUnexpectedly,
                    None,
                    true,
                )),
                TransferStatus::Failed => {
                    Err(failure(TransferFailureCause::TransportFailed, None, true))
                }
                TransferStatus::Disconnected => unreachable!(),
            };
        }

        if queue.pending() == 0 {
            return Err(failure(TransferFailureCause::QueueInvariant, None, true));
        }
        if let Some(cause) = current_cause(context, after_wait, started_at, transfer_timeout, mode)
        {
            return Err(settle(queue, clock, cause));
        }
    }
}

fn current_cause(
    context: &InvocationContext,
    now: Duration,
    transfer_started_at: Duration,
    transfer_timeout: Duration,
    mode: ExecutionMode,
) -> Option<TransferFailureCause> {
    if now.saturating_sub(transfer_started_at) >= transfer_timeout {
        return Some(TransferFailureCause::TransferTimeout);
    }
    if mode == ExecutionMode::Cleanup {
        return None;
    }
    if context.cancellation.is_cancelled() {
        return Some(TransferFailureCause::CallerCancelled);
    }
    if now >= context.deadline_at {
        return Some(TransferFailureCause::InvocationDeadline);
    }
    None
}

fn next_wait(
    now: Duration,
    transfer_started_at: Duration,
    transfer_timeout: Duration,
    context: &InvocationContext,
    mode: ExecutionMode,
) -> Duration {
    let transfer_remaining =
        transfer_timeout.saturating_sub(now.saturating_sub(transfer_started_at));
    let mut wait = TRANSFER_POLL_INTERVAL.min(transfer_remaining);
    if mode == ExecutionMode::Functional {
        wait = wait.min(context.deadline_at.saturating_sub(now));
    }
    wait
}

fn settle<Q, C>(queue: &mut Q, clock: &C, initiating_cause: TransferFailureCause) -> TransferFailure
where
    Q: TransferQueue,
    C: MonotonicClock,
{
    if queue.pending() == 0 {
        return failure(
            initiating_cause,
            Some(Settlement {
                elapsed: Duration::ZERO,
                within_threshold: true,
                cancellation_requested_against_pending: false,
                terminal_status: None,
            }),
            true,
        );
    }

    let requested_at = clock.now();
    let cancellation_requested_against_pending = queue.cancel_all();
    let mut terminal_cause = initiating_cause;
    let mut threshold_reported = false;
    if clock.now().saturating_sub(requested_at) > SETTLEMENT_OBSERVATION_THRESHOLD {
        queue.settlement_threshold_exceeded();
        threshold_reported = true;
    }

    loop {
        let completion = queue.wait_next_complete(TRANSFER_POLL_INTERVAL);
        let elapsed = clock.now().saturating_sub(requested_at);
        if elapsed > SETTLEMENT_OBSERVATION_THRESHOLD && !threshold_reported {
            queue.settlement_threshold_exceeded();
            threshold_reported = true;
        }
        if let Some(completion) = completion {
            if completion.status == TransferStatus::Disconnected {
                terminal_cause = TransferFailureCause::Disconnected;
            } else if completion.status == TransferStatus::Failed
                && terminal_cause != TransferFailureCause::Disconnected
            {
                terminal_cause = TransferFailureCause::TransportFailed;
            }

            if queue.pending() == 0 {
                return failure(
                    terminal_cause,
                    Some(Settlement {
                        elapsed,
                        within_threshold: elapsed <= SETTLEMENT_OBSERVATION_THRESHOLD,
                        cancellation_requested_against_pending,
                        terminal_status: Some(completion.status),
                    }),
                    true,
                );
            }
        } else if queue.pending() == 0 {
            return failure(TransferFailureCause::QueueInvariant, None, true);
        }
    }
}

fn failure(
    cause: TransferFailureCause,
    settlement: Option<Settlement>,
    submitted: bool,
) -> TransferFailure {
    TransferFailure {
        cause,
        settlement,
        submitted,
    }
}

/// USB-level transaction certainty after the latest protocol operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionState {
    NotStarted,
    Complete,
    Unknown,
}

/// Remote MTP session certainty tracked independently from USB resource ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    NotOpened,
    Owned,
    Closed,
    Unknown,
}

/// A failure from the bounded read-only probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProbeFailureKind {
    CallerCancelled,
    InvocationDeadline,
    Transfer(TransferFailureCause),
    Protocol(ProtocolError),
    DeviceRejected(u16),
    UnsupportedOperations,
    NoSdCardMapping,
    AmbiguousSdCardMapping,
    ConnectionInvalid,
    CleanupFailed,
}

/// The final protocol state reported with a failed probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeFailure {
    pub kind: ProbeFailureKind,
    pub session_state: SessionState,
    pub transaction_state: TransactionState,
    pub close_attempted: bool,
    pub settlement_threshold_exceeded: bool,
    pub cancelled_transfer_settled: bool,
}

/// Sanitized result of a successful read-only capacity inspection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeReport {
    pub sd_card_capacity_bytes: u64,
    pub sd_card_free_space_bytes: u64,
    pub storage_count: usize,
    pub session_state: SessionState,
    pub transactions_completed: usize,
}

/// The protocol driver depends on a transfer provider, so offline tests exercise the same
/// command ordering and ownership rules as the nusb implementation.
pub trait MtpIo {
    fn send_out(
        &mut self,
        bytes: &[u8],
        context: &InvocationContext,
        mode: ExecutionMode,
    ) -> Result<(), TransferFailure>;

    fn receive_container(
        &mut self,
        context: &InvocationContext,
        mode: ExecutionMode,
    ) -> Result<Vec<u8>, TransferFailure>;

    fn connection_valid(&mut self) -> bool;
}

#[derive(Debug)]
struct ProbeState {
    session: SessionState,
    transaction: TransactionState,
    command_may_have_reached_device: bool,
    next_transaction_id: u32,
    transactions_completed: usize,
    close_attempted: bool,
    settlement_threshold_exceeded: bool,
    cancelled_transfer_settled: bool,
}

impl Default for ProbeState {
    fn default() -> Self {
        Self {
            session: SessionState::NotOpened,
            transaction: TransactionState::NotStarted,
            command_may_have_reached_device: false,
            next_transaction_id: 1,
            transactions_completed: 0,
            close_attempted: false,
            settlement_threshold_exceeded: false,
            cancelled_transfer_settled: false,
        }
    }
}

impl ProbeState {
    fn take_transaction_id(&mut self) -> (u32, u32) {
        let previous = self.next_transaction_id;
        let id = previous;
        self.next_transaction_id = if id >= TRANSACTION_ID_INVALID - 1 {
            1
        } else {
            id + 1
        };
        (id, previous)
    }
}

/// Runs only the approved read-only MTP sequence and one eligible cleanup close.
pub fn execute_probe<I, C>(
    io: &mut I,
    profile: &DeviceProfile,
    context: &InvocationContext,
    clock: &C,
) -> Result<ProbeReport, ProbeFailure>
where
    I: MtpIo,
    C: MonotonicClock,
{
    let mut state = ProbeState::default();
    let mut budget = ParseBudget::default();
    let functional_result = run_functional(io, profile, context, clock, &mut budget, &mut state);

    match functional_result {
        Ok((capacity, free_space, storage_count)) => {
            if state.session != SessionState::Owned
                || state.transaction != TransactionState::Complete
            {
                state.session = SessionState::Unknown;
                return Err(probe_failure(ProbeFailureKind::ConnectionInvalid, &state));
            }
            if !io.connection_valid() {
                state.session = SessionState::Unknown;
                return Err(probe_failure(ProbeFailureKind::ConnectionInvalid, &state));
            }
            state.close_attempted = true;
            match close_session(io, context, clock, &mut state) {
                Ok(()) => match context_failure(context, clock.now()) {
                    Some(kind) => Err(probe_failure(kind, &state)),
                    None => Ok(ProbeReport {
                        sd_card_capacity_bytes: capacity,
                        sd_card_free_space_bytes: free_space,
                        storage_count,
                        session_state: state.session,
                        transactions_completed: state.transactions_completed,
                    }),
                },
                Err(_) => {
                    state.session = SessionState::Unknown;
                    Err(probe_failure(ProbeFailureKind::CleanupFailed, &state))
                }
            }
        }
        Err(mut kind) => {
            kind = prefer_context_failure(kind, context, clock.now());
            if state.session == SessionState::Owned {
                if state.transaction == TransactionState::Complete {
                    if !io.connection_valid() {
                        state.session = SessionState::Unknown;
                        kind = ProbeFailureKind::ConnectionInvalid;
                        return Err(probe_failure(kind, &state));
                    }
                    state.close_attempted = true;
                    if close_session(io, context, clock, &mut state).is_err() {
                        state.session = SessionState::Unknown;
                    }
                } else {
                    state.session = SessionState::Unknown;
                }
            }
            Err(probe_failure(kind, &state))
        }
    }
}

fn run_functional<I, C>(
    io: &mut I,
    profile: &DeviceProfile,
    context: &InvocationContext,
    clock: &C,
    budget: &mut ParseBudget,
    state: &mut ProbeState,
) -> Result<(u64, u64, usize), ProbeFailureKind>
where
    I: MtpIo,
    C: MonotonicClock,
{
    let device_payload = transact(
        io,
        context,
        clock,
        state,
        TransactionRequest::new(OP_GET_DEVICE_INFO, &[], true, ExecutionMode::Functional),
    )?
    .ok_or(ProbeFailureKind::Protocol(ProtocolError::InvalidDataset))?;
    let device_info =
        parse_device_info(&device_payload, budget).map_err(ProbeFailureKind::Protocol)?;
    let required = [
        OP_GET_DEVICE_INFO,
        OP_OPEN_SESSION,
        OP_CLOSE_SESSION,
        OP_GET_STORAGE_IDS,
        OP_GET_STORAGE_INFO,
    ];
    if !required
        .iter()
        .all(|operation| device_info.supported_operations.contains(operation))
    {
        return Err(ProbeFailureKind::UnsupportedOperations);
    }
    check_context(context, clock.now())?;

    if let Err(kind) = transact(
        io,
        context,
        clock,
        state,
        TransactionRequest::new(OP_OPEN_SESSION, &[1], false, ExecutionMode::Functional),
    ) {
        if state.command_may_have_reached_device {
            state.session = SessionState::Unknown;
        }
        return Err(kind);
    }
    state.session = SessionState::Owned;
    state.next_transaction_id = 1;
    check_context(context, clock.now())?;

    let storage_payload = transact(
        io,
        context,
        clock,
        state,
        TransactionRequest::new(OP_GET_STORAGE_IDS, &[], true, ExecutionMode::Functional),
    )?
    .ok_or(ProbeFailureKind::Protocol(ProtocolError::InvalidDataset))?;
    let storage_ids =
        parse_storage_ids(&storage_payload, budget).map_err(ProbeFailureKind::Protocol)?;
    check_context(context, clock.now())?;

    let mut matching_storage = None;
    for storage_id in &storage_ids {
        let info_payload = transact(
            io,
            context,
            clock,
            state,
            TransactionRequest::new(
                OP_GET_STORAGE_INFO,
                &[*storage_id],
                true,
                ExecutionMode::Functional,
            ),
        )?
        .ok_or(ProbeFailureKind::Protocol(ProtocolError::InvalidDataset))?;
        let info = parse_storage_info(&info_payload, budget).map_err(ProbeFailureKind::Protocol)?;
        let matches = info.description == profile.sd_storage.description
            && profile
                .sd_storage
                .volume_identifier
                .as_ref()
                .is_none_or(|expected| expected == &info.volume_identifier);
        if matches
            && matching_storage
                .replace((info.max_capacity, info.free_space_bytes))
                .is_some()
        {
            return Err(ProbeFailureKind::AmbiguousSdCardMapping);
        }
        check_context(context, clock.now())?;
    }

    let (capacity, free_space) = matching_storage.ok_or(ProbeFailureKind::NoSdCardMapping)?;
    if budget.consumed() > MAX_AGGREGATE_DATA_BYTES {
        return Err(ProbeFailureKind::Protocol(
            ProtocolError::AggregateLimitExceeded,
        ));
    }
    Ok((capacity, free_space, storage_ids.len()))
}

struct TransactionRequest<'a> {
    operation: u16,
    parameters: &'a [u32],
    expects_data: bool,
    mode: ExecutionMode,
}

impl<'a> TransactionRequest<'a> {
    fn new(operation: u16, parameters: &'a [u32], expects_data: bool, mode: ExecutionMode) -> Self {
        Self {
            operation,
            parameters,
            expects_data,
            mode,
        }
    }
}

fn transact<I, C>(
    io: &mut I,
    context: &InvocationContext,
    clock: &C,
    state: &mut ProbeState,
    request: TransactionRequest<'_>,
) -> Result<Option<Vec<u8>>, ProbeFailureKind>
where
    I: MtpIo,
    C: MonotonicClock,
{
    state.command_may_have_reached_device = false;
    if request.mode == ExecutionMode::Functional {
        check_context(context, clock.now())?;
    }

    let (transaction_id, previous_next_id) = if state.session == SessionState::Owned {
        state.take_transaction_id()
    } else {
        (0, state.next_transaction_id)
    };
    let command = encode_command(request.operation, transaction_id, request.parameters)
        .map_err(ProbeFailureKind::Protocol)?;

    if let Err(error) = io.send_out(&command, context, request.mode) {
        record_settlement_outcome(state, &error);
        state.command_may_have_reached_device = error.submitted;
        if error.submitted {
            state.transaction = TransactionState::Unknown;
        } else if state.session == SessionState::Owned {
            state.next_transaction_id = previous_next_id;
        }
        return Err(resolve_transfer_failure(
            error,
            context,
            clock.now(),
            request.mode,
        ));
    }
    state.command_may_have_reached_device = true;
    state.transaction = TransactionState::Unknown;

    let data_payload = if request.expects_data {
        let raw = match io.receive_container(context, request.mode) {
            Ok(raw) => raw,
            Err(error) => {
                record_settlement_outcome(state, &error);
                return Err(resolve_transfer_failure(
                    error,
                    context,
                    clock.now(),
                    request.mode,
                ));
            }
        };
        let container = decode_container(&raw).map_err(ProbeFailureKind::Protocol)?;
        Some(
            validate_data_container(container, request.operation, transaction_id)
                .map_err(ProbeFailureKind::Protocol)?
                .to_vec(),
        )
    } else {
        None
    };

    let raw_response = match io.receive_container(context, request.mode) {
        Ok(raw) => raw,
        Err(error) => {
            record_settlement_outcome(state, &error);
            return Err(resolve_transfer_failure(
                error,
                context,
                clock.now(),
                request.mode,
            ));
        }
    };
    let container = decode_container(&raw_response).map_err(ProbeFailureKind::Protocol)?;
    let response =
        decode_response(container, transaction_id).map_err(ProbeFailureKind::Protocol)?;
    state.transaction = TransactionState::Complete;
    state.transactions_completed += 1;

    if response.code != RESPONSE_OK {
        return Err(ProbeFailureKind::DeviceRejected(response.code));
    }
    if !response.parameters.is_empty() {
        state.transaction = TransactionState::Unknown;
        return Err(ProbeFailureKind::Protocol(
            ProtocolError::InvalidResponseParameters,
        ));
    }
    Ok(data_payload)
}

fn close_session<I, C>(
    io: &mut I,
    context: &InvocationContext,
    clock: &C,
    state: &mut ProbeState,
) -> Result<(), ProbeFailureKind>
where
    I: MtpIo,
    C: MonotonicClock,
{
    if state.session != SessionState::Owned || state.transaction != TransactionState::Complete {
        state.session = SessionState::Unknown;
        return Err(ProbeFailureKind::CleanupFailed);
    }
    if transact(
        io,
        context,
        clock,
        state,
        TransactionRequest::new(OP_CLOSE_SESSION, &[], false, ExecutionMode::Cleanup),
    )
    .is_err()
    {
        state.session = SessionState::Unknown;
        return Err(ProbeFailureKind::CleanupFailed);
    }
    state.session = SessionState::Closed;
    Ok(())
}

fn check_context(context: &InvocationContext, now: Duration) -> Result<(), ProbeFailureKind> {
    context_failure(context, now).map_or(Ok(()), Err)
}

fn context_failure(context: &InvocationContext, now: Duration) -> Option<ProbeFailureKind> {
    if context.cancellation.is_cancelled() {
        return Some(ProbeFailureKind::CallerCancelled);
    }
    if now >= context.deadline_at {
        return Some(ProbeFailureKind::InvocationDeadline);
    }
    None
}

fn resolve_transfer_failure(
    failure: TransferFailure,
    context: &InvocationContext,
    now: Duration,
    mode: ExecutionMode,
) -> ProbeFailureKind {
    if failure.cause == TransferFailureCause::Disconnected {
        return ProbeFailureKind::Transfer(TransferFailureCause::Disconnected);
    }
    if failure.cause == TransferFailureCause::TransferTimeout {
        return ProbeFailureKind::Transfer(TransferFailureCause::TransferTimeout);
    }
    if mode == ExecutionMode::Functional {
        if context.cancellation.is_cancelled() {
            return ProbeFailureKind::CallerCancelled;
        }
        if now >= context.deadline_at {
            return ProbeFailureKind::InvocationDeadline;
        }
    }
    match failure.cause {
        TransferFailureCause::CallerCancelled => ProbeFailureKind::CallerCancelled,
        TransferFailureCause::InvocationDeadline => ProbeFailureKind::InvocationDeadline,
        cause => ProbeFailureKind::Transfer(cause),
    }
}

fn prefer_context_failure(
    kind: ProbeFailureKind,
    context: &InvocationContext,
    now: Duration,
) -> ProbeFailureKind {
    match kind {
        ProbeFailureKind::Transfer(TransferFailureCause::Disconnected)
        | ProbeFailureKind::Transfer(TransferFailureCause::TransferTimeout) => kind,
        _ if context.cancellation.is_cancelled() => ProbeFailureKind::CallerCancelled,
        _ if now >= context.deadline_at => ProbeFailureKind::InvocationDeadline,
        _ => kind,
    }
}

fn probe_failure(kind: ProbeFailureKind, state: &ProbeState) -> ProbeFailure {
    ProbeFailure {
        kind,
        session_state: state.session,
        transaction_state: state.transaction,
        close_attempted: state.close_attempted,
        settlement_threshold_exceeded: state.settlement_threshold_exceeded,
        cancelled_transfer_settled: state.cancelled_transfer_settled,
    }
}

fn record_settlement_outcome(state: &mut ProbeState, failure: &TransferFailure) {
    state.settlement_threshold_exceeded |= failure
        .settlement
        .is_some_and(|settlement| !settlement.within_threshold);
    state.cancelled_transfer_settled |= failure.cause == TransferFailureCause::CallerCancelled
        && failure.settlement.is_some_and(|settlement| {
            settlement.cancellation_requested_against_pending
                && settlement.within_threshold
                && settlement.terminal_status == Some(TransferStatus::Cancelled)
        });
}
