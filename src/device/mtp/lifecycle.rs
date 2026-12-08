//! Polls native transfers and retains endpoint ownership through settlement.

use super::profile::DeviceProfile;
use super::protocol::{
    MAX_AGGREGATE_DATA_BYTES, OP_CLOSE_SESSION, OP_GET_DEVICE_INFO, OP_GET_STORAGE_IDS,
    OP_GET_STORAGE_INFO, OP_OPEN_SESSION, ParseBudget, ProtocolError, RESPONSE_OK,
    TRANSACTION_ID_INVALID, decode_container, decode_response, encode_command, parse_device_info,
    parse_storage_ids, parse_storage_info, validate_data_container,
};
use crate::device::DeviceDiscoveryContext;
use std::time::{Duration, Instant};

pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(5);
pub const SETTLEMENT_OBSERVATION_THRESHOLD: Duration = Duration::from_secs(5);
pub const TRANSFER_POLL_INTERVAL: Duration = Duration::from_millis(100);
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
/// terminal completion. The adapter submits at most one request to an endpoint.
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
    /// Bytes from a transfer that completed successfully after cancellation began.
    pub terminal_bytes: Option<Vec<u8>>,
    /// One complete MTP container assembled from those terminal bytes, if available.
    pub terminal_container: Option<Vec<u8>>,
}

/// Runs one transfer while retaining its queue until terminal completion.
pub fn execute_transfer<Q, C>(
    queue: &mut Q,
    clock: &C,
    context: &DeviceDiscoveryContext,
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
    context: &DeviceDiscoveryContext,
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
    if context.is_expired() {
        return Some(TransferFailureCause::InvocationDeadline);
    }
    if context.is_cancelled() {
        return Some(TransferFailureCause::CallerCancelled);
    }
    None
}

fn next_wait(
    now: Duration,
    transfer_started_at: Duration,
    transfer_timeout: Duration,
    context: &DeviceDiscoveryContext,
    mode: ExecutionMode,
) -> Duration {
    let transfer_remaining =
        transfer_timeout.saturating_sub(now.saturating_sub(transfer_started_at));
    let mut wait = TRANSFER_POLL_INTERVAL.min(transfer_remaining);
    if mode == ExecutionMode::Functional {
        wait = wait.min(context.deadline().saturating_duration_since(Instant::now()));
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
                let mut failure = failure(
                    terminal_cause,
                    Some(Settlement {
                        elapsed,
                        within_threshold: elapsed <= SETTLEMENT_OBSERVATION_THRESHOLD,
                        cancellation_requested_against_pending,
                        terminal_status: Some(completion.status),
                    }),
                    true,
                );
                if completion.status == TransferStatus::Completed {
                    failure.terminal_bytes = Some(completion.bytes);
                }
                return failure;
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
        terminal_bytes: None,
        terminal_container: None,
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

/// Counts requested and successfully acknowledged transactions for one MTP operation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProbeOperationOutcome {
    /// Number of times the lifecycle requested this operation.
    pub attempts: usize,
    /// Number of successful terminal responses with valid parameters and required data.
    pub completed: usize,
}

/// Sanitized transaction counts for the read-only MTP sequence.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OperationOutcomes {
    pub get_device_info: ProbeOperationOutcome,
    pub open_session: ProbeOperationOutcome,
    pub get_storage_ids: ProbeOperationOutcome,
    pub get_storage_info: ProbeOperationOutcome,
    pub close_session: ProbeOperationOutcome,
}

impl OperationOutcomes {
    fn outcome_mut(&mut self, operation: u16) -> Option<&mut ProbeOperationOutcome> {
        match operation {
            OP_GET_DEVICE_INFO => Some(&mut self.get_device_info),
            OP_OPEN_SESSION => Some(&mut self.open_session),
            OP_GET_STORAGE_IDS => Some(&mut self.get_storage_ids),
            OP_GET_STORAGE_INFO => Some(&mut self.get_storage_info),
            OP_CLOSE_SESSION => Some(&mut self.close_session),
            _ => None,
        }
    }

    fn record_attempt(&mut self, operation: u16) {
        if let Some(outcome) = self.outcome_mut(operation) {
            outcome.attempts = outcome.attempts.saturating_add(1);
        }
    }

    fn record_completed(&mut self, operation: u16) {
        if let Some(outcome) = self.outcome_mut(operation) {
            outcome.completed = outcome.completed.saturating_add(1);
        }
    }
}

/// State of the SD Card description match across the complete storage list.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SdCardMappingState {
    /// Storage information has not been evaluated.
    #[default]
    NotEvaluated,
    /// The list is still being checked, so no unique mapping is established.
    Searching,
    /// Exactly one storage matched the approved description.
    Unique,
    /// The complete list contained no matching storage.
    NotFound,
    /// More than one storage matched the approved description.
    Ambiguous,
}

/// Sanitized evidence retained from a successful or failed probe.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProbeEvidence {
    pub operations: OperationOutcomes,
    pub storage_count: Option<usize>,
    pub sd_card_mapping: SdCardMappingState,
    pub matching_storage_entries: usize,
    pub capacity_bytes: Option<u64>,
    pub free_space_bytes: Option<u64>,
    pub last_settlement: Option<Settlement>,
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
    pub evidence: Box<ProbeEvidence>,
}

/// Sanitized result of a successful read-only capacity inspection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeReport {
    pub sd_card_capacity_bytes: u64,
    pub sd_card_free_space_bytes: u64,
    pub storage_count: usize,
    pub session_state: SessionState,
    pub transaction_state: TransactionState,
    pub transactions_completed: usize,
    pub close_attempted: bool,
    pub settlement_threshold_exceeded: bool,
    pub cancelled_transfer_settled: bool,
    pub evidence: ProbeEvidence,
}

/// The protocol driver depends on a transfer provider, so offline tests exercise the same
/// command ordering and ownership rules as the nusb implementation.
pub trait MtpIo {
    fn send_out(
        &mut self,
        bytes: &[u8],
        context: &DeviceDiscoveryContext,
        mode: ExecutionMode,
    ) -> Result<(), TransferFailure>;

    fn receive_container(
        &mut self,
        context: &DeviceDiscoveryContext,
        mode: ExecutionMode,
    ) -> Result<Vec<u8>, TransferFailure>;

    /// Rechecks the selected attachment as a precondition for session cleanup.
    fn connection_valid_for_cleanup(&mut self, context: &DeviceDiscoveryContext<'_>) -> bool;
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
    evidence: ProbeEvidence,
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
            evidence: ProbeEvidence::default(),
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
    context: &DeviceDiscoveryContext,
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
            if !io.connection_valid_for_cleanup(context) {
                state.session = SessionState::Unknown;
                let kind = context_failure(context, clock.now())
                    .unwrap_or(ProbeFailureKind::ConnectionInvalid);
                return Err(probe_failure(kind, &state));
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
                        transaction_state: state.transaction,
                        transactions_completed: state.transactions_completed,
                        close_attempted: state.close_attempted,
                        settlement_threshold_exceeded: state.settlement_threshold_exceeded,
                        cancelled_transfer_settled: state.cancelled_transfer_settled,
                        evidence: state.evidence.clone(),
                    }),
                },
                Err(kind) => Err(probe_failure(
                    cleanup_failure_kind(kind, context, clock.now()),
                    &state,
                )),
            }
        }
        Err(mut kind) => {
            kind = prefer_context_failure(kind, context, clock.now());
            if state.session == SessionState::Owned {
                if state.transaction == TransactionState::Complete {
                    if !io.connection_valid_for_cleanup(context) {
                        state.session = SessionState::Unknown;
                        kind = context_failure(context, clock.now())
                            .unwrap_or(ProbeFailureKind::ConnectionInvalid);
                        return Err(probe_failure(kind, &state));
                    }
                    state.close_attempted = true;
                    let _ = close_session(io, context, clock, &mut state);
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
    context: &DeviceDiscoveryContext,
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
        if state.command_may_have_reached_device && state.transaction != TransactionState::Complete
        {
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
    state.evidence.storage_count = Some(storage_ids.len());
    state.evidence.sd_card_mapping = SdCardMappingState::Searching;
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
        if matches {
            state.evidence.matching_storage_entries =
                state.evidence.matching_storage_entries.saturating_add(1);
            if matching_storage
                .replace((info.max_capacity, info.free_space_bytes))
                .is_some()
            {
                state.evidence.sd_card_mapping = SdCardMappingState::Ambiguous;
                return Err(ProbeFailureKind::AmbiguousSdCardMapping);
            }
        }
        check_context(context, clock.now())?;
    }

    let Some((capacity, free_space)) = matching_storage else {
        state.evidence.sd_card_mapping = SdCardMappingState::NotFound;
        return Err(ProbeFailureKind::NoSdCardMapping);
    };
    state.evidence.sd_card_mapping = SdCardMappingState::Unique;
    state.evidence.capacity_bytes = Some(capacity);
    state.evidence.free_space_bytes = Some(free_space);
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
    context: &DeviceDiscoveryContext,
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

    state.evidence.operations.record_attempt(request.operation);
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
            if let Some(container) = error.terminal_container.as_deref() {
                record_terminal_response(
                    container,
                    transaction_id,
                    request.operation,
                    !request.expects_data || data_payload.is_some(),
                    state,
                );
            }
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
    state
        .evidence
        .operations
        .record_completed(request.operation);
    Ok(data_payload)
}

fn record_terminal_response(
    bytes: &[u8],
    transaction_id: u32,
    operation: u16,
    required_data_received: bool,
    state: &mut ProbeState,
) {
    let Ok(container) = decode_container(bytes) else {
        return;
    };
    let Ok(response) = decode_response(container, transaction_id) else {
        return;
    };

    state.transaction = TransactionState::Complete;
    state.transactions_completed += 1;
    if !response.parameters.is_empty() {
        state.transaction = TransactionState::Unknown;
        if operation == OP_OPEN_SESSION || operation == OP_CLOSE_SESSION {
            state.session = SessionState::Unknown;
        }
        return;
    }
    if response.code != RESPONSE_OK {
        return;
    }
    if required_data_received {
        state.evidence.operations.record_completed(operation);
    }
    match operation {
        OP_OPEN_SESSION => {
            state.session = SessionState::Owned;
            state.next_transaction_id = 1;
        }
        OP_CLOSE_SESSION => state.session = SessionState::Closed,
        _ => {}
    }
}

fn close_session<I, C>(
    io: &mut I,
    context: &DeviceDiscoveryContext,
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
    let result = transact(
        io,
        context,
        clock,
        state,
        TransactionRequest::new(OP_CLOSE_SESSION, &[], false, ExecutionMode::Cleanup),
    );
    if let Err(kind) = result {
        if state.session != SessionState::Closed {
            state.session = SessionState::Unknown;
        }
        return Err(kind);
    }
    state.session = SessionState::Closed;
    Ok(())
}

fn cleanup_failure_kind(
    kind: ProbeFailureKind,
    context: &DeviceDiscoveryContext,
    now: Duration,
) -> ProbeFailureKind {
    match prefer_context_failure(kind, context, now) {
        kind @ (ProbeFailureKind::CallerCancelled
        | ProbeFailureKind::InvocationDeadline
        | ProbeFailureKind::Transfer(TransferFailureCause::Disconnected)
        | ProbeFailureKind::Transfer(TransferFailureCause::TransferTimeout)) => kind,
        _ => ProbeFailureKind::CleanupFailed,
    }
}

fn check_context(context: &DeviceDiscoveryContext, now: Duration) -> Result<(), ProbeFailureKind> {
    context_failure(context, now).map_or(Ok(()), Err)
}

fn context_failure(
    context: &DeviceDiscoveryContext<'_>,
    _now: Duration,
) -> Option<ProbeFailureKind> {
    if context.is_expired() {
        return Some(ProbeFailureKind::InvocationDeadline);
    }
    if context.is_cancelled() {
        return Some(ProbeFailureKind::CallerCancelled);
    }
    None
}

fn resolve_transfer_failure(
    failure: TransferFailure,
    context: &DeviceDiscoveryContext,
    _now: Duration,
    mode: ExecutionMode,
) -> ProbeFailureKind {
    if failure.cause == TransferFailureCause::Disconnected {
        return ProbeFailureKind::Transfer(TransferFailureCause::Disconnected);
    }
    if failure.cause == TransferFailureCause::TransferTimeout {
        return ProbeFailureKind::Transfer(TransferFailureCause::TransferTimeout);
    }
    if mode == ExecutionMode::Functional {
        if context.is_expired() {
            return ProbeFailureKind::InvocationDeadline;
        }
        if context.is_cancelled() {
            return ProbeFailureKind::CallerCancelled;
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
    context: &DeviceDiscoveryContext,
    _now: Duration,
) -> ProbeFailureKind {
    match kind {
        ProbeFailureKind::Transfer(TransferFailureCause::Disconnected)
        | ProbeFailureKind::Transfer(TransferFailureCause::TransferTimeout) => kind,
        _ if context.is_expired() => ProbeFailureKind::InvocationDeadline,
        _ if context.is_cancelled() => ProbeFailureKind::CallerCancelled,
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
        evidence: Box::new(state.evidence.clone()),
    }
}

fn record_settlement_outcome(state: &mut ProbeState, failure: &TransferFailure) {
    if let Some(settlement) = failure.settlement {
        state.evidence.last_settlement = Some(settlement);
    }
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

#[cfg(test)]
mod tests {
    use super::{
        ExecutionMode, MtpIo, ProbeFailureKind, SessionState, TransactionState, TransferCompletion,
        TransferFailure, TransferFailureCause, TransferQueue, TransferQueueError, TransferRequest,
        TransferStatus, execute_probe, execute_transfer,
    };
    use crate::device::DeviceDiscoveryContext;
    use crate::device::mtp::profile::dbi_profile;
    use crate::device::mtp::protocol::{
        ContainerType, OP_CLOSE_SESSION, OP_GET_DEVICE_INFO, OP_GET_STORAGE_IDS,
        OP_GET_STORAGE_INFO, OP_OPEN_SESSION, RESPONSE_OK, decode_container, encode_container,
    };
    use crate::inspection::CancellationHandle;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    #[derive(Clone, Default)]
    struct TestClock(Rc<Cell<Duration>>);

    impl super::MonotonicClock for TestClock {
        fn now(&self) -> Duration {
            self.0.get()
        }
    }

    struct CompleteWhenCancelled {
        cancellation: CancellationHandle,
        pending: bool,
        cancel_requests: usize,
        bytes: Vec<u8>,
    }

    impl TransferQueue for CompleteWhenCancelled {
        fn submit(&mut self, _request: TransferRequest) -> Result<(), TransferQueueError> {
            self.pending = true;
            self.cancellation.cancel();
            Ok(())
        }

        fn pending(&self) -> usize {
            usize::from(self.pending)
        }

        fn cancel_all(&mut self) -> bool {
            if self.pending {
                self.cancel_requests += 1;
                true
            } else {
                false
            }
        }

        fn wait_next_complete(&mut self, _timeout: Duration) -> Option<TransferCompletion> {
            self.pending = false;
            Some(TransferCompletion {
                status: TransferStatus::Completed,
                bytes: self.bytes.clone(),
            })
        }
    }

    #[test]
    fn terminal_completion_after_cancel_request_retains_received_bytes() {
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(10));
        let mut queue = CompleteWhenCancelled {
            cancellation: cancellation.clone(),
            pending: false,
            cancel_requests: 0,
            bytes: b"terminal response".to_vec(),
        };

        let failure = execute_transfer(
            &mut queue,
            &TestClock::default(),
            &context,
            TransferRequest::In(64),
            Duration::from_secs(5),
            ExecutionMode::Functional,
        )
        .unwrap_err();

        assert_eq!(failure.cause, TransferFailureCause::CallerCancelled);
        assert_eq!(
            failure.terminal_bytes.as_deref(),
            Some(b"terminal response".as_slice())
        );
        let settlement = failure.settlement.unwrap();
        assert!(settlement.cancellation_requested_against_pending);
        assert_eq!(settlement.terminal_status, Some(TransferStatus::Completed));
        assert_eq!(queue.cancel_requests, 1);
        assert_eq!(queue.pending(), 0);
    }

    struct CancelDuringOpenResponse {
        cancellation: CancellationHandle,
        fail_close: bool,
        operation: Option<u16>,
        transaction_id: u32,
        device_info_sent: bool,
        commands: Vec<(u16, ExecutionMode)>,
    }

    impl MtpIo for CancelDuringOpenResponse {
        fn send_out(
            &mut self,
            bytes: &[u8],
            _context: &DeviceDiscoveryContext<'_>,
            mode: ExecutionMode,
        ) -> Result<(), TransferFailure> {
            let command = decode_container(bytes).expect("lifecycle sends valid commands");
            self.operation = Some(command.code);
            self.transaction_id = command.transaction_id;
            self.commands.push((command.code, mode));
            self.device_info_sent = false;
            Ok(())
        }

        fn receive_container(
            &mut self,
            _context: &DeviceDiscoveryContext<'_>,
            mode: ExecutionMode,
        ) -> Result<Vec<u8>, TransferFailure> {
            let operation = self.operation.expect("a command precedes every response");
            if operation == OP_GET_DEVICE_INFO && !self.device_info_sent {
                self.device_info_sent = true;
                return Ok(encode_container(
                    ContainerType::Data,
                    operation,
                    self.transaction_id,
                    &device_info_dataset(),
                )
                .unwrap());
            }

            let response = encode_container(
                ContainerType::Response,
                RESPONSE_OK,
                self.transaction_id,
                &[],
            )
            .unwrap();
            if operation == OP_OPEN_SESSION && mode == ExecutionMode::Functional {
                self.cancellation.cancel();
                return Err(TransferFailure {
                    cause: TransferFailureCause::CallerCancelled,
                    settlement: Some(super::Settlement {
                        elapsed: Duration::from_millis(12),
                        within_threshold: true,
                        cancellation_requested_against_pending: true,
                        terminal_status: Some(TransferStatus::Completed),
                    }),
                    submitted: true,
                    terminal_bytes: Some(response.clone()),
                    terminal_container: Some(response),
                });
            }
            if operation == OP_CLOSE_SESSION && self.fail_close {
                return Err(TransferFailure {
                    cause: TransferFailureCause::CallerCancelled,
                    settlement: Some(super::Settlement {
                        elapsed: Duration::from_millis(12),
                        within_threshold: true,
                        cancellation_requested_against_pending: true,
                        terminal_status: None,
                    }),
                    submitted: true,
                    terminal_bytes: None,
                    terminal_container: None,
                });
            }
            Ok(response)
        }

        fn connection_valid_for_cleanup(&mut self, _context: &DeviceDiscoveryContext<'_>) -> bool {
            true
        }
    }

    fn device_info_dataset() -> Vec<u8> {
        fn push_u16(bytes: &mut Vec<u8>, value: u16) {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        fn push_u32(bytes: &mut Vec<u8>, value: u32) {
            bytes.extend_from_slice(&value.to_le_bytes());
        }

        let mut bytes = Vec::new();
        push_u16(&mut bytes, 100);
        push_u32(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        bytes.push(0);
        push_u16(&mut bytes, 0);
        let operations = [
            OP_GET_DEVICE_INFO,
            OP_OPEN_SESSION,
            OP_CLOSE_SESSION,
            OP_GET_STORAGE_IDS,
            OP_GET_STORAGE_INFO,
        ];
        push_u32(&mut bytes, operations.len() as u32);
        for operation in operations {
            push_u16(&mut bytes, operation);
        }
        for _ in 0..4 {
            push_u32(&mut bytes, 0);
        }
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes
    }

    #[test]
    fn terminal_response_requires_the_data_phase_before_counting_data_operations() {
        let response = [12, 0, 0, 0, 3, 0, 1, 0x20, 0, 0, 0, 0];

        for (required_data_received, expected_completed) in [(false, 0), (true, 1)] {
            let mut state = super::ProbeState::default();
            state.evidence.operations.record_attempt(OP_GET_DEVICE_INFO);

            super::record_terminal_response(
                &response,
                0,
                OP_GET_DEVICE_INFO,
                required_data_received,
                &mut state,
            );

            assert_eq!(
                state.evidence.operations.get_device_info.completed,
                expected_completed
            );
            assert_eq!(state.transaction, TransactionState::Complete);
        }
    }

    #[test]
    fn cancelled_open_session_response_establishes_ownership_before_cleanup() {
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(10));
        let mut io = CancelDuringOpenResponse {
            cancellation: cancellation.clone(),
            fail_close: false,
            operation: None,
            transaction_id: 0,
            device_info_sent: false,
            commands: Vec::new(),
        };

        let failure = execute_probe(
            &mut io,
            &dbi_profile("fixture-serial".to_owned()),
            &context,
            &TestClock::default(),
        )
        .unwrap_err();

        assert_eq!(failure.kind, ProbeFailureKind::CallerCancelled);
        assert_eq!(failure.session_state, SessionState::Closed);
        assert_eq!(failure.transaction_state, TransactionState::Complete);
        assert!(failure.close_attempted);
        assert_eq!(
            io.commands,
            vec![
                (OP_GET_DEVICE_INFO, ExecutionMode::Functional),
                (OP_OPEN_SESSION, ExecutionMode::Functional),
                (OP_CLOSE_SESSION, ExecutionMode::Cleanup),
            ]
        );
        assert_eq!(io.commands.last().unwrap().0, OP_CLOSE_SESSION);

        assert_eq!(failure.evidence.operations.get_device_info.attempts, 1);
        assert_eq!(failure.evidence.operations.get_device_info.completed, 1);
        assert_eq!(failure.evidence.operations.open_session.attempts, 1);
        assert_eq!(failure.evidence.operations.open_session.completed, 1);
        assert_eq!(failure.evidence.operations.get_storage_ids.attempts, 0);
        assert_eq!(failure.evidence.operations.close_session.attempts, 1);
        assert_eq!(failure.evidence.operations.close_session.completed, 1);
    }

    #[test]
    fn ambiguous_close_during_failure_path_preserves_unknown_session_state() {
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(10));
        let mut io = CancelDuringOpenResponse {
            cancellation: cancellation.clone(),
            fail_close: true,
            operation: None,
            transaction_id: 0,
            device_info_sent: false,
            commands: Vec::new(),
        };

        let failure = execute_probe(
            &mut io,
            &dbi_profile("fixture-serial".to_owned()),
            &context,
            &TestClock::default(),
        )
        .unwrap_err();

        assert_eq!(failure.kind, ProbeFailureKind::CallerCancelled);
        assert_eq!(failure.session_state, SessionState::Unknown);
        assert_eq!(failure.transaction_state, TransactionState::Unknown);
        assert!(failure.close_attempted);
        assert_eq!(
            io.commands,
            vec![
                (OP_GET_DEVICE_INFO, ExecutionMode::Functional),
                (OP_OPEN_SESSION, ExecutionMode::Functional),
                (OP_CLOSE_SESSION, ExecutionMode::Cleanup),
            ]
        );
    }

    struct SuccessfulProbeCancelledDuringClose {
        cancellation: CancellationHandle,
        operation: Option<u16>,
        transaction_id: u32,
        data_sent: bool,
        commands: Vec<(u16, ExecutionMode)>,
        storage_info_requests: usize,
        include_second_storage_id: bool,
        cancel_on_second_storage_info: bool,
    }

    impl MtpIo for SuccessfulProbeCancelledDuringClose {
        fn send_out(
            &mut self,
            bytes: &[u8],
            _context: &DeviceDiscoveryContext<'_>,
            mode: ExecutionMode,
        ) -> Result<(), TransferFailure> {
            let command = decode_container(bytes).expect("lifecycle sends valid commands");
            self.operation = Some(command.code);
            self.transaction_id = command.transaction_id;
            self.data_sent = false;
            if command.code == OP_GET_STORAGE_INFO {
                self.storage_info_requests += 1;
            }
            self.commands.push((command.code, mode));
            Ok(())
        }

        fn receive_container(
            &mut self,
            _context: &DeviceDiscoveryContext<'_>,
            mode: ExecutionMode,
        ) -> Result<Vec<u8>, TransferFailure> {
            let operation = self.operation.expect("a command precedes every response");
            if operation == OP_GET_STORAGE_INFO
                && self.cancel_on_second_storage_info
                && self.storage_info_requests == 2
                && !self.data_sent
            {
                self.cancellation.cancel();
                return Err(TransferFailure {
                    cause: TransferFailureCause::CallerCancelled,
                    settlement: Some(super::Settlement {
                        elapsed: Duration::from_millis(12),
                        within_threshold: true,
                        cancellation_requested_against_pending: true,
                        terminal_status: Some(TransferStatus::Cancelled),
                    }),
                    submitted: true,
                    terminal_bytes: None,
                    terminal_container: None,
                });
            }
            let data = match operation {
                OP_GET_DEVICE_INFO => Some(device_info_dataset()),
                OP_GET_STORAGE_IDS => Some(if self.include_second_storage_id {
                    storage_ids_dataset_for(&[1, 2])
                } else {
                    storage_ids_dataset()
                }),
                OP_GET_STORAGE_INFO => Some(storage_info_dataset()),
                _ => None,
            };
            if let Some(payload) = data.filter(|_| !self.data_sent) {
                self.data_sent = true;
                return Ok(encode_container(
                    ContainerType::Data,
                    operation,
                    self.transaction_id,
                    &payload,
                )
                .unwrap());
            }

            let response = encode_container(
                ContainerType::Response,
                RESPONSE_OK,
                self.transaction_id,
                &[],
            )
            .unwrap();
            if operation == OP_CLOSE_SESSION && mode == ExecutionMode::Cleanup {
                self.cancellation.cancel();
                return Err(TransferFailure {
                    cause: TransferFailureCause::CallerCancelled,
                    settlement: Some(super::Settlement {
                        elapsed: Duration::from_millis(12),
                        within_threshold: true,
                        cancellation_requested_against_pending: true,
                        terminal_status: Some(TransferStatus::Completed),
                    }),
                    submitted: true,
                    terminal_bytes: Some(response.clone()),
                    terminal_container: Some(response),
                });
            }
            Ok(response)
        }

        fn connection_valid_for_cleanup(&mut self, _context: &DeviceDiscoveryContext<'_>) -> bool {
            true
        }
    }

    fn storage_ids_dataset() -> Vec<u8> {
        storage_ids_dataset_for(&[1])
    }

    fn storage_ids_dataset_for(ids: &[u32]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        for storage_id in ids {
            bytes.extend_from_slice(&storage_id.to_le_bytes());
        }
        bytes
    }

    fn storage_info_dataset() -> Vec<u8> {
        fn push_mtp_string(bytes: &mut Vec<u8>, value: &str) {
            let units: Vec<u16> = value.encode_utf16().collect();
            bytes.push((units.len() + 1) as u8);
            for unit in units {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            bytes.extend_from_slice(&0_u16.to_le_bytes());
        }

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&3_u16.to_le_bytes());
        bytes.extend_from_slice(&2_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&1_000_000_000_u64.to_le_bytes());
        bytes.extend_from_slice(&500_000_000_u64.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        push_mtp_string(&mut bytes, "1: SD Card");
        push_mtp_string(&mut bytes, "");
        bytes
    }

    #[test]
    fn cancellation_during_storage_scan_keeps_mapping_incomplete() {
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(10));
        let mut io = SuccessfulProbeCancelledDuringClose {
            cancellation: cancellation.clone(),
            operation: None,
            transaction_id: 0,
            data_sent: false,
            commands: Vec::new(),
            storage_info_requests: 0,
            include_second_storage_id: true,
            cancel_on_second_storage_info: true,
        };

        let failure = execute_probe(
            &mut io,
            &dbi_profile("fixture-serial".to_owned()),
            &context,
            &TestClock::default(),
        )
        .unwrap_err();

        assert_eq!(failure.kind, ProbeFailureKind::CallerCancelled);
        assert_eq!(
            failure.evidence.sd_card_mapping,
            super::SdCardMappingState::Searching
        );
        assert_eq!(failure.evidence.storage_count, Some(2));
        assert_eq!(failure.evidence.matching_storage_entries, 1);
        assert_eq!(failure.evidence.capacity_bytes, None);
        assert_eq!(failure.evidence.free_space_bytes, None);
        assert_eq!(failure.evidence.operations.get_storage_info.attempts, 2);
        assert_eq!(failure.evidence.operations.get_storage_info.completed, 1);
        assert!(!failure.close_attempted);
    }

    #[test]
    fn cancelled_close_response_preserves_confirmed_closed_session() {
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(10));
        let mut io = SuccessfulProbeCancelledDuringClose {
            cancellation: cancellation.clone(),
            operation: None,
            transaction_id: 0,
            data_sent: false,
            commands: Vec::new(),
            storage_info_requests: 0,
            include_second_storage_id: false,
            cancel_on_second_storage_info: false,
        };

        let failure = execute_probe(
            &mut io,
            &dbi_profile("fixture-serial".to_owned()),
            &context,
            &TestClock::default(),
        )
        .unwrap_err();

        assert_eq!(failure.kind, ProbeFailureKind::CallerCancelled);
        assert_eq!(failure.session_state, SessionState::Closed);
        assert_eq!(failure.transaction_state, TransactionState::Complete);
        assert!(failure.close_attempted);
        assert!(!failure.cancelled_transfer_settled);
        assert_eq!(
            io.commands,
            vec![
                (OP_GET_DEVICE_INFO, ExecutionMode::Functional),
                (OP_OPEN_SESSION, ExecutionMode::Functional),
                (OP_GET_STORAGE_IDS, ExecutionMode::Functional),
                (OP_GET_STORAGE_INFO, ExecutionMode::Functional),
                (OP_CLOSE_SESSION, ExecutionMode::Cleanup),
            ]
        );

        assert_eq!(failure.evidence.operations.get_device_info.attempts, 1);
        assert_eq!(failure.evidence.operations.get_device_info.completed, 1);
        assert_eq!(failure.evidence.operations.open_session.attempts, 1);
        assert_eq!(failure.evidence.operations.open_session.completed, 1);
        assert_eq!(failure.evidence.operations.get_storage_ids.attempts, 1);
        assert_eq!(failure.evidence.operations.get_storage_ids.completed, 1);
        assert_eq!(failure.evidence.operations.get_storage_info.attempts, 1);
        assert_eq!(failure.evidence.operations.get_storage_info.completed, 1);
        assert_eq!(failure.evidence.operations.close_session.attempts, 1);
        assert_eq!(failure.evidence.operations.close_session.completed, 1);
    }
}
