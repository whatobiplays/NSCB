//! Bounded MTP container assembly shared by native I/O and offline transfer tests.

use crate::lifecycle::{
    ExecutionMode, InvocationContext, MonotonicClock, TRANSFER_TIMEOUT, TransferFailure,
    TransferFailureCause,
};
use crate::protocol::{CONTAINER_HEADER_LEN, MAX_CONTAINER_DATA_BYTES};
use std::time::Duration;

const TRANSFER_CHUNK_BYTES: usize = 16 * 1024;
const MAX_USB_BULK_PACKET_BYTES: usize = 1024;
const NO_PROGRESS_TIMEOUT: Duration = TRANSFER_TIMEOUT;

/// Supplies completed bulk-IN payloads to the container assembler.
pub trait ContainerTransferSource {
    fn receive(
        &mut self,
        length: usize,
        timeout: Duration,
        context: &InvocationContext,
        mode: ExecutionMode,
    ) -> Result<Vec<u8>, TransferFailure>;
}

/// Assembles one bounded MTP container from completed USB transfers.
///
/// Empty transfers, including USB zero-length packets, do not reset the no-progress timer.
/// Cleanup reception uses the same timeout while ignoring the expired functional deadline.
pub fn receive_container<S, C>(
    read_ahead: &mut Vec<u8>,
    source: &mut S,
    clock: &C,
    context: &InvocationContext,
    mode: ExecutionMode,
    packet_size: usize,
) -> Result<Vec<u8>, TransferFailure>
where
    S: ContainerTransferSource,
    C: MonotonicClock,
{
    let maximum_wire_len = CONTAINER_HEADER_LEN
        .checked_add(MAX_CONTAINER_DATA_BYTES)
        .ok_or_else(transport_failure)?;
    if packet_size == 0
        || packet_size > MAX_USB_BULK_PACKET_BYTES
        || read_ahead.len() > TRANSFER_CHUNK_BYTES
    {
        return Err(transport_failure());
    }

    let mut raw = std::mem::take(read_ahead);
    let mut last_progress_at = clock.now();
    let mut declared_len = None;

    loop {
        if declared_len.is_none() && raw.len() >= CONTAINER_HEADER_LEN {
            match crate::protocol::decode_container_length(&raw[..CONTAINER_HEADER_LEN]) {
                Ok(length) => declared_len = Some(length),
                Err(_) => return Ok(raw[..CONTAINER_HEADER_LEN].to_vec()),
            }
        }

        if let Some(length) = declared_len {
            if raw.len() >= length {
                let read_ahead_len = raw.len() - length;
                if read_ahead_len > TRANSFER_CHUNK_BYTES {
                    return Err(transport_failure());
                }
                read_ahead
                    .try_reserve(read_ahead_len)
                    .map_err(|_| transport_failure())?;
                read_ahead.extend_from_slice(&raw[length..]);
                raw.truncate(length);
                return Ok(raw);
            }
            if raw.len() >= maximum_wire_len {
                return Err(transport_failure());
            }
        }

        if mode == ExecutionMode::Functional {
            if context.cancellation().is_cancelled() {
                return Err(context_failure(TransferFailureCause::CallerCancelled));
            }
            if clock.now() >= context.deadline_at() {
                return Err(context_failure(TransferFailureCause::InvocationDeadline));
            }
        }

        let no_progress_elapsed = clock.now().saturating_sub(last_progress_at);
        if no_progress_elapsed >= NO_PROGRESS_TIMEOUT {
            return Err(transfer_timeout());
        }
        let transfer_timeout = NO_PROGRESS_TIMEOUT.saturating_sub(no_progress_elapsed);
        let request_len = next_read_length(raw.len(), maximum_wire_len, packet_size)?;
        let bytes = source.receive(request_len, transfer_timeout, context, mode)?;
        if bytes.len() > request_len {
            return Err(transport_failure());
        }
        if bytes.is_empty() {
            continue;
        }

        let new_len = raw
            .len()
            .checked_add(bytes.len())
            .ok_or_else(transport_failure)?;
        if new_len > maximum_wire_len.saturating_add(TRANSFER_CHUNK_BYTES) {
            return Err(transport_failure());
        }
        raw.try_reserve(bytes.len())
            .map_err(|_| transport_failure())?;
        raw.extend_from_slice(&bytes);
        last_progress_at = clock.now();
    }
}

fn next_read_length(
    current_len: usize,
    maximum_wire_len: usize,
    packet_size: usize,
) -> Result<usize, TransferFailure> {
    let remaining = maximum_wire_len.saturating_sub(current_len);
    if remaining == 0 {
        return Err(transport_failure());
    }
    let rounded = remaining
        .checked_add(packet_size - 1)
        .ok_or_else(transport_failure)?
        / packet_size
        * packet_size;
    Ok(TRANSFER_CHUNK_BYTES.min(rounded.max(packet_size)))
}

fn context_failure(cause: TransferFailureCause) -> TransferFailure {
    TransferFailure {
        cause,
        settlement: None,
        submitted: false,
    }
}

fn transport_failure() -> TransferFailure {
    TransferFailure {
        cause: TransferFailureCause::TransportFailed,
        settlement: None,
        submitted: false,
    }
}

fn transfer_timeout() -> TransferFailure {
    TransferFailure {
        cause: TransferFailureCause::TransferTimeout,
        settlement: None,
        submitted: false,
    }
}

#[cfg(test)]
mod tests {
    use super::{ContainerTransferSource, NO_PROGRESS_TIMEOUT, receive_container};
    use crate::lifecycle::{
        CancellationToken, ExecutionMode, InvocationContext, MonotonicClock, TransferFailure,
        TransferFailureCause,
    };
    use crate::protocol::{
        CONTAINER_HEADER_LEN, ContainerType, MAX_CONTAINER_DATA_BYTES, decode_container,
        encode_container,
    };
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::time::Duration;

    #[derive(Clone, Default)]
    struct FakeClock(Rc<Cell<Duration>>);

    impl FakeClock {
        fn advance(&self, elapsed: Duration) {
            self.0.set(self.0.get() + elapsed);
        }
    }

    impl MonotonicClock for FakeClock {
        fn now(&self) -> Duration {
            self.0.get()
        }
    }

    enum Step {
        Bytes(Duration, Vec<u8>),
    }

    struct FakeSource {
        clock: FakeClock,
        steps: VecDeque<Step>,
        timeouts: Vec<Duration>,
        modes: Vec<ExecutionMode>,
    }

    impl FakeSource {
        fn new(clock: FakeClock, steps: impl IntoIterator<Item = Step>) -> Self {
            Self {
                clock,
                steps: steps.into_iter().collect(),
                timeouts: Vec::new(),
                modes: Vec::new(),
            }
        }
    }

    impl ContainerTransferSource for FakeSource {
        fn receive(
            &mut self,
            _: usize,
            timeout: Duration,
            _: &InvocationContext,
            mode: ExecutionMode,
        ) -> Result<Vec<u8>, TransferFailure> {
            self.timeouts.push(timeout);
            self.modes.push(mode);
            match self.steps.pop_front().expect("a scripted transfer") {
                Step::Bytes(after, bytes) => {
                    self.clock.advance(after.min(timeout));
                    Ok(bytes)
                }
            }
        }
    }

    fn context(deadline: Duration, cancellation: CancellationToken) -> InvocationContext {
        InvocationContext::new(deadline, cancellation)
    }

    fn response(code: u16, transaction: u32, payload: &[u8]) -> Vec<u8> {
        encode_container(ContainerType::Response, code, transaction, payload).unwrap()
    }

    #[test]
    fn fragmented_container_and_zero_length_packet_are_assembled() {
        let clock = FakeClock::default();
        let wire = response(0x2001, 4, &[1, 2, 3, 4]);
        let split = CONTAINER_HEADER_LEN + 2;
        let mut source = FakeSource::new(
            clock.clone(),
            [
                Step::Bytes(Duration::from_millis(5), wire[..split].to_vec()),
                Step::Bytes(Duration::ZERO, Vec::new()),
                Step::Bytes(Duration::from_millis(5), wire[split..].to_vec()),
            ],
        );
        let mut read_ahead = Vec::new();

        let result = receive_container(
            &mut read_ahead,
            &mut source,
            &clock,
            &context(Duration::from_secs(30), CancellationToken::default()),
            ExecutionMode::Functional,
            64,
        )
        .unwrap();

        assert_eq!(result, wire);
        assert_eq!(source.timeouts.len(), 3);
    }

    #[test]
    fn coalesced_container_is_preserved_as_read_ahead() {
        let clock = FakeClock::default();
        let first = response(0x2001, 4, &[1]);
        let second = response(0x2001, 5, &[2, 3]);
        let mut coalesced = first.clone();
        coalesced.extend_from_slice(&second);
        let mut source = FakeSource::new(
            clock.clone(),
            [Step::Bytes(Duration::from_millis(1), coalesced)],
        );
        let mut read_ahead = Vec::new();
        let invocation = context(Duration::from_secs(30), CancellationToken::default());

        let first_result = receive_container(
            &mut read_ahead,
            &mut source,
            &clock,
            &invocation,
            ExecutionMode::Functional,
            64,
        )
        .unwrap();
        let calls_after_first = source.timeouts.len();
        let second_result = receive_container(
            &mut read_ahead,
            &mut source,
            &clock,
            &invocation,
            ExecutionMode::Functional,
            64,
        )
        .unwrap();

        assert_eq!(first_result, first);
        assert_eq!(second_result, second);
        assert_eq!(source.timeouts.len(), calls_after_first);
    }

    #[test]
    fn truncated_response_stops_after_no_progress_timeout() {
        let clock = FakeClock::default();
        let wire = response(0x2001, 4, &[1, 2, 3, 4]);
        let mut source = FakeSource::new(
            clock.clone(),
            [
                Step::Bytes(
                    Duration::from_secs(1),
                    wire[..CONTAINER_HEADER_LEN + 1].to_vec(),
                ),
                Step::Bytes(Duration::from_secs(3), Vec::new()),
                Step::Bytes(Duration::from_secs(3), Vec::new()),
            ],
        );
        let mut read_ahead = Vec::new();

        let failure = receive_container(
            &mut read_ahead,
            &mut source,
            &clock,
            &context(Duration::from_secs(30), CancellationToken::default()),
            ExecutionMode::Functional,
            64,
        )
        .unwrap_err();

        assert_eq!(failure.cause, TransferFailureCause::TransferTimeout);
        assert_eq!(source.timeouts.len(), 3);
        assert_eq!(source.timeouts[2], Duration::from_secs(2));
    }

    #[test]
    fn oversized_header_is_returned_for_protocol_rejection_without_more_reads() {
        let clock = FakeClock::default();
        let mut header = vec![0; CONTAINER_HEADER_LEN];
        let oversized = (MAX_CONTAINER_DATA_BYTES + CONTAINER_HEADER_LEN + 1) as u32;
        header[..4].copy_from_slice(&oversized.to_le_bytes());
        let mut source = FakeSource::new(clock.clone(), []);
        let mut read_ahead = header.clone();

        let result = receive_container(
            &mut read_ahead,
            &mut source,
            &clock,
            &context(Duration::from_secs(30), CancellationToken::default()),
            ExecutionMode::Functional,
            64,
        )
        .unwrap();

        assert_eq!(result, header);
        assert!(decode_container(&result).is_err());
        assert!(source.timeouts.is_empty());
    }

    #[test]
    fn cleanup_zero_length_packets_are_bounded_without_functional_deadline() {
        let clock = FakeClock::default();
        let mut source = FakeSource::new(
            clock.clone(),
            [
                Step::Bytes(Duration::from_secs(3), Vec::new()),
                Step::Bytes(Duration::from_secs(3), Vec::new()),
            ],
        );
        let mut read_ahead = Vec::new();
        let cancellation = CancellationToken::default();
        cancellation.cancel();

        let failure = receive_container(
            &mut read_ahead,
            &mut source,
            &clock,
            &context(Duration::ZERO, cancellation),
            ExecutionMode::Cleanup,
            64,
        )
        .unwrap_err();

        assert_eq!(failure.cause, TransferFailureCause::TransferTimeout);
        assert_eq!(
            source.timeouts,
            [NO_PROGRESS_TIMEOUT, Duration::from_secs(2)]
        );
        assert_eq!(
            source.modes,
            [ExecutionMode::Cleanup, ExecutionMode::Cleanup]
        );
    }
}
