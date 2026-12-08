use nusb_mtp_qualification::lifecycle::{
    CancellationToken, InvocationContext, MtpIo, ProbeFailureKind, SessionState, Settlement,
    TransactionState, TransferFailure, TransferFailureCause, TransferStatus, execute_probe,
};
use nusb_mtp_qualification::profile::{DeviceProfile, parse_profile};
use nusb_mtp_qualification::protocol::{
    ContainerType, OP_CLOSE_SESSION, OP_GET_DEVICE_INFO, OP_GET_STORAGE_IDS, OP_GET_STORAGE_INFO,
    OP_OPEN_SESSION, RESPONSE_OK, decode_container, encode_container,
};
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::Duration;

const PROFILE_TEXT: &str = "\
vendor_id=0x057e
product_id=0x201d
serial_utf8_hex=53455249414c
interface_number=0
alternate_setting=0
bulk_in_endpoint=0x81
bulk_out_endpoint=0x02
sd_card_description_utf8_hex=53442043617264
sd_card_volume_identifier_utf8_hex=
";

fn profile() -> DeviceProfile {
    parse_profile(PROFILE_TEXT).unwrap()
}

struct FakeChannel {
    incoming: VecDeque<Result<Vec<u8>, TransferFailure>>,
    sent: Vec<Vec<u8>>,
    last_operation: Option<u16>,
    connection_valid: bool,
    cancel_after_open_response: Option<CancellationToken>,
    cancel_after_close_response: Option<CancellationToken>,
    cancel_on_connection_check: Option<CancellationToken>,
    advance_on_open_response: Option<(ManualClock, Duration)>,
    advance_on_close_response: Option<(ManualClock, Duration)>,
    connection_checks: usize,
}

impl FakeChannel {
    fn new(incoming: impl IntoIterator<Item = Result<Vec<u8>, TransferFailure>>) -> Self {
        Self {
            incoming: incoming.into_iter().collect(),
            sent: Vec::new(),
            last_operation: None,
            connection_valid: true,
            cancel_after_open_response: None,
            cancel_after_close_response: None,
            cancel_on_connection_check: None,
            advance_on_open_response: None,
            advance_on_close_response: None,
            connection_checks: 0,
        }
    }

    fn command_operations(&self) -> Vec<u16> {
        self.sent
            .iter()
            .map(|bytes| decode_container(bytes).unwrap().code)
            .collect()
    }
}

impl MtpIo for FakeChannel {
    fn send_out(
        &mut self,
        bytes: &[u8],
        _: &InvocationContext,
        _: nusb_mtp_qualification::lifecycle::ExecutionMode,
    ) -> Result<(), TransferFailure> {
        let command = decode_container(bytes).unwrap();
        assert_eq!(command.container_type, ContainerType::Command);
        self.last_operation = Some(command.code);
        self.sent.push(bytes.to_vec());
        Ok(())
    }

    fn receive_container(
        &mut self,
        _: &InvocationContext,
        _: nusb_mtp_qualification::lifecycle::ExecutionMode,
    ) -> Result<Vec<u8>, TransferFailure> {
        let result = self
            .incoming
            .pop_front()
            .expect("scripted inbound container");
        if result.is_ok() && self.last_operation == Some(OP_OPEN_SESSION) {
            if let Some(cancellation) = self.cancel_after_open_response.take() {
                cancellation.cancel();
            }
            if let Some((clock, target)) = self.advance_on_open_response.take() {
                clock.set(target);
            }
        }
        if result.is_ok() && self.last_operation == Some(OP_CLOSE_SESSION) {
            if let Some(cancellation) = self.cancel_after_close_response.take() {
                cancellation.cancel();
            }
            if let Some((clock, target)) = self.advance_on_close_response.take() {
                clock.set(target);
            }
        }
        result
    }

    fn connection_valid(&mut self) -> bool {
        self.connection_checks += 1;
        if let Some(cancellation) = self.cancel_on_connection_check.take() {
            cancellation.cancel();
        }
        self.connection_valid
    }
}

#[test]
fn successful_probe_uses_only_authorized_operations_and_profile_mapped_sd_storage() {
    let mut channel = FakeChannel::new(successful_script(true));
    let report = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), CancellationToken::default()),
        &TestClock,
    )
    .unwrap();

    assert_eq!(report.sd_card_capacity_bytes, 200);
    assert_eq!(report.sd_card_free_space_bytes, 50);
    assert_eq!(report.session_state, SessionState::Closed);
    assert_eq!(
        channel.command_operations(),
        [
            OP_GET_DEVICE_INFO,
            OP_OPEN_SESSION,
            OP_GET_STORAGE_IDS,
            OP_GET_STORAGE_INFO,
            OP_GET_STORAGE_INFO,
            OP_CLOSE_SESSION,
        ]
    );
    assert_eq!(command_transaction_ids(&channel), [0, 0, 1, 2, 3, 4]);
}

#[test]
fn ambiguous_open_session_is_unknown_and_is_never_closed() {
    let mut incoming = device_info_exchange();
    incoming.push(Err(transfer_failure(
        TransferFailureCause::TransferTimeout,
        true,
    )));
    let mut channel = FakeChannel::new(incoming);

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), CancellationToken::default()),
        &TestClock,
    )
    .unwrap_err();

    assert_eq!(failure.session_state, SessionState::Unknown);
    assert_eq!(failure.transaction_state, TransactionState::Unknown);
    assert!(!failure.close_attempted);
    assert_eq!(
        channel.command_operations(),
        [OP_GET_DEVICE_INFO, OP_OPEN_SESSION]
    );
}

#[test]
fn transaction_mismatch_after_open_prevents_close() {
    let mut incoming = device_info_exchange();
    incoming.push(Ok(response(OP_OPEN_SESSION, 0, RESPONSE_OK)));
    incoming.push(Ok(data(OP_GET_STORAGE_IDS, 2, &storage_ids(&[11]))));
    incoming.push(Ok(response(OP_GET_STORAGE_IDS, 99, RESPONSE_OK)));
    let mut channel = FakeChannel::new(incoming);

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), CancellationToken::default()),
        &TestClock,
    )
    .unwrap_err();

    assert_eq!(failure.session_state, SessionState::Unknown);
    assert_eq!(failure.transaction_state, TransactionState::Unknown);
    assert!(!failure.close_attempted);
    assert_eq!(
        channel.command_operations(),
        [OP_GET_DEVICE_INFO, OP_OPEN_SESSION, OP_GET_STORAGE_IDS]
    );
}

#[test]
fn cancellation_after_positive_open_closes_once_before_returning() {
    let cancellation = CancellationToken::default();
    let mut channel = FakeChannel::new([
        Ok(data(OP_GET_DEVICE_INFO, 0, &device_info_payload())),
        Ok(response(OP_GET_DEVICE_INFO, 0, RESPONSE_OK)),
        Ok(response(OP_OPEN_SESSION, 0, RESPONSE_OK)),
        Ok(response(OP_CLOSE_SESSION, 1, RESPONSE_OK)),
    ]);
    channel.cancel_after_open_response = Some(cancellation.clone());

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), cancellation),
        &TestClock,
    )
    .unwrap_err();

    assert_eq!(failure.kind, ProbeFailureKind::CallerCancelled);
    assert_eq!(failure.session_state, SessionState::Closed);
    assert_eq!(failure.transaction_state, TransactionState::Complete);
    assert!(failure.close_attempted);
    assert_eq!(
        channel.command_operations(),
        [OP_GET_DEVICE_INFO, OP_OPEN_SESSION, OP_CLOSE_SESSION]
    );
}

#[test]
fn deadline_after_positive_open_preserves_ownership_for_cleanup() {
    let clock = ManualClock::default();
    let mut channel = FakeChannel::new([
        Ok(data(OP_GET_DEVICE_INFO, 0, &device_info_payload())),
        Ok(response(OP_GET_DEVICE_INFO, 0, RESPONSE_OK)),
        Ok(response(OP_OPEN_SESSION, 0, RESPONSE_OK)),
        Ok(response(OP_CLOSE_SESSION, 1, RESPONSE_OK)),
    ]);
    channel.advance_on_open_response = Some((clock.clone(), Duration::from_secs(2)));

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(2), CancellationToken::default()),
        &clock,
    )
    .unwrap_err();

    assert_eq!(failure.kind, ProbeFailureKind::InvocationDeadline);
    assert_eq!(failure.session_state, SessionState::Closed);
    assert_eq!(failure.transaction_state, TransactionState::Complete);
    assert!(failure.close_attempted);
    assert_eq!(
        channel.command_operations(),
        [OP_GET_DEVICE_INFO, OP_OPEN_SESSION, OP_CLOSE_SESSION]
    );
}

#[test]
fn cancellation_during_connection_validation_still_closes_owned_session() {
    let cancellation = CancellationToken::default();
    let mut channel = FakeChannel::new(successful_script(true));
    channel.cancel_on_connection_check = Some(cancellation.clone());

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), cancellation),
        &TestClock,
    )
    .unwrap_err();

    assert_eq!(failure.kind, ProbeFailureKind::CallerCancelled);
    assert_eq!(failure.session_state, SessionState::Closed);
    assert!(failure.close_attempted);
    assert_eq!(channel.command_operations().last(), Some(&OP_CLOSE_SESSION));
}

#[test]
fn cancellation_after_successful_close_returns_cancelled_with_closed_session() {
    let cancellation = CancellationToken::default();
    let mut channel = FakeChannel::new(successful_script(true));
    channel.cancel_after_close_response = Some(cancellation.clone());

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), cancellation),
        &TestClock,
    )
    .unwrap_err();

    assert_eq!(failure.kind, ProbeFailureKind::CallerCancelled);
    assert_eq!(failure.session_state, SessionState::Closed);
    assert!(failure.close_attempted);
    assert_eq!(channel.command_operations().last(), Some(&OP_CLOSE_SESSION));
}

#[test]
fn deadline_during_successful_close_returns_expired_with_closed_session() {
    let clock = ManualClock::default();
    let mut channel = FakeChannel::new(successful_script(true));
    channel.advance_on_close_response = Some((clock.clone(), Duration::from_secs(2)));

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(2), CancellationToken::default()),
        &clock,
    )
    .unwrap_err();

    assert_eq!(failure.kind, ProbeFailureKind::InvocationDeadline);
    assert_eq!(failure.session_state, SessionState::Closed);
    assert!(failure.close_attempted);
    assert_eq!(channel.command_operations().last(), Some(&OP_CLOSE_SESSION));
}

#[test]
fn close_failure_leaves_remote_session_state_unknown_without_retry() {
    let mut incoming = successful_script(true);
    incoming.pop();
    incoming.push(Err(transfer_failure(
        TransferFailureCause::TransferTimeout,
        true,
    )));
    let mut channel = FakeChannel::new(incoming);

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), CancellationToken::default()),
        &TestClock,
    )
    .unwrap_err();

    assert_eq!(failure.kind, ProbeFailureKind::CleanupFailed);
    assert_eq!(failure.session_state, SessionState::Unknown);
    assert_eq!(failure.transaction_state, TransactionState::Unknown);
    assert!(failure.close_attempted);
    assert_eq!(
        channel
            .command_operations()
            .iter()
            .filter(|operation| **operation == OP_CLOSE_SESSION)
            .count(),
        1
    );
}

#[test]
fn connection_loss_during_cleanup_skips_close_and_marks_unknown() {
    let mut channel = FakeChannel::new(successful_script(true));
    channel.connection_valid = false;

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), CancellationToken::default()),
        &TestClock,
    )
    .unwrap_err();

    assert_eq!(failure.kind, ProbeFailureKind::ConnectionInvalid);
    assert_eq!(failure.session_state, SessionState::Unknown);
    assert!(!failure.close_attempted);
    assert!(!channel.command_operations().contains(&OP_CLOSE_SESSION));
}

#[test]
fn probe_records_cancellation_only_after_cancelled_terminal_completion() {
    let mut incoming = device_info_exchange();
    incoming.push(Err(TransferFailure {
        cause: TransferFailureCause::CallerCancelled,
        settlement: Some(Settlement {
            elapsed: Duration::from_millis(250),
            within_threshold: true,
            cancellation_requested_against_pending: true,
            terminal_status: Some(TransferStatus::Cancelled),
        }),
        submitted: true,
    }));
    let mut channel = FakeChannel::new(incoming);

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), CancellationToken::default()),
        &TestClock,
    )
    .unwrap_err();

    assert_eq!(failure.kind, ProbeFailureKind::CallerCancelled);
    assert!(failure.cancelled_transfer_settled);
    assert!(!failure.settlement_threshold_exceeded);
}

#[test]
fn cancelled_terminal_without_cancel_request_is_not_a_cancellation_trial_pass() {
    let mut incoming = device_info_exchange();
    incoming.push(Err(TransferFailure {
        cause: TransferFailureCause::CallerCancelled,
        settlement: Some(Settlement {
            elapsed: Duration::from_millis(100),
            within_threshold: true,
            cancellation_requested_against_pending: false,
            terminal_status: Some(TransferStatus::Cancelled),
        }),
        submitted: true,
    }));
    let mut channel = FakeChannel::new(incoming);

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), CancellationToken::default()),
        &TestClock,
    )
    .unwrap_err();

    assert_eq!(failure.kind, ProbeFailureKind::CallerCancelled);
    assert!(!failure.cancelled_transfer_settled);
}

#[test]
fn threshold_failure_remains_fail_even_when_cancelled_transfer_eventually_settles() {
    let mut incoming = device_info_exchange();
    incoming.push(Err(TransferFailure {
        cause: TransferFailureCause::CallerCancelled,
        settlement: Some(Settlement {
            elapsed: Duration::from_millis(5_001),
            within_threshold: false,
            cancellation_requested_against_pending: true,
            terminal_status: Some(TransferStatus::Cancelled),
        }),
        submitted: true,
    }));
    let mut channel = FakeChannel::new(incoming);

    let failure = execute_probe(
        &mut channel,
        &profile(),
        &InvocationContext::new(Duration::from_secs(60), CancellationToken::default()),
        &TestClock,
    )
    .unwrap_err();

    assert!(failure.settlement_threshold_exceeded);
    assert!(!failure.cancelled_transfer_settled);
}

#[derive(Default)]
struct TestClock;

impl nusb_mtp_qualification::lifecycle::MonotonicClock for TestClock {
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

#[derive(Clone, Default)]
struct ManualClock(Rc<Cell<Duration>>);

impl ManualClock {
    fn set(&self, value: Duration) {
        self.0.set(value);
    }
}

impl nusb_mtp_qualification::lifecycle::MonotonicClock for ManualClock {
    fn now(&self) -> Duration {
        self.0.get()
    }
}

fn successful_script(include_close: bool) -> Vec<Result<Vec<u8>, TransferFailure>> {
    let mut incoming = device_info_exchange();
    incoming.push(Ok(response(OP_OPEN_SESSION, 0, RESPONSE_OK)));
    incoming.push(Ok(data(OP_GET_STORAGE_IDS, 1, &storage_ids(&[22, 11]))));
    incoming.push(Ok(response(OP_GET_STORAGE_IDS, 1, RESPONSE_OK)));
    incoming.push(Ok(data(
        OP_GET_STORAGE_INFO,
        2,
        &storage_info("System", 100),
    )));
    incoming.push(Ok(response(OP_GET_STORAGE_INFO, 2, RESPONSE_OK)));
    incoming.push(Ok(data(
        OP_GET_STORAGE_INFO,
        3,
        &storage_info("SD Card", 200),
    )));
    incoming.push(Ok(response(OP_GET_STORAGE_INFO, 3, RESPONSE_OK)));
    if include_close {
        incoming.push(Ok(response(OP_CLOSE_SESSION, 4, RESPONSE_OK)));
    }
    incoming
}

fn device_info_exchange() -> Vec<Result<Vec<u8>, TransferFailure>> {
    vec![
        Ok(data(OP_GET_DEVICE_INFO, 0, &device_info_payload())),
        Ok(response(OP_GET_DEVICE_INFO, 0, RESPONSE_OK)),
    ]
}

fn device_info_payload() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&100_u16.to_le_bytes());
    payload.extend_from_slice(&0_u32.to_le_bytes());
    payload.extend_from_slice(&100_u16.to_le_bytes());
    append_string(&mut payload, "");
    payload.extend_from_slice(&0_u16.to_le_bytes());
    append_u16_array(
        &mut payload,
        &[
            OP_GET_DEVICE_INFO,
            OP_OPEN_SESSION,
            OP_CLOSE_SESSION,
            OP_GET_STORAGE_IDS,
            OP_GET_STORAGE_INFO,
        ],
    );
    for _ in 0..4 {
        append_u16_array(&mut payload, &[]);
    }
    for _ in 0..4 {
        append_string(&mut payload, "");
    }
    payload
}

fn storage_ids(ids: &[u32]) -> Vec<u8> {
    let mut payload = (ids.len() as u32).to_le_bytes().to_vec();
    for id in ids {
        payload.extend_from_slice(&id.to_le_bytes());
    }
    payload
}

fn storage_info(description: &str, capacity: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&3_u16.to_le_bytes());
    payload.extend_from_slice(&2_u16.to_le_bytes());
    payload.extend_from_slice(&0_u16.to_le_bytes());
    payload.extend_from_slice(&capacity.to_le_bytes());
    payload.extend_from_slice(&(capacity / 4).to_le_bytes());
    payload.extend_from_slice(&10_u32.to_le_bytes());
    append_string(&mut payload, description);
    append_string(&mut payload, "");
    payload
}

fn append_string(payload: &mut Vec<u8>, value: &str) {
    if value.is_empty() {
        payload.push(0);
        return;
    }
    let units: Vec<u16> = value.encode_utf16().chain([0]).collect();
    payload.push(units.len() as u8);
    for unit in units {
        payload.extend_from_slice(&unit.to_le_bytes());
    }
}

fn append_u16_array(payload: &mut Vec<u8>, items: &[u16]) {
    payload.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        payload.extend_from_slice(&item.to_le_bytes());
    }
}

fn data(operation: u16, transaction: u32, payload: &[u8]) -> Vec<u8> {
    encode_container(ContainerType::Data, operation, transaction, payload).unwrap()
}

fn response(operation: u16, transaction: u32, response_code: u16) -> Vec<u8> {
    let _ = operation;
    encode_container(ContainerType::Response, response_code, transaction, &[]).unwrap()
}

fn command_transaction_ids(channel: &FakeChannel) -> Vec<u32> {
    channel
        .sent
        .iter()
        .map(|bytes| decode_container(bytes).unwrap().transaction_id)
        .collect()
}

fn transfer_failure(cause: TransferFailureCause, submitted: bool) -> TransferFailure {
    TransferFailure {
        cause,
        submitted,
        settlement: None,
    }
}
