//! Test-only lifecycle driver for the proposed nusb-backed adapter.
//!
//! The fake provider supplies observable outcomes. The driver owns selection,
//! cancellation, transfer settlement, session cleanup, and resource release.

use nscb::{
    CancellationHandle, DeviceAdapterError, DeviceDiscoveryContext, DeviceDiscoveryHost,
    DeviceObservation,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub const INVOCATION_DEADLINE: Duration = Duration::from_secs(60);
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(5);
pub const SETTLEMENT_OBSERVATION_THRESHOLD: Duration = Duration::from_secs(5);
pub const MAX_CONTAINER_DATA: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LifecycleStage {
    Enumerate,
    Open,
    Claim,
    OpenSession,
    DeviceInfo,
    StorageIds,
    StorageInfo,
    CloseSession,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    Device,
    Interface,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LifecycleEvent {
    StageEntered(LifecycleStage),
    ResourceAcquired(ResourceKind),
    ResourceReleased(ResourceKind),
    InterfaceClaimed(u8),
    FunctionalWorkStarted,
    TransferSubmitted {
        stage: LifecycleStage,
        timeout: Duration,
    },
    TransferCancelRequested,
    TransferTimedOut,
    TransferPending,
    SettlementThresholdExceeded,
    QualificationFailed,
    TransferTerminal(LifecycleStage),
    TransactionComplete(LifecycleStage),
    TransactionAmbiguous(LifecycleStage),
    TransactionFailed(LifecycleStage),
    ContainerDataRejected(usize),
    SessionOwned,
    SessionClosed,
    RemoteSessionUnknown,
    CancellationSignalled,
    DeadlineExpired,
    ConnectionDisconnected,
    SelectionAmbiguous,
    Contended,
    LeaseReleased,
    ReturnedContended,
    ReturnedCancelled,
    ReturnedCompleted,
    ReturnedFailed,
}

#[derive(Clone, Default)]
pub struct Trace(Arc<Mutex<Vec<LifecycleEvent>>>);

impl Trace {
    fn push(&self, event: LifecycleEvent) {
        self.0.lock().expect("trace lock poisoned").push(event);
    }

    pub fn snapshot(&self) -> Vec<LifecycleEvent> {
        self.0.lock().expect("trace lock poisoned").clone()
    }
}

#[derive(Clone, Default)]
struct TriggerPlan {
    cancel_before: Option<LifecycleStage>,
    cancel_during: Option<LifecycleStage>,
    deadline_during: Option<LifecycleStage>,
    cancel_during_transfer: Option<LifecycleStage>,
    deadline_during_transfer: Option<LifecycleStage>,
    timeout_transfer: Option<LifecycleStage>,
}

#[derive(Clone)]
pub struct LifecycleControl {
    cancelled: Arc<AtomicBool>,
    now_ms: Arc<AtomicU64>,
    trace: Trace,
    triggers: TriggerPlan,
}

impl LifecycleControl {
    fn new(trace: Trace, triggers: TriggerPlan) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            now_ms: Arc::new(AtomicU64::new(0)),
            trace,
            triggers,
        }
    }

    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.trace.push(LifecycleEvent::CancellationSignalled);
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || self.now() >= INVOCATION_DEADLINE
    }

    fn now(&self) -> Duration {
        Duration::from_millis(self.now_ms.load(Ordering::Acquire))
    }

    fn advance(&self, duration: Duration) {
        self.now_ms
            .fetch_add(duration.as_millis() as u64, Ordering::AcqRel);
    }

    fn expire(&self) {
        self.now_ms
            .store(INVOCATION_DEADLINE.as_millis() as u64, Ordering::Release);
        self.trace.push(LifecycleEvent::DeadlineExpired);
    }

    fn before_stage(&self, stage: LifecycleStage) -> bool {
        if self.triggers.cancel_before == Some(stage) {
            self.cancel();
        }
        self.is_stopped()
    }

    fn after_stage(&self, stage: LifecycleStage) {
        if self.triggers.cancel_during == Some(stage) {
            self.cancel();
        }
        if self.triggers.deadline_during == Some(stage) {
            self.expire();
        }
    }

    fn during_transfer(&self, stage: LifecycleStage) -> bool {
        if self.triggers.cancel_during_transfer == Some(stage) {
            self.cancel();
            return true;
        }
        if self.triggers.deadline_during_transfer == Some(stage) {
            self.expire();
            return true;
        }
        false
    }

    fn transfer_timeout(&self, stage: LifecycleStage) -> bool {
        if self.triggers.timeout_transfer == Some(stage) {
            self.advance(TRANSFER_TIMEOUT);
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub physical_selector: String,
    pub connection_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionResult {
    Complete,
    Ambiguous,
    Failed,
}

#[derive(Clone)]
enum SettlementMode {
    Immediate,
    AtThreshold,
    Late,
    Blocked(CompletionGate),
}

#[derive(Clone)]
pub struct CompletionGate(Arc<(Mutex<GateState>, Condvar)>);

#[derive(Default)]
struct GateState {
    waiting: bool,
    released: bool,
}

impl CompletionGate {
    pub fn new() -> Self {
        Self(Arc::new((Mutex::new(GateState::default()), Condvar::new())))
    }

    fn wait_for_release(&self) {
        let (lock, changed) = &*self.0;
        let mut state = lock.lock().expect("completion gate poisoned");
        state.waiting = true;
        changed.notify_all();
        while !state.released {
            state = changed.wait(state).expect("completion gate poisoned");
        }
    }

    pub fn wait_until_pending(&self, timeout: Duration) -> bool {
        let (lock, changed) = &*self.0;
        let state = lock.lock().expect("completion gate poisoned");
        let (state, _) = changed
            .wait_timeout_while(state, timeout, |state| !state.waiting)
            .expect("completion gate poisoned");
        state.waiting
    }

    pub fn release(&self) {
        let (lock, changed) = &*self.0;
        lock.lock().expect("completion gate poisoned").released = true;
        changed.notify_all();
    }
}

#[derive(Clone)]
pub struct Scenario {
    selector: String,
    triggers: TriggerPlan,
    candidates: Vec<Candidate>,
    failed_stage: Option<LifecycleStage>,
    responses: HashMap<LifecycleStage, TransactionResult>,
    container_sizes: HashMap<LifecycleStage, usize>,
    settlement: SettlementMode,
    disconnect_after: Option<LifecycleStage>,
    cancel_close_transfer: bool,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            selector: "switch-oled-serial-1".to_owned(),
            triggers: TriggerPlan::default(),
            candidates: vec![Candidate {
                physical_selector: "switch-oled-serial-1".to_owned(),
                connection_id: "attachment-1".to_owned(),
            }],
            failed_stage: None,
            responses: HashMap::new(),
            container_sizes: HashMap::new(),
            settlement: SettlementMode::Immediate,
            disconnect_after: None,
            cancel_close_transfer: false,
        }
    }
}

impl Scenario {
    pub fn cancel_before(mut self, stage: LifecycleStage) -> Self {
        self.triggers.cancel_before = Some(stage);
        self
    }

    pub fn cancel_during(mut self, stage: LifecycleStage) -> Self {
        self.triggers.cancel_during = Some(stage);
        self
    }

    pub fn expire_during(mut self, stage: LifecycleStage) -> Self {
        self.triggers.deadline_during = Some(stage);
        self
    }

    pub fn cancel_during_transfer(mut self, stage: LifecycleStage) -> Self {
        self.triggers.cancel_during_transfer = Some(stage);
        self
    }

    pub fn expire_during_transfer(mut self, stage: LifecycleStage) -> Self {
        self.triggers.deadline_during_transfer = Some(stage);
        self
    }

    pub fn timeout_transfer(mut self, stage: LifecycleStage) -> Self {
        self.triggers.timeout_transfer = Some(stage);
        self
    }

    pub fn fail_at(mut self, stage: LifecycleStage) -> Self {
        self.failed_stage = Some(stage);
        self
    }

    pub fn response(mut self, stage: LifecycleStage, result: TransactionResult) -> Self {
        self.responses.insert(stage, result);
        self
    }

    pub fn container_size(mut self, stage: LifecycleStage, bytes: usize) -> Self {
        self.container_sizes.insert(stage, bytes);
        self
    }

    pub fn late_settlement(mut self) -> Self {
        self.settlement = SettlementMode::Late;
        self
    }

    pub fn settlement_at_threshold(mut self) -> Self {
        self.settlement = SettlementMode::AtThreshold;
        self
    }

    pub fn blocked_settlement(mut self, gate: CompletionGate) -> Self {
        self.settlement = SettlementMode::Blocked(gate);
        self
    }

    pub fn disconnect_after(mut self, stage: LifecycleStage) -> Self {
        self.disconnect_after = Some(stage);
        self
    }

    pub fn cancel_close_transfer(mut self) -> Self {
        self.cancel_close_transfer = true;
        self
    }

    pub fn candidates(mut self, candidates: Vec<Candidate>) -> Self {
        self.candidates = candidates;
        self
    }
}

struct FakeProvider {
    scenario: Scenario,
    trace: Trace,
    connection_valid: bool,
    transfer_pending: bool,
    settlement_calls: usize,
    transfer_cancelled: bool,
    selected_connection: Option<Candidate>,
}

#[derive(Clone, Copy)]
struct TransferWait {
    pending: bool,
    timed_out: bool,
}

#[derive(Clone, Copy)]
struct TransactionObservation {
    response: TransactionResult,
    transfer_timed_out: bool,
}

impl FakeProvider {
    fn new(scenario: Scenario, trace: Trace) -> Self {
        Self {
            scenario,
            trace,
            connection_valid: true,
            transfer_pending: false,
            settlement_calls: 0,
            transfer_cancelled: false,
            selected_connection: None,
        }
    }

    fn enumerate(&mut self, control: &LifecycleControl) -> Vec<Candidate> {
        self.trace
            .push(LifecycleEvent::StageEntered(LifecycleStage::Enumerate));
        control.after_stage(LifecycleStage::Enumerate);
        if self.scenario.failed_stage == Some(LifecycleStage::Enumerate) {
            return Vec::new();
        }
        self.scenario.candidates.clone()
    }

    fn open(&mut self, candidate: &Candidate, control: &LifecycleControl) -> bool {
        self.trace
            .push(LifecycleEvent::StageEntered(LifecycleStage::Open));
        control.after_stage(LifecycleStage::Open);
        if self.scenario.failed_stage == Some(LifecycleStage::Open) {
            return false;
        }
        self.selected_connection = Some(candidate.clone());
        self.trace
            .push(LifecycleEvent::ResourceAcquired(ResourceKind::Device));
        true
    }

    fn claim(&mut self, control: &LifecycleControl) -> bool {
        self.trace
            .push(LifecycleEvent::StageEntered(LifecycleStage::Claim));
        control.after_stage(LifecycleStage::Claim);
        if self.scenario.failed_stage == Some(LifecycleStage::Claim) {
            return false;
        }
        self.trace.push(LifecycleEvent::InterfaceClaimed(3));
        self.trace
            .push(LifecycleEvent::ResourceAcquired(ResourceKind::Interface));
        true
    }

    fn wait_for_transfer(
        &mut self,
        stage: LifecycleStage,
        control: &LifecycleControl,
        cleanup: bool,
    ) -> TransferWait {
        if !cleanup && control.during_transfer(stage) {
            self.transfer_pending = true;
            self.trace.push(LifecycleEvent::TransferPending);
            return TransferWait {
                pending: true,
                timed_out: false,
            };
        }
        if cleanup && stage == LifecycleStage::CloseSession && self.scenario.cancel_close_transfer {
            self.transfer_pending = true;
            self.trace.push(LifecycleEvent::TransferPending);
            return TransferWait {
                pending: true,
                timed_out: false,
            };
        }
        if control.transfer_timeout(stage) {
            self.transfer_pending = true;
            self.trace.push(LifecycleEvent::TransferPending);
            return TransferWait {
                pending: true,
                timed_out: true,
            };
        }
        TransferWait {
            pending: false,
            timed_out: false,
        }
    }

    fn request_transfer_cancellation(&mut self) {
        self.trace.push(LifecycleEvent::TransferCancelRequested);
        self.transfer_pending = true;
        self.transfer_cancelled = true;
    }

    fn wait_for_terminal(&mut self, control: &LifecycleControl, stage: LifecycleStage) {
        self.settlement_calls += 1;
        match &self.scenario.settlement {
            SettlementMode::Immediate => {}
            SettlementMode::AtThreshold if self.settlement_calls == 1 => {
                control.advance(SETTLEMENT_OBSERVATION_THRESHOLD);
                self.trace.push(LifecycleEvent::TransferPending);
                self.transfer_pending = true;
                return;
            }
            SettlementMode::AtThreshold => {}
            SettlementMode::Late if self.settlement_calls == 1 => {
                control.advance(SETTLEMENT_OBSERVATION_THRESHOLD + Duration::from_millis(1));
                self.trace.push(LifecycleEvent::TransferPending);
                self.transfer_pending = true;
                return;
            }
            SettlementMode::Late => {}
            SettlementMode::Blocked(_gate) if self.settlement_calls == 1 => {
                control.advance(SETTLEMENT_OBSERVATION_THRESHOLD + Duration::from_millis(1));
                self.trace.push(LifecycleEvent::TransferPending);
                self.transfer_pending = true;
                return;
            }
            SettlementMode::Blocked(gate) => gate.wait_for_release(),
        }
        let _ = stage;
        self.transfer_pending = false;
    }

    fn transaction_result(&self, stage: LifecycleStage) -> TransactionResult {
        if let Some(result) = self.scenario.responses.get(&stage) {
            return *result;
        }
        if self.transfer_cancelled {
            TransactionResult::Ambiguous
        } else {
            TransactionResult::Complete
        }
    }

    fn after_transaction(&mut self, stage: LifecycleStage, control: &LifecycleControl) {
        control.after_stage(stage);
        if self.scenario.disconnect_after == Some(stage) {
            self.connection_valid = false;
            self.trace.push(LifecycleEvent::ConnectionDisconnected);
            control.cancel();
        }
    }

    fn release_resources(&mut self, interface: bool, device: bool) {
        assert!(
            !self.transfer_pending,
            "provider resources must remain owned until transfer settlement"
        );
        if interface {
            self.trace
                .push(LifecycleEvent::ResourceReleased(ResourceKind::Interface));
        }
        if device {
            self.trace
                .push(LifecycleEvent::ResourceReleased(ResourceKind::Device));
        }
    }
}

#[derive(Default)]
struct LeaseState {
    held: HashSet<String>,
}

#[derive(Clone, Default)]
pub struct LeaseCoordinator(Arc<Mutex<LeaseState>>);

impl LeaseCoordinator {
    fn try_acquire(&self, selector: &str) -> bool {
        let mut state = self.0.lock().expect("lease lock poisoned");
        state.held.insert(selector.to_owned())
    }

    fn release(&self, selector: &str) {
        self.0
            .lock()
            .expect("lease lock poisoned")
            .held
            .remove(selector);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleOutcome {
    Completed,
    Cancelled,
    Failed,
    Contended,
}

pub struct LifecycleDriver {
    coordinator: LeaseCoordinator,
}

impl Default for LifecycleDriver {
    fn default() -> Self {
        Self::new(LeaseCoordinator::default())
    }
}

impl LifecycleDriver {
    pub fn new(coordinator: LeaseCoordinator) -> Self {
        Self { coordinator }
    }

    pub fn run(&self, scenario: Scenario) -> (LifecycleOutcome, Trace) {
        let trace = Trace::default();
        let outcome = self.run_observed(scenario, trace.clone());
        (outcome, trace)
    }

    pub fn run_observed(&self, scenario: Scenario, trace: Trace) -> LifecycleOutcome {
        let control = LifecycleControl::new(trace.clone(), scenario.triggers.clone());
        let selector = scenario.selector.clone();
        if !self.coordinator.try_acquire(&selector) {
            trace.push(LifecycleEvent::Contended);
            trace.push(LifecycleEvent::ReturnedContended);
            return LifecycleOutcome::Contended;
        }

        let mut provider = FakeProvider::new(scenario, trace.clone());
        let mut has_device = false;
        let mut has_interface = false;
        let outcome = self.execute(&mut provider, &control, &mut has_device, &mut has_interface);

        provider.release_resources(has_interface, has_device);
        self.coordinator.release(&selector);
        trace.push(LifecycleEvent::LeaseReleased);
        trace.push(match outcome {
            LifecycleOutcome::Cancelled => LifecycleEvent::ReturnedCancelled,
            LifecycleOutcome::Completed => LifecycleEvent::ReturnedCompleted,
            LifecycleOutcome::Failed => LifecycleEvent::ReturnedFailed,
            LifecycleOutcome::Contended => LifecycleEvent::ReturnedContended,
        });
        outcome
    }

    fn execute(
        &self,
        provider: &mut FakeProvider,
        control: &LifecycleControl,
        has_device: &mut bool,
        has_interface: &mut bool,
    ) -> LifecycleOutcome {
        if control.before_stage(LifecycleStage::Enumerate) {
            return LifecycleOutcome::Cancelled;
        }
        let candidates = provider.enumerate(control);
        if control.is_stopped() {
            return LifecycleOutcome::Cancelled;
        }
        let matches: Vec<_> = candidates
            .into_iter()
            .filter(|candidate| candidate.physical_selector == provider.scenario.selector)
            .collect();
        if matches.len() != 1 {
            if matches.len() > 1 {
                provider.trace.push(LifecycleEvent::SelectionAmbiguous);
            }
            return LifecycleOutcome::Failed;
        }
        let candidate = matches[0].clone();

        if control.before_stage(LifecycleStage::Open) {
            return LifecycleOutcome::Cancelled;
        }
        if !provider.open(&candidate, control) {
            return LifecycleOutcome::Failed;
        }
        *has_device = true;
        if control.is_stopped() {
            return LifecycleOutcome::Cancelled;
        }

        if control.before_stage(LifecycleStage::Claim) {
            return LifecycleOutcome::Cancelled;
        }
        if !provider.claim(control) {
            return LifecycleOutcome::Failed;
        }
        *has_interface = true;
        if control.is_stopped() {
            return LifecycleOutcome::Cancelled;
        }

        let mut session_owned = false;
        let remote_session_unknown = false;
        let mut last_transaction_complete = false;
        for stage in [
            LifecycleStage::OpenSession,
            LifecycleStage::DeviceInfo,
            LifecycleStage::StorageIds,
            LifecycleStage::StorageInfo,
        ] {
            if control.before_stage(stage) {
                self.settle_after_cancellation(
                    provider,
                    control,
                    session_owned,
                    remote_session_unknown,
                    last_transaction_complete,
                );
                return LifecycleOutcome::Cancelled;
            }
            let observation = Self::transact(provider, control, stage, false);
            let result = observation.response;
            last_transaction_complete = result == TransactionResult::Complete;
            match result {
                TransactionResult::Complete => {
                    provider
                        .trace
                        .push(LifecycleEvent::TransactionComplete(stage));
                    if stage == LifecycleStage::OpenSession {
                        session_owned = true;
                        provider.trace.push(LifecycleEvent::SessionOwned);
                    }
                }
                TransactionResult::Ambiguous => {
                    provider
                        .trace
                        .push(LifecycleEvent::TransactionAmbiguous(stage));
                    provider.trace.push(LifecycleEvent::RemoteSessionUnknown);
                    return if control.is_stopped() {
                        LifecycleOutcome::Cancelled
                    } else {
                        LifecycleOutcome::Failed
                    };
                }
                TransactionResult::Failed => {
                    provider
                        .trace
                        .push(LifecycleEvent::TransactionFailed(stage));
                    if session_owned {
                        provider.trace.push(LifecycleEvent::RemoteSessionUnknown);
                    }
                    return if control.is_stopped() {
                        LifecycleOutcome::Cancelled
                    } else {
                        LifecycleOutcome::Failed
                    };
                }
            }

            if provider
                .scenario
                .container_sizes
                .get(&stage)
                .is_some_and(|size| *size > MAX_CONTAINER_DATA)
            {
                let size = provider.scenario.container_sizes[&stage];
                provider
                    .trace
                    .push(LifecycleEvent::ContainerDataRejected(size));
                if session_owned && last_transaction_complete && provider.connection_valid {
                    let close =
                        Self::transact(provider, control, LifecycleStage::CloseSession, true);
                    if close.response == TransactionResult::Complete {
                        provider.trace.push(LifecycleEvent::SessionClosed);
                    }
                }
                return LifecycleOutcome::Failed;
            }

            if control.is_stopped() {
                self.settle_after_cancellation(
                    provider,
                    control,
                    session_owned,
                    remote_session_unknown,
                    last_transaction_complete,
                );
                return LifecycleOutcome::Cancelled;
            }
            if observation.transfer_timed_out {
                self.settle_after_cancellation(
                    provider,
                    control,
                    session_owned,
                    remote_session_unknown,
                    last_transaction_complete,
                );
                return LifecycleOutcome::Failed;
            }
            if !provider.connection_valid {
                if session_owned {
                    provider.trace.push(LifecycleEvent::RemoteSessionUnknown);
                }
                return LifecycleOutcome::Failed;
            }
        }

        if control.before_stage(LifecycleStage::CloseSession) {
            self.settle_after_cancellation(
                provider,
                control,
                session_owned,
                remote_session_unknown,
                last_transaction_complete,
            );
            return LifecycleOutcome::Cancelled;
        }
        let close = Self::transact(provider, control, LifecycleStage::CloseSession, false);
        match close.response {
            TransactionResult::Complete => {
                provider.trace.push(LifecycleEvent::SessionClosed);
                if control.is_stopped() {
                    LifecycleOutcome::Cancelled
                } else if close.transfer_timed_out {
                    LifecycleOutcome::Failed
                } else {
                    LifecycleOutcome::Completed
                }
            }
            TransactionResult::Ambiguous | TransactionResult::Failed => {
                provider.trace.push(LifecycleEvent::RemoteSessionUnknown);
                if control.is_stopped() {
                    LifecycleOutcome::Cancelled
                } else {
                    LifecycleOutcome::Failed
                }
            }
        }
    }

    fn transact(
        provider: &mut FakeProvider,
        control: &LifecycleControl,
        stage: LifecycleStage,
        cleanup: bool,
    ) -> TransactionObservation {
        if !cleanup {
            provider.trace.push(LifecycleEvent::FunctionalWorkStarted);
        }
        provider.trace.push(LifecycleEvent::TransferSubmitted {
            stage,
            timeout: TRANSFER_TIMEOUT,
        });
        provider.transfer_pending = false;
        provider.settlement_calls = 0;
        provider.transfer_cancelled = false;

        let wait = provider.wait_for_transfer(stage, control, cleanup);
        if wait.pending {
            let cancellation_started_at = control.now();
            provider.request_transfer_cancellation();
            let mut threshold_exceeded = false;
            loop {
                provider.wait_for_terminal(control, stage);
                if provider.transfer_pending {
                    if !threshold_exceeded
                        && control.now().saturating_sub(cancellation_started_at)
                            > SETTLEMENT_OBSERVATION_THRESHOLD
                    {
                        provider
                            .trace
                            .push(LifecycleEvent::SettlementThresholdExceeded);
                        provider.trace.push(LifecycleEvent::QualificationFailed);
                        threshold_exceeded = true;
                    }
                    continue;
                }
                break;
            }
        }
        provider.trace.push(LifecycleEvent::TransferTerminal(stage));
        if wait.timed_out {
            provider.trace.push(LifecycleEvent::TransferTimedOut);
        }
        let result = provider.transaction_result(stage);
        provider.after_transaction(stage, control);
        TransactionObservation {
            response: result,
            transfer_timed_out: wait.timed_out,
        }
    }

    fn settle_after_cancellation(
        &self,
        provider: &mut FakeProvider,
        control: &LifecycleControl,
        session_owned: bool,
        remote_session_unknown: bool,
        last_transaction_complete: bool,
    ) {
        if session_owned
            && !remote_session_unknown
            && last_transaction_complete
            && !provider.transfer_pending
            && provider.connection_valid
        {
            let result = Self::transact(provider, control, LifecycleStage::CloseSession, true);
            if result.response == TransactionResult::Complete {
                provider.trace.push(LifecycleEvent::SessionClosed);
            } else {
                provider.trace.push(LifecycleEvent::RemoteSessionUnknown);
            }
        } else if session_owned && !remote_session_unknown {
            provider.trace.push(LifecycleEvent::RemoteSessionUnknown);
        }
    }
}

/// Test host for checking Engine's cancellation result after host cleanup.
pub struct LifecycleHost {
    stage: LifecycleStage,
    cancellation: CancellationHandle,
    trace: Trace,
}

impl LifecycleHost {
    pub fn cancelled_at(stage: LifecycleStage, cancellation: CancellationHandle) -> (Self, Trace) {
        let trace = Trace::default();
        (
            Self {
                stage,
                cancellation,
                trace: trace.clone(),
            },
            trace,
        )
    }
}

impl DeviceDiscoveryHost for LifecycleHost {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        Ok(Vec::new())
    }

    fn discover_with_context(
        &self,
        context: &DeviceDiscoveryContext<'_>,
    ) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        self.trace
            .push(LifecycleEvent::StageEntered(LifecycleStage::Enumerate));
        let device = matches!(self.stage, LifecycleStage::Claim).then(|| {
            self.trace
                .push(LifecycleEvent::ResourceAcquired(ResourceKind::Device));
        });
        let interface = matches!(self.stage, LifecycleStage::Claim).then(|| {
            self.trace
                .push(LifecycleEvent::ResourceAcquired(ResourceKind::Interface));
        });
        self.cancellation.cancel();
        if interface.is_some() {
            self.trace
                .push(LifecycleEvent::ResourceReleased(ResourceKind::Interface));
        }
        if device.is_some() {
            self.trace
                .push(LifecycleEvent::ResourceReleased(ResourceKind::Device));
        }
        let _ = context.is_cancelled();
        Ok(Vec::new())
    }
}
