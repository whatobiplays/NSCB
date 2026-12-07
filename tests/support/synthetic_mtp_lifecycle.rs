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
    AcquisitionReturned {
        stage: LifecycleStage,
        succeeded: bool,
    },
    ResourceAcquired(ResourceKind),
    ResourceReleased(ResourceKind),
    InterfaceClaimed(u8),
    FunctionalWorkStarted,
    TransferSubmitted {
        stage: LifecycleStage,
        timeout: Duration,
    },
    TransferCancelRequested,
    TransferCancellationReason(TransferCancelReason),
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
    InterfaceBusy,
    CompetingInterfaceHolderActive,
    Contended,
    LeaseReleased,
    ReturnedContended,
    ReturnedInterfaceBusy,
    ReturnedDisconnected,
    ReturnedCancelled,
    ReturnedCompleted,
    ReturnedFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferCancelReason {
    CallerCancellation,
    Deadline,
    Disconnect,
    TransferTimeout,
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
    cancel_after_pending: Option<(LifecycleStage, usize)>,
    deadline_after_pending: Option<(LifecycleStage, usize)>,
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
    pub fn new(trace: Trace) -> Self {
        Self::with_triggers(trace, TriggerPlan::default())
    }

    fn with_triggers(trace: Trace, triggers: TriggerPlan) -> Self {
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

    pub fn expire_deadline(&self) {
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
            self.expire_deadline();
        }
    }

    fn after_transfer_submission(&self, stage: LifecycleStage) {
        if self.triggers.cancel_during_transfer == Some(stage) {
            self.cancel();
        }
        if self.triggers.deadline_during_transfer == Some(stage) {
            self.expire_deadline();
        }
    }

    fn after_pending_observation(&self, stage: LifecycleStage, observation: usize) {
        if self.triggers.cancel_after_pending == Some((stage, observation)) {
            self.cancel();
        }
        if self.triggers.deadline_after_pending == Some((stage, observation)) {
            self.expire_deadline();
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn is_expired(&self) -> bool {
        self.now() >= INVOCATION_DEADLINE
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
    LateTerminal,
    Blocked(LifecycleGate),
}

#[derive(Clone)]
pub struct LifecycleGate(Arc<(Mutex<GateState>, Condvar)>);

#[derive(Default)]
struct GateState {
    waiting: bool,
    released: bool,
}

impl LifecycleGate {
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

    pub fn wait_until_blocked(&self, timeout: Duration) -> bool {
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
    disconnect_during_transfer: Option<LifecycleStage>,
    busy_interface: bool,
    acquisition_gates: HashMap<LifecycleStage, LifecycleGate>,
    submission_gates: HashMap<LifecycleStage, LifecycleGate>,
    transfer_gates: HashMap<LifecycleStage, LifecycleGate>,
    pending_transfers: HashSet<LifecycleStage>,
    pending_observations: HashMap<LifecycleStage, usize>,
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
            disconnect_during_transfer: None,
            busy_interface: false,
            acquisition_gates: HashMap::new(),
            submission_gates: HashMap::new(),
            transfer_gates: HashMap::new(),
            pending_transfers: HashSet::new(),
            pending_observations: HashMap::new(),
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
        self.pending_transfers.insert(stage);
        self
    }

    /// Signals caller cancellation after the selected transfer reaches the configured
    /// number of pending polls.
    pub fn cancel_after_pending_observations(
        mut self,
        stage: LifecycleStage,
        observations: usize,
    ) -> Self {
        self.triggers.cancel_after_pending = Some((stage, observations));
        self
    }

    pub fn expire_during_transfer(mut self, stage: LifecycleStage) -> Self {
        self.triggers.deadline_during_transfer = Some(stage);
        self.pending_transfers.insert(stage);
        self
    }

    /// Expires the invocation deadline after the selected transfer reaches the
    /// configured number of pending polls.
    pub fn expire_after_pending_observations(
        mut self,
        stage: LifecycleStage,
        observations: usize,
    ) -> Self {
        self.triggers.deadline_after_pending = Some((stage, observations));
        self
    }

    pub fn timeout_transfer(mut self, stage: LifecycleStage) -> Self {
        self.triggers.timeout_transfer = Some(stage);
        self.pending_transfers.insert(stage);
        self
    }

    /// Configures how many pending polls the fake provider returns before its next result.
    pub fn pending_observations(mut self, stage: LifecycleStage, observations: usize) -> Self {
        self.pending_observations.insert(stage, observations);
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
        self.settlement = SettlementMode::LateTerminal;
        self
    }

    pub fn settlement_at_threshold(mut self) -> Self {
        self.settlement = SettlementMode::AtThreshold;
        self
    }

    pub fn blocked_settlement(mut self, gate: LifecycleGate) -> Self {
        self.settlement = SettlementMode::Blocked(gate);
        self
    }

    pub fn disconnect_during_transfer(mut self, stage: LifecycleStage) -> Self {
        self.disconnect_during_transfer = Some(stage);
        self.pending_transfers.insert(stage);
        self
    }

    pub fn busy_interface(mut self) -> Self {
        self.busy_interface = true;
        self
    }

    pub fn gate_acquisition(mut self, stage: LifecycleStage, gate: LifecycleGate) -> Self {
        self.acquisition_gates.insert(stage, gate);
        self
    }

    /// Pauses one operation before submission so a test can signal cancellation at that boundary.
    pub fn gate_transfer_submission(mut self, stage: LifecycleStage, gate: LifecycleGate) -> Self {
        self.submission_gates.insert(stage, gate);
        self
    }

    pub fn gate_transfer(mut self, stage: LifecycleStage, gate: LifecycleGate) -> Self {
        self.transfer_gates.insert(stage, gate);
        self.pending_transfers.insert(stage);
        self
    }

    fn wait_at_acquisition(&self, stage: LifecycleStage) {
        if let Some(gate) = self.acquisition_gates.get(&stage) {
            gate.wait_for_release();
        }
    }

    fn wait_at_transfer_submission(&self, stage: LifecycleStage) {
        if let Some(gate) = self.submission_gates.get(&stage) {
            gate.wait_for_release();
        }
    }

    fn wait_at_transfer(&self, stage: LifecycleStage) {
        if let Some(gate) = self.transfer_gates.get(&stage) {
            gate.wait_for_release();
        }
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
    transfer_observations: HashMap<LifecycleStage, usize>,
    settlement_calls: usize,
    transfer_cancelled: bool,
    selected_connection: Option<Candidate>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClaimResult {
    Claimed,
    Busy,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SessionState {
    NotOwned,
    Owned,
    Unknown,
    Closed,
}

#[derive(Clone, Copy)]
struct TransferWait {
    pending: bool,
    timed_out: bool,
    disconnected: bool,
    observation: usize,
}

#[derive(Clone, Copy)]
struct TransactionObservation {
    response: Option<TransactionResult>,
    transfer_timed_out: bool,
}

impl FakeProvider {
    fn new(scenario: Scenario, trace: Trace) -> Self {
        Self {
            scenario,
            trace,
            connection_valid: true,
            transfer_pending: false,
            transfer_observations: HashMap::new(),
            settlement_calls: 0,
            transfer_cancelled: false,
            selected_connection: None,
        }
    }

    fn enumerate(&mut self) -> Vec<Candidate> {
        self.trace
            .push(LifecycleEvent::StageEntered(LifecycleStage::Enumerate));
        self.scenario.wait_at_acquisition(LifecycleStage::Enumerate);
        let succeeded = self.scenario.failed_stage != Some(LifecycleStage::Enumerate);
        let candidates = if succeeded {
            self.scenario.candidates.clone()
        } else {
            Vec::new()
        };
        self.trace.push(LifecycleEvent::AcquisitionReturned {
            stage: LifecycleStage::Enumerate,
            succeeded,
        });
        candidates
    }

    fn open(&mut self, candidate: &Candidate) -> bool {
        self.trace
            .push(LifecycleEvent::StageEntered(LifecycleStage::Open));
        self.scenario.wait_at_acquisition(LifecycleStage::Open);
        if self.scenario.failed_stage == Some(LifecycleStage::Open) {
            self.trace.push(LifecycleEvent::AcquisitionReturned {
                stage: LifecycleStage::Open,
                succeeded: false,
            });
            return false;
        }
        self.selected_connection = Some(candidate.clone());
        self.trace
            .push(LifecycleEvent::ResourceAcquired(ResourceKind::Device));
        self.trace.push(LifecycleEvent::AcquisitionReturned {
            stage: LifecycleStage::Open,
            succeeded: true,
        });
        true
    }

    fn claim(&mut self) -> ClaimResult {
        self.trace
            .push(LifecycleEvent::StageEntered(LifecycleStage::Claim));
        self.scenario.wait_at_acquisition(LifecycleStage::Claim);
        if self.scenario.busy_interface {
            self.trace.push(LifecycleEvent::InterfaceBusy);
            self.trace
                .push(LifecycleEvent::CompetingInterfaceHolderActive);
            self.trace.push(LifecycleEvent::AcquisitionReturned {
                stage: LifecycleStage::Claim,
                succeeded: false,
            });
            return ClaimResult::Busy;
        }
        if self.scenario.failed_stage == Some(LifecycleStage::Claim) {
            self.trace.push(LifecycleEvent::AcquisitionReturned {
                stage: LifecycleStage::Claim,
                succeeded: false,
            });
            return ClaimResult::Failed;
        }
        self.trace.push(LifecycleEvent::InterfaceClaimed(3));
        self.trace
            .push(LifecycleEvent::ResourceAcquired(ResourceKind::Interface));
        self.trace.push(LifecycleEvent::AcquisitionReturned {
            stage: LifecycleStage::Claim,
            succeeded: true,
        });
        ClaimResult::Claimed
    }

    fn wait_for_transfer(&mut self, stage: LifecycleStage, cleanup: bool) -> TransferWait {
        self.scenario.wait_at_transfer(stage);
        let observation = self.transfer_observations.entry(stage).or_default();
        *observation += 1;
        let observation = *observation;
        let disconnected = !cleanup && self.scenario.disconnect_during_transfer == Some(stage);
        if disconnected {
            self.connection_valid = false;
            self.trace.push(LifecycleEvent::ConnectionDisconnected);
        }
        let ordinary_pending_observations = self
            .scenario
            .pending_observations
            .get(&stage)
            .copied()
            .unwrap_or_default();
        let ordinary_pending = observation <= ordinary_pending_observations;
        let timed_out = self.scenario.triggers.timeout_transfer == Some(stage)
            && observation > ordinary_pending_observations;
        let scripted_pending = self.scenario.pending_transfers.contains(&stage) && observation == 1;
        let pending = ordinary_pending || scripted_pending || disconnected || timed_out;
        self.transfer_pending = pending;
        if pending {
            self.trace.push(LifecycleEvent::TransferPending);
        }
        TransferWait {
            pending,
            timed_out,
            disconnected,
            observation,
        }
    }

    fn wait_before_transfer_submission(&self, stage: LifecycleStage) {
        self.scenario.wait_at_transfer_submission(stage);
    }

    fn request_transfer_cancellation(&mut self, reason: TransferCancelReason) {
        self.trace.push(LifecycleEvent::TransferCancelRequested);
        self.trace
            .push(LifecycleEvent::TransferCancellationReason(reason));
        self.transfer_pending = true;
        self.transfer_cancelled = true;
    }

    fn wait_for_terminal(&mut self, stage: LifecycleStage) -> Duration {
        self.settlement_calls += 1;
        let (pending, elapsed) = match &self.scenario.settlement {
            SettlementMode::Immediate => (false, Duration::ZERO),
            SettlementMode::AtThreshold if self.settlement_calls == 1 => {
                (true, SETTLEMENT_OBSERVATION_THRESHOLD)
            }
            SettlementMode::AtThreshold => (false, Duration::ZERO),
            SettlementMode::LateTerminal if self.settlement_calls == 1 => (
                false,
                SETTLEMENT_OBSERVATION_THRESHOLD + Duration::from_millis(1),
            ),
            SettlementMode::LateTerminal => (false, Duration::ZERO),
            SettlementMode::Blocked(_gate) if self.settlement_calls == 1 => (
                true,
                SETTLEMENT_OBSERVATION_THRESHOLD + Duration::from_millis(1),
            ),
            SettlementMode::Blocked(gate) => {
                gate.wait_for_release();
                (false, Duration::ZERO)
            }
        };
        if pending {
            self.trace.push(LifecycleEvent::TransferPending);
        }
        let _ = stage;
        self.transfer_pending = pending;
        elapsed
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
    Disconnected,
    Failed,
    Contended,
    InterfaceBusy,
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
        let control = LifecycleControl::with_triggers(trace.clone(), scenario.triggers.clone());
        self.run_observed_with_control(scenario, trace, control)
    }

    pub fn run_observed_with_control(
        &self,
        scenario: Scenario,
        trace: Trace,
        control: LifecycleControl,
    ) -> LifecycleOutcome {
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
            LifecycleOutcome::Disconnected => LifecycleEvent::ReturnedDisconnected,
            LifecycleOutcome::Completed => LifecycleEvent::ReturnedCompleted,
            LifecycleOutcome::Failed => LifecycleEvent::ReturnedFailed,
            LifecycleOutcome::Contended => LifecycleEvent::ReturnedContended,
            LifecycleOutcome::InterfaceBusy => LifecycleEvent::ReturnedInterfaceBusy,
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
        let candidates = provider.enumerate();
        control.after_stage(LifecycleStage::Enumerate);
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
        let opened = provider.open(&candidate);
        control.after_stage(LifecycleStage::Open);
        if opened {
            *has_device = true;
        }
        if control.is_stopped() {
            return LifecycleOutcome::Cancelled;
        }
        if !opened {
            return LifecycleOutcome::Failed;
        }

        if control.before_stage(LifecycleStage::Claim) {
            return LifecycleOutcome::Cancelled;
        }
        let claim = provider.claim();
        control.after_stage(LifecycleStage::Claim);
        if claim == ClaimResult::Claimed {
            *has_interface = true;
        }
        if control.is_stopped() {
            return LifecycleOutcome::Cancelled;
        }
        match claim {
            ClaimResult::Claimed => {}
            ClaimResult::Busy => return LifecycleOutcome::InterfaceBusy,
            ClaimResult::Failed => return LifecycleOutcome::Failed,
        }

        let mut session_state = SessionState::NotOwned;
        let mut last_transaction_complete = false;
        let mut outcome = LifecycleOutcome::Completed;
        for stage in [
            LifecycleStage::DeviceInfo,
            LifecycleStage::OpenSession,
            LifecycleStage::StorageIds,
            LifecycleStage::StorageInfo,
        ] {
            if control.before_stage(stage) {
                outcome = LifecycleOutcome::Cancelled;
                break;
            }
            let observation = Self::transact(provider, control, stage, false);
            let Some(result) = observation.response else {
                outcome = Self::outcome_after_stop(control, provider);
                break;
            };
            last_transaction_complete = result == TransactionResult::Complete;
            match result {
                TransactionResult::Complete => {
                    provider
                        .trace
                        .push(LifecycleEvent::TransactionComplete(stage));
                    if stage == LifecycleStage::OpenSession {
                        session_state = SessionState::Owned;
                        provider.trace.push(LifecycleEvent::SessionOwned);
                    }
                }
                TransactionResult::Ambiguous => {
                    provider
                        .trace
                        .push(LifecycleEvent::TransactionAmbiguous(stage));
                    Self::mark_session_unknown(provider, &mut session_state);
                    outcome = Self::outcome_after_stop(control, provider);
                    break;
                }
                TransactionResult::Failed => {
                    provider
                        .trace
                        .push(LifecycleEvent::TransactionFailed(stage));
                    if session_state == SessionState::Owned {
                        Self::mark_session_unknown(provider, &mut session_state);
                    }
                    outcome = Self::outcome_after_stop(control, provider);
                    break;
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
                outcome = Self::outcome_after_stop(control, provider);
                break;
            }

            if control.is_stopped() {
                outcome = LifecycleOutcome::Cancelled;
                break;
            }
            if !provider.connection_valid {
                if session_state == SessionState::Owned {
                    Self::mark_session_unknown(provider, &mut session_state);
                }
                outcome = LifecycleOutcome::Disconnected;
                break;
            }
            if observation.transfer_timed_out {
                outcome = LifecycleOutcome::Failed;
                break;
            }
        }

        Self::finalize_session(
            provider,
            control,
            &mut session_state,
            last_transaction_complete,
            outcome,
        )
    }

    fn finalize_session(
        provider: &mut FakeProvider,
        control: &LifecycleControl,
        session_state: &mut SessionState,
        last_transaction_complete: bool,
        mut outcome: LifecycleOutcome,
    ) -> LifecycleOutcome {
        if outcome == LifecycleOutcome::Completed {
            if control.before_stage(LifecycleStage::CloseSession) {
                outcome = LifecycleOutcome::Cancelled;
            } else {
                let Some(close) = Self::close_owned_session(
                    provider,
                    control,
                    session_state,
                    last_transaction_complete,
                    false,
                ) else {
                    return LifecycleOutcome::Failed;
                };
                outcome = if control.is_stopped() {
                    LifecycleOutcome::Cancelled
                } else if !provider.connection_valid {
                    LifecycleOutcome::Disconnected
                } else if close.response == Some(TransactionResult::Complete)
                    && !close.transfer_timed_out
                {
                    LifecycleOutcome::Completed
                } else {
                    LifecycleOutcome::Failed
                };
                if close.response.is_none() && outcome == LifecycleOutcome::Cancelled {
                    Self::close_owned_session(
                        provider,
                        control,
                        session_state,
                        last_transaction_complete,
                        true,
                    );
                }
                return outcome;
            }
        }

        Self::close_owned_session(
            provider,
            control,
            session_state,
            last_transaction_complete,
            true,
        );
        outcome
    }

    fn outcome_after_stop(control: &LifecycleControl, provider: &FakeProvider) -> LifecycleOutcome {
        if control.is_stopped() {
            LifecycleOutcome::Cancelled
        } else if !provider.connection_valid {
            LifecycleOutcome::Disconnected
        } else {
            LifecycleOutcome::Failed
        }
    }

    fn mark_session_unknown(provider: &FakeProvider, session_state: &mut SessionState) {
        if *session_state != SessionState::Unknown && *session_state != SessionState::Closed {
            *session_state = SessionState::Unknown;
            provider.trace.push(LifecycleEvent::RemoteSessionUnknown);
        }
    }

    fn close_owned_session(
        provider: &mut FakeProvider,
        control: &LifecycleControl,
        session_state: &mut SessionState,
        last_transaction_complete: bool,
        cleanup_only: bool,
    ) -> Option<TransactionObservation> {
        if *session_state != SessionState::Owned {
            return None;
        }
        if !last_transaction_complete || provider.transfer_pending || !provider.connection_valid {
            Self::mark_session_unknown(provider, session_state);
            return None;
        }

        let close = Self::transact(
            provider,
            control,
            LifecycleStage::CloseSession,
            cleanup_only,
        );
        let Some(response) = close.response else {
            return Some(close);
        };
        match response {
            TransactionResult::Complete => {
                provider.trace.push(LifecycleEvent::TransactionComplete(
                    LifecycleStage::CloseSession,
                ));
                if provider.connection_valid {
                    *session_state = SessionState::Closed;
                    provider.trace.push(LifecycleEvent::SessionClosed);
                } else {
                    Self::mark_session_unknown(provider, session_state);
                }
            }
            TransactionResult::Ambiguous => {
                provider.trace.push(LifecycleEvent::TransactionAmbiguous(
                    LifecycleStage::CloseSession,
                ));
                Self::mark_session_unknown(provider, session_state);
            }
            TransactionResult::Failed => {
                provider.trace.push(LifecycleEvent::TransactionFailed(
                    LifecycleStage::CloseSession,
                ));
                Self::mark_session_unknown(provider, session_state);
            }
        }
        Some(close)
    }

    fn transact(
        provider: &mut FakeProvider,
        control: &LifecycleControl,
        stage: LifecycleStage,
        cleanup: bool,
    ) -> TransactionObservation {
        if !cleanup {
            provider.wait_before_transfer_submission(stage);
            if control.is_stopped() {
                return TransactionObservation {
                    response: None,
                    transfer_timed_out: false,
                };
            }
            provider.trace.push(LifecycleEvent::FunctionalWorkStarted);
        }
        provider.trace.push(LifecycleEvent::TransferSubmitted {
            stage,
            timeout: TRANSFER_TIMEOUT,
        });
        provider.transfer_pending = false;
        provider.settlement_calls = 0;
        provider.transfer_cancelled = false;

        if !cleanup {
            control.after_transfer_submission(stage);
        }
        let mut transfer_timed_out = false;
        loop {
            let wait = provider.wait_for_transfer(stage, cleanup);
            if wait.timed_out {
                control.advance(TRANSFER_TIMEOUT);
                provider.trace.push(LifecycleEvent::TransferTimedOut);
                transfer_timed_out = true;
            }
            if !cleanup && wait.pending {
                control.after_pending_observation(stage, wait.observation);
            }
            if !wait.pending {
                break;
            }

            let reason = if wait.disconnected {
                Some(TransferCancelReason::Disconnect)
            } else if wait.timed_out {
                Some(TransferCancelReason::TransferTimeout)
            } else if !cleanup && control.is_cancelled() {
                Some(TransferCancelReason::CallerCancellation)
            } else if !cleanup && control.is_expired() {
                Some(TransferCancelReason::Deadline)
            } else {
                None
            };
            let Some(reason) = reason else {
                continue;
            };

            let cancellation_started_at = control.now();
            provider.request_transfer_cancellation(reason);
            let mut threshold_exceeded = false;
            loop {
                let elapsed = provider.wait_for_terminal(stage);
                control.advance(elapsed);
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
                if provider.transfer_pending {
                    continue;
                }
                break;
            }
            break;
        }
        provider.trace.push(LifecycleEvent::TransferTerminal(stage));
        let result = provider.transaction_result(stage);
        if !cleanup {
            control.after_stage(stage);
        }
        TransactionObservation {
            response: Some(result),
            transfer_timed_out,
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
