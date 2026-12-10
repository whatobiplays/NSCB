use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

#[cfg_attr(
    not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")),
    allow(dead_code)
)]
static PROCESS_GENERATION_CLOCK: OnceLock<Arc<AtomicU64>> = OnceLock::new();

#[derive(Clone)]
pub(super) struct MonitoringEpoch(Arc<MonitoringEpochState>);

struct MonitoringEpochState {
    value: AtomicU64,
    exhausted: AtomicBool,
}

impl MonitoringEpoch {
    pub(super) fn new() -> Self {
        Self(Arc::new(MonitoringEpochState {
            value: AtomicU64::new(0),
            exhausted: AtomicBool::new(false),
        }))
    }

    pub(super) fn signal(&self) {
        if self
            .0
            .value
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .is_err()
        {
            self.0.exhausted.store(true, Ordering::Release);
        }
    }

    fn claim_current(&self, expected: u64) -> bool {
        if self.is_exhausted() {
            return false;
        }

        self.0
            .value
            .compare_exchange(expected, expected, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            && !self.is_exhausted()
    }

    fn current(&self) -> u64 {
        self.0.value.load(Ordering::Acquire)
    }

    fn is_exhausted(&self) -> bool {
        self.0.exhausted.load(Ordering::Acquire)
    }
}

#[derive(Clone)]
pub(super) struct GenerationClock(Arc<AtomicU64>);

impl GenerationClock {
    #[cfg_attr(
        not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")),
        allow(dead_code)
    )]
    pub(super) fn process() -> Self {
        Self(Arc::clone(
            PROCESS_GENERATION_CLOCK.get_or_init(|| Arc::new(AtomicU64::new(0))),
        ))
    }

    #[cfg(test)]
    fn isolated(last_issued: u64) -> Self {
        Self(Arc::new(AtomicU64::new(last_issued)))
    }

    fn allocate(&self) -> Option<AttachmentGeneration> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |last| {
                last.checked_add(1)
            })
            .ok()
            .and_then(|last| last.checked_add(1))
            .map(AttachmentGeneration)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AttachmentGeneration(u64);

impl AttachmentGeneration {
    pub(super) fn token(self) -> String {
        self.0.to_string()
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct AttachmentKey(String);

impl AttachmentKey {
    pub(super) fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
}

impl std::fmt::Debug for AttachmentKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AttachmentKey([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Reconciliation {
    revision: u64,
    monitoring_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReconciliationError {
    Uncertain,
    GenerationExhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum GateEnterError {
    Closed,
    Poisoned,
    Exhausted,
}

pub(super) struct AttachmentTracker {
    clock: GenerationClock,
    monitoring_epoch: MonitoringEpoch,
    observed_monitoring_epoch: u64,
    attached: BTreeMap<AttachmentKey, AttachmentGeneration>,
    watches: BTreeMap<AttachmentKey, Vec<(AttachmentGeneration, Weak<AtomicBool>)>>,
    revision: u64,
    invalidated: bool,
    permanently_uncertain: bool,
}

impl AttachmentTracker {
    pub(super) fn new(clock: GenerationClock) -> Self {
        Self::with_monitoring_epoch(clock, MonitoringEpoch::new())
    }

    pub(super) fn with_monitoring_epoch(
        clock: GenerationClock,
        monitoring_epoch: MonitoringEpoch,
    ) -> Self {
        let observed_monitoring_epoch = monitoring_epoch.current();
        Self {
            clock,
            monitoring_epoch,
            observed_monitoring_epoch,
            attached: BTreeMap::new(),
            watches: BTreeMap::new(),
            revision: 0,
            invalidated: false,
            permanently_uncertain: false,
        }
    }

    pub(super) fn monitoring_epoch(&self) -> MonitoringEpoch {
        self.monitoring_epoch.clone()
    }

    #[cfg(test)]
    pub(super) fn notification(&mut self) {
        self.monitoring_epoch.signal();
        self.notification_observed();
    }

    pub(super) fn monitoring_interrupted(&mut self) {
        self.monitoring_epoch.signal();
        self.notification_observed();
    }

    pub(super) fn notification_observed(&mut self) {
        self.invalidate();
        self.observed_monitoring_epoch = self.monitoring_epoch.current();
        if self.monitoring_epoch.is_exhausted() {
            self.attached.clear();
            self.permanently_uncertain = true;
        }
    }

    /// Atomically validates a selected generation and registers active
    /// invalidation without retaining a tracker lock across native work.
    pub(super) fn register_watch(
        &mut self,
        key: &AttachmentKey,
        generation: AttachmentGeneration,
    ) -> Result<GenerationWatch, ReconciliationError> {
        self.synchronize_monitoring_epoch();
        if self.invalidated
            || self.permanently_uncertain
            || self.attached.get(key) != Some(&generation)
        {
            return Err(ReconciliationError::Uncertain);
        }
        let monitoring_epoch = self.monitoring_epoch.current();
        let valid = Arc::new(AtomicBool::new(true));
        let watches = self.watches.entry(key.clone()).or_default();
        watches.retain(|(_, watch)| watch.strong_count() != 0);
        watches.push((generation, Arc::downgrade(&valid)));
        let watch = GenerationWatch {
            valid,
            monitoring_epoch: self.monitoring_epoch.clone(),
            expected_monitoring_epoch: monitoring_epoch,
        };
        if monitoring_epoch != self.observed_monitoring_epoch || !watch.is_valid() {
            self.invalidate();
            self.observed_monitoring_epoch = self.monitoring_epoch.current();
            return Err(ReconciliationError::Uncertain);
        }
        Ok(watch)
    }

    #[cfg_attr(
        not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")),
        allow(dead_code)
    )]
    pub(super) fn is_current_generation(
        &self,
        key: &AttachmentKey,
        generation: AttachmentGeneration,
    ) -> bool {
        !self.invalidated
            && !self.permanently_uncertain
            && !self.monitoring_epoch.is_exhausted()
            && self.monitoring_epoch.current() == self.observed_monitoring_epoch
            && self.attached.get(key) == Some(&generation)
    }

    pub(super) fn begin_reconciliation(&mut self) -> Result<Reconciliation, ReconciliationError> {
        self.synchronize_monitoring_epoch();
        if self.permanently_uncertain {
            return Err(ReconciliationError::Uncertain);
        }
        if self.invalidated {
            self.attached.clear();
            self.invalidated = false;
        }
        Ok(Reconciliation {
            revision: self.revision,
            monitoring_epoch: self.observed_monitoring_epoch,
        })
    }

    pub(super) fn complete_reconciliation(
        &mut self,
        reconciliation: Reconciliation,
        snapshot: &[AttachmentKey],
    ) -> Result<BTreeMap<AttachmentKey, AttachmentGeneration>, ReconciliationError> {
        self.complete_reconciliation_with_hook(reconciliation, snapshot, || {})
    }

    fn complete_reconciliation_with_hook(
        &mut self,
        reconciliation: Reconciliation,
        snapshot: &[AttachmentKey],
        after_mapping: impl FnOnce(),
    ) -> Result<BTreeMap<AttachmentKey, AttachmentGeneration>, ReconciliationError> {
        if self.permanently_uncertain
            || self.monitoring_epoch.is_exhausted()
            || self.monitoring_epoch.current() != self.observed_monitoring_epoch
            || reconciliation.monitoring_epoch != self.observed_monitoring_epoch
            || self.invalidated
            || reconciliation.revision != self.revision
        {
            self.invalidate();
            self.observed_monitoring_epoch = self.monitoring_epoch.current();
            if self.monitoring_epoch.is_exhausted() {
                self.attached.clear();
                self.permanently_uncertain = true;
            }
            return Err(ReconciliationError::Uncertain);
        }

        let present = snapshot.iter().cloned().collect::<BTreeSet<_>>();
        let removed = self
            .attached
            .keys()
            .filter(|key| !present.contains(*key))
            .cloned()
            .collect::<Vec<_>>();
        for key in removed {
            self.invalidate_key(&key);
        }
        self.attached.retain(|key, _| present.contains(key));
        for key in &present {
            if !self.attached.contains_key(key) {
                let Some(generation) = self.clock.allocate() else {
                    self.attached.clear();
                    self.invalidated = true;
                    self.permanently_uncertain = true;
                    return Err(ReconciliationError::GenerationExhausted);
                };
                self.attached.insert(key.clone(), generation);
            }
        }
        after_mapping();
        if !self
            .monitoring_epoch
            .claim_current(reconciliation.monitoring_epoch)
        {
            self.invalidate();
            self.observed_monitoring_epoch = self.monitoring_epoch.current();
            if self.monitoring_epoch.is_exhausted() {
                self.attached.clear();
                self.permanently_uncertain = true;
            }
            return Err(ReconciliationError::Uncertain);
        }
        Ok(self.attached.clone())
    }

    fn invalidate(&mut self) {
        for watches in self.watches.values() {
            for (_, watch) in watches {
                if let Some(watch) = watch.upgrade() {
                    watch.store(false, Ordering::Release);
                }
            }
        }
        self.watches.clear();
        if let Some(revision) = self.revision.checked_add(1) {
            self.revision = revision;
            self.invalidated = true;
        } else {
            self.attached.clear();
            self.invalidated = true;
            self.permanently_uncertain = true;
        }
    }

    fn synchronize_monitoring_epoch(&mut self) {
        let current = self.monitoring_epoch.current();
        if self.monitoring_epoch.is_exhausted() {
            self.invalidate();
            self.observed_monitoring_epoch = current;
            self.attached.clear();
            self.permanently_uncertain = true;
        } else if current != self.observed_monitoring_epoch {
            self.invalidate();
            self.observed_monitoring_epoch = current;
        }
    }

    fn invalidate_key(&mut self, key: &AttachmentKey) {
        if let Some(watches) = self.watches.remove(key) {
            for (_, watch) in watches {
                if let Some(watch) = watch.upgrade() {
                    watch.store(false, Ordering::Release);
                }
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct GenerationWatch {
    valid: Arc<AtomicBool>,
    monitoring_epoch: MonitoringEpoch,
    expected_monitoring_epoch: u64,
}

impl GenerationWatch {
    pub(super) fn is_valid(&self) -> bool {
        self.valid.load(Ordering::Acquire)
            && !self.monitoring_epoch.is_exhausted()
            && self.monitoring_epoch.current() == self.expected_monitoring_epoch
    }

    #[cfg_attr(
        not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")),
        allow(dead_code)
    )]
    pub(super) fn claim_current_at_admission(&self) -> bool {
        self.valid.load(Ordering::Acquire)
            && self
                .monitoring_epoch
                .claim_current(self.expected_monitoring_epoch)
            && self.valid.load(Ordering::Acquire)
    }
}

struct CallbackState {
    accepting: bool,
    active: usize,
}

/// Bounds callback or invocation entry and lets teardown wait for quiescence.
pub(super) struct QuiescenceGate {
    state: Mutex<CallbackState>,
    quiescent: Condvar,
}

impl QuiescenceGate {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(CallbackState {
                accepting: true,
                active: 0,
            }),
            quiescent: Condvar::new(),
        }
    }

    pub(super) fn enter(&self) -> Result<ActivityGuard<'_>, GateEnterError> {
        let mut state = self.state.lock().map_err(|_| GateEnterError::Poisoned)?;
        if !state.accepting {
            return Err(GateEnterError::Closed);
        }
        state.active = state
            .active
            .checked_add(1)
            .ok_or(GateEnterError::Exhausted)?;
        Ok(ActivityGuard { gate: self })
    }

    pub(super) fn stop_accepting(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.accepting = false;
        }
    }

    pub(super) fn wait_for_callbacks(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        while state.active != 0 {
            let Ok(next) = self.quiescent.wait(state) else {
                return false;
            };
            state = next;
        }
        true
    }
}

/// Stops callback admission, invokes native unregister on the caller thread,
/// then waits for every callback admitted before unregister to settle.
pub(super) fn unregister_then_quiesce<E>(
    gate: &QuiescenceGate,
    unregister: impl FnOnce() -> Result<(), E>,
) -> Result<bool, E> {
    gate.stop_accepting();
    unregister()?;
    Ok(gate.wait_for_callbacks())
}

pub(super) struct ActivityGuard<'a> {
    gate: &'a QuiescenceGate,
}

impl Drop for ActivityGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.gate.state.lock() {
            state.active = state.active.saturating_sub(1);
            if state.active == 0 {
                self.gate.quiescent.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AttachmentKey, AttachmentTracker, GenerationClock, QuiescenceGate, ReconciliationError,
        unregister_then_quiesce,
    };
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    fn key(value: &str) -> AttachmentKey {
        AttachmentKey::new(value)
    }

    fn reconcile(tracker: &mut AttachmentTracker, keys: &[AttachmentKey]) -> Vec<String> {
        let snapshot = tracker.begin_reconciliation().unwrap();
        tracker
            .complete_reconciliation(snapshot, keys)
            .unwrap()
            .into_values()
            .map(|generation| generation.token())
            .collect()
    }

    #[test]
    fn unchanged_attachment_keeps_its_generation_across_invocations() {
        let mut tracker = AttachmentTracker::new(GenerationClock::isolated(0));
        let first = reconcile(&mut tracker, &[key("device-a")]);
        let second = reconcile(&mut tracker, &[key("device-a")]);

        assert_eq!(first, second);
    }

    #[test]
    fn disconnect_and_reconnect_between_invocations_gets_a_new_generation() {
        let mut tracker = AttachmentTracker::new(GenerationClock::isolated(0));
        let first = reconcile(&mut tracker, &[key("device-a")]);
        tracker.notification();
        tracker.notification();
        let second = reconcile(&mut tracker, &[key("device-a")]);

        assert_ne!(first, second);
    }

    #[test]
    fn monitoring_interruption_invalidates_every_previous_generation() {
        let mut tracker = AttachmentTracker::new(GenerationClock::isolated(0));
        let first = reconcile(&mut tracker, &[key("device-a"), key("device-b")]);
        tracker.monitoring_interrupted();
        let second = reconcile(&mut tracker, &[key("device-a"), key("device-b")]);

        assert_ne!(first, second);
        assert_eq!(second.len(), 2);
    }

    #[test]
    fn generation_watch_is_invalidated_between_selection_and_open() {
        let mut tracker = AttachmentTracker::new(GenerationClock::isolated(0));
        let attachment = key("device-a");
        let generation = {
            let reconciliation = tracker.begin_reconciliation().unwrap();
            tracker
                .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
                .unwrap()[&attachment]
        };
        let watch = tracker
            .register_watch(&attachment, generation)
            .expect("current generation can be watched");
        assert!(watch.is_valid());

        tracker.notification();

        assert!(!watch.is_valid());
        assert!(tracker.register_watch(&attachment, generation).is_err());
    }

    #[test]
    fn reconciliation_removal_invalidates_an_active_generation_watch() {
        let mut tracker = AttachmentTracker::new(GenerationClock::isolated(0));
        let attachment = key("device-a");
        let reconciliation = tracker.begin_reconciliation().unwrap();
        let generation = tracker
            .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
            .unwrap()[&attachment];
        let watch = tracker.register_watch(&attachment, generation).unwrap();

        let reconciliation = tracker.begin_reconciliation().unwrap();
        tracker
            .complete_reconciliation(reconciliation, &[])
            .unwrap();

        assert!(!watch.is_valid());
    }

    #[test]
    fn notification_racing_reconciliation_invalidates_the_snapshot() {
        let mut tracker = AttachmentTracker::new(GenerationClock::isolated(0));
        let first = reconcile(&mut tracker, &[key("device-a")]);
        let snapshot = tracker.begin_reconciliation().unwrap();
        tracker.notification();

        assert_eq!(
            tracker.complete_reconciliation(snapshot, &[key("device-a")]),
            Err(ReconciliationError::Uncertain)
        );
        let after_race = reconcile(&mut tracker, &[key("device-a")]);
        assert_ne!(first, after_race);
    }

    #[test]
    fn notification_during_reconciliation_mapping_rejects_the_snapshot() {
        let mut tracker = AttachmentTracker::new(GenerationClock::isolated(0));
        let reconciliation = tracker.begin_reconciliation().unwrap();
        let monitoring_epoch = tracker.monitoring_epoch();

        let result =
            tracker.complete_reconciliation_with_hook(reconciliation, &[key("device-a")], || {
                monitoring_epoch.signal()
            });

        assert_eq!(result, Err(ReconciliationError::Uncertain));
        assert_eq!(reconcile(&mut tracker, &[key("device-a")]).len(), 1);
    }

    #[test]
    fn generations_are_not_reused_when_the_tracker_is_reinitialized() {
        let clock = GenerationClock::isolated(0);
        let first = reconcile(
            &mut AttachmentTracker::new(clock.clone()),
            &[key("device-a")],
        );
        let second = reconcile(&mut AttachmentTracker::new(clock), &[key("device-a")]);

        assert_ne!(first, second);
    }

    #[test]
    fn adapter_teardown_unregisters_outside_callback_and_waits_for_pending_callback() {
        let gate = Arc::new(QuiescenceGate::new());
        let callback = gate.enter().expect("callback should enter before teardown");
        let teardown_gate = Arc::clone(&gate);
        let callback_thread = std::thread::current().id();
        let (unregistered_tx, unregistered_rx) = mpsc::channel();
        let (settled_tx, settled_rx) = mpsc::channel();

        let teardown = std::thread::spawn(move || {
            let settled = unregister_then_quiesce(&teardown_gate, || {
                assert_ne!(std::thread::current().id(), callback_thread);
                unregistered_tx.send(()).unwrap();
                Ok::<(), ()>(())
            });
            settled_tx.send(settled).unwrap();
        });

        unregistered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("teardown should stop callback admission");
        assert!(matches!(gate.enter(), Err(super::GateEnterError::Closed)));
        assert!(settled_rx.try_recv().is_err());

        drop(callback);
        assert_eq!(
            settled_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("pending callback should settle before teardown completes"),
            Ok(true)
        );
        teardown.join().unwrap();
    }

    #[test]
    fn unregister_failure_keeps_the_gate_closed_and_allows_a_safe_retry() {
        let gate = QuiescenceGate::new();

        assert_eq!(
            unregister_then_quiesce(&gate, || Err::<(), _>("unregister failed")),
            Err("unregister failed")
        );
        assert!(matches!(gate.enter(), Err(super::GateEnterError::Closed)));
        assert_eq!(
            unregister_then_quiesce(&gate, || Ok::<(), ()>(())),
            Ok(true)
        );
    }

    #[test]
    fn generation_exhaustion_invalidates_the_tracker_permanently() {
        let mut tracker = AttachmentTracker::new(GenerationClock::isolated(u64::MAX));
        let reconciliation = tracker.begin_reconciliation().unwrap();

        assert_eq!(
            tracker.complete_reconciliation(reconciliation, &[key("device-a")]),
            Err(ReconciliationError::GenerationExhausted)
        );
        assert_eq!(
            tracker.begin_reconciliation(),
            Err(ReconciliationError::Uncertain)
        );
    }

    #[test]
    fn poisoned_gate_fails_closed() {
        let gate = Arc::new(QuiescenceGate::new());
        let poison_gate = Arc::clone(&gate);
        let _ = std::thread::spawn(move || {
            let _state = poison_gate.state.lock().unwrap();
            panic!("poison the gate mutex for deterministic failure coverage");
        })
        .join();

        assert!(matches!(gate.enter(), Err(super::GateEnterError::Poisoned)));
        assert!(!gate.wait_for_callbacks());
    }
}
