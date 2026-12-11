mod wpd;

use super::windows_attachment_tracker::{
    ActivityGuard, AttachmentGeneration, AttachmentKey, AttachmentTracker, GateEnterError,
    GenerationClock, GenerationWatch, MonitoringEpoch, QuiescenceGate, Reconciliation,
    ReconciliationError, unregister_then_quiesce,
};
use super::{
    CapabilityEvidence, CapabilityEvidenceKind, ConnectionIdentity, DeviceAdapterError,
    DeviceCapability, DeviceDiscoveryContext, DeviceDiscoveryError, DeviceDiscoveryErrorCode,
    DeviceDiscoveryHost, DeviceIdentityEvidence, DeviceInspection, DeviceNativeSettlementFailure,
    DeviceNativeSettlementFailures, DeviceObservation, DeviceProtocol, DeviceSelector,
    DeviceTransportKind, EvidenceProvenance, ResponderIdentity, ResponderInstanceContinuity,
    StableIdentityProof, TransportIdentity, map_adapter_error,
};
use crate::engine::Engine;
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_NOTIFY_FILTER, CM_NOTIFY_FILTER_0, CM_NOTIFY_FILTER_0_0,
    CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CM_Register_Notification, CM_Unregister_Notification,
    CR_SUCCESS, HCMNOTIFICATION,
};
use windows::Win32::Devices::Usb::GUID_DEVINTERFACE_USB_DEVICE;

const SELECTOR_DOMAIN: &[u8] = b"NSCB Windows MTP selector v1\0";

/// Discovers the supported USB MTP responder through Windows Portable Devices.
///
/// USB notifications and attachment generations live for this adapter's
/// lifetime. COM managers, WPD sessions, cancellation dispatchers, worker
/// threads, and device leases are created and settled per invocation.
pub struct WindowsMtpAdapter {
    callback_context: Arc<NotificationContext>,
    registration: Mutex<Option<NotificationRegistration>>,
    monitor_ready: bool,
    invocations: QuiescenceGate,
    scans: Mutex<()>,
}

impl WindowsMtpAdapter {
    /// Registers for USB attachment notifications without opening a WPD device.
    pub fn new() -> Self {
        let callback_context = Arc::new(NotificationContext::new());
        let registration = NotificationRegistration::new(Arc::clone(&callback_context));
        let monitor_ready = registration.is_ok();
        Self {
            callback_context,
            registration: Mutex::new(registration.ok()),
            monitor_ready,
            invocations: QuiescenceGate::new(),
            scans: Mutex::new(()),
        }
    }

    /// Stops new invocations and unregisters notifications from the owner thread.
    ///
    /// The method waits for active calls and pending callbacks to settle before
    /// releasing callback context. On failure it retains the registration and
    /// callback ownership so a later retry or `Drop` remains safe.
    pub fn teardown(&self) -> Result<(), DeviceAdapterError> {
        self.invocations.stop_accepting();
        if !self.invocations.wait_for_callbacks() {
            return Err(DeviceAdapterError::DiscoveryFailed);
        }

        let mut registration = match self.registration.lock() {
            Ok(registration) => registration,
            Err(poisoned) => {
                self.registration.clear_poison();
                poisoned.into_inner()
            }
        };
        if let Some(current) = registration.as_mut() {
            current.unregister()?;
            registration.take();
        }
        drop(registration);
        native_settlement_disposition(native_settlement_quarantine())
    }

    /// Returns cleanup failures for native inspection ownership still quarantined in-process.
    pub fn outstanding_native_settlement_failures(&self) -> DeviceNativeSettlementFailures {
        native_settlement_quarantine().failures()
    }

    /// Inspects one explicitly selected device and returns only safe diagnostics.
    pub fn inspect_selected_with_diagnostics(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
        include_diagnostics: bool,
    ) -> (Result<DeviceInspection, DeviceDiscoveryError>, Vec<String>) {
        let mut diagnostics = Vec::new();
        let result = prefer_context_cancellation(
            context,
            self.inspect_inner(engine, selector, context, &mut diagnostics),
        );
        if include_diagnostics {
            (result, diagnostics)
        } else {
            (result, Vec::new())
        }
    }

    /// Inspects one explicitly selected device through the WPD storage interface.
    pub fn inspect_selected_with_context(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
    ) -> Result<DeviceInspection, DeviceDiscoveryError> {
        self.inspect_selected_with_diagnostics(engine, selector, context, false)
            .0
    }

    fn enter_invocation(&self) -> Result<ActivityGuard<'_>, DeviceAdapterError> {
        let guard = self
            .invocations
            .enter()
            .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
        if !self.monitor_ready || !self.registration_is_live()? {
            return Err(DeviceAdapterError::DiscoveryFailed);
        }
        Ok(guard)
    }

    fn registration_is_live(&self) -> Result<bool, DeviceAdapterError> {
        let registration = self
            .registration
            .lock()
            .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
        Ok(registration.is_some())
    }

    fn scan_candidates(
        &self,
        context: Option<&DeviceDiscoveryContext<'_>>,
    ) -> Result<Vec<Candidate>, DeviceAdapterError> {
        if context.is_some_and(DeviceDiscoveryContext::is_cancelled) {
            return Err(DeviceAdapterError::Cancelled);
        }
        let _scan = match self.scans.lock() {
            Ok(scan) => scan,
            Err(poisoned) => {
                self.scans.clear_poison();
                self.callback_context.monitoring_interrupted();
                poisoned.into_inner()
            }
        };
        let reconciliation = self.callback_context.begin_reconciliation()?;
        let raw_candidates = match wpd::enumerate() {
            Ok(candidates) => candidates,
            Err(error) => {
                self.callback_context.monitoring_interrupted();
                return Err(error);
            }
        };
        if context.is_some_and(DeviceDiscoveryContext::is_cancelled) {
            self.callback_context.monitoring_interrupted();
            return Err(DeviceAdapterError::Cancelled);
        }
        let keys = raw_candidates
            .iter()
            .map(|candidate| AttachmentKey::new(candidate.attachment_key.clone()))
            .collect::<Vec<_>>();
        let generations = self
            .callback_context
            .complete_reconciliation(reconciliation, &keys)?;
        let mut candidates = raw_candidates
            .into_iter()
            .map(|candidate| {
                let key = AttachmentKey::new(candidate.attachment_key.clone());
                let generation = generations
                    .get(&key)
                    .copied()
                    .ok_or(DeviceAdapterError::DiscoveryFailed)?;
                Ok(Candidate::new(candidate, generation))
            })
            .collect::<Result<Vec<_>, DeviceAdapterError>>()?;
        mark_duplicate_selectors_ambiguous(&mut candidates);
        Ok(candidates)
    }

    fn inspect_inner(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
        diagnostics: &mut Vec<String>,
    ) -> Result<DeviceInspection, DeviceDiscoveryError> {
        let _invocation = self.enter_invocation().map_err(map_adapter_error)?;
        if context.is_cancelled() {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::Cancelled,
            ));
        }

        let initial = self
            .scan_candidates(Some(context))
            .map_err(map_adapter_error)?;
        let initial_snapshot = SnapshotHost::from_candidates(&initial);
        let selection = engine.select_device_with_context(&initial_snapshot, selector, context)?;
        let selected_observation = selection.observation.clone();
        drop(selection);
        let selected = unique_candidate(&initial, selector)?;
        let watch = self
            .callback_context
            .register_watch(&selected.attachment_key, selected.generation)
            .map_err(|_| DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::ConnectionChanged))?;
        diagnostics.push("selection=explicit_unique".to_owned());
        diagnostics.push("provider=windows-wpd-0.62.2; profile=mtp-057e-201d".to_owned());

        let lease_key = selected
            .selector
            .as_ref()
            .map(DeviceSelector::as_str)
            .ok_or_else(|| {
                DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::AmbiguousIdentity)
            })?;
        let mut lease =
            DeviceLease::try_acquire(lease_key, selected.generation).map_err(map_adapter_error)?;
        if !watch.is_valid() {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::ConnectionChanged,
            ));
        }
        let before_open = self
            .scan_candidates(Some(context))
            .map_err(map_adapter_error)?;
        let selected_before_open = unique_candidate(&before_open, selector)
            .map_err(|_| DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::ConnectionChanged))?;
        if !watch.is_valid()
            || selected_before_open.generation != selected.generation
            || selected_before_open.attachment_key != selected.attachment_key
            || selected_before_open.observation != selected_observation
        {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::ConnectionChanged,
            ));
        }

        if !watch.is_valid() || !lease.is_bound_to(selected.generation) {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::ConnectionChanged,
            ));
        }
        lease.mark_native_activity();
        let mut native =
            wpd::inspect_selected(selected_before_open.pnp_id.clone(), context, watch.clone());
        settle_native_inspection(
            &mut native,
            &mut lease,
            diagnostics,
            native_settlement_quarantine(),
        )?;
        if !watch.is_valid() {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::ConnectionChanged,
            ));
        }
        let storage = native.result.map_err(map_adapter_error)?;
        diagnostics.push("session=opened_read_only".to_owned());
        diagnostics.push(format!(
            "storage=properties_read; count={}",
            storage.storage_objects
        ));
        let after_inspection = self
            .scan_candidates(Some(context))
            .map_err(map_adapter_error)?;
        let selected_after = unique_candidate(&after_inspection, selector)
            .map_err(|_| DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::ConnectionChanged))?;
        if !watch.is_valid()
            || selected_after.generation != selected.generation
            || selected_after.attachment_key != selected.attachment_key
            || selected_after.observation != selected_observation
        {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::ConnectionChanged,
            ));
        }

        if !watch.is_valid() {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::ConnectionChanged,
            ));
        }
        let final_observation = selected_after.observation_with_inventory_evidence();
        let final_snapshot = SnapshotHost {
            observations: vec![final_observation],
        };
        let inspection = self
            .callback_context
            .admit_if_generation_current(
                &selected.attachment_key,
                selected.generation,
                &watch,
                || engine.inspect_device_with_context(&final_snapshot, selector, context),
            )
            .map_err(|_| {
                DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::ConnectionChanged)
            })??;
        drop(lease);
        diagnostics.push(
            "native_scope=returned; pending_transfer=none; wpd_session=closed; cancellation_dispatcher=joined; device_lease=released"
                .to_owned(),
        );
        Ok(inspection)
    }
}

impl Default for WindowsMtpAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WindowsMtpAdapter {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

impl DeviceDiscoveryHost for WindowsMtpAdapter {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        let _invocation = self.enter_invocation()?;
        self.scan_candidates(None).map(|candidates| {
            candidates
                .into_iter()
                .map(|candidate| candidate.observation)
                .collect()
        })
    }

    fn discover_with_context(
        &self,
        context: &DeviceDiscoveryContext<'_>,
    ) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        let _invocation = self.enter_invocation()?;
        if context.is_cancelled() {
            return Err(DeviceAdapterError::Cancelled);
        }
        self.scan_candidates(Some(context)).map(|candidates| {
            candidates
                .into_iter()
                .map(|candidate| candidate.observation)
                .collect()
        })
    }
}

struct Candidate {
    pnp_id: String,
    attachment_key: AttachmentKey,
    generation: AttachmentGeneration,
    selector: Option<DeviceSelector>,
    observation: DeviceObservation,
}

impl Candidate {
    fn new(raw: wpd::RawCandidate, generation: AttachmentGeneration) -> Self {
        let selector = raw.serial.as_deref().and_then(selector_for_serial);
        let identity =
            selector
                .as_ref()
                .map_or_else(DeviceIdentityEvidence::connection_only, |selector| {
                    DeviceIdentityEvidence::stable(
                        selector.clone(),
                        StableIdentityProof::AdapterVerified,
                    )
                });
        let token = generation.token();
        let observation = DeviceObservation::new_with_responder_continuity(
            identity,
            ConnectionIdentity::new(token.clone()),
            ResponderIdentity::new("Windows Portable Device MTP", None),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, token),
            DeviceProtocol::Mtp,
            Vec::new(),
            ResponderInstanceContinuity::Unknown,
        );
        Self {
            attachment_key: AttachmentKey::new(raw.attachment_key),
            generation,
            pnp_id: raw.pnp_id,
            selector,
            observation,
        }
    }

    fn observation_with_inventory_evidence(&self) -> DeviceObservation {
        let mut evidence = self.observation.evidence.clone();
        evidence.push(CapabilityEvidence::new(
            DeviceCapability::Inventory,
            CapabilityEvidenceKind::ProbeAcknowledged,
            EvidenceProvenance::NativeAdapter,
        ));
        DeviceObservation::new_with_responder_continuity(
            self.observation.identity.clone(),
            self.observation.connection.clone(),
            self.observation.responder.clone(),
            self.observation.transport.clone(),
            self.observation.protocol,
            evidence,
            self.observation.responder_continuity.clone(),
        )
    }

    fn mark_identity_ambiguous(&mut self) {
        self.selector = None;
        self.observation = DeviceObservation::new_with_responder_continuity(
            DeviceIdentityEvidence::ambiguous(),
            self.observation.connection.clone(),
            self.observation.responder.clone(),
            self.observation.transport.clone(),
            self.observation.protocol,
            self.observation.evidence.clone(),
            self.observation.responder_continuity.clone(),
        );
    }
}

fn prefer_context_cancellation<T>(
    context: &DeviceDiscoveryContext<'_>,
    result: Result<T, DeviceDiscoveryError>,
) -> Result<T, DeviceDiscoveryError> {
    if !context.is_cancelled() {
        return result;
    }
    match result {
        Err(error)
            if error
                .native_settlement_failures()
                .only_cancellation_dispatch() =>
        {
            Err(DeviceDiscoveryError::with_native_settlement_failures(
                DeviceDiscoveryErrorCode::Cancelled,
                error.native_settlement_failures(),
            ))
        }
        Err(error) if !error.native_settlement_failures().is_empty() => Err(error),
        _ => Err(map_adapter_error(DeviceAdapterError::Cancelled)),
    }
}

fn mark_duplicate_selectors_ambiguous(candidates: &mut [Candidate]) {
    let mut counts = std::collections::BTreeMap::<DeviceSelector, usize>::new();
    for selector in candidates
        .iter()
        .filter_map(|candidate| candidate.selector.as_ref())
    {
        *counts.entry(selector.clone()).or_default() += 1;
    }
    for candidate in candidates {
        if candidate
            .selector
            .as_ref()
            .is_some_and(|selector| counts.get(selector).is_some_and(|count| *count > 1))
        {
            candidate.mark_identity_ambiguous();
        }
    }
}

fn selector_for_serial(serial: &str) -> Option<DeviceSelector> {
    let mut digest = Sha256::new();
    digest.update(SELECTOR_DOMAIN);
    digest.update(b"057e:201d\0");
    digest.update(serial.as_bytes());
    let hash = digest.finalize();
    let mut selector = String::with_capacity(hash.len() * 2 + 9);
    selector.push_str("win-mtp-");
    for byte in hash {
        use std::fmt::Write as _;
        let _ = write!(selector, "{byte:02x}");
    }
    DeviceSelector::parse(selector).ok()
}

fn unique_candidate<'a>(
    candidates: &'a [Candidate],
    selector: &DeviceSelector,
) -> Result<&'a Candidate, DeviceDiscoveryError> {
    let mut matches = candidates
        .iter()
        .filter(|candidate| candidate.selector.as_ref() == Some(selector));
    let candidate = matches
        .next()
        .ok_or_else(|| DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::DeviceNotFound))?;
    if matches.next().is_some() {
        return Err(DeviceDiscoveryError::new(
            DeviceDiscoveryErrorCode::AmbiguousIdentity,
        ));
    }
    Ok(candidate)
}

struct SnapshotHost {
    observations: Vec<DeviceObservation>,
}

impl SnapshotHost {
    fn from_candidates(candidates: &[Candidate]) -> Self {
        let observations = candidates
            .iter()
            .map(|candidate| candidate.observation.clone())
            .collect();
        Self { observations }
    }
}

impl DeviceDiscoveryHost for SnapshotHost {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        Ok(self.observations.clone())
    }

    fn discover_with_context(
        &self,
        context: &DeviceDiscoveryContext<'_>,
    ) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        if context.is_cancelled() {
            Err(DeviceAdapterError::Cancelled)
        } else {
            Ok(self.observations.clone())
        }
    }
}

struct NotificationContext {
    tracker: Mutex<AttachmentTracker>,
    monitoring_epoch: MonitoringEpoch,
    callback_gate: QuiescenceGate,
}

impl NotificationContext {
    fn new() -> Self {
        let tracker = AttachmentTracker::new(GenerationClock::process());
        let monitoring_epoch = tracker.monitoring_epoch();
        Self {
            tracker: Mutex::new(tracker),
            monitoring_epoch,
            callback_gate: QuiescenceGate::new(),
        }
    }

    fn tracker_lock(&self) -> MutexGuard<'_, AttachmentTracker> {
        match self.tracker.lock() {
            Ok(tracker) => tracker,
            Err(poisoned) => {
                self.tracker.clear_poison();
                let mut tracker = poisoned.into_inner();
                tracker.monitoring_interrupted();
                tracker
            }
        }
    }

    fn begin_reconciliation(&self) -> Result<Reconciliation, DeviceAdapterError> {
        self.tracker_lock()
            .begin_reconciliation()
            .map_err(map_reconciliation_error)
    }

    fn complete_reconciliation(
        &self,
        reconciliation: Reconciliation,
        keys: &[AttachmentKey],
    ) -> Result<std::collections::BTreeMap<AttachmentKey, AttachmentGeneration>, DeviceAdapterError>
    {
        self.tracker_lock()
            .complete_reconciliation(reconciliation, keys)
            .map_err(map_reconciliation_error)
    }

    fn notification(&self) {
        self.monitoring_epoch.signal();
        self.tracker_lock().notification_observed();
    }

    fn monitoring_interrupted(&self) {
        self.monitoring_epoch.signal();
        self.tracker_lock().notification_observed();
    }

    fn register_watch(
        &self,
        key: &AttachmentKey,
        generation: AttachmentGeneration,
    ) -> Result<GenerationWatch, ReconciliationError> {
        self.tracker_lock().register_watch(key, generation)
    }

    fn admit_if_generation_current<T>(
        &self,
        key: &AttachmentKey,
        generation: AttachmentGeneration,
        watch: &GenerationWatch,
        admit: impl FnOnce() -> T,
    ) -> Result<T, ()> {
        let tracker = self.tracker_lock();
        if !watch.is_valid() || !tracker.is_current_generation(key, generation) {
            return Err(());
        }
        let evidence = admit();
        if !watch.claim_current_at_admission() || !tracker.is_current_generation(key, generation) {
            return Err(());
        }
        Ok(evidence)
    }
}

fn map_reconciliation_error(_: ReconciliationError) -> DeviceAdapterError {
    DeviceAdapterError::DiscoveryFailed
}

struct NotificationRegistration {
    handle: Option<HCMNOTIFICATION>,
    callback_context: Option<usize>,
    context: Arc<NotificationContext>,
}

// The opaque notification handle is process-wide. Access is serialized by the
// adapter's registration mutex; the raw callback Arc keeps context alive until
// successful unregister and callback quiescence.
unsafe impl Send for NotificationRegistration {}

impl NotificationRegistration {
    fn new(context: Arc<NotificationContext>) -> Result<Self, DeviceAdapterError> {
        let callback_data_size = u32::try_from(std::mem::size_of::<CM_NOTIFY_FILTER>())
            .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
        let raw_context = Arc::into_raw(Arc::clone(&context));
        let callback_context = raw_context as usize;
        let filter = CM_NOTIFY_FILTER {
            cbSize: callback_data_size,
            FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
            u: CM_NOTIFY_FILTER_0 {
                DeviceInterface: CM_NOTIFY_FILTER_0_0 {
                    ClassGuid: GUID_DEVINTERFACE_USB_DEVICE,
                },
            },
            ..CM_NOTIFY_FILTER::default()
        };
        let mut handle = std::mem::MaybeUninit::<HCMNOTIFICATION>::uninit();
        let status = unsafe {
            CM_Register_Notification(
                &filter,
                Some(raw_context.cast::<c_void>()),
                Some(usb_notification_callback),
                handle.as_mut_ptr(),
            )
        };
        if status != CR_SUCCESS {
            // Registration failed, so the API retains no callback ownership.
            unsafe { drop(Arc::from_raw(raw_context)) };
            return Err(DeviceAdapterError::DiscoveryFailed);
        }
        Ok(Self {
            handle: Some(unsafe { handle.assume_init() }),
            callback_context: Some(callback_context),
            context,
        })
    }

    fn unregister(&mut self) -> Result<(), DeviceAdapterError> {
        if let Some(handle) = self.handle {
            let quiescent = unregister_then_quiesce(&self.context.callback_gate, || {
                let status = unsafe { CM_Unregister_Notification(handle) };
                if status == CR_SUCCESS {
                    Ok(())
                } else {
                    Err(DeviceAdapterError::DiscoveryFailed)
                }
            })?;
            if !quiescent {
                return Err(DeviceAdapterError::DiscoveryFailed);
            }
            self.handle = None;
        } else {
            self.context.callback_gate.stop_accepting();
            if !self.context.callback_gate.wait_for_callbacks() {
                return Err(DeviceAdapterError::DiscoveryFailed);
            }
        }
        if let Some(raw_context) = self.callback_context.take() {
            // The API has unregistered and every callback admitted by the gate
            // has settled; release the strong reference passed to Windows.
            unsafe { drop(Arc::from_raw(raw_context as *const NotificationContext)) };
        }
        Ok(())
    }
}

impl Drop for NotificationRegistration {
    fn drop(&mut self) {
        let _ = self.unregister();
    }
}

unsafe extern "system" fn usb_notification_callback(
    _notification: HCMNOTIFICATION,
    context: *const c_void,
    _action: windows::Win32::Devices::DeviceAndDriverInstallation::CM_NOTIFY_ACTION,
    _event_data: *const windows::Win32::Devices::DeviceAndDriverInstallation::CM_NOTIFY_EVENT_DATA,
    _event_data_size: u32,
) -> u32 {
    if context.is_null() {
        return 0;
    }
    // Registration retains a strong Arc until CM_Unregister_Notification has
    // returned and admitted callbacks have settled.
    let context = unsafe { &*(context.cast::<NotificationContext>()) };
    let _callback = match context.callback_gate.enter() {
        Ok(callback) => callback,
        Err(GateEnterError::Closed) => return 0,
        Err(GateEnterError::Poisoned | GateEnterError::Exhausted) => {
            context.monitoring_interrupted();
            return 0;
        }
    };
    context.notification();
    0
}

struct DeviceLease {
    key: String,
    generation: AttachmentGeneration,
    native_settled: bool,
}

static DEVICE_LEASES: OnceLock<Mutex<std::collections::HashMap<String, AttachmentGeneration>>> =
    OnceLock::new();

struct QuarantinedNativeOwnership {
    _worker: Option<std::thread::JoinHandle<()>>,
    failures: DeviceNativeSettlementFailures,
}

#[derive(Default)]
struct NativeSettlementQuarantine {
    ownership: Mutex<Vec<QuarantinedNativeOwnership>>,
}

impl NativeSettlementQuarantine {
    fn retain(
        &self,
        worker: Option<std::thread::JoinHandle<()>>,
        failures: DeviceNativeSettlementFailures,
    ) {
        let mut ownership = match self.ownership.lock() {
            Ok(ownership) => ownership,
            Err(poisoned) => {
                self.ownership.clear_poison();
                poisoned.into_inner()
            }
        };
        ownership.push(QuarantinedNativeOwnership {
            _worker: worker,
            failures,
        });
    }

    fn failures(&self) -> DeviceNativeSettlementFailures {
        let ownership = match self.ownership.lock() {
            Ok(ownership) => ownership,
            Err(poisoned) => {
                self.ownership.clear_poison();
                poisoned.into_inner()
            }
        };
        ownership
            .iter()
            .flat_map(|entry| entry.failures.iter())
            .fold(DeviceNativeSettlementFailures::empty(), |set, failure| {
                set.with(failure)
            })
    }
}

static NATIVE_SETTLEMENT_QUARANTINE: OnceLock<NativeSettlementQuarantine> = OnceLock::new();

fn native_settlement_quarantine() -> &'static NativeSettlementQuarantine {
    NATIVE_SETTLEMENT_QUARANTINE.get_or_init(NativeSettlementQuarantine::default)
}

fn settle_native_inspection(
    native: &mut wpd::InspectionOutcome<wpd::StorageInspection>,
    lease: &mut DeviceLease,
    diagnostics: &mut Vec<String>,
    quarantine: &NativeSettlementQuarantine,
) -> Result<(), DeviceDiscoveryError> {
    lease.apply_native_settlement(native.native_settled);
    let mut settlement_failures = native.failure_set();
    let has_unsettled_failure = settlement_failures
        .iter()
        .any(|failure| failure != DeviceNativeSettlementFailure::CancellationDispatch);
    // A dispatch failure alone does not prove that the worker returned or
    // native resources settled; retain uncertainty for the outer mapper.
    if !native.native_settled && !has_unsettled_failure {
        settlement_failures =
            settlement_failures.with(DeviceNativeSettlementFailure::WorkerSettlement);
    }
    for failure in settlement_failures.iter() {
        diagnostics.push(format!("native_settlement={}", failure.code()));
    }
    if !native.native_settled {
        quarantine.retain(native.quarantined_worker.take(), settlement_failures);
    }
    if settlement_failures.is_empty() {
        Ok(())
    } else {
        Err(DeviceDiscoveryError::with_native_settlement_failures(
            DeviceDiscoveryErrorCode::DiscoveryFailed,
            settlement_failures,
        ))
    }
}

fn native_settlement_disposition(
    quarantine: &NativeSettlementQuarantine,
) -> Result<(), DeviceAdapterError> {
    if quarantine.failures().is_empty() {
        Ok(())
    } else {
        Err(DeviceAdapterError::DiscoveryFailed)
    }
}

impl DeviceLease {
    fn try_acquire(
        identity_key: &str,
        generation: AttachmentGeneration,
    ) -> Result<Self, DeviceAdapterError> {
        let key = identity_key.to_ascii_uppercase();
        let leases = DEVICE_LEASES.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
        let mut leases = match leases.lock() {
            Ok(leases) => leases,
            Err(poisoned) => {
                leases.clear_poison();
                poisoned.into_inner()
            }
        };
        if leases.contains_key(&key) {
            return Err(DeviceAdapterError::ProbeUnavailable);
        }
        leases.insert(key.clone(), generation);
        Ok(Self {
            key,
            generation,
            native_settled: true,
        })
    }

    fn is_bound_to(&self, generation: AttachmentGeneration) -> bool {
        self.generation == generation
    }

    fn mark_native_activity(&mut self) {
        self.native_settled = false;
    }

    fn mark_native_settled(&mut self) {
        self.native_settled = true;
    }

    fn apply_native_settlement(&mut self, settled: bool) {
        if settled {
            self.mark_native_settled();
        }
    }
}

impl Drop for DeviceLease {
    fn drop(&mut self) {
        if !self.native_settled {
            return;
        }
        if let Some(leases) = DEVICE_LEASES.get() {
            let mut leases = match leases.lock() {
                Ok(leases) => leases,
                Err(poisoned) => {
                    leases.clear_poison();
                    poisoned.into_inner()
                }
            };
            if leases.get(&self.key) == Some(&self.generation) {
                leases.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Candidate, DeviceLease, NotificationContext, WindowsMtpAdapter,
        mark_duplicate_selectors_ambiguous, prefer_context_cancellation, selector_for_serial,
        usb_notification_callback,
    };
    use crate::device::windows_attachment_tracker::{
        AttachmentKey, AttachmentTracker, GenerationClock,
    };
    use crate::device::{
        DeviceAdapterError, DeviceDiscoveryContext, DeviceDiscoveryError, DeviceDiscoveryErrorCode,
        DeviceIdentityEvidence, DeviceNativeSettlementFailure, DeviceNativeSettlementFailures,
        DeviceSelector,
    };
    use crate::inspection::CancellationHandle;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    fn settlement_failure_sets() -> Vec<DeviceNativeSettlementFailures> {
        let failures = [
            DeviceNativeSettlementFailure::CancellationDispatch,
            DeviceNativeSettlementFailure::WorkerSettlement,
            DeviceNativeSettlementFailure::DispatcherSettlement,
            DeviceNativeSettlementFailure::WpdClose,
            DeviceNativeSettlementFailure::ComInterfaceRevocation,
        ];
        (1..(1u8 << failures.len()))
            .map(|mask| {
                failures
                    .iter()
                    .enumerate()
                    .filter(|(bit, _)| mask & (1u8 << *bit) != 0)
                    .fold(
                        DeviceNativeSettlementFailures::empty(),
                        |set, (_, failure)| set.with(*failure),
                    )
            })
            .collect()
    }

    #[test]
    fn cancellation_after_direct_adapter_error_preserves_cancelled_disposition() {
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(10));
        cancellation.cancel();

        let prior_result: Result<(), DeviceDiscoveryError> = Err(DeviceDiscoveryError::new(
            DeviceDiscoveryErrorCode::DiscoveryFailed,
        ));
        let result = prefer_context_cancellation(&context, prior_result);

        assert_eq!(
            result.err().map(|error| error.code()),
            Some(DeviceDiscoveryErrorCode::Cancelled)
        );
    }

    #[test]
    fn settled_cancellation_dispatch_failure_keeps_cancelled_disposition_and_metadata() {
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(10));
        cancellation.cancel();
        let failures = DeviceNativeSettlementFailures::one(
            DeviceNativeSettlementFailure::CancellationDispatch,
        );
        let prior_result: Result<(), DeviceDiscoveryError> =
            Err(DeviceDiscoveryError::with_native_settlement_failures(
                DeviceDiscoveryErrorCode::DiscoveryFailed,
                failures,
            ));

        let error = prefer_context_cancellation(&context, prior_result).unwrap_err();
        assert_eq!(error.code(), DeviceDiscoveryErrorCode::Cancelled);
        assert_eq!(error.native_settlement_failures(), failures);
    }

    #[test]
    fn uncertain_native_settlement_failure_remains_discovery_failed_after_cancellation() {
        let cancellation = CancellationHandle::new();
        let context =
            DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(10));
        cancellation.cancel();
        let failures = DeviceNativeSettlementFailures::one(DeviceNativeSettlementFailure::WpdClose);
        let prior_result: Result<(), DeviceDiscoveryError> =
            Err(DeviceDiscoveryError::with_native_settlement_failures(
                DeviceDiscoveryErrorCode::DiscoveryFailed,
                failures,
            ));

        let error = prefer_context_cancellation(&context, prior_result).unwrap_err();
        assert_eq!(error.code(), DeviceDiscoveryErrorCode::DiscoveryFailed);
        assert_eq!(error.native_settlement_failures(), failures);
    }

    #[test]
    fn cancellation_mapping_preserves_every_native_settlement_failure_combination() {
        for failures in settlement_failure_sets() {
            let cancellation = CancellationHandle::new();
            let context = DeviceDiscoveryContext::new(
                &cancellation,
                Instant::now() + Duration::from_secs(10),
            );
            cancellation.cancel();
            let prior_result: Result<(), DeviceDiscoveryError> =
                Err(DeviceDiscoveryError::with_native_settlement_failures(
                    DeviceDiscoveryErrorCode::DiscoveryFailed,
                    failures,
                ));

            let error = prefer_context_cancellation(&context, prior_result).unwrap_err();
            let expected = if failures.only_cancellation_dispatch() {
                DeviceDiscoveryErrorCode::Cancelled
            } else {
                DeviceDiscoveryErrorCode::DiscoveryFailed
            };
            assert_eq!(error.code(), expected, "failures={failures:?}");
            assert_eq!(error.native_settlement_failures(), failures);
        }
    }

    #[test]
    fn missing_physical_serial_is_connection_only_not_ambiguous() {
        let mut tracker = AttachmentTracker::new(GenerationClock::process());
        let key = AttachmentKey::new("attachment-a");
        let reconciliation = tracker.begin_reconciliation().unwrap();
        let generation = tracker
            .complete_reconciliation(reconciliation, std::slice::from_ref(&key))
            .unwrap()[&key];
        let candidate = Candidate::new(
            super::wpd::RawCandidate {
                pnp_id: "WPD identifier kept opaque".to_owned(),
                attachment_key: "USB physical parent A".to_owned(),
                serial: None,
            },
            generation,
        );

        assert_eq!(
            candidate.observation.identity,
            DeviceIdentityEvidence::ConnectionOnly
        );
    }

    #[test]
    fn duplicate_stable_selectors_are_reported_as_ambiguous() {
        let mut candidates = [
            Candidate::new(
                super::wpd::RawCandidate {
                    pnp_id: "WPD identifier A".to_owned(),
                    attachment_key: "USB physical parent A".to_owned(),
                    serial: Some("same-device-serial".to_owned()),
                },
                test_generation("duplicate-a"),
            ),
            Candidate::new(
                super::wpd::RawCandidate {
                    pnp_id: "WPD identifier B".to_owned(),
                    attachment_key: "USB physical parent B".to_owned(),
                    serial: Some("same-device-serial".to_owned()),
                },
                test_generation("duplicate-b"),
            ),
        ];

        mark_duplicate_selectors_ambiguous(&mut candidates);

        assert!(
            candidates
                .iter()
                .all(|candidate| candidate.selector.is_none())
        );
        assert!(candidates.iter().all(|candidate| {
            candidate.observation.identity == DeviceIdentityEvidence::Ambiguous
        }));
    }

    #[test]
    fn generation_invalidated_immediately_before_final_admission_rejects_evidence() {
        let context = NotificationContext::new();
        let attachment = AttachmentKey::new("final-admission");
        let reconciliation = context.begin_reconciliation().unwrap();
        let generation = context
            .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
            .unwrap()[&attachment];
        let watch = context.register_watch(&attachment, generation).unwrap();
        context.notification();
        let mut admitted = false;

        let admission =
            context
                .admit_if_generation_current(&attachment, generation, &watch, || admitted = true);

        assert!(admission.is_err());
        assert!(!admitted);
    }

    #[test]
    fn callback_during_final_evidence_admission_rejects_evidence() {
        let context = NotificationContext::new();
        let attachment = AttachmentKey::new("callback-during-final-admission");
        let reconciliation = context.begin_reconciliation().unwrap();
        let generation = context
            .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
            .unwrap()[&attachment];
        let watch = context.register_watch(&attachment, generation).unwrap();
        let mut admitted = false;

        let admission =
            context.admit_if_generation_current(&attachment, generation, &watch, || {
                admitted = true;
                // This is the callback's first operation before it waits on
                // the tracker mutex. The existing callback race control
                // covers that callback-to-epoch connection.
                context.monitoring_epoch.signal();
                "evidence"
            });

        assert!(admitted);
        assert!(
            admission.is_err(),
            "invalidation during admission must reject evidence"
        );
    }

    #[test]
    fn callback_invalidates_watch_before_waiting_for_tracker_lock() {
        let context = Arc::new(NotificationContext::new());
        let attachment = AttachmentKey::new("callback-final-admission-race");
        let reconciliation = context.begin_reconciliation().unwrap();
        let generation = context
            .complete_reconciliation(reconciliation, std::slice::from_ref(&attachment))
            .unwrap()[&attachment];
        let watch = context.register_watch(&attachment, generation).unwrap();
        let tracker = context.tracker.lock().unwrap();
        let callback_context = Arc::clone(&context);
        let callback = thread::spawn(move || {
            let raw_context = Arc::into_raw(callback_context);
            unsafe {
                usb_notification_callback(
                    Default::default(),
                    raw_context.cast(),
                    Default::default(),
                    std::ptr::null(),
                    0,
                );
                drop(Arc::from_raw(raw_context));
            }
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while watch.is_valid() && Instant::now() < deadline {
            thread::yield_now();
        }
        assert!(
            !watch.is_valid(),
            "notification must invalidate before tracker lock"
        );
        drop(tracker);
        callback.join().unwrap();

        let admission = context.admit_if_generation_current(&attachment, generation, &watch, || ());
        assert!(admission.is_err());
    }

    #[test]
    fn selector_is_redacted_hash_of_vendor_product_and_physical_serial() {
        let selector = selector_for_serial("DBI-SERIAL").unwrap();
        assert_eq!(selector.as_str().len(), 72);
        assert!(!selector.as_str().contains("DBI-SERIAL"));
        assert_ne!(selector, selector_for_serial("OTHER-SERIAL").unwrap());
    }

    #[test]
    fn a_device_cannot_be_leased_by_two_inspections_at_once() {
        let generation = test_generation("lease-a");
        let first = DeviceLease::try_acquire("win-mtp-ABC", generation).unwrap();
        assert!(DeviceLease::try_acquire("WIN-MTP-abc", generation).is_err());
        drop(first);
        assert!(DeviceLease::try_acquire("win-mtp-ABC", generation).is_ok());
    }

    #[test]
    fn unsettled_native_activity_quarantines_the_device_lease_across_generations() {
        let first_generation = test_generation("lease-quarantine-a");
        let second_generation = test_generation("lease-quarantine-b");
        let mut lease = DeviceLease::try_acquire("win-mtp-quarantine", first_generation).unwrap();
        lease.mark_native_activity();
        drop(lease);

        assert!(DeviceLease::try_acquire("win-mtp-quarantine", second_generation).is_err());
    }

    #[test]
    fn unsettled_worker_is_retained_and_teardown_reports_it() {
        let quarantine = super::NativeSettlementQuarantine::default();
        let first_generation = test_generation("settlement-publication-a");
        let second_generation = test_generation("settlement-publication-b");
        let mut lease =
            DeviceLease::try_acquire("wpd-settlement-publication", first_generation).unwrap();
        lease.mark_native_activity();
        let (entered_sender, entered_receiver) = mpsc::sync_channel(1);
        let (release_sender, release_receiver) = mpsc::sync_channel(1);
        let (done_sender, done_receiver) = mpsc::sync_channel(1);
        let native_reference_released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_native_reference = Arc::clone(&native_reference_released);
        let worker = thread::spawn(move || {
            entered_sender.send(()).unwrap();
            release_receiver.recv().unwrap();
            worker_native_reference.store(true, std::sync::atomic::Ordering::SeqCst);
            done_sender.send(()).unwrap();
        });
        entered_receiver.recv().unwrap();
        let mut native = super::wpd::InspectionOutcome {
            result: Err(DeviceAdapterError::DiscoveryFailed),
            failures: vec![DeviceNativeSettlementFailure::WpdClose],
            native_settled: false,
            quarantined_worker: Some(worker),
        };
        let mut diagnostics = Vec::new();

        let error =
            super::settle_native_inspection(&mut native, &mut lease, &mut diagnostics, &quarantine)
                .unwrap_err();

        assert_eq!(error.code(), DeviceDiscoveryErrorCode::DiscoveryFailed);
        assert!(
            error
                .native_settlement_failures()
                .contains(DeviceNativeSettlementFailure::WpdClose)
        );
        assert_eq!(diagnostics, ["native_settlement=wpd_close_failed"]);
        assert_eq!(
            quarantine.failures(),
            DeviceNativeSettlementFailures::one(DeviceNativeSettlementFailure::WpdClose)
        );
        assert!(!native_reference_released.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(quarantine.ownership.lock().unwrap().len(), 1);
        assert!(super::native_settlement_disposition(&quarantine).is_err());
        drop(lease);
        assert!(DeviceLease::try_acquire("wpd-settlement-publication", second_generation).is_err());

        release_sender.send(()).unwrap();
        done_receiver.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(native_reference_released.load(std::sync::atomic::Ordering::SeqCst));
        assert!(quarantine.ownership.lock().unwrap()[0]._worker.is_some());
        assert!(super::native_settlement_disposition(&quarantine).is_err());
    }

    #[test]
    fn unsettled_native_failure_sets_quarantine_leases_and_preserve_all_metadata() {
        for (index, failures) in settlement_failure_sets().into_iter().enumerate() {
            let quarantine = super::NativeSettlementQuarantine::default();
            let identity = format!("wpd-settlement-failure-set-{index}");
            let first_generation = test_generation(&format!("lease-failure-set-a-{index}"));
            let second_generation = test_generation(&format!("lease-failure-set-b-{index}"));
            let mut lease = DeviceLease::try_acquire(&identity, first_generation).unwrap();
            lease.mark_native_activity();
            let mut native = super::wpd::InspectionOutcome {
                result: Err(DeviceAdapterError::DiscoveryFailed),
                failures: failures.iter().collect(),
                native_settled: false,
                quarantined_worker: None,
            };
            let mut diagnostics = Vec::new();

            let error = super::settle_native_inspection(
                &mut native,
                &mut lease,
                &mut diagnostics,
                &quarantine,
            )
            .unwrap_err();

            let expected_failures = if failures.only_cancellation_dispatch() {
                failures.with(DeviceNativeSettlementFailure::WorkerSettlement)
            } else {
                failures
            };

            assert_eq!(error.native_settlement_failures(), expected_failures);
            assert_eq!(quarantine.failures(), expected_failures);
            assert_eq!(
                diagnostics,
                expected_failures
                    .iter()
                    .map(|failure| format!("native_settlement={}", failure.code()))
                    .collect::<Vec<_>>()
            );
            let cancellation = CancellationHandle::new();
            let context = DeviceDiscoveryContext::new(
                &cancellation,
                Instant::now() + Duration::from_secs(10),
            );
            cancellation.cancel();
            let mapped =
                super::prefer_context_cancellation::<()>(&context, Err(error)).unwrap_err();
            assert_eq!(mapped.code(), DeviceDiscoveryErrorCode::DiscoveryFailed);
            assert_eq!(mapped.native_settlement_failures(), expected_failures);
            drop(lease);
            assert!(DeviceLease::try_acquire(&identity, second_generation).is_err());
        }
    }

    #[test]
    fn process_quarantine_survives_adapter_recreation() {
        const CHILD: &str = "NSCB_SETTLEMENT_QUARANTINE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("process_quarantine_survives_adapter_recreation")
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated quarantine test failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let failures = DeviceNativeSettlementFailures::one(DeviceNativeSettlementFailure::WpdClose)
            .with(DeviceNativeSettlementFailure::ComInterfaceRevocation);
        let worker = thread::spawn(|| {});
        let quarantine = super::native_settlement_quarantine();
        quarantine.retain(Some(worker), failures);

        for _ in 0..2 {
            let adapter = WindowsMtpAdapter::new();
            assert_eq!(adapter.outstanding_native_settlement_failures(), failures);
            assert_eq!(adapter.teardown(), Err(DeviceAdapterError::DiscoveryFailed));
        }
        assert_eq!(quarantine.failures(), failures);
        assert!(quarantine.ownership.lock().unwrap()[0]._worker.is_some());
    }

    #[test]
    fn usb_notification_callback_invalidates_the_previous_attachment_generation() {
        let context = Arc::new(NotificationContext::new());
        let key = AttachmentKey::new("device-a");
        let first = {
            let reconciliation = context.begin_reconciliation().unwrap();
            context
                .complete_reconciliation(reconciliation, std::slice::from_ref(&key))
                .unwrap()[&key]
                .token()
        };

        let raw_context = Arc::into_raw(Arc::clone(&context));
        unsafe {
            usb_notification_callback(
                Default::default(),
                raw_context.cast(),
                Default::default(),
                std::ptr::null(),
                0,
            );
            drop(Arc::from_raw(raw_context));
        }

        let reconciliation = context.begin_reconciliation().unwrap();
        let second = context
            .complete_reconciliation(reconciliation, std::slice::from_ref(&key))
            .unwrap()[&key]
            .token();
        assert_ne!(first, second);
    }

    #[test]
    fn selector_parser_retains_its_existing_input_contract() {
        assert!(DeviceSelector::parse("win-mtp-0123456789abcdef").is_ok());
    }

    fn test_generation(key: &str) -> super::AttachmentGeneration {
        let mut tracker = AttachmentTracker::new(GenerationClock::process());
        let key = AttachmentKey::new(key);
        let reconciliation = tracker.begin_reconciliation().unwrap();
        tracker
            .complete_reconciliation(reconciliation, std::slice::from_ref(&key))
            .unwrap()[&key]
    }
}
