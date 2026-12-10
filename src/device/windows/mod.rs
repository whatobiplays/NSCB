mod wpd;

use super::windows_attachment_tracker::{
    ActivityGuard, AttachmentGeneration, AttachmentKey, AttachmentTracker, GateEnterError,
    GenerationClock, QuiescenceGate, Reconciliation, ReconciliationError, unregister_then_quiesce,
};
use super::{
    CapabilityEvidence, CapabilityEvidenceKind, ConnectionIdentity, DeviceAdapterError,
    DeviceCapability, DeviceDiscoveryContext, DeviceDiscoveryError, DeviceDiscoveryErrorCode,
    DeviceDiscoveryHost, DeviceIdentityEvidence, DeviceInspection, DeviceObservation,
    DeviceProtocol, DeviceSelector, DeviceTransportKind, EvidenceProvenance, ResponderIdentity,
    ResponderInstanceContinuity, StableIdentityProof, TransportIdentity, map_adapter_error,
};
use crate::engine::Engine;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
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
        let callback_context = Arc::new(NotificationContext {
            tracker: Mutex::new(AttachmentTracker::new(GenerationClock::process())),
            callback_gate: QuiescenceGate::new(),
        });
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
        let Some(current) = registration.as_mut() else {
            return Ok(());
        };
        current.unregister()?;
        registration.take();
        Ok(())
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
        let result = self.inspect_inner(engine, selector, context, &mut diagnostics);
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
            .map(|candidate| AttachmentKey::new(candidate.pnp_id.clone()))
            .collect::<Vec<_>>();
        let generations = self
            .callback_context
            .complete_reconciliation(reconciliation, &keys)?;
        raw_candidates
            .into_iter()
            .map(|candidate| {
                let key = AttachmentKey::new(candidate.pnp_id.clone());
                let generation = generations
                    .get(&key)
                    .copied()
                    .ok_or(DeviceAdapterError::DiscoveryFailed)?;
                Ok(Candidate::new(candidate, generation))
            })
            .collect()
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
        diagnostics.push("selection=explicit_unique".to_owned());
        diagnostics.push("provider=windows-wpd-0.62.2; profile=mtp-057e-201d".to_owned());

        let lease_key = selected
            .selector
            .as_ref()
            .map(DeviceSelector::as_str)
            .ok_or_else(|| {
                DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::AmbiguousIdentity)
            })?;
        let lease = DeviceLease::try_acquire(lease_key).map_err(map_adapter_error)?;
        let before_open = self
            .scan_candidates(Some(context))
            .map_err(map_adapter_error)?;
        let selected_before_open = unique_candidate(&before_open, selector)
            .map_err(|_| DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::ConnectionChanged))?;
        if selected_before_open.observation != selected_observation {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::ConnectionChanged,
            ));
        }

        let storage = wpd::inspect_selected(selected_before_open.pnp_id.clone(), context)
            .map_err(map_adapter_error)?;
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
        if selected_after.observation != selected_observation {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::ConnectionChanged,
            ));
        }

        let final_observation = selected_after.observation_with_inventory_evidence();
        let final_snapshot = SnapshotHost {
            observations: vec![final_observation],
        };
        let inspection = engine.inspect_device_with_context(&final_snapshot, selector, context)?;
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
    selector: Option<DeviceSelector>,
    observation: DeviceObservation,
}

impl Candidate {
    fn new(raw: wpd::RawCandidate, generation: AttachmentGeneration) -> Self {
        let selector = raw.serial.as_deref().and_then(selector_for_serial);
        let identity =
            selector
                .as_ref()
                .map_or_else(DeviceIdentityEvidence::ambiguous, |selector| {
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
    callback_gate: QuiescenceGate,
}

impl NotificationContext {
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
        self.tracker_lock().notification();
    }

    fn monitoring_interrupted(&self) {
        self.tracker_lock().monitoring_interrupted();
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
}

static DEVICE_LEASES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

impl DeviceLease {
    fn try_acquire(identity_key: &str) -> Result<Self, DeviceAdapterError> {
        let key = identity_key.to_ascii_uppercase();
        let leases = DEVICE_LEASES.get_or_init(|| Mutex::new(HashSet::new()));
        let mut leases = match leases.lock() {
            Ok(leases) => leases,
            Err(poisoned) => {
                leases.clear_poison();
                poisoned.into_inner()
            }
        };
        if !leases.insert(key.clone()) {
            return Err(DeviceAdapterError::ProbeUnavailable);
        }
        Ok(Self { key })
    }
}

impl Drop for DeviceLease {
    fn drop(&mut self) {
        if let Some(leases) = DEVICE_LEASES.get() {
            let mut leases = match leases.lock() {
                Ok(leases) => leases,
                Err(poisoned) => {
                    leases.clear_poison();
                    poisoned.into_inner()
                }
            };
            leases.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DeviceLease, NotificationContext, selector_for_serial, usb_notification_callback};
    use crate::device::DeviceSelector;
    use crate::device::windows_attachment_tracker::{
        AttachmentKey, AttachmentTracker, GenerationClock, QuiescenceGate,
    };
    use std::sync::{Arc, Mutex};

    #[test]
    fn selector_is_redacted_hash_of_vendor_product_and_physical_serial() {
        let selector = selector_for_serial("DBI-SERIAL").unwrap();
        assert_eq!(selector.as_str().len(), 72);
        assert!(!selector.as_str().contains("DBI-SERIAL"));
        assert_ne!(selector, selector_for_serial("OTHER-SERIAL").unwrap());
    }

    #[test]
    fn a_device_cannot_be_leased_by_two_inspections_at_once() {
        let first = DeviceLease::try_acquire("win-mtp-ABC").unwrap();
        assert!(DeviceLease::try_acquire("WIN-MTP-abc").is_err());
        drop(first);
        assert!(DeviceLease::try_acquire("win-mtp-ABC").is_ok());
    }

    #[test]
    fn usb_notification_callback_invalidates_the_previous_attachment_generation() {
        let context = Arc::new(NotificationContext {
            tracker: Mutex::new(AttachmentTracker::new(GenerationClock::process())),
            callback_gate: QuiescenceGate::new(),
        });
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
}
