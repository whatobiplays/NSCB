use nscb::{
    CancellationHandle, CapabilityEvidence, CapabilityEvidenceKind, ConnectionIdentity,
    DeviceAdapterError, DeviceCapability, DeviceDiscoveryContext, DeviceDiscoveryErrorCode,
    DeviceDiscoveryHost, DeviceIdentityEvidence, DeviceObservation, DeviceProtocol, DeviceSelector,
    DeviceTransportKind, Engine, EvidenceProvenance, ResponderIdentity, ResponderInstanceIdentity,
    StableIdentityProof, TransportIdentity, UnavailableDeviceDiscoveryHost,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct LegacyHost {
    calls: AtomicUsize,
    observations: Vec<DeviceObservation>,
}

impl DeviceDiscoveryHost for LegacyHost {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.observations.clone())
    }
}

fn observation() -> DeviceObservation {
    DeviceObservation::new(
        DeviceIdentityEvidence::stable(
            DeviceSelector::parse("context-device").unwrap(),
            StableIdentityProof::SyntheticFixture,
        ),
        ConnectionIdentity::new("context-connection"),
        ResponderIdentity::new("fixture", None),
        TransportIdentity::new(DeviceTransportKind::LocalUsb, "context-transport"),
        DeviceProtocol::Mtp,
        vec![CapabilityEvidence::new(
            DeviceCapability::Installation,
            CapabilityEvidenceKind::ProbeAcknowledged,
            EvidenceProvenance::Synthetic,
        )],
        ResponderInstanceIdentity::new("context-instance"),
    )
}

fn active_context(handle: &CancellationHandle) -> DeviceDiscoveryContext<'_> {
    DeviceDiscoveryContext::new(handle, Instant::now() + Duration::from_secs(60))
}

struct ContextHost {
    calls: AtomicUsize,
    uncontrolled_calls: AtomicUsize,
    observations: Vec<DeviceObservation>,
    cancel_after_discovery: Option<CancellationHandle>,
}

struct CancellingFailureHost(CancellationHandle);

impl DeviceDiscoveryHost for CancellingFailureHost {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        Err(DeviceAdapterError::DiscoveryFailed)
    }

    fn discover_with_context(
        &self,
        _context: &DeviceDiscoveryContext<'_>,
    ) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        self.0.cancel();
        Err(DeviceAdapterError::DiscoveryFailed)
    }
}

impl DeviceDiscoveryHost for ContextHost {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        self.uncontrolled_calls.fetch_add(1, Ordering::SeqCst);
        Err(DeviceAdapterError::DiscoveryFailed)
    }

    fn discover_with_context(
        &self,
        context: &DeviceDiscoveryContext<'_>,
    ) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert!(!context.is_cancelled());
        assert!(!context.is_expired());
        if let Some(cancellation) = &self.cancel_after_discovery {
            cancellation.cancel();
        }
        Ok(self.observations.clone())
    }
}

#[test]
fn all_context_engine_methods_reject_legacy_hosts_without_discovering() {
    let engine = Engine::new();
    let host = LegacyHost {
        calls: AtomicUsize::new(0),
        observations: vec![observation()],
    };
    let cancellation = CancellationHandle::new();
    let context = active_context(&cancellation);
    let selector = DeviceSelector::parse("context-device").unwrap();

    assert_eq!(
        engine
            .discover_devices_with_context(&host, &context)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::DiscoveryFailed
    );
    assert_eq!(
        engine
            .inspect_device_with_context(&host, &selector, &context)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::DiscoveryFailed
    );
    assert_eq!(
        engine
            .negotiate_capabilities_with_context(&host, &selector, &context)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::DiscoveryFailed
    );
    assert_eq!(
        engine
            .select_device_with_context(&host, &selector, &context)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::DiscoveryFailed
    );
    assert_eq!(host.calls.load(Ordering::SeqCst), 0);

    let selection = engine.select_device(&host, &selector).unwrap();
    let binding = engine
        .create_device_plan_binding(&selection, DeviceCapability::Installation)
        .unwrap();
    host.calls.store(0, Ordering::SeqCst);

    assert_eq!(
        engine
            .create_device_plan_binding_with_context(
                &selection,
                DeviceCapability::Installation,
                &context,
            )
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::DiscoveryFailed
    );
    assert_eq!(
        engine
            .revalidate_device_plan_with_context(&binding, &context)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::DiscoveryFailed
    );
    assert_eq!(host.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn contextual_host_supports_all_six_context_engine_methods() {
    let engine = Engine::new();
    let host = ContextHost {
        calls: AtomicUsize::new(0),
        uncontrolled_calls: AtomicUsize::new(0),
        observations: vec![observation()],
        cancel_after_discovery: None,
    };
    let cancellation = CancellationHandle::new();
    let context = active_context(&cancellation);
    let selector = DeviceSelector::parse("context-device").unwrap();

    assert_eq!(
        engine
            .discover_devices_with_context(&host, &context)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        engine
            .inspect_device_with_context(&host, &selector, &context)
            .unwrap()
            .selector(),
        &selector
    );
    assert_eq!(
        engine
            .negotiate_capabilities_with_context(&host, &selector, &context)
            .unwrap()
            .capability(DeviceCapability::Installation)
            .unwrap()
            .state(),
        nscb::DeviceCapabilityState::Qualified
    );

    let selection = engine
        .select_device_with_context(&host, &selector, &context)
        .unwrap();
    let binding = engine
        .create_device_plan_binding_with_context(
            &selection,
            DeviceCapability::Installation,
            &context,
        )
        .unwrap();
    engine
        .revalidate_device_plan_with_context(&binding, &context)
        .unwrap();

    assert_eq!(host.calls.load(Ordering::SeqCst), 6);
    assert_eq!(host.uncontrolled_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn expired_or_cancelled_context_stops_before_discovery() {
    let engine = Engine::new();
    let host = LegacyHost {
        calls: AtomicUsize::new(0),
        observations: vec![observation()],
    };
    let cancellation = CancellationHandle::new();
    let expired_deadline = Instant::now() - Duration::from_secs(1);
    let expired = DeviceDiscoveryContext::new(&cancellation, expired_deadline);
    assert_eq!(expired.deadline(), expired_deadline);
    assert_eq!(
        engine
            .discover_devices_with_context(&host, &expired)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::Cancelled
    );

    cancellation.cancel();
    let cancelled = active_context(&cancellation);
    assert_eq!(
        engine
            .discover_devices_with_context(&host, &cancelled)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::Cancelled
    );
    assert_eq!(host.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn is_cancelled_when_the_handle_is_signaled() {
    let cancellation = CancellationHandle::new();
    let context = active_context(&cancellation);
    assert!(!context.is_expired());

    cancellation.cancel();

    assert!(context.is_cancelled());
    assert!(!context.is_expired());
}

#[test]
fn is_cancelled_when_the_deadline_expires() {
    let cancellation = CancellationHandle::new();
    let deadline = Instant::now() - Duration::from_secs(1);
    let context = DeviceDiscoveryContext::new(&cancellation, deadline);

    assert!(context.is_expired());
    assert!(context.is_cancelled());
}

#[test]
fn deadline_expiry_during_contextual_discovery_discards_observations() {
    struct ExpiringHost {
        calls: AtomicUsize,
        uncontrolled_calls: AtomicUsize,
        observations: Vec<DeviceObservation>,
    }

    impl DeviceDiscoveryHost for ExpiringHost {
        fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
            self.uncontrolled_calls.fetch_add(1, Ordering::SeqCst);
            Err(DeviceAdapterError::DiscoveryFailed)
        }

        fn discover_with_context(
            &self,
            context: &DeviceDiscoveryContext<'_>,
        ) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            while !context.is_expired() {
                std::thread::yield_now();
            }
            Ok(self.observations.clone())
        }
    }

    let engine = Engine::new();
    let cancellation = CancellationHandle::new();
    let host = ExpiringHost {
        calls: AtomicUsize::new(0),
        uncontrolled_calls: AtomicUsize::new(0),
        observations: vec![observation()],
    };
    let context =
        DeviceDiscoveryContext::new(&cancellation, Instant::now() + Duration::from_secs(1));

    assert_eq!(
        engine
            .discover_devices_with_context(&host, &context)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::Cancelled
    );
    assert_eq!(host.calls.load(Ordering::SeqCst), 1);
    assert_eq!(host.uncontrolled_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn contextual_host_is_used_and_cancellation_after_discovery_discards_results() {
    let engine = Engine::new();
    let cancellation = CancellationHandle::new();
    let host = ContextHost {
        calls: AtomicUsize::new(0),
        uncontrolled_calls: AtomicUsize::new(0),
        observations: vec![observation()],
        cancel_after_discovery: None,
    };
    let context = active_context(&cancellation);

    let summaries = engine
        .discover_devices_with_context(&host, &context)
        .expect("a context-aware host can provide a current snapshot");
    assert_eq!(summaries.len(), 1);
    assert_eq!(host.calls.load(Ordering::SeqCst), 1);
    assert_eq!(host.uncontrolled_calls.load(Ordering::SeqCst), 0);

    let cancellation = CancellationHandle::new();
    let host = ContextHost {
        calls: AtomicUsize::new(0),
        uncontrolled_calls: AtomicUsize::new(0),
        observations: vec![observation()],
        cancel_after_discovery: Some(cancellation.clone()),
    };
    let context = active_context(&cancellation);
    assert_eq!(
        engine
            .discover_devices_with_context(&host, &context)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::Cancelled
    );
    assert_eq!(host.calls.load(Ordering::SeqCst), 1);
    assert_eq!(host.uncontrolled_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn contextual_unavailable_host_keeps_the_adapter_unavailable_error() {
    let engine = Engine::new();
    let cancellation = CancellationHandle::new();
    let context = active_context(&cancellation);

    assert_eq!(
        engine
            .discover_devices_with_context(&UnavailableDeviceDiscoveryHost, &context)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::AdapterUnavailable
    );
}

#[test]
fn cancellation_after_a_host_error_takes_precedence_over_that_error() {
    let engine = Engine::new();
    let cancellation = CancellationHandle::new();
    let host = CancellingFailureHost(cancellation.clone());
    let context = active_context(&cancellation);

    assert_eq!(
        engine
            .discover_devices_with_context(&host, &context)
            .unwrap_err()
            .code(),
        DeviceDiscoveryErrorCode::Cancelled
    );
}
