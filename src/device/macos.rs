//! macOS device discovery and explicitly selected DBI inspection.

use crate::device::mtp::identity::{
    AttachmentIdentity, MTP_INTERFACE_CLASS, MTP_INTERFACE_PROTOCOL, MTP_INTERFACE_SUBCLASS,
};
use crate::device::mtp::native::{NativeError, run_probe_selected};
use crate::device::mtp::profile::dbi_profile;
use crate::device::{
    CapabilityEvidence, ConnectionIdentity, DeviceAdapterError, DeviceDiscoveryContext,
    DeviceDiscoveryError, DeviceDiscoveryErrorCode, DeviceDiscoveryHost, DeviceIdentityEvidence,
    DeviceInspection, DeviceObservation, DeviceProtocol, DeviceSelector, DeviceTransportKind,
    ResponderIdentity, ResponderInstanceContinuity, StableIdentityProof, TransportIdentity,
};
use crate::engine::Engine;
use nusb::{DeviceInfo, MaybeFuture};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

const DBI_VENDOR_ID: u16 = 0x057e;
const DBI_PRODUCT_ID: u16 = 0x201d;
const MAX_PROFILE_MATCHES: usize = 64;
const SELECTOR_DOMAIN: &[u8] = b"NSCB device selector v1\0";
const CONNECTION_DOMAIN: &[u8] = b"NSCB macOS USB connection v1\0";
const TRANSPORT_INSTANCE: &str = "macos-usb-nusb-0.2.9";
const INTERFACE_CONTENTION_DIAGNOSTIC: &str =
    "interface_contention=another_local_mtp_client_may_own_interface; no_client_displaced";

/// Discovers local DBI devices and inspects only the explicitly selected device.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacosMtpAdapter;

impl MacosMtpAdapter {
    /// Creates the native adapter without opening or claiming a USB interface.
    pub const fn new() -> Self {
        Self
    }

    /// Runs the bounded read-only MTP inspection for one selected DBI device.
    ///
    /// The adapter resolves the selector from passive discovery, then checks
    /// the same USB attachment again before opening the device. It does not
    /// infer responder continuity from USB attachment identity.
    pub fn inspect_selected_with_context(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
    ) -> Result<DeviceInspection, DeviceDiscoveryError> {
        self.inspect_selected_with_diagnostics(engine, selector, context, false)
            .0
    }

    /// Inspects one selected device and returns optional sanitized diagnostics.
    ///
    /// Diagnostics contain fixed stage labels and safe failure categories. They
    /// never include the USB serial or opaque selectors. The inspection settles
    /// and releases native resources before returning these lines to the caller.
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

    fn inspect_inner(
        &self,
        engine: &Engine,
        selector: &DeviceSelector,
        context: &DeviceDiscoveryContext<'_>,
        diagnostics: &mut Vec<String>,
    ) -> Result<DeviceInspection, DeviceDiscoveryError> {
        let candidates = enumerate(Some(context)).map_err(map_adapter_error)?;
        if candidates
            .iter()
            .any(|candidate| candidate.serial.is_none())
        {
            diagnostics.push("selection=blocked; reason=matching_device_serial_missing".to_owned());
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::AmbiguousIdentity,
            ));
        }
        let snapshot = SnapshotHost {
            observations: candidates
                .iter()
                .map(|candidate| candidate.observation.clone())
                .collect(),
        };
        let selection = engine.select_device_with_context(&snapshot, selector, context)?;
        let selected_observation = selection.observation.clone();
        drop(selection);

        let selected = candidates
            .into_iter()
            .find(|candidate| candidate.selector.as_ref() == Some(selector))
            .ok_or_else(|| DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::DeviceNotFound))?;
        let serial = selected.serial.ok_or_else(|| {
            DeviceDiscoveryError::new(DeviceDiscoveryErrorCode::PrerequisiteUnavailable)
        })?;
        let attachment = selected.attachment;
        let profile = dbi_profile(serial);

        diagnostics.push("selection=explicit_unique".to_owned());
        diagnostics.push("provider=nusb-0.2.9; profile=dbi-mtp".to_owned());
        let probe_result = run_probe_selected(&profile, &attachment, context);
        diagnostics.push("native_probe_returned=true; native_resources_released=true".to_owned());
        match probe_result {
            Ok(_report) => diagnostics.push("read_only_probe=completed".to_owned()),
            Err(error) => {
                if error == NativeError::InterfaceBusy {
                    diagnostics.push(INTERFACE_CONTENTION_DIAGNOSTIC.to_owned());
                }
                diagnostics.push(format!("read_only_probe=failed; reason={}", error.label()));
                return Err(map_native_error(error));
            }
        }

        let final_snapshot = SnapshotHost {
            observations: vec![selected_observation],
        };
        engine.inspect_device_with_context(&final_snapshot, selector, context)
    }
}

impl DeviceDiscoveryHost for MacosMtpAdapter {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        enumerate(None).map(|candidates| {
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
        enumerate(Some(context)).map(|candidates| {
            candidates
                .into_iter()
                .map(|candidate| candidate.observation)
                .collect()
        })
    }
}

struct Candidate {
    serial: Option<String>,
    selector: Option<DeviceSelector>,
    attachment: AttachmentIdentity,
    observation: DeviceObservation,
}

struct SnapshotHost {
    observations: Vec<DeviceObservation>,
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

fn enumerate(
    context: Option<&DeviceDiscoveryContext<'_>>,
) -> Result<Vec<Candidate>, DeviceAdapterError> {
    check_context(context)?;
    let result = nusb::list_devices().wait();
    check_context(context)?;
    let infos = result.map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    let mut candidates = Vec::new();

    for info in infos
        .into_iter()
        .filter(|info| info.vendor_id() == DBI_VENDOR_ID && info.product_id() == DBI_PRODUCT_ID)
    {
        check_context(context)?;
        if candidates.len() == MAX_PROFILE_MATCHES {
            return Err(DeviceAdapterError::DiscoveryFailed);
        }
        candidates.push(candidate(info, context)?);
    }
    check_context(context)?;
    Ok(candidates)
}

fn candidate(
    info: DeviceInfo,
    context: Option<&DeviceDiscoveryContext<'_>>,
) -> Result<Candidate, DeviceAdapterError> {
    let attachment = AttachmentIdentity {
        registry_entry_id: info.registry_entry_id(),
        location_id: info.location_id(),
        bus_id: info.bus_id().to_owned(),
        device_address: info.device_address(),
        port_chain: info.port_chain().to_vec(),
    };
    if !attachment.is_complete() {
        return Err(DeviceAdapterError::PrerequisiteUnavailable);
    }

    check_context(context)?;
    let serial_result = info.get_serial_number_string().wait();
    check_context(context)?;
    let serial = serial_result
        .map_err(|_| DeviceAdapterError::DiscoveryFailed)?
        .filter(|value| !value.is_empty());
    let selector = serial
        .as_deref()
        .map(|value| selector_for_serial(info.vendor_id(), info.product_id(), value))
        .transpose()
        .map_err(|_| DeviceAdapterError::DiscoveryFailed)?;
    let identity = selector
        .as_ref()
        .map_or_else(DeviceIdentityEvidence::ambiguous, |selector| {
            DeviceIdentityEvidence::stable(selector.clone(), StableIdentityProof::AdapterVerified)
        });
    let has_mtp_interface = info.interfaces().any(|interface| {
        interface.class() == MTP_INTERFACE_CLASS
            && interface.subclass() == MTP_INTERFACE_SUBCLASS
            && interface.protocol() == MTP_INTERFACE_PROTOCOL
    });
    let observation = observation(identity, &attachment, has_mtp_interface);

    Ok(Candidate {
        serial,
        selector,
        attachment,
        observation,
    })
}

fn observation(
    identity: DeviceIdentityEvidence,
    attachment: &AttachmentIdentity,
    has_mtp_interface: bool,
) -> DeviceObservation {
    DeviceObservation::new_with_responder_continuity(
        identity,
        connection_identity(attachment),
        ResponderIdentity::new(
            if has_mtp_interface {
                "DBI MTP"
            } else {
                "USB device"
            },
            None,
        ),
        TransportIdentity::new(DeviceTransportKind::LocalUsb, TRANSPORT_INSTANCE),
        if has_mtp_interface {
            DeviceProtocol::Mtp
        } else {
            DeviceProtocol::Unknown
        },
        Vec::<CapabilityEvidence>::new(),
        ResponderInstanceContinuity::Unknown,
    )
}

fn selector_for_serial(
    vendor_id: u16,
    product_id: u16,
    serial: &str,
) -> Result<DeviceSelector, crate::device::DeviceSelectorParseError> {
    let mut hasher = Sha256::new();
    hasher.update(SELECTOR_DOMAIN);
    hasher.update(vendor_id.to_be_bytes());
    hasher.update(product_id.to_be_bytes());
    hasher.update((serial.len() as u64).to_be_bytes());
    hasher.update(serial.as_bytes());
    DeviceSelector::parse(format!("nscb-usb-v1-{}", digest_hex(hasher.finalize())))
}

fn connection_identity(attachment: &AttachmentIdentity) -> ConnectionIdentity {
    let mut hasher = Sha256::new();
    hasher.update(CONNECTION_DOMAIN);
    hasher.update(attachment.registry_entry_id.to_be_bytes());
    hasher.update(attachment.location_id.to_be_bytes());
    hasher.update((attachment.bus_id.len() as u64).to_be_bytes());
    hasher.update(attachment.bus_id.as_bytes());
    hasher.update([attachment.device_address]);
    hasher.update((attachment.port_chain.len() as u64).to_be_bytes());
    hasher.update(&attachment.port_chain);
    ConnectionIdentity::new(format!(
        "nscb-usb-connection-v1-{}",
        digest_hex(hasher.finalize())
    ))
}

fn digest_hex(digest: impl AsRef<[u8]>) -> String {
    let mut encoded = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

fn check_context(context: Option<&DeviceDiscoveryContext<'_>>) -> Result<(), DeviceAdapterError> {
    if context.is_some_and(DeviceDiscoveryContext::is_cancelled) {
        Err(DeviceAdapterError::Cancelled)
    } else {
        Ok(())
    }
}

fn map_adapter_error(error: DeviceAdapterError) -> DeviceDiscoveryError {
    let code = match error {
        DeviceAdapterError::AdapterUnavailable => DeviceDiscoveryErrorCode::AdapterUnavailable,
        DeviceAdapterError::DiscoveryFailed => DeviceDiscoveryErrorCode::DiscoveryFailed,
        DeviceAdapterError::PermissionDenied => DeviceDiscoveryErrorCode::PermissionDenied,
        DeviceAdapterError::DriverUnavailable => DeviceDiscoveryErrorCode::DriverUnavailable,
        DeviceAdapterError::PrerequisiteUnavailable => {
            DeviceDiscoveryErrorCode::PrerequisiteUnavailable
        }
        DeviceAdapterError::ProbeUnavailable => DeviceDiscoveryErrorCode::ProbeUnavailable,
        DeviceAdapterError::Cancelled => DeviceDiscoveryErrorCode::Cancelled,
    };
    DeviceDiscoveryError::new(code)
}

fn map_native_error(error: NativeError) -> DeviceDiscoveryError {
    let code = match error {
        NativeError::Cancelled | NativeError::DeadlineExpired => {
            DeviceDiscoveryErrorCode::Cancelled
        }
        NativeError::Selection(crate::device::mtp::identity::SelectionError::NoMatchingDevice) => {
            DeviceDiscoveryErrorCode::DeviceNotFound
        }
        NativeError::Selection(crate::device::mtp::identity::SelectionError::DuplicateSerial)
        | NativeError::Selection(crate::device::mtp::identity::SelectionError::TooManyCandidates)
        | NativeError::Selection(
            crate::device::mtp::identity::SelectionError::MtpInterfaceAmbiguous,
        ) => DeviceDiscoveryErrorCode::AmbiguousIdentity,
        NativeError::AttachmentChanged => DeviceDiscoveryErrorCode::ConnectionChanged,
        NativeError::InterfaceBusy
        | NativeError::DeviceLeaseContended
        | NativeError::DeviceLeaseUnavailable
        | NativeError::Selection(_)
        | NativeError::ProfileMismatch
        | NativeError::DeviceOpenFailed
        | NativeError::ConfigurationUnavailable
        | NativeError::InterfaceProfileMismatch
        | NativeError::InterfaceClaimFailed
        | NativeError::EndpointOpenFailed => DeviceDiscoveryErrorCode::PrerequisiteUnavailable,
        NativeError::EnumerationFailed => DeviceDiscoveryErrorCode::DiscoveryFailed,
        NativeError::Probe(_) => DeviceDiscoveryErrorCode::ProbeUnavailable,
    };
    DeviceDiscoveryError::new(code)
}

#[cfg(test)]
mod tests {
    use super::{SnapshotHost, connection_identity, digest_hex, observation, selector_for_serial};
    use crate::device::mtp::identity::AttachmentIdentity;
    use crate::device::{
        DeviceIdentityEvidence, DeviceSelector, ResponderContinuityState, StableIdentityProof,
    };
    use crate::engine::Engine;

    #[test]
    fn selector_is_stable_domain_separated_and_does_not_expose_serial() {
        let first = selector_for_serial(0x057e, 0x201d, "fixture-serial")
            .expect("fixed-length selector is valid");
        let repeated = selector_for_serial(0x057e, 0x201d, "fixture-serial")
            .expect("fixed-length selector is valid");
        let other_device = selector_for_serial(0x057e, 0x201e, "fixture-serial")
            .expect("fixed-length selector is valid");

        assert_eq!(first, repeated);
        assert_ne!(first, other_device);
        assert!(first.as_str().starts_with("nscb-usb-v1-"));
        assert!(!first.as_str().contains("fixture-serial"));
    }

    #[test]
    fn connection_identity_changes_when_attachment_generation_changes() {
        let original = AttachmentIdentity {
            registry_entry_id: 1,
            location_id: 2,
            bus_id: "bus-a".to_owned(),
            device_address: 3,
            port_chain: vec![1, 2],
        };
        let mut replacement = original.clone();
        replacement.registry_entry_id += 1;

        assert_ne!(
            connection_identity(&original),
            connection_identity(&replacement)
        );
    }

    #[test]
    fn digest_hex_has_two_lowercase_digits_per_byte() {
        assert_eq!(digest_hex([0x00, 0x0f, 0xa5]), "000fa5");
    }

    #[test]
    fn adapter_observations_keep_responder_continuity_unknown_and_capabilities_unqualified() {
        let selector = DeviceSelector::parse("fixture-selector").unwrap();
        let observation = observation(
            DeviceIdentityEvidence::stable(selector.clone(), StableIdentityProof::AdapterVerified),
            &AttachmentIdentity {
                registry_entry_id: 1,
                location_id: 2,
                bus_id: "bus-a".to_owned(),
                device_address: 3,
                port_chain: vec![1],
            },
            true,
        );
        let host = SnapshotHost {
            observations: vec![observation],
        };

        let negotiation = Engine::new()
            .negotiate_capabilities(&host, &selector)
            .expect("the fixture selector is unique");

        assert_eq!(
            negotiation.responder_continuity(),
            ResponderContinuityState::Unknown
        );
        assert!(negotiation.assessments().iter().all(
            |assessment| assessment.state() != crate::device::DeviceCapabilityState::Qualified
        ));
    }

    #[test]
    fn interface_contention_is_actionable_without_displacing_the_other_client() {
        let error = super::map_native_error(super::NativeError::InterfaceBusy);

        assert_eq!(
            error.code(),
            super::DeviceDiscoveryErrorCode::PrerequisiteUnavailable
        );
        assert!(super::INTERFACE_CONTENTION_DIAGNOSTIC.contains("another_local_mtp_client"));
        assert!(super::INTERFACE_CONTENTION_DIAGNOSTIC.contains("no_client_displaced"));
        assert!(!super::INTERFACE_CONTENTION_DIAGNOSTIC.contains("serial"));
    }
}
