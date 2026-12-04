//! Platform-neutral device discovery and capability evidence.
//!
//! A discovery host reports observations. The Engine resolves selectors and
//! interprets capability evidence; it does not treat adapter assertions or
//! responder labels as qualification. Bindings retain the selected host and
//! observation so a later check can reject a changed connection or capability.

use crate::engine::Engine;
use serde::Serialize;
use std::error::Error;
use std::fmt;

/// A caller-visible selector backed by positive device identity evidence.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct DeviceSelector(String);

impl DeviceSelector {
    /// Parses a selector without accepting blank, padded, oversized, or control text.
    ///
    /// The 256-byte limit counts UTF-8 bytes.
    pub fn parse(value: impl Into<String>) -> Result<Self, DeviceSelectorParseError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 256
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(DeviceSelectorParseError);
        }
        Ok(Self(value))
    }

    /// Returns the selector text needed to pass it back to discovery.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DeviceSelector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DeviceSelector([redacted])")
    }
}

/// A selector did not meet the public input constraints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceSelectorParseError;

impl fmt::Display for DeviceSelectorParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("device selector must be 1–256 bytes without surrounding whitespace or control characters")
    }
}

impl Error for DeviceSelectorParseError {}

/// The identity method supporting a stable selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StableIdentityProof {
    /// The adapter established an identity that is stable across connections.
    AdapterVerified,
    /// A deterministic test fixture supplied the identity.
    SyntheticFixture,
}

/// Identity evidence reported for one discovered connection.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub enum DeviceIdentityEvidence {
    /// Positive evidence supports this selector across reconnections.
    Stable {
        selector: DeviceSelector,
        proof: StableIdentityProof,
    },
    /// The current connection is known, but no reconnect-stable identity exists.
    ConnectionOnly,
    /// Available evidence cannot distinguish this device from another one.
    Ambiguous,
}

impl DeviceIdentityEvidence {
    /// Records positive identity evidence supplied by an adapter or test fixture.
    pub fn stable(selector: DeviceSelector, proof: StableIdentityProof) -> Self {
        Self::Stable { selector, proof }
    }

    /// Records a connection for which no stable device selector is available.
    pub const fn connection_only() -> Self {
        Self::ConnectionOnly
    }

    /// Records identity evidence that cannot distinguish this device.
    pub const fn ambiguous() -> Self {
        Self::Ambiguous
    }

    fn selector(&self) -> Option<&DeviceSelector> {
        match self {
            Self::Stable { selector, .. } => Some(selector),
            Self::ConnectionOnly | Self::Ambiguous => None,
        }
    }

    fn state(&self) -> DeviceIdentityState {
        match self {
            Self::Stable { .. } => DeviceIdentityState::Stable,
            Self::ConnectionOnly => DeviceIdentityState::ConnectionOnly,
            Self::Ambiguous => DeviceIdentityState::Ambiguous,
        }
    }
}

impl fmt::Debug for DeviceIdentityEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stable { proof, .. } => formatter
                .debug_struct("Stable")
                .field("selector", &"[redacted]")
                .field("proof", proof)
                .finish(),
            Self::ConnectionOnly => formatter.write_str("ConnectionOnly"),
            Self::Ambiguous => formatter.write_str("Ambiguous"),
        }
    }
}

/// Identity quality included in discovery and inspection results.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceIdentityState {
    /// A reconnect-stable selector has positive evidence.
    Stable,
    /// Only the current connection can be identified.
    ConnectionOnly,
    /// Multiple devices may share the available identity evidence.
    Ambiguous,
}

/// Identity for one live connection, which changes after disconnect and reconnect.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct ConnectionIdentity(String);

impl ConnectionIdentity {
    /// Creates an opaque identity for the current connection.
    ///
    /// The host must issue a new value after every disconnect, including when
    /// the same physical device reconnects.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
}

impl fmt::Debug for ConnectionIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConnectionIdentity([redacted])")
    }
}

/// A responder name and optional version label supplied by the discovery host.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub struct ResponderIdentity {
    name: String,
    version: Option<String>,
}

impl ResponderIdentity {
    /// Creates a descriptive responder identity; its version is never proof of capability.
    pub fn new(name: impl AsRef<str>, version: Option<String>) -> Self {
        Self {
            name: sanitize_label(name.as_ref()),
            version: version.map(|value| sanitize_label(&value)),
        }
    }

    /// Returns the sanitized responder name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the sanitized descriptive version label, if one was reported.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
}

fn sanitize_label(value: &str) -> String {
    value
        .chars()
        .take(128)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Protocol observed for the current device connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceProtocol {
    /// Media Transfer Protocol.
    Mtp,
    /// The host could not identify a modeled protocol.
    Unknown,
}

/// Transport class reported by a discovery host.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTransportKind {
    /// A local USB connection.
    LocalUsb,
}

/// Identity for the current transport instance.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct TransportIdentity {
    kind: DeviceTransportKind,
    instance: String,
}

impl TransportIdentity {
    /// Creates an opaque identity for one transport instance.
    ///
    /// The host must change the instance value when the selected transport changes.
    pub fn new(kind: DeviceTransportKind, instance: impl Into<String>) -> Self {
        Self {
            kind,
            instance: instance.into(),
        }
    }

    /// Returns the transport class without exposing its host-specific identifier.
    pub const fn kind(&self) -> DeviceTransportKind {
        self.kind
    }
}

impl fmt::Debug for TransportIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportIdentity")
            .field("kind", &self.kind)
            .field("instance", &"[redacted]")
            .finish()
    }
}

/// Capability the Engine can assess for a discovered device.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCapability {
    /// Installation protocol operations.
    Installation,
    /// Storage transfer operations.
    StorageTransfer,
    /// Device inventory retrieval.
    Inventory,
    /// Dump operations.
    Dump,
}

impl DeviceCapability {
    /// The capabilities modeled by this contract, in stable output order.
    pub const ALL: [Self; 4] = [
        Self::Installation,
        Self::StorageTransfer,
        Self::Inventory,
        Self::Dump,
    ];
}

/// Kind of capability evidence reported by a discovery host.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CapabilityEvidenceKind {
    /// A capability-specific probe completed with a positive response.
    ProbeAcknowledged,
    /// A capability-specific probe established that the operation is unsupported.
    ExplicitlyUnsupported,
    /// Generic protocol support was observed, but the operation was not probed.
    GenericProtocolAdvertisement,
    /// A responder version label was reported without a capability probe.
    ResponderVersionLabel,
    /// A capability-specific probe could not complete.
    ProbeUnavailable,
    /// A required host or responder prerequisite was unavailable.
    PrerequisiteUnavailable,
}

/// Provenance of the evidence used in a capability assessment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceProvenance {
    /// Evidence came from a deterministic synthetic responder.
    Synthetic,
    /// Evidence came from a native adapter's operation-specific probe.
    NativeAdapter,
}

/// One typed observation about a modeled capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct CapabilityEvidence {
    capability: DeviceCapability,
    kind: CapabilityEvidenceKind,
    provenance: EvidenceProvenance,
}

impl CapabilityEvidence {
    /// Creates one evidence record for Engine interpretation.
    pub const fn new(
        capability: DeviceCapability,
        kind: CapabilityEvidenceKind,
        provenance: EvidenceProvenance,
    ) -> Self {
        Self {
            capability,
            kind,
            provenance,
        }
    }
}

/// One device observation reported by a discovery host.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct DeviceObservation {
    identity: DeviceIdentityEvidence,
    connection: ConnectionIdentity,
    responder: ResponderIdentity,
    transport: TransportIdentity,
    protocol: DeviceProtocol,
    evidence: Vec<CapabilityEvidence>,
}

impl DeviceObservation {
    /// Creates an observation. The Engine, rather than the host, assesses its evidence.
    pub fn new(
        identity: DeviceIdentityEvidence,
        connection: ConnectionIdentity,
        responder: ResponderIdentity,
        transport: TransportIdentity,
        protocol: DeviceProtocol,
        mut evidence: Vec<CapabilityEvidence>,
    ) -> Self {
        evidence.sort_unstable();
        evidence.dedup();
        Self {
            identity,
            connection,
            responder,
            transport,
            protocol,
            evidence,
        }
    }
}

/// Host-owned source of current device observations.
pub trait DeviceDiscoveryHost {
    /// Performs one discovery pass or returns a typed host failure.
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError>;
}

/// A discovery host failure that does not include untrusted diagnostic text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceAdapterError {
    /// This build has no native adapter for device discovery.
    AdapterUnavailable,
    /// The adapter could not complete its discovery pass.
    DiscoveryFailed,
    /// The host denied access required by the adapter.
    PermissionDenied,
    /// A required operating-system driver or service is missing.
    DriverUnavailable,
    /// A required device or responder prerequisite is missing.
    PrerequisiteUnavailable,
    /// A capability probe could not complete.
    ProbeUnavailable,
    /// Discovery was interrupted by the caller or host.
    Cancelled,
}

/// Stable error category for device discovery, selection, and revalidation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceDiscoveryErrorCode {
    /// This build does not provide a native device adapter.
    AdapterUnavailable,
    /// The host could not complete its discovery pass.
    DiscoveryFailed,
    /// The host denied access needed for device discovery.
    PermissionDenied,
    /// A required platform driver or service is missing.
    DriverUnavailable,
    /// A device or responder prerequisite is missing.
    PrerequisiteUnavailable,
    /// A capability probe could not complete.
    ProbeUnavailable,
    /// Discovery was interrupted.
    Cancelled,
    /// The caller supplied a selector outside the accepted input format.
    InvalidSelector,
    /// No current observation has the requested stable selector.
    DeviceNotFound,
    /// More than one current observation resolves to the requested selector.
    AmbiguousIdentity,
    /// Revalidation used a different discovery-host instance.
    HostChanged,
    /// The connection changed after selection.
    ConnectionChanged,
    /// The stable device identity evidence changed.
    DeviceChanged,
    /// The responder identity changed after selection.
    ResponderChanged,
    /// The transport instance changed after selection.
    TransportChanged,
    /// The protocol observation changed after selection.
    ProtocolChanged,
    /// Capability evidence changed while the requested capability remains qualified.
    EvidenceChanged,
    /// Capability evidence changed and the requested capability is no longer qualified.
    CapabilityChanged,
    /// The requested capability has no qualifying evidence.
    CapabilityNotQualified,
}

impl DeviceDiscoveryErrorCode {
    /// Returns the stable machine-readable code used by the CLI contract.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdapterUnavailable => "adapter_unavailable",
            Self::DiscoveryFailed => "discovery_failed",
            Self::PermissionDenied => "permission_denied",
            Self::DriverUnavailable => "driver_unavailable",
            Self::PrerequisiteUnavailable => "prerequisite_unavailable",
            Self::ProbeUnavailable => "probe_unavailable",
            Self::Cancelled => "cancelled",
            Self::InvalidSelector => "invalid_selector",
            Self::DeviceNotFound => "device_not_found",
            Self::AmbiguousIdentity => "ambiguous_identity",
            Self::HostChanged => "host_changed",
            Self::ConnectionChanged => "connection_changed",
            Self::DeviceChanged => "device_changed",
            Self::ResponderChanged => "responder_changed",
            Self::TransportChanged => "transport_changed",
            Self::ProtocolChanged => "protocol_changed",
            Self::EvidenceChanged => "evidence_changed",
            Self::CapabilityChanged => "capability_changed",
            Self::CapabilityNotQualified => "capability_not_qualified",
        }
    }
}

/// A sanitized device-discovery error suitable for API and CLI callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceDiscoveryError {
    code: DeviceDiscoveryErrorCode,
}

impl DeviceDiscoveryError {
    fn new(code: DeviceDiscoveryErrorCode) -> Self {
        Self { code }
    }

    /// Returns the stable error category.
    pub const fn code(self) -> DeviceDiscoveryErrorCode {
        self.code
    }

    /// Returns a next step without exposing host identifiers or adapter diagnostics.
    pub const fn suggested_action(self) -> &'static str {
        match self.code {
            DeviceDiscoveryErrorCode::AdapterUnavailable => {
                "Use a build that includes a native device adapter, then retry discovery."
            }
            DeviceDiscoveryErrorCode::PermissionDenied => {
                "Grant the host application access to the connected device, then retry."
            }
            DeviceDiscoveryErrorCode::DriverUnavailable
            | DeviceDiscoveryErrorCode::PrerequisiteUnavailable => {
                "Check the platform driver, device connection, and responder prerequisites, then retry."
            }
            DeviceDiscoveryErrorCode::Cancelled => "Retry discovery when ready.",
            DeviceDiscoveryErrorCode::InvalidSelector
            | DeviceDiscoveryErrorCode::DeviceNotFound
            | DeviceDiscoveryErrorCode::AmbiguousIdentity => {
                "Run device listing again and select one device with a stable identity."
            }
            DeviceDiscoveryErrorCode::HostChanged
            | DeviceDiscoveryErrorCode::ConnectionChanged
            | DeviceDiscoveryErrorCode::DeviceChanged
            | DeviceDiscoveryErrorCode::ResponderChanged
            | DeviceDiscoveryErrorCode::TransportChanged
            | DeviceDiscoveryErrorCode::ProtocolChanged
            | DeviceDiscoveryErrorCode::EvidenceChanged
            | DeviceDiscoveryErrorCode::CapabilityChanged
            | DeviceDiscoveryErrorCode::CapabilityNotQualified => {
                "Run discovery and create a fresh device plan before continuing."
            }
            DeviceDiscoveryErrorCode::DiscoveryFailed
            | DeviceDiscoveryErrorCode::ProbeUnavailable => {
                "Check the device connection and responder state, then retry discovery."
            }
        }
    }
}

impl fmt::Display for DeviceDiscoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.as_str())
    }
}

impl Error for DeviceDiscoveryError {}

/// Result of Engine qualification for one capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCapabilityState {
    /// A host reported capability-related evidence, but requirements are unmet.
    Observed,
    /// An operation-specific positive probe satisfied modeled requirements.
    Qualified,
    /// Positive evidence establishes that the capability is unsupported.
    Unsupported,
    /// Available evidence does not establish support or lack of support.
    Unknown,
    /// A probe or required prerequisite could not complete.
    Unavailable,
}

/// Engine-assessed status for one modeled capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct DeviceCapabilityAssessment {
    capability: DeviceCapability,
    state: DeviceCapabilityState,
    provenance: Option<EvidenceProvenance>,
}

impl DeviceCapabilityAssessment {
    /// Returns the capability this result describes.
    pub const fn capability(self) -> DeviceCapability {
        self.capability
    }

    /// Returns the Engine's interpretation of current evidence.
    pub const fn state(self) -> DeviceCapabilityState {
        self.state
    }

    /// Returns the source class for a qualified result.
    pub const fn provenance(self) -> Option<EvidenceProvenance> {
        self.provenance
    }
}

/// Negotiated assessments for the capabilities modeled by this Engine version.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapabilityNegotiation {
    assessments: Vec<DeviceCapabilityAssessment>,
}

impl CapabilityNegotiation {
    /// Returns the assessment for a modeled capability.
    pub fn capability(&self, capability: DeviceCapability) -> Option<&DeviceCapabilityAssessment> {
        self.assessments
            .iter()
            .find(|assessment| assessment.capability == capability)
    }

    /// Returns assessments in the stable order defined by `DeviceCapability::ALL`.
    pub fn assessments(&self) -> &[DeviceCapabilityAssessment] {
        &self.assessments
    }
}

/// Public summary of one discovered device, with connection identifiers omitted.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeviceSummary {
    selector: Option<DeviceSelector>,
    identity: DeviceIdentityState,
    responder: ResponderIdentity,
    protocol: DeviceProtocol,
    transport: DeviceTransportKind,
    capabilities: CapabilityNegotiation,
}

impl DeviceSummary {
    /// Returns a stable selector when the host supplied positive identity evidence.
    pub fn selector(&self) -> Option<&DeviceSelector> {
        self.selector.as_ref()
    }

    /// Returns the identity evidence status.
    pub const fn identity_state(&self) -> DeviceIdentityState {
        self.identity
    }

    /// Returns the descriptive responder identity reported by the host.
    pub fn responder(&self) -> &ResponderIdentity {
        &self.responder
    }

    /// Returns the current protocol observation.
    pub const fn protocol(&self) -> DeviceProtocol {
        self.protocol
    }

    /// Returns the current transport class.
    pub const fn transport(&self) -> DeviceTransportKind {
        self.transport
    }

    /// Returns the current capability assessments.
    pub const fn capabilities(&self) -> &CapabilityNegotiation {
        &self.capabilities
    }
}

/// Detailed, sanitized inspection of one selected device.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeviceInspection {
    selector: DeviceSelector,
    identity: DeviceIdentityState,
    responder: ResponderIdentity,
    protocol: DeviceProtocol,
    transport: DeviceTransportKind,
    capabilities: CapabilityNegotiation,
}

impl DeviceInspection {
    /// Returns the selected stable selector.
    pub fn selector(&self) -> &DeviceSelector {
        &self.selector
    }

    /// Returns the descriptive responder identity reported by the host.
    pub fn responder(&self) -> &ResponderIdentity {
        &self.responder
    }

    /// Returns the current protocol observation.
    pub const fn protocol(&self) -> DeviceProtocol {
        self.protocol
    }

    /// Returns the current transport class.
    pub const fn transport(&self) -> DeviceTransportKind {
        self.transport
    }

    /// Returns a capability assessment when it is modeled by the Engine.
    pub fn capability(&self, capability: DeviceCapability) -> Option<&DeviceCapabilityAssessment> {
        self.capabilities.capability(capability)
    }

    /// Returns all capability assessments in stable order.
    pub const fn capabilities(&self) -> &CapabilityNegotiation {
        &self.capabilities
    }
}

/// An Engine-resolved selection tied to one discovery host and observation.
pub struct DeviceSelection<'a> {
    host: &'a dyn DeviceDiscoveryHost,
    observation: DeviceObservation,
    selector: DeviceSelector,
}

impl fmt::Debug for DeviceSelection<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceSelection")
            .field("selector", &self.selector)
            .finish_non_exhaustive()
    }
}

impl DeviceSelection<'_> {
    /// Returns the stable selector chosen by the caller.
    pub fn selector(&self) -> &DeviceSelector {
        &self.selector
    }
}

/// Opaque, non-executable snapshot used to revalidate a future device plan.
///
/// A binding cannot be constructed by callers or serialized as execution
/// authority. Disconnecting the device invalidates it, even if the same stable
/// selector appears after reconnection.
pub struct DevicePlanBinding<'a> {
    host: &'a dyn DeviceDiscoveryHost,
    observation: DeviceObservation,
    selector: DeviceSelector,
    capability: DeviceCapability,
}

impl fmt::Debug for DevicePlanBinding<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DevicePlanBinding")
            .field("selector", &self.selector)
            .field("capability", &self.capability)
            .finish_non_exhaustive()
    }
}

impl DevicePlanBinding<'_> {
    /// Returns the selector captured by this binding.
    pub fn selector(&self) -> &DeviceSelector {
        &self.selector
    }

    /// Returns the capability that must remain qualified.
    pub const fn capability(&self) -> DeviceCapability {
        self.capability
    }
}

/// Default host used until a platform-native adapter is supplied.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnavailableDeviceDiscoveryHost;

impl DeviceDiscoveryHost for UnavailableDeviceDiscoveryHost {
    fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
        Err(DeviceAdapterError::AdapterUnavailable)
    }
}

impl Engine {
    /// Discovers devices through a caller-owned host and returns deterministic summaries.
    pub fn discover_devices(
        &self,
        host: &dyn DeviceDiscoveryHost,
    ) -> Result<Vec<DeviceSummary>, DeviceDiscoveryError> {
        let mut observations = host.discover().map_err(map_adapter_error)?;
        observations.sort_unstable();
        Ok(observations
            .iter()
            .map(|observation| DeviceSummary {
                selector: observation.identity.selector().cloned(),
                identity: observation.identity.state(),
                responder: observation.responder.clone(),
                protocol: observation.protocol,
                transport: observation.transport.kind(),
                capabilities: negotiate(observation),
            })
            .collect())
    }

    /// Inspects the uniquely resolved device with a stable selector.
    pub fn inspect_device(
        &self,
        host: &dyn DeviceDiscoveryHost,
        selector: &DeviceSelector,
    ) -> Result<DeviceInspection, DeviceDiscoveryError> {
        let observation = resolve_observation(host, selector)?;
        Ok(inspection(selector.clone(), &observation))
    }

    /// Negotiates all modeled capabilities for the uniquely resolved device.
    pub fn negotiate_capabilities(
        &self,
        host: &dyn DeviceDiscoveryHost,
        selector: &DeviceSelector,
    ) -> Result<CapabilityNegotiation, DeviceDiscoveryError> {
        let observation = resolve_observation(host, selector)?;
        Ok(negotiate(&observation))
    }

    /// Resolves an explicit selector without choosing a different device on failure.
    pub fn select_device<'a>(
        &self,
        host: &'a dyn DeviceDiscoveryHost,
        selector: &DeviceSelector,
    ) -> Result<DeviceSelection<'a>, DeviceDiscoveryError> {
        let observation = resolve_observation(host, selector)?;
        Ok(DeviceSelection {
            host,
            observation,
            selector: selector.clone(),
        })
    }

    /// Binds a selection to its current connection and a qualified capability.
    pub fn create_device_plan_binding<'a>(
        &self,
        host: &'a dyn DeviceDiscoveryHost,
        selection: &DeviceSelection<'_>,
        capability: DeviceCapability,
    ) -> Result<DevicePlanBinding<'a>, DeviceDiscoveryError> {
        if !std::ptr::eq(selection.host, host) {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::HostChanged,
            ));
        }
        let current = resolve_observation(host, &selection.selector)?;
        check_observation_unchanged(&selection.observation, &current, capability)?;
        Ok(DevicePlanBinding {
            host,
            observation: current,
            selector: selection.selector.clone(),
            capability,
        })
    }

    /// Rejects host, device, connection, transport, protocol, or evidence changes.
    pub fn revalidate_device_plan(
        &self,
        binding: &DevicePlanBinding<'_>,
        host: &dyn DeviceDiscoveryHost,
    ) -> Result<(), DeviceDiscoveryError> {
        if !std::ptr::eq(binding.host, host) {
            return Err(DeviceDiscoveryError::new(
                DeviceDiscoveryErrorCode::HostChanged,
            ));
        }
        let current = resolve_observation(host, &binding.selector)?;
        check_observation_unchanged(&binding.observation, &current, binding.capability)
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

fn resolve_observation(
    host: &dyn DeviceDiscoveryHost,
    selector: &DeviceSelector,
) -> Result<DeviceObservation, DeviceDiscoveryError> {
    let observations = host.discover().map_err(map_adapter_error)?;
    let mut matches = observations
        .iter()
        .filter(|observation| observation.identity.selector() == Some(selector));
    let Some(observation) = matches.next() else {
        return Err(DeviceDiscoveryError::new(
            DeviceDiscoveryErrorCode::DeviceNotFound,
        ));
    };
    if matches.next().is_some() {
        return Err(DeviceDiscoveryError::new(
            DeviceDiscoveryErrorCode::AmbiguousIdentity,
        ));
    }
    Ok(observation.clone())
}

fn inspection(selector: DeviceSelector, observation: &DeviceObservation) -> DeviceInspection {
    DeviceInspection {
        selector,
        identity: observation.identity.state(),
        responder: observation.responder.clone(),
        protocol: observation.protocol,
        transport: observation.transport.kind(),
        capabilities: negotiate(observation),
    }
}

fn negotiate(observation: &DeviceObservation) -> CapabilityNegotiation {
    CapabilityNegotiation {
        assessments: DeviceCapability::ALL
            .into_iter()
            .map(|capability| assess_capability(observation, capability))
            .collect(),
    }
}

fn assess_capability(
    observation: &DeviceObservation,
    capability: DeviceCapability,
) -> DeviceCapabilityAssessment {
    let evidence = observation
        .evidence
        .iter()
        .filter(|item| item.capability == capability)
        .collect::<Vec<_>>();
    let positive = evidence
        .iter()
        .filter(|item| item.kind == CapabilityEvidenceKind::ProbeAcknowledged)
        .collect::<Vec<_>>();
    let unsupported = evidence
        .iter()
        .any(|item| item.kind == CapabilityEvidenceKind::ExplicitlyUnsupported);
    let unavailable = evidence.iter().any(|item| {
        matches!(
            item.kind,
            CapabilityEvidenceKind::ProbeUnavailable
                | CapabilityEvidenceKind::PrerequisiteUnavailable
        )
    });
    let observed = evidence.iter().any(|item| {
        matches!(
            item.kind,
            CapabilityEvidenceKind::GenericProtocolAdvertisement
                | CapabilityEvidenceKind::ResponderVersionLabel
        )
    });

    let contradictory = (unsupported && !positive.is_empty())
        || (unavailable && (unsupported || !positive.is_empty()));
    let (state, provenance) = if contradictory {
        (DeviceCapabilityState::Unknown, None)
    } else if !positive.is_empty() {
        if observation.protocol != DeviceProtocol::Mtp {
            (DeviceCapabilityState::Observed, None)
        } else {
            let source = positive
                .iter()
                .map(|item| item.provenance)
                .collect::<Vec<_>>();
            let provenance = source
                .first()
                .copied()
                .filter(|first| source.iter().all(|item| item == first));
            if provenance.is_some() {
                (DeviceCapabilityState::Qualified, provenance)
            } else {
                (DeviceCapabilityState::Unknown, None)
            }
        }
    } else if unavailable {
        (DeviceCapabilityState::Unavailable, None)
    } else if unsupported {
        (DeviceCapabilityState::Unsupported, None)
    } else if observed {
        (DeviceCapabilityState::Observed, None)
    } else {
        (DeviceCapabilityState::Unknown, None)
    };

    DeviceCapabilityAssessment {
        capability,
        state,
        provenance,
    }
}

fn check_observation_unchanged(
    previous: &DeviceObservation,
    current: &DeviceObservation,
    capability: DeviceCapability,
) -> Result<(), DeviceDiscoveryError> {
    use DeviceDiscoveryErrorCode as Code;

    if previous.identity != current.identity {
        return Err(DeviceDiscoveryError::new(Code::DeviceChanged));
    }
    if previous.connection != current.connection {
        return Err(DeviceDiscoveryError::new(Code::ConnectionChanged));
    }
    if previous.responder != current.responder {
        return Err(DeviceDiscoveryError::new(Code::ResponderChanged));
    }
    if previous.transport != current.transport {
        return Err(DeviceDiscoveryError::new(Code::TransportChanged));
    }
    if previous.protocol != current.protocol {
        return Err(DeviceDiscoveryError::new(Code::ProtocolChanged));
    }
    if previous.evidence != current.evidence {
        let current_state = assess_capability(current, capability).state;
        let code = if current_state == DeviceCapabilityState::Qualified {
            Code::EvidenceChanged
        } else {
            Code::CapabilityChanged
        };
        return Err(DeviceDiscoveryError::new(code));
    }
    if assess_capability(current, capability).state != DeviceCapabilityState::Qualified {
        return Err(DeviceDiscoveryError::new(Code::CapabilityNotQualified));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(evidence: Vec<CapabilityEvidence>) -> DeviceObservation {
        DeviceObservation::new(
            DeviceIdentityEvidence::stable(
                DeviceSelector::parse("synthetic-device").unwrap(),
                StableIdentityProof::SyntheticFixture,
            ),
            ConnectionIdentity::new("synthetic-connection"),
            ResponderIdentity::new("fixture", Some("1".to_owned())),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "synthetic-transport"),
            DeviceProtocol::Mtp,
            evidence,
        )
    }

    #[test]
    fn version_labels_never_qualify_capabilities() {
        let assessment = assess_capability(
            &observation(vec![CapabilityEvidence::new(
                DeviceCapability::Installation,
                CapabilityEvidenceKind::ResponderVersionLabel,
                EvidenceProvenance::Synthetic,
            )]),
            DeviceCapability::Installation,
        );
        assert_eq!(assessment.state(), DeviceCapabilityState::Observed);
        assert_eq!(assessment.provenance(), None);
    }

    #[test]
    fn adapter_unavailable_error_has_actionable_classification() {
        let error = map_adapter_error(DeviceAdapterError::AdapterUnavailable);
        assert_eq!(error.code().as_str(), "adapter_unavailable");
        assert!(error.suggested_action().contains("native device adapter"));
    }

    #[test]
    fn selector_validation_and_debug_output_do_not_leak_identifiers() {
        let selector = DeviceSelector::parse("private-device-id").unwrap();
        assert_eq!(selector.as_str(), "private-device-id");
        assert!(format!("{selector:?}").contains("[redacted]"));
        assert!(DeviceSelector::parse("").is_err());
        assert!(DeviceSelector::parse(" padded ").is_err());
        assert!(DeviceSelector::parse("bad\nselector").is_err());
        assert!(DeviceSelector::parse("x".repeat(257)).is_err());
    }

    #[test]
    fn responder_labels_are_bounded_and_controls_are_removed() {
        let responder =
            ResponderIdentity::new("name\nwith controls", Some("version\tlabel".into()));
        assert_eq!(responder.name(), "name with controls");
        assert_eq!(responder.version(), Some("version label"));
        assert_eq!(
            ResponderIdentity::new("x".repeat(200), None).name().len(),
            128
        );
    }

    #[test]
    fn capability_evidence_maps_to_all_five_states() {
        let assessment = |kind| {
            assess_capability(
                &observation(vec![CapabilityEvidence::new(
                    DeviceCapability::Inventory,
                    kind,
                    EvidenceProvenance::Synthetic,
                )]),
                DeviceCapability::Inventory,
            )
        };

        assert_eq!(
            assessment(CapabilityEvidenceKind::GenericProtocolAdvertisement).state(),
            DeviceCapabilityState::Observed
        );
        assert_eq!(
            assessment(CapabilityEvidenceKind::ProbeAcknowledged).state(),
            DeviceCapabilityState::Qualified
        );
        assert_eq!(
            assessment(CapabilityEvidenceKind::ExplicitlyUnsupported).state(),
            DeviceCapabilityState::Unsupported
        );
        assert_eq!(
            assess_capability(&observation(Vec::new()), DeviceCapability::Inventory).state(),
            DeviceCapabilityState::Unknown
        );
        assert_eq!(
            assessment(CapabilityEvidenceKind::ProbeUnavailable).state(),
            DeviceCapabilityState::Unavailable
        );
    }

    #[test]
    fn unknown_protocol_and_mixed_provenance_cannot_qualify() {
        let mut unknown_protocol = observation(vec![CapabilityEvidence::new(
            DeviceCapability::Dump,
            CapabilityEvidenceKind::ProbeAcknowledged,
            EvidenceProvenance::Synthetic,
        )]);
        unknown_protocol.protocol = DeviceProtocol::Unknown;
        assert_eq!(
            assess_capability(&unknown_protocol, DeviceCapability::Dump).state(),
            DeviceCapabilityState::Observed
        );

        let mixed = observation(vec![
            CapabilityEvidence::new(
                DeviceCapability::Dump,
                CapabilityEvidenceKind::ProbeAcknowledged,
                EvidenceProvenance::Synthetic,
            ),
            CapabilityEvidence::new(
                DeviceCapability::Dump,
                CapabilityEvidenceKind::ProbeAcknowledged,
                EvidenceProvenance::NativeAdapter,
            ),
        ]);
        assert_eq!(
            assess_capability(&mixed, DeviceCapability::Dump).state(),
            DeviceCapabilityState::Unknown
        );
    }

    #[test]
    fn discovery_sorts_results_and_keeps_unresolved_identity_visible() {
        struct Host(Vec<DeviceObservation>);
        impl DeviceDiscoveryHost for Host {
            fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
                Ok(self.0.clone())
            }
        }
        let unresolved = DeviceObservation::new(
            DeviceIdentityEvidence::ambiguous(),
            ConnectionIdentity::new("connection-z"),
            ResponderIdentity::new("fixture", None),
            TransportIdentity::new(DeviceTransportKind::LocalUsb, "transport-z"),
            DeviceProtocol::Mtp,
            Vec::new(),
        );
        let host = Host(vec![
            observation(Vec::new()),
            DeviceObservation::new(
                DeviceIdentityEvidence::stable(
                    DeviceSelector::parse("device-a").unwrap(),
                    StableIdentityProof::SyntheticFixture,
                ),
                ConnectionIdentity::new("connection-a"),
                ResponderIdentity::new("fixture", None),
                TransportIdentity::new(DeviceTransportKind::LocalUsb, "transport-a"),
                DeviceProtocol::Mtp,
                Vec::new(),
            ),
            unresolved,
        ]);
        let devices = Engine::new().discover_devices(&host).unwrap();

        assert_eq!(devices.len(), 3);
        assert_eq!(devices[0].selector().unwrap().as_str(), "device-a");
        assert_eq!(devices[1].identity_state(), DeviceIdentityState::Stable);
        assert_eq!(devices[2].identity_state(), DeviceIdentityState::Ambiguous);
        assert!(devices[2].selector().is_none());
    }

    #[test]
    fn binding_revalidates_unchanged_evidence_and_requires_qualification() {
        struct Host(std::sync::Mutex<Vec<DeviceObservation>>);
        impl DeviceDiscoveryHost for Host {
            fn discover(&self) -> Result<Vec<DeviceObservation>, DeviceAdapterError> {
                Ok(self.0.lock().unwrap().clone())
            }
        }
        let host = Host(std::sync::Mutex::new(vec![observation(vec![
            CapabilityEvidence::new(
                DeviceCapability::Installation,
                CapabilityEvidenceKind::ProbeAcknowledged,
                EvidenceProvenance::Synthetic,
            ),
        ])]));
        let engine = Engine::new();
        let selector = DeviceSelector::parse("synthetic-device").unwrap();
        let selection = engine.select_device(&host, &selector).unwrap();
        let binding = engine
            .create_device_plan_binding(&host, &selection, DeviceCapability::Installation)
            .unwrap();
        assert_eq!(binding.selector(), &selector);
        assert_eq!(binding.capability(), DeviceCapability::Installation);
        assert_eq!(engine.revalidate_device_plan(&binding, &host), Ok(()));
        assert_eq!(
            engine
                .create_device_plan_binding(&host, &selection, DeviceCapability::Dump)
                .unwrap_err()
                .code(),
            DeviceDiscoveryErrorCode::CapabilityNotQualified
        );
    }

    #[test]
    fn adapter_errors_are_mapped_without_raw_diagnostics() {
        let cases = [
            (
                DeviceAdapterError::AdapterUnavailable,
                "adapter_unavailable",
            ),
            (DeviceAdapterError::DiscoveryFailed, "discovery_failed"),
            (DeviceAdapterError::PermissionDenied, "permission_denied"),
            (DeviceAdapterError::DriverUnavailable, "driver_unavailable"),
            (
                DeviceAdapterError::PrerequisiteUnavailable,
                "prerequisite_unavailable",
            ),
            (DeviceAdapterError::ProbeUnavailable, "probe_unavailable"),
            (DeviceAdapterError::Cancelled, "cancelled"),
        ];
        for (adapter_error, expected_code) in cases {
            let error = map_adapter_error(adapter_error);
            assert_eq!(error.code().as_str(), expected_code);
            assert_eq!(error.to_string(), expected_code);
            assert!(!error.to_string().contains("private"));
            assert!(!error.suggested_action().is_empty());
        }
    }
}
