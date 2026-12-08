//! macOS nusb transport used only by the explicitly confirmed hardware command.
//!
//! The module does not select a default device, change USB configuration, detach a
//! driver, clear an endpoint halt, reset a device, or perform object operations.

use super::container_receiver::{ContainerTransferSource, receive_container};
use super::identity::{
    AttachmentIdentity, ConfiguredInterfaceFacts, DeviceFacts, DeviceLease, EndpointFacts,
    EndpointTransferType, InterfaceFacts, LeaseError, SelectionError, process_lease_registry,
    select_device, validate_mtp_configuration,
};
use super::lifecycle::{
    ExecutionMode, MonotonicClock, MtpIo, ProbeFailure, ProbeReport, SystemClock, TRANSFER_TIMEOUT,
    TransferCompletion, TransferFailure, TransferFailureCause, TransferQueue, TransferQueueError,
    TransferRequest, TransferStatus, execute_probe, execute_transfer,
};
use super::profile::DeviceProfile;
use super::protocol::{ContainerType, decode_container};
use crate::device::DeviceDiscoveryContext;
use nusb::descriptors::TransferType;
use nusb::transfer::{Buffer, Bulk, In, Out, TransferError};
use nusb::{Device, DeviceInfo, Endpoint, ErrorKind, Interface, MaybeFuture};
use std::time::Duration;

const MAX_PROFILE_MATCHES: usize = 64;
const MAX_USB_BULK_PACKET_BYTES: usize = 1024;

/// Sanitized failure categories used by the macOS adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeError {
    Cancelled,
    DeadlineExpired,
    DeviceLeaseContended,
    DeviceLeaseUnavailable,
    ProfileMismatch,
    EnumerationFailed,
    Selection(SelectionError),
    DeviceOpenFailed,
    AttachmentChanged,
    ConfigurationUnavailable,
    InterfaceProfileMismatch,
    InterfaceBusy,
    InterfaceClaimFailed,
    EndpointOpenFailed,
    Probe(ProbeFailure),
}

impl NativeError {
    /// Returns a stable, identifier-free label suitable for trace output.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled_after_settlement",
            Self::DeadlineExpired => "invocation_deadline_expired",
            Self::DeviceLeaseContended => "same_process_device_contention",
            Self::DeviceLeaseUnavailable => "same_process_lease_unavailable",
            Self::ProfileMismatch => "dbi_profile_mismatch",
            Self::EnumerationFailed => "usb_enumeration_failed",
            Self::Selection(SelectionError::NoMatchingDevice) => "profile_device_not_found",
            Self::Selection(SelectionError::MissingSerial) => "matching_device_serial_missing",
            Self::Selection(SelectionError::DuplicateSerial) => "profile_serial_not_unique",
            Self::Selection(SelectionError::AttachmentUnknown) => "attachment_identity_unknown",
            Self::Selection(SelectionError::MtpInterfaceMissing) => "profile_mtp_interface_missing",
            Self::Selection(SelectionError::MtpInterfaceAmbiguous) => "mtp_interface_ambiguous",
            Self::Selection(SelectionError::MtpAlternateSettingUnverifiable) => {
                "mtp_alternate_setting_unverifiable"
            }
            Self::Selection(SelectionError::EndpointMissing) => "profile_endpoint_missing",
            Self::Selection(SelectionError::EndpointAmbiguous) => "profile_endpoint_ambiguous",
            Self::Selection(SelectionError::EndpointCountMismatch) => {
                "profile_endpoint_count_mismatch"
            }
            Self::Selection(SelectionError::EndpointNotBulk) => "profile_endpoint_not_bulk",
            Self::Selection(SelectionError::EndpointNotInterrupt) => {
                "profile_interrupt_endpoint_invalid"
            }
            Self::Selection(SelectionError::TooManyCandidates) => "profile_candidate_set_too_large",
            Self::DeviceOpenFailed => "usb_device_open_failed",
            Self::AttachmentChanged => "attachment_changed_during_acquisition",
            Self::ConfigurationUnavailable => "active_configuration_unavailable",
            Self::InterfaceProfileMismatch => "active_interface_profile_mismatch",
            Self::InterfaceBusy => "mtp_interface_busy",
            Self::InterfaceClaimFailed => "mtp_interface_claim_failed",
            Self::EndpointOpenFailed => "bulk_endpoint_open_failed",
            Self::Probe(_) => "read_only_probe_failed",
        }
    }
}

fn run_probe_with_lease(
    profile: &DeviceProfile,
    expected_attachment: &AttachmentIdentity,
    context: &DeviceDiscoveryContext<'_>,
    clock: &SystemClock,
    lease: DeviceLease,
) -> Result<ProbeReport, NativeError> {
    let lease = DeviceLeaseGuard::new(lease);
    let mut connection = connect(profile, expected_attachment, context, clock, lease)?;
    let result =
        execute_probe(&mut connection.io, profile, context, clock).map_err(NativeError::Probe);
    connection.release();
    result
}

/// Runs the production read-only probe for a selector resolved by passive discovery.
pub(crate) fn run_probe_selected(
    profile: &DeviceProfile,
    expected_attachment: &AttachmentIdentity,
    context: &DeviceDiscoveryContext<'_>,
) -> Result<ProbeReport, NativeError> {
    require_supported_profile(profile)?;
    let clock = SystemClock::new();
    check_context(context, &clock)?;
    let lease = process_lease_registry()
        .try_acquire(profile)
        .map_err(map_lease_error)?;
    check_context(context, &clock)?;
    run_probe_with_lease(profile, expected_attachment, context, &clock, lease)
}

struct DeviceLeaseGuard(Option<DeviceLease>);

impl DeviceLeaseGuard {
    fn new(lease: DeviceLease) -> Self {
        Self(Some(lease))
    }
}

impl Drop for DeviceLeaseGuard {
    fn drop(&mut self) {
        if let Some(lease) = self.0.take() {
            drop(lease);
        }
    }
}

struct NativeConnection<'a> {
    // Field order is intentional: endpoints drop before their interface, the
    // interface before the device handle, and the lease after all USB handles.
    io: NativeMtpIo<'a>,
    _interface: Interface,
    _device: Device,
    _lease: DeviceLeaseGuard,
}

impl NativeConnection<'_> {
    fn release(self) {
        let Self {
            io,
            _interface,
            _device,
            _lease,
        } = self;
        drop(io);
        drop(_interface);
        drop(_device);
        drop(_lease);
    }
}

fn connect<'a>(
    profile: &DeviceProfile,
    expected_attachment: &AttachmentIdentity,
    context: &DeviceDiscoveryContext<'_>,
    clock: &'a SystemClock,
    lease: DeviceLeaseGuard,
) -> Result<NativeConnection<'a>, NativeError> {
    require_supported_profile(profile)?;
    let invocation = Some((context, clock, ExecutionMode::Functional));
    let (info, selected_facts) = select_profile_device(profile, invocation)?;
    let selected_attachment = selected_facts
        .attachment
        .clone()
        .ok_or(NativeError::Selection(SelectionError::AttachmentUnknown))?;
    if &selected_attachment != expected_attachment {
        return Err(NativeError::AttachmentChanged);
    }

    check_context(context, clock)?;
    let open_result = info.open().wait();
    check_context(context, clock)?;
    let device = open_result.map_err(|_| NativeError::DeviceOpenFailed)?;

    verify_current_attachment(profile, &selected_attachment, invocation)?;
    check_context(context, clock)?;
    let configuration = device
        .active_configuration()
        .map_err(|_| NativeError::ConfigurationUnavailable)?;
    let configured_facts = configuration
        .interface_alt_settings()
        .map(|interface| ConfiguredInterfaceFacts {
            number: interface.interface_number(),
            alternate_setting: interface.alternate_setting(),
            class: interface.class(),
            subclass: interface.subclass(),
            protocol: interface.protocol(),
            endpoints: interface
                .endpoints()
                .map(|endpoint| EndpointFacts {
                    address: endpoint.address(),
                    transfer_type: match endpoint.transfer_type() {
                        TransferType::Bulk => EndpointTransferType::Bulk,
                        TransferType::Interrupt => EndpointTransferType::Interrupt,
                        TransferType::Isochronous => EndpointTransferType::Isochronous,
                        TransferType::Control => EndpointTransferType::Control,
                    },
                })
                .collect(),
        })
        .collect::<Vec<_>>();
    validate_mtp_configuration(&configured_facts, profile).map_err(NativeError::Selection)?;
    check_context(context, clock)?;
    let claim_result = device.claim_interface(profile.interface.number).wait();
    check_context(context, clock)?;
    let interface = claim_result.map_err(|error| classify_interface_claim_error(error.kind()))?;
    verify_current_attachment(profile, &selected_attachment, invocation)?;

    check_context(context, clock)?;
    let endpoint_in_result = interface.endpoint::<Bulk, In>(profile.interface.bulk_in_endpoint);
    check_context(context, clock)?;
    let endpoint_in = endpoint_in_result.map_err(|_| NativeError::EndpointOpenFailed)?;
    validate_packet_size(endpoint_in.max_packet_size())?;

    check_context(context, clock)?;
    let endpoint_out_result = interface.endpoint::<Bulk, Out>(profile.interface.bulk_out_endpoint);
    check_context(context, clock)?;
    let endpoint_out = endpoint_out_result.map_err(|_| NativeError::EndpointOpenFailed)?;
    validate_packet_size(endpoint_out.max_packet_size())?;

    verify_current_attachment(profile, &selected_attachment, invocation)?;
    check_context(context, clock)?;

    Ok(NativeConnection {
        io: NativeMtpIo {
            endpoint_in,
            endpoint_out,
            clock,
            profile: profile.clone(),
            attachment: selected_attachment,
            read_ahead: Vec::new(),
        },
        _interface: interface,
        _device: device,
        _lease: lease,
    })
}

struct SelectedDevice {
    info: DeviceInfo,
    facts: DeviceFacts,
}

fn select_profile_device(
    profile: &DeviceProfile,
    invocation: Option<(&DeviceDiscoveryContext<'_>, &SystemClock, ExecutionMode)>,
) -> Result<(DeviceInfo, DeviceFacts), NativeError> {
    check_optional_context(invocation)?;
    let enumeration_result = nusb::list_devices().wait();
    check_optional_context(invocation)?;
    let infos = enumeration_result.map_err(|_| NativeError::EnumerationFailed)?;

    let mut candidates = Vec::<SelectedDevice>::new();
    for info in infos {
        if info.vendor_id() != profile.vendor_id || info.product_id() != profile.product_id {
            continue;
        }
        if candidates.len() >= MAX_PROFILE_MATCHES {
            return Err(NativeError::Selection(SelectionError::TooManyCandidates));
        }

        check_optional_context(invocation)?;
        let serial_result = info.get_serial_number_string().wait();
        check_optional_context(invocation)?;
        let serial_number = serial_result.ok().flatten();
        let attachment = Some(AttachmentIdentity {
            registry_entry_id: info.registry_entry_id(),
            location_id: info.location_id(),
            bus_id: info.bus_id().to_owned(),
            device_address: info.device_address(),
            port_chain: info.port_chain().to_vec(),
        });
        let interfaces = info
            .interfaces()
            .map(|interface| InterfaceFacts {
                number: interface.interface_number(),
                class: interface.class(),
                subclass: interface.subclass(),
                protocol: interface.protocol(),
            })
            .collect();
        candidates.push(SelectedDevice {
            info,
            facts: DeviceFacts {
                vendor_id: profile.vendor_id,
                product_id: profile.product_id,
                serial_number,
                attachment,
                interfaces,
            },
        });
    }

    let facts: Vec<DeviceFacts> = candidates
        .iter()
        .map(|candidate| candidate.facts.clone())
        .collect();
    let selected_index = select_device(&facts, profile).map_err(NativeError::Selection)?;
    let selected = candidates.swap_remove(selected_index);
    check_optional_context(invocation)?;
    Ok((selected.info, selected.facts))
}

fn verify_current_attachment(
    profile: &DeviceProfile,
    expected: &AttachmentIdentity,
    invocation: Option<(&DeviceDiscoveryContext<'_>, &SystemClock, ExecutionMode)>,
) -> Result<(), NativeError> {
    let (info, facts) = select_profile_device(profile, invocation)?;
    drop(info);
    if facts.attachment.as_ref() != Some(expected) {
        return Err(NativeError::AttachmentChanged);
    }
    Ok(())
}

fn check_optional_context(
    invocation: Option<(&DeviceDiscoveryContext<'_>, &SystemClock, ExecutionMode)>,
) -> Result<(), NativeError> {
    if let Some((context, clock, ExecutionMode::Functional)) = invocation {
        check_context(context, clock)?;
    }
    // Cleanup may recheck the attachment after cancellation or deadline expiry.
    // This read-only prerequisite check can authorize only CloseSession.
    Ok(())
}

fn check_context(
    context: &DeviceDiscoveryContext<'_>,
    _clock: &impl MonotonicClock,
) -> Result<(), NativeError> {
    if context.is_expired() {
        return Err(NativeError::DeadlineExpired);
    }
    if context.is_cancelled() {
        return Err(NativeError::Cancelled);
    }
    Ok(())
}

fn map_lease_error(error: LeaseError) -> NativeError {
    match error {
        LeaseError::Contended => NativeError::DeviceLeaseContended,
        LeaseError::RegistryPoisoned => NativeError::DeviceLeaseUnavailable,
    }
}

fn require_supported_profile(profile: &DeviceProfile) -> Result<(), NativeError> {
    profile
        .validate_supported_dbi_device()
        .map_err(|_| NativeError::ProfileMismatch)
}

fn classify_interface_claim_error(kind: ErrorKind) -> NativeError {
    match kind {
        ErrorKind::Busy => NativeError::InterfaceBusy,
        _ => NativeError::InterfaceClaimFailed,
    }
}

fn validate_packet_size(size: usize) -> Result<(), NativeError> {
    if size == 0 || size > MAX_USB_BULK_PACKET_BYTES {
        Err(NativeError::InterfaceProfileMismatch)
    } else {
        Ok(())
    }
}

struct NativeMtpIo<'a> {
    endpoint_in: Endpoint<Bulk, In>,
    endpoint_out: Endpoint<Bulk, Out>,
    clock: &'a SystemClock,
    profile: DeviceProfile,
    attachment: AttachmentIdentity,
    read_ahead: Vec<u8>,
}

struct NativeInputSource<'a> {
    endpoint: &'a mut Endpoint<Bulk, In>,
    clock: &'a SystemClock,
}

impl ContainerTransferSource for NativeInputSource<'_> {
    fn receive(
        &mut self,
        length: usize,
        timeout: Duration,
        context: &DeviceDiscoveryContext<'_>,
        mode: ExecutionMode,
    ) -> Result<Vec<u8>, TransferFailure> {
        let mut queue = NativeTransferQueue::input(self.endpoint);
        execute_native_transfer(
            &mut queue,
            self.clock,
            context,
            TransferRequest::In(length),
            timeout,
            mode,
        )
    }
}

impl MtpIo for NativeMtpIo<'_> {
    fn send_out(
        &mut self,
        bytes: &[u8],
        context: &DeviceDiscoveryContext<'_>,
        mode: ExecutionMode,
    ) -> Result<(), TransferFailure> {
        let command = decode_container(bytes).map_err(|_| transport_failure())?;
        if command.container_type != ContainerType::Command {
            return Err(transport_failure());
        }
        let mut queue = NativeTransferQueue::output(&mut self.endpoint_out);
        execute_native_transfer(
            &mut queue,
            self.clock,
            context,
            TransferRequest::Out(bytes.to_vec()),
            TRANSFER_TIMEOUT,
            mode,
        )
        .map(|_| ())
    }

    fn receive_container(
        &mut self,
        context: &DeviceDiscoveryContext<'_>,
        mode: ExecutionMode,
    ) -> Result<Vec<u8>, TransferFailure> {
        let packet_size = self.endpoint_in.max_packet_size();
        let clock = self.clock;
        let mut source = NativeInputSource {
            endpoint: &mut self.endpoint_in,
            clock,
        };
        let raw = receive_container(
            &mut self.read_ahead,
            &mut source,
            clock,
            context,
            mode,
            packet_size,
        )?;
        Ok(raw)
    }

    fn connection_valid_for_cleanup(&mut self, context: &DeviceDiscoveryContext<'_>) -> bool {
        verify_current_attachment(
            &self.profile,
            &self.attachment,
            Some((context, self.clock, ExecutionMode::Cleanup)),
        )
        .is_ok()
    }
}

enum NativeEndpoint<'a> {
    Input(&'a mut Endpoint<Bulk, In>),
    Output(&'a mut Endpoint<Bulk, Out>),
}

struct NativeTransferQueue<'a> {
    endpoint: NativeEndpoint<'a>,
    expected_output_len: Option<usize>,
}

impl<'a> NativeTransferQueue<'a> {
    fn input(endpoint: &'a mut Endpoint<Bulk, In>) -> Self {
        Self {
            endpoint: NativeEndpoint::Input(endpoint),
            expected_output_len: None,
        }
    }

    fn output(endpoint: &'a mut Endpoint<Bulk, Out>) -> Self {
        Self {
            endpoint: NativeEndpoint::Output(endpoint),
            expected_output_len: None,
        }
    }
}

impl TransferQueue for NativeTransferQueue<'_> {
    fn submit(&mut self, request: TransferRequest) -> Result<(), TransferQueueError> {
        match (&mut self.endpoint, request) {
            (NativeEndpoint::Input(endpoint), TransferRequest::In(_)) if endpoint.pending() > 0 => {
                Err(TransferQueueError::AlreadyPending)
            }
            (NativeEndpoint::Input(endpoint), TransferRequest::In(length))
                if endpoint.pending() == 0 && length > 0 =>
            {
                endpoint.submit(endpoint.allocate(length));
                Ok(())
            }
            (NativeEndpoint::Output(endpoint), TransferRequest::Out(_))
                if endpoint.pending() > 0 =>
            {
                Err(TransferQueueError::AlreadyPending)
            }
            (NativeEndpoint::Output(endpoint), TransferRequest::Out(bytes))
                if endpoint.pending() == 0 && !bytes.is_empty() =>
            {
                self.expected_output_len = Some(bytes.len());
                endpoint.submit(Buffer::from(bytes));
                Ok(())
            }
            _ => Err(TransferQueueError::InvalidRequest),
        }
    }

    fn pending(&self) -> usize {
        match &self.endpoint {
            NativeEndpoint::Input(endpoint) => endpoint.pending(),
            NativeEndpoint::Output(endpoint) => endpoint.pending(),
        }
    }

    fn cancel_all(&mut self) -> bool {
        if self.pending() == 0 {
            return false;
        }
        match &mut self.endpoint {
            NativeEndpoint::Input(endpoint) => endpoint.cancel_all(),
            NativeEndpoint::Output(endpoint) => endpoint.cancel_all(),
        }
        true
    }

    fn settlement_threshold_exceeded(&mut self) {}

    fn wait_next_complete(&mut self, timeout: Duration) -> Option<TransferCompletion> {
        let completion = match &mut self.endpoint {
            NativeEndpoint::Input(endpoint) => endpoint.wait_next_complete(timeout),
            NativeEndpoint::Output(endpoint) => endpoint.wait_next_complete(timeout),
        }?;

        let status = match completion.status {
            Ok(()) => TransferStatus::Completed,
            Err(TransferError::Cancelled) => TransferStatus::Cancelled,
            Err(TransferError::Disconnected) => TransferStatus::Disconnected,
            Err(_) => TransferStatus::Failed,
        };
        let expected_output_len = self.expected_output_len.take();
        let status = if status == TransferStatus::Completed
            && expected_output_len.is_some_and(|expected| expected != completion.actual_len)
        {
            TransferStatus::Failed
        } else {
            status
        };
        let bytes = match &self.endpoint {
            NativeEndpoint::Input(_) if status == TransferStatus::Completed => {
                if completion.actual_len > completion.buffer.len() {
                    Vec::new()
                } else {
                    completion.buffer[..completion.actual_len].to_vec()
                }
            }
            _ => Vec::new(),
        };
        Some(TransferCompletion { status, bytes })
    }
}

fn execute_native_transfer(
    queue: &mut impl TransferQueue,
    clock: &impl MonotonicClock,
    context: &DeviceDiscoveryContext<'_>,
    request: TransferRequest,
    transfer_timeout: Duration,
    mode: ExecutionMode,
) -> Result<Vec<u8>, TransferFailure> {
    let result = execute_transfer(queue, clock, context, request, transfer_timeout, mode);
    result.map(|receipt| receipt.bytes)
}

fn transport_failure() -> TransferFailure {
    TransferFailure {
        cause: TransferFailureCause::TransportFailed,
        settlement: None,
        submitted: false,
        terminal_bytes: None,
        terminal_container: None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_USB_BULK_PACKET_BYTES, NativeError, classify_interface_claim_error,
        require_supported_profile, validate_packet_size,
    };
    use crate::device::mtp::profile::dbi_profile;
    use nusb::ErrorKind;

    #[test]
    fn busy_claim_remains_distinct_from_other_claim_failures() {
        assert_eq!(
            classify_interface_claim_error(ErrorKind::Busy),
            NativeError::InterfaceBusy
        );
        assert_eq!(
            classify_interface_claim_error(ErrorKind::Other),
            NativeError::InterfaceClaimFailed
        );
    }

    #[test]
    fn packet_size_boundary_rejects_zero_and_values_above_profile_limit() {
        assert_eq!(
            validate_packet_size(0),
            Err(NativeError::InterfaceProfileMismatch)
        );
        assert_eq!(validate_packet_size(1), Ok(()));
        assert_eq!(validate_packet_size(MAX_USB_BULK_PACKET_BYTES), Ok(()));
        assert_eq!(
            validate_packet_size(MAX_USB_BULK_PACKET_BYTES + 1),
            Err(NativeError::InterfaceProfileMismatch)
        );
    }

    #[test]
    fn supported_profile_gate_accepts_only_the_fixed_dbi_profile() {
        let profile = dbi_profile("fixture-serial".to_owned());
        assert_eq!(require_supported_profile(&profile), Ok(()));

        let mut unsupported = profile;
        unsupported.vendor_id ^= 1;
        assert_eq!(
            require_supported_profile(&unsupported),
            Err(NativeError::ProfileMismatch)
        );
    }

    #[test]
    fn contention_label_is_fixed_and_contains_no_device_identifier() {
        assert_eq!(NativeError::InterfaceBusy.label(), "mtp_interface_busy");
    }
}
