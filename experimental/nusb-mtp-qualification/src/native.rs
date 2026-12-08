//! macOS nusb transport used only by the explicitly confirmed hardware command.
//!
//! The module does not select a default device, change USB configuration, detach a
//! driver, clear an endpoint halt, reset a device, or perform object operations.

use crate::container_receiver::{ContainerTransferSource, receive_container};
use crate::identity::{
    AttachmentIdentity, ConfiguredInterfaceFacts, DeviceFacts, DeviceLease, EndpointFacts,
    EndpointTransferType, InterfaceFacts, LeaseError, SelectionError, process_lease_registry,
    select_device, validate_mtp_configuration,
};
use crate::lifecycle::{
    ExecutionMode, InvocationContext, MonotonicClock, MtpIo, ProbeFailure, ProbeReport,
    SystemClock, TRANSFER_TIMEOUT, TransferCompletion, TransferFailure, TransferFailureCause,
    TransferQueue, TransferQueueError, TransferRequest, TransferStatus, execute_probe,
    execute_transfer,
};
use crate::operator_gate::{GateResult, wait_for_enter};
use crate::profile::{DeviceProfile, MAX_PROFILE_BYTES, parse_profile};
use crate::protocol::{ContainerType, decode_container};
use nusb::descriptors::TransferType;
use nusb::transfer::{Buffer, Bulk, In, Out, TransferError};
use nusb::{Device, DeviceInfo, Endpoint, ErrorKind, Interface, MaybeFuture};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

const MAX_PROFILE_MATCHES: usize = 64;
const MAX_USB_BULK_PACKET_BYTES: usize = 1024;

/// Sanitized failure categories for the offline instrument command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeError {
    Cancelled,
    DeadlineExpired,
    DeviceLeaseContended,
    DeviceLeaseUnavailable,
    ProfileNotApproved,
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

/// Optional physical-trial controls. Disabled unless the owner names the flag.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeOptions {
    /// Pause after GetDeviceInfo is sent and before its first bulk-IN request.
    pub pause_before_first_input: bool,
}

impl NativeError {
    /// Returns a stable, identifier-free label suitable for trace output.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled_after_settlement",
            Self::DeadlineExpired => "invocation_deadline_expired",
            Self::DeviceLeaseContended => "same_process_device_contention",
            Self::DeviceLeaseUnavailable => "same_process_lease_unavailable",
            Self::ProfileNotApproved => "owner_dbi_profile_not_approved",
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
            Self::Selection(SelectionError::EndpointNotBulk) => "profile_endpoint_not_bulk",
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

/// Reads and validates a bounded profile file without logging its contents.
pub fn load_profile(path: &Path) -> Result<DeviceProfile, io::Error> {
    let file = File::open(path)?;
    let mut bytes = Vec::with_capacity(MAX_PROFILE_BYTES + 1);
    file.take((MAX_PROFILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PROFILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "profile too large",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "profile is not UTF-8"))?;
    parse_profile(text).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "profile invalid"))
}

/// Runs the explicitly requested read-only DBI capability probe.
pub fn run_probe(
    profile: &DeviceProfile,
    context: &InvocationContext,
    clock: &SystemClock,
) -> Result<ProbeReport, NativeError> {
    run_probe_with_options(profile, context, clock, NativeOptions::default())
}

/// Runs the probe with explicit, opt-in physical-trial controls.
pub fn run_probe_with_options(
    profile: &DeviceProfile,
    context: &InvocationContext,
    clock: &SystemClock,
    options: NativeOptions,
) -> Result<ProbeReport, NativeError> {
    check_context(context, clock)?;
    require_owner_approved_profile(profile)?;
    let lease = process_lease_registry()
        .try_acquire(profile)
        .map_err(map_lease_error)?;
    run_probe_with_lease(profile, context, clock, lease, options)
}

/// Runs the probe after proving that another same-process invocation cannot
/// acquire the selected device lease.
pub fn run_contention_control(
    profile: &DeviceProfile,
    context: &InvocationContext,
    clock: &SystemClock,
) -> Result<ProbeReport, NativeError> {
    check_context(context, clock)?;
    require_owner_approved_profile(profile)?;
    let registry = process_lease_registry();
    let lease = registry.try_acquire(profile).map_err(map_lease_error)?;
    match registry.try_acquire(profile) {
        Err(LeaseError::Contended) => {
            eprintln!("CONTENTION_CONTROL=PASS scope=in_process");
        }
        Err(error) => return Err(map_lease_error(error)),
        Ok(second_lease) => {
            drop(second_lease);
            return Err(NativeError::DeviceLeaseUnavailable);
        }
    }
    run_probe_with_lease(profile, context, clock, lease, NativeOptions::default())
}

fn run_probe_with_lease(
    profile: &DeviceProfile,
    context: &InvocationContext,
    clock: &SystemClock,
    lease: DeviceLease,
    options: NativeOptions,
) -> Result<ProbeReport, NativeError> {
    let lease = DeviceLeaseGuard::new(lease);
    let mut connection = connect(profile, context, clock, lease, options)?;
    let result =
        execute_probe(&mut connection.io, profile, context, clock).map_err(NativeError::Probe);
    connection.release();
    result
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
            eprintln!("DEVICE_LEASE_RELEASED");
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
        eprintln!("USB_ENDPOINT_HANDLES_DROPPED");
        drop(_interface);
        eprintln!("USB_INTERFACE_HANDLE_DROPPED");
        drop(_device);
        eprintln!("USB_DEVICE_HANDLE_DROPPED");
        drop(_lease);
    }
}

fn connect<'a>(
    profile: &DeviceProfile,
    context: &InvocationContext,
    clock: &'a SystemClock,
    lease: DeviceLeaseGuard,
    options: NativeOptions,
) -> Result<NativeConnection<'a>, NativeError> {
    require_owner_approved_profile(profile)?;
    let (info, selected_facts) = select_profile_device(profile, Some((context, clock)))?;
    let selected_attachment = selected_facts
        .attachment
        .clone()
        .ok_or(NativeError::Selection(SelectionError::AttachmentUnknown))?;

    check_context(context, clock)?;
    let open_result = info.open().wait();
    check_context(context, clock)?;
    let device = open_result.map_err(|_| NativeError::DeviceOpenFailed)?;

    verify_current_attachment(profile, &selected_attachment, Some((context, clock)))?;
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
    eprintln!(
        "INTERFACE_ALT_EVIDENCE descriptor_alt_setting=0 descriptor_alt_count=1 active_setting_independent_read=unavailable"
    );

    check_context(context, clock)?;
    let claim_result = device.claim_interface(profile.interface.number).wait();
    check_context(context, clock)?;
    let interface = claim_result.map_err(|error| classify_interface_claim_error(error.kind()))?;
    verify_current_attachment(profile, &selected_attachment, Some((context, clock)))?;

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

    verify_current_attachment(profile, &selected_attachment, Some((context, clock)))?;
    check_context(context, clock)?;

    Ok(NativeConnection {
        io: NativeMtpIo {
            endpoint_in,
            endpoint_out,
            clock,
            profile: profile.clone(),
            attachment: selected_attachment,
            read_ahead: Vec::new(),
            pause_before_first_input: options.pause_before_first_input,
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
    invocation: Option<(&InvocationContext, &SystemClock)>,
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
    invocation: Option<(&InvocationContext, &SystemClock)>,
) -> Result<(), NativeError> {
    let (info, facts) = select_profile_device(profile, invocation)?;
    drop(info);
    if facts.attachment.as_ref() != Some(expected) {
        return Err(NativeError::AttachmentChanged);
    }
    Ok(())
}

fn check_optional_context(
    invocation: Option<(&InvocationContext, &SystemClock)>,
) -> Result<(), NativeError> {
    if let Some((context, clock)) = invocation {
        check_context(context, clock)?;
    }
    Ok(())
}

fn check_context(
    context: &InvocationContext,
    clock: &impl MonotonicClock,
) -> Result<(), NativeError> {
    if context.cancellation().is_cancelled() {
        return Err(NativeError::Cancelled);
    }
    if clock.now() >= context.deadline_at() {
        return Err(NativeError::DeadlineExpired);
    }
    Ok(())
}

fn map_lease_error(error: LeaseError) -> NativeError {
    match error {
        LeaseError::Contended => NativeError::DeviceLeaseContended,
        LeaseError::RegistryPoisoned => NativeError::DeviceLeaseUnavailable,
    }
}

fn require_owner_approved_profile(profile: &DeviceProfile) -> Result<(), NativeError> {
    profile
        .validate_owner_approved_device()
        .map_err(|_| NativeError::ProfileNotApproved)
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
    pause_before_first_input: bool,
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
        context: &InvocationContext,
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
        context: &InvocationContext,
        mode: ExecutionMode,
    ) -> Result<(), TransferFailure> {
        let command = decode_container(bytes).map_err(|_| transport_failure())?;
        if command.container_type != ContainerType::Command {
            return Err(transport_failure());
        }
        eprintln!(
            "MTP_COMMAND operation=0x{:04x} parameter_count={}",
            command.code,
            command.payload.len() / 4,
        );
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
        context: &InvocationContext,
        mode: ExecutionMode,
    ) -> Result<Vec<u8>, TransferFailure> {
        if self.pause_before_first_input {
            self.pause_before_first_input = false;
            wait_for_operator_before_first_input(context, self.clock)?;
        }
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
        trace_container(&raw);
        Ok(raw)
    }

    fn connection_valid(&mut self) -> bool {
        verify_current_attachment(&self.profile, &self.attachment, None).is_ok()
    }
}

fn wait_for_operator_before_first_input(
    context: &InvocationContext,
    clock: &SystemClock,
) -> Result<(), TransferFailure> {
    eprintln!(
        "OPERATOR_GATE after=GetDeviceInfo_command before=first_bulk_IN action=stop_DBI_MTP_then_press_Enter"
    );
    match wait_for_enter(libc::STDIN_FILENO, context, clock).map_err(|_| transport_failure())? {
        GateResult::Proceed => Ok(()),
        GateResult::Cancelled => Err(TransferFailure {
            cause: TransferFailureCause::CallerCancelled,
            settlement: None,
            submitted: false,
        }),
        GateResult::DeadlineExpired => Err(TransferFailure {
            cause: TransferFailureCause::InvocationDeadline,
            settlement: None,
            submitted: false,
        }),
    }
}

fn trace_container(bytes: &[u8]) {
    match decode_container(bytes) {
        Ok(container) => eprintln!(
            "MTP_CONTAINER type={:?} code=0x{:04x} payload_bytes={}",
            container.container_type,
            container.code,
            container.payload.len(),
        ),
        Err(_) => eprintln!("MTP_CONTAINER status=invalid_header"),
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

    fn label(&self) -> &'static str {
        match &self.endpoint {
            NativeEndpoint::Input(_) => "IN",
            NativeEndpoint::Output(_) => "OUT",
        }
    }
}

impl TransferQueue for NativeTransferQueue<'_> {
    fn submit(&mut self, request: TransferRequest) -> Result<(), TransferQueueError> {
        match (&mut self.endpoint, request) {
            (NativeEndpoint::Input(endpoint), TransferRequest::In(length))
                if endpoint.pending() == 0 && length > 0 =>
            {
                endpoint.submit(endpoint.allocate(length));
                eprintln!("TRANSFER_SUBMITTED endpoint=IN");
                Ok(())
            }
            (NativeEndpoint::Output(endpoint), TransferRequest::Out(bytes))
                if endpoint.pending() == 0 && !bytes.is_empty() =>
            {
                self.expected_output_len = Some(bytes.len());
                endpoint.submit(Buffer::from(bytes));
                eprintln!("TRANSFER_SUBMITTED endpoint=OUT");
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
        eprintln!(
            "TRANSFER_CANCEL_REQUESTED endpoint={} against_pending=true",
            self.label()
        );
        eprintln!("CANCELLATION_PENDING endpoint={}", self.label());
        true
    }

    fn settlement_threshold_exceeded(&mut self) {
        eprintln!("SETTLEMENT_THRESHOLD=FAIL resources_retained=true");
    }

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
        eprintln!(
            "TRANSFER_TERMINAL endpoint={} status={} bytes={}",
            self.label(),
            transfer_status_label(status),
            completion.actual_len,
        );
        Some(TransferCompletion { status, bytes })
    }
}

fn execute_native_transfer(
    queue: &mut impl TransferQueue,
    clock: &impl MonotonicClock,
    context: &InvocationContext,
    request: TransferRequest,
    transfer_timeout: Duration,
    mode: ExecutionMode,
) -> Result<Vec<u8>, TransferFailure> {
    let result = execute_transfer(queue, clock, context, request, transfer_timeout, mode);
    if let Err(failure) = &result {
        if let Some(settlement) = failure.settlement {
            eprintln!(
                "SETTLEMENT_TERMINAL elapsed_ms={} within_threshold={} cancel_requested_pending={} transfer_status={}",
                settlement.elapsed.as_millis(),
                settlement.within_threshold,
                settlement.cancellation_requested_against_pending,
                settlement
                    .terminal_status
                    .map(transfer_status_label)
                    .unwrap_or("not_observed"),
            );
        }
    }
    result.map(|receipt| receipt.bytes)
}

fn transfer_status_label(status: TransferStatus) -> &'static str {
    match status {
        TransferStatus::Completed => "completed",
        TransferStatus::Cancelled => "cancelled",
        TransferStatus::Disconnected => "disconnected",
        TransferStatus::Failed => "failed",
    }
}

fn transport_failure() -> TransferFailure {
    TransferFailure {
        cause: TransferFailureCause::TransportFailed,
        settlement: None,
        submitted: false,
    }
}

#[cfg(test)]
mod tests {
    use super::{NativeError, classify_interface_claim_error, require_owner_approved_profile};
    use nusb::ErrorKind;

    const APPROVED_PROFILE: &str = "\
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

    #[test]
    fn busy_interface_claim_remains_distinct_from_other_claim_failures() {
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
    fn hardware_profile_gate_rejects_unapproved_selector_before_enumeration() {
        let mut profile = crate::profile::parse_profile(APPROVED_PROFILE).unwrap();
        profile.product_id = 0x2000;

        assert_eq!(
            require_owner_approved_profile(&profile),
            Err(NativeError::ProfileNotApproved)
        );
    }
}
