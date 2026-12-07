//! Cancellable operator input used by the explicitly gated transfer trial.

use std::io;
use std::os::fd::RawFd;

use crate::lifecycle::{InvocationContext, MonotonicClock};

const POLL_INTERVAL_MS: libc::c_int = 100;

/// Result of waiting for the operator to release the gated transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateResult {
    /// A newline was read and the caller may continue.
    Proceed,
    /// The invocation was cancelled before the operator released the gate.
    Cancelled,
    /// The invocation deadline expired before the operator released the gate.
    DeadlineExpired,
}

/// Waits for Enter while checking cancellation and the monotonic invocation deadline.
///
/// Polls for at most 100 milliseconds at a time, capped by the remaining deadline. This keeps
/// the gate from leaving a blocking input read behind while an invocation owns USB resources.
///
/// # Errors
///
/// Returns an I/O error if the descriptor is invalid, input closes, or a system call fails.
pub fn wait_for_enter(
    fd: RawFd,
    context: &InvocationContext,
    clock: &impl MonotonicClock,
) -> io::Result<GateResult> {
    loop {
        if let Some(result) = gate_result(context, clock) {
            return Ok(result);
        }

        let remaining = context.deadline_at().saturating_sub(clock.now());
        let timeout_ms = remaining.as_millis().clamp(1, POLL_INTERVAL_MS as u128) as libc::c_int;
        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `descriptor` points to one initialized pollfd and remains valid for the call.
        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            if let Some(result) = gate_result(context, clock) {
                return Ok(result);
            }
            continue;
        }
        if let Some(result) = gate_result(context, clock) {
            return Ok(result);
        }
        if descriptor.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "operator input descriptor is invalid",
            ));
        }
        if descriptor.revents & libc::POLLERR != 0 {
            return Err(io::Error::other("operator input reported a poll error"));
        }
        if descriptor.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
            continue;
        }
        let mut byte = 0u8;
        // SAFETY: `byte` is writable for one byte and `fd` is the caller-supplied input fd.
        let read =
            unsafe { libc::read(fd, std::ptr::addr_of_mut!(byte).cast::<libc::c_void>(), 1) };
        if read < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(error);
        }
        if let Some(result) = gate_result(context, clock) {
            return Ok(result);
        }
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "operator input closed before Enter",
            ));
        }
        if byte == b'\n' {
            return Ok(GateResult::Proceed);
        }
    }
}

fn gate_result(context: &InvocationContext, clock: &impl MonotonicClock) -> Option<GateResult> {
    if context.cancellation().is_cancelled() {
        Some(GateResult::Cancelled)
    } else if clock.now() >= context.deadline_at() {
        Some(GateResult::DeadlineExpired)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{GateResult, wait_for_enter};
    use crate::lifecycle::{CancellationToken, InvocationContext, MonotonicClock};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;

    struct TestClock;

    impl MonotonicClock for TestClock {
        fn now(&self) -> Duration {
            Duration::ZERO
        }
    }

    struct AdvancingClock(std::cell::Cell<Duration>);

    impl MonotonicClock for AdvancingClock {
        fn now(&self) -> Duration {
            let now = self.0.get();
            self.0.set(now + Duration::from_millis(2));
            now
        }
    }

    fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut descriptors = [0; 2];
        // SAFETY: `descriptors` provides room for both file descriptors returned by pipe.
        if unsafe { libc::pipe(descriptors.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful pipe() returned two newly owned descriptors.
        let reader = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
        // SAFETY: successful pipe() returned two newly owned descriptors.
        let writer = unsafe { OwnedFd::from_raw_fd(descriptors[1]) };
        Ok((reader, writer))
    }

    #[test]
    fn newline_releases_gate() -> io::Result<()> {
        let (reader, writer) = pipe()?;
        let newline = b"\n";
        // SAFETY: `newline` points to one readable byte and `writer` is an open pipe fd.
        let written = unsafe {
            libc::write(
                writer.as_raw_fd(),
                newline.as_ptr().cast::<libc::c_void>(),
                newline.len(),
            )
        };
        assert_eq!(written, 1);

        assert_eq!(
            wait_for_enter(
                reader.as_raw_fd(),
                &InvocationContext::new(Duration::from_secs(60), CancellationToken::default()),
                &TestClock,
            )?,
            GateResult::Proceed
        );
        Ok(())
    }

    #[test]
    fn cancellation_releases_gate_without_input() -> io::Result<()> {
        let (reader, _writer) = pipe()?;
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        assert_eq!(
            wait_for_enter(
                reader.as_raw_fd(),
                &InvocationContext::new(Duration::from_secs(60), cancellation),
                &TestClock,
            )?,
            GateResult::Cancelled
        );
        Ok(())
    }

    #[test]
    fn invocation_deadline_releases_gate_without_input() -> io::Result<()> {
        let (reader, _writer) = pipe()?;
        let clock = AdvancingClock(std::cell::Cell::new(Duration::ZERO));
        assert_eq!(
            wait_for_enter(
                reader.as_raw_fd(),
                &InvocationContext::new(Duration::from_millis(3), CancellationToken::default()),
                &clock,
            )?,
            GateResult::DeadlineExpired
        );
        Ok(())
    }
}
