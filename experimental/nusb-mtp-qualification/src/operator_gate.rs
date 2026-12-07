//! Cancellable operator input used by the explicitly gated transfer trial.

use std::io;
use std::os::fd::RawFd;

const POLL_INTERVAL_MS: libc::c_int = 100;

/// Result of waiting for the operator to release the gated transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateResult {
    /// A newline was read and the caller may continue.
    Proceed,
    /// The invocation was cancelled before the operator released the gate.
    Cancelled,
}

/// Waits for Enter on `fd`, checking cancellation between short poll intervals.
///
/// This avoids leaving a blocking input read behind while the invocation owns USB resources.
///
/// # Errors
///
/// Returns an I/O error if the descriptor is invalid, input closes, or a system call fails.
pub fn wait_for_enter(fd: RawFd, mut is_cancelled: impl FnMut() -> bool) -> io::Result<GateResult> {
    loop {
        if is_cancelled() {
            return Ok(GateResult::Cancelled);
        }

        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `descriptor` points to one initialized pollfd and remains valid for the call.
        let ready = unsafe { libc::poll(&mut descriptor, 1, POLL_INTERVAL_MS) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            continue;
        }
        if is_cancelled() {
            return Ok(GateResult::Cancelled);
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
        if is_cancelled() {
            return Ok(GateResult::Cancelled);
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

#[cfg(test)]
mod tests {
    use super::{GateResult, wait_for_enter};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;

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
            wait_for_enter(reader.as_raw_fd(), || false)?,
            GateResult::Proceed
        );
        Ok(())
    }

    #[test]
    fn cancellation_releases_gate_without_input() -> io::Result<()> {
        let (reader, _writer) = pipe()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (checked_tx, checked_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut first_check = true;
            wait_for_enter(reader.as_raw_fd(), || {
                if first_check {
                    first_check = false;
                    checked_tx
                        .send(())
                        .expect("test receiver remains available");
                }
                worker_cancelled.load(Ordering::SeqCst)
            })
        });

        checked_rx
            .recv()
            .expect("gate checks cancellation before waiting");
        cancelled.store(true, Ordering::SeqCst);
        assert_eq!(
            worker.join().expect("gate thread does not panic")?,
            GateResult::Cancelled
        );
        Ok(())
    }
}
