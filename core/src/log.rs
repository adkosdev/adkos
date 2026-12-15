//! The boot log: a copy of everything written to the serial console, kept
//! only when the `selftest` boot option asks for it, so that `selftest` can
//! read it on machines without a serial port.
//!
//! Nothing allocates while the lock is held: a panic there would write to
//! the serial console and so come back for the lock.
//!
//! Attack: none, writes kernel messages out, reads nothing
//!
//! Size: at most 32 code lines

use alloc::vec::Vec;

use crate::arch::Serial;
use crate::sync::SpinLock;

/// Many times what a boot writes; output past it is not kept.
pub const LOG_BYTES: usize = 256 * 1024;

static LOG: SpinLock<Option<Vec<u8>>> = SpinLock::new(None);

/// Starts keeping the log when the boot options in `command_line` ask for
/// the self-test and the heap has room for it.
pub fn start(command_line: &str) {
    if !adkos_kernel::selftest(command_line) {
        return;
    }
    let mut log = Vec::new();
    if log.try_reserve_exact(LOG_BYTES).is_ok() {
        *LOG.lock() = Some(log);
    } else {
        Serial::attach().write_bytes(b"adkos: no memory for the boot log\n");
    }
}

pub fn record(bytes: &[u8]) {
    if let Some(log) = LOG.lock().as_mut() {
        let room = LOG_BYTES.saturating_sub(log.len());
        log.extend_from_slice(bytes.get(..room).unwrap_or(bytes));
    }
}

/// Up to `len` bytes from `offset`; none past the end or when no log is kept.
pub fn read(offset: u64, len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);
    let log = LOG.lock();
    bytes.extend_from_slice(adkos_kernel::window(
        log.as_deref().unwrap_or_default(),
        offset,
        len,
    ));
    bytes
}
