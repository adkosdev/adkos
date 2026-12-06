//! The boot log: a copy of everything written to the serial console, kept
//! only when the `selftest` boot option asks for it, so that `selftest` can
//! read it on machines without a serial port.

use alloc::vec::Vec;

use crate::sync::SpinLock;

/// Many times what a boot writes; output past it is not kept.
pub const LOG_BYTES: usize = 256 * 1024;

static LOG: SpinLock<Option<Vec<u8>>> = SpinLock::new(None);

/// Starts keeping the log, if the heap has room for it.
pub fn keep() -> bool {
    let mut log = Vec::new();
    if log.try_reserve_exact(LOG_BYTES).is_err() {
        return false;
    }
    *LOG.lock() = Some(log);
    true
}

pub fn record(bytes: &[u8]) {
    if let Some(log) = LOG.lock().as_mut() {
        let room = LOG_BYTES.saturating_sub(log.len());
        log.extend_from_slice(bytes.get(..room).unwrap_or(bytes));
    }
}

/// Up to `len` bytes from `offset`; none past the end or when no log is kept.
pub fn read(offset: u64, len: usize) -> Vec<u8> {
    let log = LOG.lock();
    let rest = usize::try_from(offset)
        .ok()
        .and_then(|offset| log.as_ref()?.get(offset..))
        .unwrap_or_default();
    rest.get(..len).unwrap_or(rest).to_vec()
}
