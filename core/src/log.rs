//! The boot log: a copy of everything written to the serial console, kept
//! only when the `selftest` boot option asks for it, so that `selftest` can
//! read it on machines without a serial port.
//!
//! Nothing allocates while the lock is held, and a writer never waits for
//! it forever ([`kept::record`]): a fault or panic report writes to the
//! serial console and so comes back for the lock.
//!
//! Attack: none, writes kernel messages out, reads nothing

mod kept;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kept::Kept;

use crate::console::Serial;
use crate::sync::SpinLock;

/// Many times what a boot writes; output past it is not kept.
pub const LOG_BYTES: usize = 256 * 1024;

/// How many times a writer tries the lock before it counts its bytes as
/// lost: far longer than any writer holds it (copying one line), and about
/// 50 ms of PAUSE on a 3 GHz x86-64; the time differs by architecture. Only
/// the first writer to give up waits this long ([`kept::record`]).
const TRIES: usize = 1 << 20;

static LOG: SpinLock<Option<Kept>> = SpinLock::new(None);
/// Bytes no writer could add since the last one that did.
static LOST: AtomicUsize = AtomicUsize::new(0);
/// Whether lines are left out for now ([`keep`]).
static PAUSED: AtomicBool = AtomicBool::new(false);

fn spin() {
    core::hint::spin_loop();
}

/// Starts keeping the log when the boot options in `command_line` ask for
/// the self-test and the heap has room for it.
pub fn start(command_line: &str) {
    if !adkos_kernel::selftest(command_line) {
        return;
    }
    let mut log = Vec::new();
    if log.try_reserve_exact(LOG_BYTES).is_ok() {
        *LOG.lock() = Some(Kept::new(log));
    } else {
        Serial::write_bytes(b"adkos: no memory for the boot log\n");
    }
}

/// Keeps what is written from now on, or leaves it out.
pub fn keep(keep: bool) {
    PAUSED.store(!keep, Ordering::Relaxed);
}

pub fn record(bytes: &[u8]) {
    if !PAUSED.load(Ordering::Relaxed) {
        kept::record(&LOG, &LOST, bytes, TRIES);
    }
}

/// Up to `len` bytes from `offset`; none past the end or when no log is kept.
pub fn read(offset: u64, len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);
    let log = LOG.lock();
    bytes.extend_from_slice(adkos_kernel::window(
        log.as_ref().map_or(&[], Kept::bytes),
        offset,
        len,
    ));
    bytes
}
