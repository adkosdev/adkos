//! The boot log's writer, `core/src/log/kept.rs`, with Loom's atomics and the
//! kernel's spin lock, and a wait that lets Loom run another thread.

pub use loom::sync::atomic::{AtomicUsize, Ordering};
pub use std::vec::Vec;

pub use super::sync::SpinLock;

std::thread_local! {
    /// How many times this thread waited for the log's lock.
    pub static SPINS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn spin() {
    SPINS.with(|spins| spins.set(spins.get() + 1));
    loom::thread::yield_now();
}

#[path = "../../core/src/log/kept.rs"]
pub mod kept;
