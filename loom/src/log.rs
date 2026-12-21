//! The boot log's writer, `core/src/log/kept.rs`, with Loom's atomics and the
//! kernel's spin lock, and a wait that lets Loom run another thread.

pub use loom::sync::atomic::{AtomicUsize, Ordering};
pub use std::vec::Vec;

pub use super::sync::SpinLock;

pub fn spin() {
    loom::thread::yield_now();
}

#[path = "../../core/src/log/kept.rs"]
pub mod kept;
