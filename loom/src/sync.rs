//! The kernel's spin lock, `core/src/sync/lock.rs`, with Loom's atomics, a
//! busy loop that lets Loom run another thread, and interrupt controls that
//! keep each thread's state, so the models can check what a lock leaves
//! behind.

use std::cell::Cell;

pub use loom::sync::atomic::{AtomicBool, Ordering};

#[path = "../../core/src/sync/lock.rs"]
mod lock;

pub use lock::SpinLock;

loom::thread_local! {
    static INTERRUPTS: Cell<bool> = Cell::new(true);
}

/// The kernel's constructor is a `const fn`, which Loom's atomics cannot
/// be built in; this one builds the same fields.
impl<T> SpinLock<T> {
    pub fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: std::cell::UnsafeCell::new(value),
        }
    }
}

fn spin() {
    loom::thread::yield_now();
}

fn disable_interrupts() -> bool {
    INTERRUPTS.with(|enabled| enabled.replace(false))
}

fn restore_interrupts(enabled: bool) {
    INTERRUPTS.with(|state| state.set(enabled));
}

/// Whether this thread has interrupts on.
pub fn interrupts_enabled() -> bool {
    INTERRUPTS.with(Cell::get)
}
