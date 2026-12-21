//! Kernel locks. The lock itself lives in `sync/lock.rs`, which the Loom
//! models in `loom/` compile with their own atomics.
//!
//! Attack: none, locks used by kernel code only

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use adkos_kernel::lock::{Lock, Locks};

use crate::arch::{Arch, Cpu, MAX_CPUS};

mod lock;

pub use lock::SpinLock;

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }
}

fn spin() {
    core::hint::spin_loop();
}

/// The interrupt controls `lock.rs` takes from its parent, which Loom's
/// copy of it replaces.
fn disable_interrupts() -> bool {
    Arch::disable_interrupts()
}

fn restore_interrupts(enabled: bool) {
    Arch::restore_interrupts(enabled);
}

/// Whether a lock stays with its holder: a second attempt to take it fails
/// and leaves it held, and it is free once the holder lets it go. A failed
/// attempt that let it go would let two CPUs change what it guards at once.
pub fn exclusive() -> bool {
    let lock = SpinLock::new(());
    let lock = core::hint::black_box(&lock);
    let held = lock.lock();
    let refused_twice = lock.try_lock().is_none() && lock.try_lock().is_none();
    drop(held);
    refused_twice && lock.try_lock().is_some()
}

impl<T> core::fmt::Debug for SpinLock<T> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SpinLock")
    }
}

/// The kernel's records take this lock through its [`Lock`] trait.
impl<T: Send> Lock<T> for SpinLock<T> {
    fn new(value: T) -> Self {
        Self::new(value)
    }

    fn with<R>(&self, work: impl FnOnce(&mut T) -> R) -> R {
        work(&mut self.lock())
    }

    fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }

    fn into_inner(self) -> T {
        self.value.into_inner()
    }
}

/// The lock ranks each CPU holds, for the kernel's lock order check.
static HELD: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];

/// The family of spin locks the kernel is built with.
#[derive(Debug, Default)]
pub struct SpinLocks;

impl Locks for SpinLocks {
    type Of<T: Send> = SpinLock<T>;

    #[expect(
        clippy::indexing_slicing,
        reason = "`Arch::cpu` numbers CPUs below `MAX_CPUS`"
    )]
    fn held() -> u8 {
        HELD[Arch::cpu()].load(Ordering::Relaxed)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`Arch::cpu` numbers CPUs below `MAX_CPUS`"
    )]
    fn set_held(ranks: u8) {
        HELD[Arch::cpu()].store(ranks, Ordering::Relaxed);
    }
}
