use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use adkos_kernel::lock::{Lock, Locks};

use crate::arch::{self, MAX_CPUS};

pub struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the lock grants exclusive access to the value, so sharing it across CPUs is sound when `T` can move between them.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        let interrupts = arch::disable_interrupts();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        Guard {
            lock: self,
            interrupts,
        }
    }

    /// Takes the lock when it is free, without waiting: for code that may
    /// run while this CPU already holds it, such as an exception report.
    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        let interrupts = arch::disable_interrupts();
        let taken = self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok();
        if !taken {
            arch::restore_interrupts(interrupts);
        }
        taken.then_some(Guard {
            lock: self,
            interrupts,
        })
    }
}

pub struct Guard<'a, T> {
    lock: &'a SpinLock<T>,
    interrupts: bool,
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the guard proves the lock is held, so no other reference exists.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard proves the lock is held, so no other reference exists.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        arch::restore_interrupts(self.interrupts);
    }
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
        reason = "`arch::cpu` numbers CPUs below `MAX_CPUS`"
    )]
    fn held() -> u8 {
        HELD[arch::cpu()].load(Ordering::Relaxed)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`arch::cpu` numbers CPUs below `MAX_CPUS`"
    )]
    fn set_held(ranks: u8) {
        HELD[arch::cpu()].store(ranks, Ordering::Relaxed);
    }
}
