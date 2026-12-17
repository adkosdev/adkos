//! Attack: none, locks used by kernel code only
//!
//! Size: at most 77 code lines

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch;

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
            return None;
        }
        Some(Guard {
            lock: self,
            interrupts,
        })
    }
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
