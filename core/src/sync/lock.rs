//! The spin lock, shared with the Loom models in `loom/`: its parent gives it
//! the atomics, the wait in a busy loop and the interrupt controls.
//!
//! Attack: none, locks used by kernel code only
//!
//! Size: at most 66 code lines

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use super::{AtomicBool, Ordering, disable_interrupts, restore_interrupts, spin};

pub struct SpinLock<T> {
    pub(super) locked: AtomicBool,
    pub(super) value: UnsafeCell<T>,
}

// SAFETY: the lock grants exclusive access to the value, so sharing it across CPUs is sound when `T` can move between them.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub fn lock(&self) -> Guard<'_, T> {
        let interrupts = disable_interrupts();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                spin();
            }
        }
        Guard {
            lock: self,
            interrupts,
            stays_on_this_cpu: PhantomData,
        }
    }

    /// Takes the lock when it is free, without waiting: for code that may
    /// run while this CPU already holds it, such as an exception report.
    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        let interrupts = disable_interrupts();
        let taken = self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok();
        if !taken {
            restore_interrupts(interrupts);
            return None;
        }
        Some(Guard {
            lock: self,
            interrupts,
            stays_on_this_cpu: PhantomData,
        })
    }
}

/// A held lock. It stays on the CPU that took it, since letting it go there
/// restores that CPU's interrupts.
pub struct Guard<'a, T> {
    lock: &'a SpinLock<T>,
    interrupts: bool,
    stays_on_this_cpu: PhantomData<*mut ()>,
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
        restore_interrupts(self.interrupts);
    }
}
