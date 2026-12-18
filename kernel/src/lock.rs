//! The locks the kernel's own records take, given by the layer that has
//! them: `core` lends its spin lock, host tests and proofs the standard
//! mutex. The kernel holds no `unsafe`, so it cannot build a lock itself; it
//! names the family of locks it is given through [`Locks`] and takes each one
//! through [`Lock::with`], so that no guard outlives the work done under it.
//!
//! Attack: none, locks used by kernel code only
//!
//! Size: at most 7 code lines

/// A lock around a value of type `T`.
pub trait Lock<T>: Send + Sync + core::fmt::Debug {
    /// A free lock around `value`.
    fn new(value: T) -> Self;

    /// Runs `work` on the value while holding the lock, and returns what
    /// `work` returns.
    ///
    /// The lock is not reentrant: `work` must not take the same lock again,
    /// which waits forever. In the kernel the lock is a spin lock held with
    /// interrupts off, so `work` should be short and must not wait.
    fn with<R>(&self, work: impl FnOnce(&mut T) -> R) -> R;
}

/// A family of locks, one type for each type of value.
pub trait Locks {
    type Of<T: Send>: Lock<T>;
}

#[cfg(any(test, kani))]
pub mod host {
    extern crate std;

    use super::{Lock, Locks};

    /// The standard mutex, for host tests and Kani proofs.
    pub struct Mutex<T>(std::sync::Mutex<T>);

    impl<T> core::fmt::Debug for Mutex<T> {
        fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            formatter.write_str("Mutex")
        }
    }

    impl<T: Send> Lock<T> for Mutex<T> {
        fn new(value: T) -> Self {
            Self(std::sync::Mutex::new(value))
        }

        fn with<R>(&self, work: impl FnOnce(&mut T) -> R) -> R {
            work(
                &mut self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        }
    }

    /// The family of standard mutexes.
    #[derive(Debug, Default)]
    pub struct Host;

    impl Locks for Host {
        type Of<T: Send> = Mutex<T>;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::host::Host;
    use super::{Lock, Locks};

    /// Adds one to a shared count `rounds` times on each of `threads`
    /// threads, each read and write under a lock of `L`.
    fn count_on_threads<L: Locks>(threads: u64, rounds: u64) -> u64 {
        let count = <L::Of<u64> as Lock<u64>>::new(0);
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    for _ in 0..rounds {
                        count.with(|value| {
                            let read = *value;
                            std::thread::yield_now();
                            *value = read.saturating_add(1);
                        });
                    }
                });
            }
        });
        count.with(|value| *value)
    }

    #[test]
    fn a_lock_keeps_each_change_whole_across_threads() {
        let rounds = if cfg!(miri) { 20 } else { 2_000 };
        assert_eq!(count_on_threads::<Host>(4, rounds), 4 * rounds);
    }

    #[test]
    fn a_host_lock_names_itself_without_its_value() {
        let lock = <super::host::Mutex<u64> as Lock<u64>>::new(7);
        assert_eq!(std::format!("{lock:?}"), "Mutex");
    }
}
