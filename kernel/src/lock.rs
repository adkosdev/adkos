//! The locks the kernel's own records take, given by the layer that has
//! them: `core` lends its spin lock, host tests and proofs the standard
//! mutex. The kernel holds no `unsafe`, so it cannot build a lock itself; it
//! names the family of locks it is given through [`Locks`] and takes each one
//! through [`Lock::with`], so that no guard outlives the work done under it.
//!
//! Attack: none, locks used by kernel code only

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

    /// The value, without locking: the exclusive borrow proves no one else
    /// holds it.
    fn get_mut(&mut self) -> &mut T;

    /// The value, taking the lock apart.
    fn into_inner(self) -> T;
}

/// A family of locks, one type for each type of value.
pub trait Locks {
    type Of<T: Send>: Lock<T>;

    /// The [`Rank`]s the running CPU holds, one bit each. Only that CPU
    /// reads and writes it, under the global lock, so with interrupts off
    /// and without moving to another CPU.
    fn held() -> u8;

    /// Records `ranks` as the [`Rank`]s the running CPU holds.
    fn set_held(ranks: u8);
}

/// Where a kernel lock sits in the lock order. A CPU takes locks only in
/// rising rank, so two CPUs never wait on each other; the global lock comes
/// before them all. Debug builds check the order on every lock taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rank {
    /// A process's handle table.
    Process,
    /// A channel's inboxes, references and waiters.
    Channel,
}

/// A lock of the family `L` at its [`Rank`] in the lock order.
#[derive(Debug)]
pub struct Ranked<L: Locks, T: Send> {
    lock: L::Of<T>,
    rank: Rank,
}

impl<L: Locks, T: Send> Ranked<L, T> {
    pub fn new(rank: Rank, value: T) -> Self {
        Self {
            lock: Lock::new(value),
            rank,
        }
    }

    /// Runs `work` on the value while holding the lock. In debug builds,
    /// panics, before waiting on the lock, when the running CPU already holds a
    /// lock of this rank or a higher one.
    pub fn with<R>(&self, work: impl FnOnce(&mut T) -> R) -> R {
        if !cfg!(debug_assertions) {
            return self.lock.with(work);
        }
        let bit = 1_u8 << self.rank as u8;
        let held = L::held();
        assert!(
            held < bit,
            "lock order: {:?} taken while holding ranks {held:#b}",
            self.rank
        );
        self.lock.with(|value| {
            L::set_held(L::held() | bit);
            let result = work(value);
            L::set_held(L::held() & !bit);
            result
        })
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.lock.get_mut()
    }

    pub fn into_inner(self) -> T {
        self.lock.into_inner()
    }
}

#[cfg(any(test, kani))]
pub mod host {
    extern crate std;

    use core::cell::Cell;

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

        fn get_mut(&mut self) -> &mut T {
            self.0
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        fn into_inner(self) -> T {
            self.0
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    std::thread_local! {
        static HELD: Cell<u8> = const { Cell::new(0) };
    }

    /// The family of standard mutexes.
    #[derive(Debug, Default)]
    pub struct Host;

    impl Locks for Host {
        type Of<T: Send> = Mutex<T>;

        fn held() -> u8 {
            HELD.with(Cell::get)
        }

        fn set_held(ranks: u8) {
            HELD.with(|held| held.set(ranks));
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::host::Host;
    use super::{Lock, Locks, Rank, Ranked};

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

    #[test]
    fn locks_taken_in_rising_rank_nest_and_are_let_go() {
        let process = Ranked::<Host, u8>::new(Rank::Process, 1);
        let channel = Ranked::<Host, u8>::new(Rank::Channel, 2);
        let sum = process.with(|first| channel.with(|second| *first + *second));
        assert_eq!(sum, 3);
        assert_eq!(Host::held(), 0);
        assert_eq!(channel.with(|second| *second), 2);
    }

    #[test]
    #[should_panic(expected = "lock order: Process taken while holding ranks 0b10")]
    fn a_lower_rank_inside_a_higher_one_is_caught() {
        let process = Ranked::<Host, u8>::new(Rank::Process, 1);
        let channel = Ranked::<Host, u8>::new(Rank::Channel, 2);
        channel.with(|_| process.with(|_| ()));
    }

    #[test]
    #[should_panic(expected = "lock order: Channel taken while holding ranks 0b10")]
    fn two_locks_of_one_rank_are_caught() {
        let first = Ranked::<Host, u8>::new(Rank::Channel, 1);
        let second = Ranked::<Host, u8>::new(Rank::Channel, 2);
        first.with(|_| second.with(|_| ()));
    }

    /// Taking a lock again inside itself would wait forever, so the check
    /// must stop it before waiting.
    #[test]
    fn a_lock_taken_inside_itself_is_caught_not_waited_on() {
        let lock = std::sync::Arc::new(Ranked::<Host, u8>::new(Rank::Channel, 1));
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let caught = std::panic::catch_unwind(|| lock.with(|_| lock.with(|_| ()))).is_err();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "with the receiver gone, the test has failed already"
            )]
            let _ = done.send(caught);
        });
        let caught = finished.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(caught, Ok(true), "the lock was waited on instead");
    }
}
