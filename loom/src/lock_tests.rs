use loom::cell::UnsafeCell;
use loom::sync::Arc;
use loom::sync::atomic::AtomicUsize;
use loom::thread;

use super::sync::{Ordering, SpinLock, interrupts_enabled};

/// A count of the threads inside the lock, which must never pass one.
struct Guarded {
    inside: AtomicUsize,
    total: UnsafeCell<u32>,
}

fn guarded() -> Arc<SpinLock<Guarded>> {
    Arc::new(SpinLock::new(Guarded {
        inside: AtomicUsize::new(0),
        total: UnsafeCell::new(0),
    }))
}

/// Adds one to the total with a plain read and write, which only the lock
/// keeps from losing an update, and checks no other thread is inside.
fn add_one(guarded: &Guarded) {
    let before = guarded.inside.fetch_add(1, Ordering::Relaxed);
    assert_eq!(before, 0, "two threads held the lock at once");
    // SAFETY: the caller holds the lock; Loom reports any access it does not order.
    guarded.total.with_mut(|total| unsafe { *total += 1 });
    guarded.inside.fetch_sub(1, Ordering::Relaxed);
}

fn total(guarded: &Guarded) -> u32 {
    // SAFETY: the caller holds the lock.
    guarded.total.with(|total| unsafe { *total })
}

/// While one thread holds the lock, two others only try it: a refused try
/// must leave the lock with its holder, or the other try gets in beside it.
#[test]
fn a_refused_try_leaves_the_lock_with_its_holder() {
    loom::model(|| {
        let lock = guarded();
        let held = lock.lock();
        let triers: Vec<_> = (0..2)
            .map(|_| {
                let lock = Arc::clone(&lock);
                thread::spawn(move || {
                    let tried = lock.try_lock().map(|held| add_one(&held)).is_some();
                    assert!(interrupts_enabled(), "a try left interrupts off");
                    tried
                })
            })
            .collect();
        add_one(&held);
        drop(held);
        let tried = triers
            .into_iter()
            .map(|trier| u32::from(trier.join().expect("trier")))
            .sum::<u32>();
        assert_eq!(total(&lock.lock()), 1 + tried);
    });
}

/// What one holder writes, the next holder reads: the lock's acquire and
/// release order the plain accesses around them.
#[test]
fn the_next_holder_sees_what_the_last_one_wrote() {
    loom::model(|| {
        let lock = guarded();
        let other = {
            let lock = Arc::clone(&lock);
            thread::spawn(move || {
                add_one(&lock.lock());
                assert!(interrupts_enabled(), "a waiter left interrupts off");
            })
        };
        add_one(&lock.lock());
        other.join().expect("other");
        assert_eq!(total(&lock.lock()), 2);
    });
}

/// Interrupts stay off while a lock is held, even while waiting for it, and
/// come back as they were: a refused try leaves them off under another
/// lock, and letting an inner lock go keeps them off for the outer one.
#[test]
fn locks_put_interrupts_back_as_they_were() {
    loom::model(|| {
        let outer = SpinLock::new(());
        let inner = Arc::new(SpinLock::new(()));
        let waiter = {
            let inner = Arc::clone(&inner);
            thread::spawn(move || {
                let held = inner.lock();
                assert!(
                    !interrupts_enabled(),
                    "a waiter took the lock with interrupts on"
                );
                drop(held);
                assert!(interrupts_enabled());
            })
        };
        let held = outer.lock();
        assert!(!interrupts_enabled());
        assert!(outer.try_lock().is_none());
        assert!(!interrupts_enabled(), "a refused try turned interrupts on");
        drop(inner.lock());
        assert!(!interrupts_enabled(), "an inner lock turned interrupts on");
        drop(held);
        assert!(
            interrupts_enabled(),
            "letting the lock go left interrupts off"
        );
        waiter.join().expect("waiter");
    });
}
