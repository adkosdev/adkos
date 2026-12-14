use loom::sync::atomic::AtomicBool;
use loom::sync::{Arc, Mutex};
use loom::thread;

use super::halted::{claim_other, clear, mark};
use super::{AtomicU64, Ordering};

const HALTER: usize = 0;

/// What the scheduler shares: the halted marks, the ready queue and
/// whether a kick reached the halting CPU.
struct Shared {
    halted: AtomicU64,
    ready: Mutex<Vec<u32>>,
    kicked: AtomicBool,
}

/// What `kick_halted` on `cpu` does after queueing a thread: look at the
/// queue again under its lock, then claim a halted CPU and kick it.
fn wake(shared: &Shared, cpu: usize, thread: u32) {
    shared.ready.lock().unwrap().push(thread);
    if shared.ready.lock().unwrap().is_empty() {
        return;
    }
    if claim_other(&shared.halted, cpu) == Some(HALTER) {
        shared.kicked.store(true, Ordering::SeqCst);
    }
}

/// What `wait_for_work` does: mark, look at the queue, then either take a
/// thread or halt; true if it halts.
fn halts(shared: &Shared) -> bool {
    mark(&shared.halted, HALTER);
    let taken = shared.ready.lock().unwrap().pop();
    if taken.is_some() {
        clear(&shared.halted, HALTER);
    }
    taken.is_none()
}

fn shared() -> Arc<Shared> {
    Arc::new(Shared {
        halted: AtomicU64::new(0),
        ready: Mutex::new(Vec::new()),
        kicked: AtomicBool::new(false),
    })
}

#[test]
fn a_cpu_never_halts_past_a_thread_made_ready() {
    loom::model(|| {
        let shared = shared();
        let waker = {
            let shared = Arc::clone(&shared);
            thread::spawn(move || wake(&shared, 1, 7))
        };
        let halted = halts(&shared);
        waker.join().unwrap();
        assert!(!halted || shared.kicked.load(Ordering::SeqCst));
    });
}

#[test]
fn two_wakers_kick_a_halted_cpu_once() {
    loom::model(|| {
        let shared = shared();
        mark(&shared.halted, HALTER);
        let kicks = Arc::new(AtomicU64::new(0));
        let wakers: Vec<_> = [1, 2]
            .into_iter()
            .map(|cpu| {
                let (shared, kicks) = (Arc::clone(&shared), Arc::clone(&kicks));
                thread::spawn(move || {
                    if claim_other(&shared.halted, cpu) == Some(HALTER) {
                        kicks.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for waker in wakers {
            waker.join().unwrap();
        }
        assert_eq!(kicks.load(Ordering::SeqCst), 1);
    });
}
