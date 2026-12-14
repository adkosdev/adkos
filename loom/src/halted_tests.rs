use loom::sync::atomic::AtomicBool;
use loom::sync::{Arc, Mutex};
use loom::thread;

use super::halted::{claim_other, clear, mark};
use super::{AtomicU64, Ordering};

const HALTER: usize = 0;

/// What the scheduler shares: the halted marks, the ready queue and, per
/// CPU, whether a kick reached it.
struct Shared {
    halted: AtomicU64,
    ready: Mutex<Vec<u32>>,
    kicked: [AtomicBool; 3],
}

/// What a waker on `cpu` does: queue a thread, then kick a halted CPU if
/// the queue still holds work.
fn wake(shared: &Shared, cpu: usize, thread: u32) {
    shared.ready.lock().unwrap().push(thread);
    if shared.ready.lock().unwrap().is_empty() {
        return;
    }
    if let Some(target) = claim_other(&shared.halted, cpu) {
        shared.kicked[target].store(true, Ordering::SeqCst);
    }
}

/// What an idle CPU does before it halts; true if it halts.
fn halts(shared: &Shared) -> bool {
    mark(&shared.halted, HALTER);
    let empty = shared.ready.lock().unwrap().is_empty();
    if !empty {
        clear(&shared.halted, HALTER);
    }
    empty
}

fn shared() -> Arc<Shared> {
    Arc::new(Shared {
        halted: AtomicU64::new(0),
        ready: Mutex::new(Vec::new()),
        kicked: core::array::from_fn(|_| AtomicBool::new(false)),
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
        assert!(!halted || shared.kicked[HALTER].load(Ordering::SeqCst));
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
