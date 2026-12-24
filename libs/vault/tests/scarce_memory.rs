//! Opening a volume while memory is scarce: a global allocator that grants
//! a set number of large blocks and refuses the rest, as a machine whose
//! memory another program takes between two Argon2id runs does.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use adkos_crypto::Cost;
use adkos_vault::volume::{self, Factor};
use adkos_vault::{Refused, WRAP_RANDOM};

/// The least memory Argon2id takes, since every run is slow under Miri.
const COST: Cost = Cost {
    memory_kib: 8,
    passes: 1,
    lanes: 1,
};
const KEY: [u8; adkos_vault::KEY] = [7; adkos_vault::KEY];
const PIN: &[u8] = b"pin4adkos";
/// A block this large or larger is one Argon2id run's memory.
const LARGE: usize = 8 * 1024;

/// Grants [`LARGE_LEFT`] more large blocks, then refuses them.
struct Scarce;

static LARGE_LEFT: AtomicUsize = AtomicUsize::new(usize::MAX);
/// Only one test limits the heap at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

// SAFETY: every call is passed on to the system allocator, or answers null,
// which `GlobalAlloc` allows for a failed allocation.
unsafe impl GlobalAlloc for Scarce {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let refused = layout.size() >= LARGE
            && LARGE_LEFT
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_err();
        if refused {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's contract is the one `System` needs.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract is the one `System` needs.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Scarce = Scarce;

/// What `run` answers with `large` large blocks granted, then none.
fn with_large_blocks<T>(large: usize, run: impl FnOnce() -> T) -> T {
    let _one = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    LARGE_LEFT.store(large, Ordering::SeqCst);
    let answer = run();
    LARGE_LEFT.store(usize::MAX, Ordering::SeqCst);
    answer
}

fn open(header: &[u8], typed: &[u8]) -> Result<(), Refused> {
    volume::open(header, Factor::Pin, typed, &[], COST).map(drop)
}

/// A guess the first slot checked is wrong even when the second had no
/// memory, so it is counted; only a guess no slot could check is
/// unchecked; and the right secret still opens with memory for one run.
#[test]
fn a_guess_checked_once_is_wrong_whatever_memory_is_left() {
    let slots: Vec<Vec<u8>> = [[1; WRAP_RANDOM], [2; WRAP_RANDOM]]
        .iter()
        .map(|random| volume::slot(Factor::Pin, PIN, &[], random, &KEY, COST).expect("a PIN slot"))
        .collect();
    let header = volume::encode(&KEY, &slots).expect("a header of two PIN slots");
    assert_eq!(
        with_large_blocks(1, || open(&header, b"wrong4guess")),
        Err(Refused::Wrong)
    );
    assert_eq!(
        with_large_blocks(0, || open(&header, b"wrong4guess")),
        Err(Refused::NoMemory)
    );
    assert_eq!(
        with_large_blocks(0, || open(&header, PIN)),
        Err(Refused::NoMemory)
    );
    assert_eq!(with_large_blocks(1, || open(&header, PIN)), Ok(()));
}
