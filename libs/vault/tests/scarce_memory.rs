//! Opening a volume while memory is scarce: a global allocator that grants
//! a set number of large blocks and refuses the rest, as a machine whose
//! memory another program takes between two Argon2id runs does.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use adkos_vault::header::{
    COST_FLOOR, Factor, Header, NO_ACCOUNT, NewSlot, Password, SLOT_RANDOM, Suite,
};
use adkos_vault::{Refused, Secret};

const KEY: [u8; adkos_vault::KEY] = [7; adkos_vault::KEY];
const PIN: &[u8] = b"pin4adkos";
const RANDOM: [u8; SLOT_RANDOM] = [1; SLOT_RANDOM];
/// A block this large or larger is one Argon2id run's memory.
const LARGE: usize = COST_FLOOR.memory_kib as usize * 1024;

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

fn header() -> Option<Header> {
    let mut header = Header::new(Suite::AesXts, [9; 32], 4096);
    let password = Password {
        hint: NO_ACCOUNT,
        policy: 1,
        cost: COST_FLOOR,
    };
    let salt = RANDOM.first_chunk()?;
    let factor = Factor::password(PIN, salt, COST_FLOOR).ok()?;
    header.wrap_slot(&NewSlot::Password { password }, &factor, &KEY, &RANDOM)?;
    Some(header)
}

/// A secret no slot could check for want of memory is told apart from a
/// wrong one, right or wrong, so the caller counts no attempt; the right one
/// still opens with memory for a single run.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long at the least cost")]
fn a_secret_no_memory_could_check_is_not_a_wrong_one() {
    let header = with_large_blocks(usize::MAX, header).unwrap();
    let opens = |typed| header.owner_key(typed, &Secret::new([0; 32])).map(drop);
    for typed in [PIN, b"wrong4guess"] {
        assert_eq!(
            with_large_blocks(0, || opens(typed)),
            Err(Refused::NoMemory)
        );
    }
    assert_eq!(with_large_blocks(1, || opens(PIN)), Ok(()));
    assert_eq!(
        with_large_blocks(1, || opens(b"wrong4guess")),
        Err(Refused::Wrong)
    );
}

/// A new password with memory for a single run keeps what that run made.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long at the least cost")]
fn a_new_password_with_memory_for_one_run_costs_the_least() {
    let make = |large| {
        let now = Cell::new(0_u64);
        let clock = || now.replace(now.get().saturating_add(500));
        let salt = RANDOM.first_chunk().unwrap();
        with_large_blocks(large, || Factor::new_password(PIN, salt, clock))
            .map(|(_, cost)| cost.passes)
    };
    assert_eq!(make(0), Err(Refused::NoMemory));
    assert_eq!(make(1), Ok(3));
    assert_eq!(make(2), Ok(6));
}
