//! A key that leaves the keyring leaves no copy behind: every block the
//! allocator gets back is scanned for the keys of these tests, so a copy
//! left by a growing or shrinking list fails here.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering};

use adkos_vault::KEY;
use adkos_vault::keyring::Keyring;

/// Key bytes no other data in these tests holds.
const MARKS: [u8; 6] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6];

static LEFT_BEHIND: AtomicBool = AtomicBool::new(false);

struct Scanning;

// SAFETY: every call goes to the system allocator unchanged; the scan only
// reads the block being freed, which is still valid.
unsafe impl GlobalAlloc for Scanning {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is passed on as it is.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: `block` holds `layout.size()` bytes until it is freed, and
        // the caller's contract is passed on as it is.
        unsafe {
            if holds_a_key(std::slice::from_raw_parts(block, layout.size())) {
                LEFT_BEHIND.store(true, Ordering::SeqCst);
            }
            System.dealloc(block, layout);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Scanning = Scanning;

fn holds_a_key(bytes: &[u8]) -> bool {
    bytes.windows(KEY).any(|window| {
        MARKS
            .iter()
            .any(|mark| window.iter().all(|byte| byte == mark))
    })
}

#[test]
fn keys_that_leave_the_ring_leave_no_copy() {
    {
        let mut keys = Keyring::default();
        for (name, mark) in ["ana", "bo", "cy", "di", "ed", "fe"].into_iter().zip(MARKS) {
            keys.unlock(name, [mark; KEY]).unwrap();
        }
        keys.lock("ana");
        keys.lock("bo");
        keys.forget("cy");
        keys.unlock("di", [MARKS[3]; KEY]).unwrap();
    }
    assert!(
        !LEFT_BEHIND.load(Ordering::SeqCst),
        "a freed block still held an account key"
    );
}
