//! Argon2id wipes its work area, which holds what the password became,
//! before freeing it: a global allocator that looks at each large block as
//! it is freed.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use adkos_crypto::{Cost, argon2id};

struct Watching;

static LARGE_AND_DIRTY: AtomicUsize = AtomicUsize::new(0);
/// Larger than anything but the work area of the cost below.
const LARGE: usize = 32 * 1024;

// SAFETY: every call is passed on to the system allocator; blocks are handed
// out zeroed so that reading a freed block never reads uninitialized bytes.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is the one `System` needs.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if layout.size() > LARGE {
            // SAFETY: the block is live and `layout.size()` bytes long until
            // it is passed on below.
            let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            if bytes.iter().any(|&byte| byte != 0) {
                LARGE_AND_DIRTY.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: the caller's contract is the one `System` needs.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

#[test]
fn the_work_area_is_wiped_before_it_is_freed() {
    let cost = Cost {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    let mut out = [0; 32];
    assert_eq!(
        argon2id(b"a password", b"saltsaltsalt", cost, &mut out),
        Ok(())
    );
    assert_eq!(LARGE_AND_DIRTY.load(Ordering::SeqCst), 0);
}
