//! A key that leaves the keyring leaves no copy behind: every block the
//! allocator gets back is scanned for the keys of these tests, so a copy
//! left by a growing or shrinking list fails here. Nor does a file's name.
//!
//! A freed block can hold bytes no value ever wrote (padding, unused
//! capacity), and reading those is exactly what the scan is for, so Miri,
//! which rightly reports such reads as undefined, does not run this file.
#![cfg(not(miri))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering};

use adkos_fs::v7::inode::Kind;
use adkos_vault::file_key::{FileKey, OWN_KEY, Place};
use adkos_vault::header::Suite;
use adkos_vault::keyring::Keyring;
use adkos_vault::{KEY, Secret};

/// Key and name bytes no other data in these tests holds.
const MARKS: [u8; 7] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, b'Q'];

static LEFT_BEHIND: AtomicBool = AtomicBool::new(false);

struct Scanning;

// SAFETY: every call goes to the system allocator unchanged; the scan only
// reads the block being freed, which is still allocated.
unsafe impl GlobalAlloc for Scanning {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is passed on as it is.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: `block` holds `layout.size()` bytes until it is freed; they
        // are read one by one with volatile reads, so no reference to them is
        // made and the reads are not optimised away. The caller's contract is
        // passed on as it is.
        unsafe {
            let bytes = (0..layout.size()).map(|offset| block.add(offset).read_volatile());
            if holds_a_key(bytes) {
                LEFT_BEHIND.store(true, Ordering::SeqCst);
            }
            System.dealloc(block, layout);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Scanning = Scanning;

/// Whether `bytes` hold a run of `KEY` equal bytes that is one of the marks.
/// It allocates nothing, as it runs inside the allocator.
fn holds_a_key(bytes: impl Iterator<Item = u8>) -> bool {
    let mut run: (u8, usize) = (0, 0);
    for byte in bytes {
        run = if byte == run.0 {
            (byte, run.1.saturating_add(1))
        } else {
            (byte, 1)
        };
        if run.1 >= KEY && MARKS.contains(&byte) {
            return true;
        }
    }
    false
}

#[test]
fn keys_that_leave_the_ring_leave_no_copy() {
    {
        let mut keys = Keyring::default();
        for (name, mark) in ["ana", "bo", "cy", "di", "ed", "fe"].into_iter().zip(MARKS) {
            keys.unlock(name, &Secret::new([mark; KEY])).unwrap();
        }
        keys.lock("ana");
        keys.lock("bo");
        keys.forget("cy");
        keys.unlock("di", &Secret::new([MARKS[3]; KEY])).unwrap();
    }
    nothing_left_behind();
}

/// `Q` is the mark of this test.
#[test]
fn a_name_sealed_and_opened_leaves_no_copy() {
    const NAME: &str = concat!(
        "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
        "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
    );
    let place = Place {
        suite: Suite::AesXts,
        volume: [1; 32],
        kind: Kind::Directory,
        inode: 1,
        generation: 1,
    };
    let names = FileKey::new(place, Secret::new([2; OWN_KEY])).names();
    let stored = names.seal(NAME).unwrap();
    assert_eq!(names.open(&stored).unwrap().expose(), NAME.as_bytes());
    nothing_left_behind();
}

fn nothing_left_behind() {
    assert!(
        !LEFT_BEHIND.load(Ordering::SeqCst),
        "a freed block still held a key or a name"
    );
}
