//! A key that leaves the keyring leaves no copy behind: every block the
//! allocator gets back is scanned for the keys of these tests, so a copy
//! left by a growing or shrinking list fails here. Nor does a file's name.
//!
//! A freed block can hold bytes no value ever wrote (padding, unused
//! capacity), and reading those is exactly what the scan is for, so Miri,
//! which rightly reports such reads as undefined, does not run this file.
#![cfg(not(miri))]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "sizes and values the test sets itself"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::mem::ManuallyDrop;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use adkos_crypto::derive;
use adkos_fs::v7::inode::Kind;
use adkos_vault::file_key::{Class, ClassKey, FileKey, OWN_KEY, Place};
use adkos_vault::header::Suite;
use adkos_vault::keyring::Keyring;
use adkos_vault::{KEY, Key, Secret};

/// The byte that fills the name no other data in these tests holds.
const NAME_MARK: u8 = b'Q';
/// A name of them alone.
const NAME: &str = concat!(
    "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
    "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
);
const NAMES: &[&str] = &["ana", "bo", "cy", "di", "ed", "fe"];
const CLASSES: [Class; 2] = [Class::Unlocked, Class::AfterFirstUnlock];

/// The keys of the ring, which the scan looks for.
static KEYS: OnceLock<[Key; 12]> = OnceLock::new();
static LEFT_BEHIND: AtomicBool = AtomicBool::new(false);
/// Only one test looks at what is left behind at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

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
            if holds_a_secret(layout.size(), |offset| block.add(offset).read_volatile()) {
                LEFT_BEHIND.store(true, Ordering::SeqCst);
            }
            System.dealloc(block, layout);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Scanning = Scanning;

/// Whether the `len` bytes that `byte` reads hold one of [`KEYS`] or a run of the
/// name's. It allocates nothing, as it runs inside the allocator.
fn holds_a_secret(len: usize, byte: impl Fn(usize) -> u8) -> bool {
    let keys = KEYS.get().map_or(&[][..], |keys| keys);
    (0..(len + 1).saturating_sub(KEY)).any(|start| {
        let is = |secret: &dyn Fn(usize) -> u8| (0..KEY).all(|at| byte(start + at) == secret(at));
        is(&|_| NAME_MARK) || keys.iter().any(|key| is(&|at| key[at]))
    })
}

const fn account(number: u8) -> Key {
    [0xa0 + number; KEY]
}

/// The key of a class as [`ClassKey`] derives it.
fn class_key(account: &Key, class: Class) -> Key {
    derive(
        account,
        &[],
        &[b"adkos-crypt5 class\0", &[class as u8][..]].concat(),
    )
}

fn watch_the_keys() {
    KEYS.get_or_init(|| {
        let both = |number| CLASSES.map(|class| class_key(&account(number), class));
        let mut keys = [[0; KEY]; 12];
        for (place, key) in keys.iter_mut().zip((0..6).flat_map(both)) {
            *place = key;
        }
        keys
    });
}

#[test]
fn keys_that_leave_the_ring_leave_no_copy() {
    let _alone = ONE_AT_A_TIME.lock().unwrap();
    watch_the_keys();
    {
        let mut keys = Keyring::default();
        for (name, number) in NAMES.iter().zip(0..) {
            keys.unlock(name, &Secret::new(account(number))).unwrap();
        }
        keys.lock("ana");
        keys.lock("bo");
        keys.forget("cy");
        keys.unlock("di", &Secret::new(account(3))).unwrap();
    }
    nothing_left_behind();
}

/// Without this, a change of how keys are derived would leave the scan looking
/// for nothing.
#[test]
fn the_scan_sees_a_key_that_is_not_wiped() {
    let _alone = ONE_AT_A_TIME.lock().unwrap();
    watch_the_keys();
    for class in CLASSES {
        let key = ClassKey::new(&account(0), class);
        drop(Box::new(ManuallyDrop::new(key)));
        assert!(LEFT_BEHIND.swap(false, Ordering::SeqCst), "{class:?}");
    }
}

#[test]
fn a_name_sealed_and_opened_leaves_no_copy() {
    let _alone = ONE_AT_A_TIME.lock().unwrap();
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
