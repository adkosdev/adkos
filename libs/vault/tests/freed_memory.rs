//! What unlocking and items leave in the heap blocks they free: a global allocator
//! that looks at each block as it is freed.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use adkos_crypto::{Cost, argon2id};
use adkos_vault::account::{Failure, NOT_FOUND, Store};
use adkos_vault::items::{MAX_ITEM, TOO_LARGE, load, path, store, write_at};
use adkos_vault::keyring::Keyring;
use adkos_vault::{FILE_RANDOM, KEY, Secret, UNLOCKED, seal_file, unlock, wrap};

const COST: Cost = Cost {
    memory_kib: 64,
    passes: 1,
    lanes: 1,
};
const MACHINE: [u8; 32] = [3; 32];

/// Counts the freed blocks that hold [`NEEDLE`], or that are larger than
/// [`LARGE`] and not all zero, while [`WATCHING`] is set.
struct Watching;

static WATCHING: AtomicBool = AtomicBool::new(false);
static NEEDLE: Mutex<[u8; 32]> = Mutex::new([0; 32]);
static HOLDING_THE_NEEDLE: AtomicUsize = AtomicUsize::new(0);
static LARGE_AND_DIRTY: AtomicUsize = AtomicUsize::new(0);
const LARGE: usize = 32 * 1024;
/// Only one test watches the heap at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

// SAFETY: every call is passed on to the system allocator; blocks are handed
// out zeroed so that reading a freed block never reads uninitialized bytes.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is the one `System` needs.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::SeqCst) {
            // SAFETY: the block is live and `layout.size()` bytes long until
            // it is passed on below.
            let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            look_at(bytes);
        }
        // SAFETY: the caller's contract is the one `System` needs.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

fn look_at(bytes: &[u8]) {
    if let Ok(needle) = NEEDLE.try_lock()
        && bytes.windows(needle.len()).any(|window| window == *needle)
    {
        HOLDING_THE_NEEDLE.fetch_add(1, Ordering::SeqCst);
    }
    if bytes.len() > LARGE && bytes.iter().any(|&byte| byte != 0) {
        LARGE_AND_DIRTY.fetch_add(1, Ordering::SeqCst);
    }
}

/// Runs `operation` while watching for `needle` in freed blocks; returns
/// how many held it and how many large blocks were freed with data left.
fn freed_while(needle: [u8; 32], operation: impl FnOnce()) -> (usize, usize) {
    let _alone = ONE_AT_A_TIME.lock();
    if let Ok(mut watched) = NEEDLE.lock() {
        *watched = needle;
    }
    HOLDING_THE_NEEDLE.store(0, Ordering::SeqCst);
    LARGE_AND_DIRTY.store(0, Ordering::SeqCst);
    WATCHING.store(true, Ordering::SeqCst);
    operation();
    WATCHING.store(false, Ordering::SeqCst);
    (
        HOLDING_THE_NEEDLE.load(Ordering::SeqCst),
        LARGE_AND_DIRTY.load(Ordering::SeqCst),
    )
}

#[test]
fn unlocking_frees_neither_the_stretched_password_nor_argon2s_memory_unwiped() {
    let random = [7; adkos_vault::WRAP_RANDOM];
    let key = [9; KEY];
    let record = wrap("ana", b"a password", &MACHINE, &random, &key, COST);
    let record = record.expect("wrapped");
    let salt = &random[..adkos_vault::SALT];
    let mut stretched = [0; 32];
    assert_eq!(argon2id(b"a password", salt, COST, &mut stretched), Ok(()));
    let mut unlocked = None;
    let freed = freed_while(stretched, || {
        unlocked = unlock("ana", b"a password", &MACHINE, &record, COST)
            .ok()
            .map(|key| *key.expose());
    });
    assert_eq!(unlocked, Some(key));
    assert_eq!(freed, (0, 0));
}

#[derive(Default)]
struct Memory(RefCell<BTreeMap<String, Vec<u8>>>);

impl Store for Memory {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        self.0.borrow().get(path).cloned().ok_or(NOT_FOUND)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        self.0.borrow_mut().insert(path.into(), data.into());
        Ok(())
    }
}

#[test]
fn an_item_frees_no_text_unwiped() {
    const TEXT: [u8; 32] = *b"the text an item keeps in secret";
    const RANDOM: [u8; FILE_RANDOM] = [5; FILE_RANDOM];
    let at = ("ana", "note");
    let random = || Ok(Secret::new(RANDOM));
    let (files, mut keys) = (Memory::default(), Keyring::default());
    keys.unlock(at.0, &Secret::new([9; KEY])).expect("unlocked");
    store(&files, &keys, at, (&TEXT, UNLOCKED), random).expect("stored");
    let freed = freed_while(TEXT, || {
        assert!(write_at(&files, &keys, at, (TEXT.len(), b"!"), random).is_ok());
        assert!(load(&files, &keys, at).is_ok());
    });
    assert_eq!(freed.0, 0);

    let key = keys.class_key(at.0, UNLOCKED).expect("unlocked");
    let too_long = TEXT.repeat(MAX_ITEM / TEXT.len() + 1);
    let sealed = seal_file(key.expose(), at.1, &RANDOM, &too_long);
    let place = path(at.0, at.1).expect("valid names");
    let stored = [&[UNLOCKED][..], &sealed].concat();
    files.write(&place, &stored).expect("stored");
    let freed = freed_while(TEXT, || {
        assert_eq!(load(&files, &keys, at).err(), Some(TOO_LARGE));
    });
    assert_eq!(freed.0, 0);
}
