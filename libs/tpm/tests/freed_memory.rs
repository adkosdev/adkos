//! What a TPM session leaves in the heap blocks it frees: a global allocator
//! that looks at each block as it is freed.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use adkos_crypto::Secret;
use adkos_tpm::{Authorized, Hash, Session, create_sealed, session_key, with_auth};

/// Bytes that every secret here is made of and nothing else holds.
const NEEDLE: [u8; 16] = *b"a secret auth va";

struct Watching;

static WATCHING: AtomicBool = AtomicBool::new(false);
static HOLDING_THE_NEEDLE: AtomicUsize = AtomicUsize::new(0);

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
            if bytes.windows(NEEDLE.len()).any(|window| window == NEEDLE) {
                HOLDING_THE_NEEDLE.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: the caller's contract is the one `System` needs.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

/// How many blocks `operation` freed with [`NEEDLE`] in them.
fn freed_while(operation: impl FnOnce()) -> usize {
    HOLDING_THE_NEEDLE.store(0, Ordering::SeqCst);
    WATCHING.store(true, Ordering::SeqCst);
    operation();
    WATCHING.store(false, Ordering::SeqCst);
    HOLDING_THE_NEEDLE.load(Ordering::SeqCst)
}

fn session(key: Secret<Vec<u8>>) -> Session {
    Session {
        handle: 0x0200_0000,
        hash: Hash::Sha256,
        key,
        nonce: vec![2; 32],
    }
}

#[test]
fn a_session_frees_no_auth_value_or_sealed_secret_unwiped() {
    let plain = freed_while(|| drop(NEEDLE.to_vec()));
    assert_eq!(plain, 1, "the allocator sees a secret freed unwiped");
    let freed = freed_while(|| {
        let key = session_key(Hash::Sha256, &NEEDLE, &[1; 32], &[2; 32]);
        let session = session(key);
        drop(with_auth(&session, &NEEDLE));
        let parent = Authorized {
            handle: 0x8000_0000,
            name: &[3; 34],
            session: &session,
            nonce: &[4; 32],
        };
        drop(create_sealed(
            &parent,
            &NEEDLE,
            &NEEDLE,
            &[5; 32],
            Hash::Sha256,
        ));
    });
    assert_eq!(freed, 0);
}
