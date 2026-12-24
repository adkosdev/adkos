//! `then_wiped` wipes the stack that work used, and so does Argon2id, whose
//! stack holds what the password became: a thread with a fresh stack, all
//! zeros, looks at the memory below it once the call returned. Not under a
//! sanitizer, whose code takes more stack than the wipe covers.
#![cfg(all(target_os = "linux", not(adkos_sanitized)))]

use std::fs::File;
use std::hint::black_box;
use std::io;
use std::os::unix::fs::FileExt;
use std::{process, thread};

use adkos_crypto::{Cost, argon2id, then_wiped};

const LOOKED_AT: usize = 256 * 1024;
/// What this test's own calls use of the stack they look at.
const OWN: usize = 4 * 1024;
/// The bytes that the wipe's own calls, below the stack it wipes, may leave
/// in builds that count coverage or watch for races.
const WIPES_OWN: usize = 256;

/// The [`LOOKED_AT`] bytes of stack below the caller, the nearest last.
#[inline(never)]
fn stack_below() -> io::Result<Vec<u8>> {
    let mut stack = vec![0; LOOKED_AT];
    let here = 0_u8;
    let start = (&raw const here).addr().saturating_sub(LOOKED_AT);
    let start = u64::try_from(start).map_err(io::Error::other)?;
    File::open("/proc/self/mem")?.read_exact_at(&mut stack, start)?;
    Ok(stack)
}

fn holds(stack: &[u8], needle: &[u8]) -> bool {
    stack.windows(needle.len()).any(|part| part == needle)
}

#[test]
#[cfg_attr(miri, ignore = "reads its own memory through /proc")]
fn the_stack_argon2id_used_is_wiped_when_it_returns() {
    let cost = Cost {
        memory_kib: 64,
        passes: 2,
    };
    let password = format!("a password of process {}", process::id()).into_bytes();
    let typed = password.clone();
    let looks = move || {
        let mut out = [0; 32];
        assert_eq!(argon2id(&typed, &typed, cost, &mut out), Ok(()));
        (stack_below(), out)
    };
    let (stack, out) = on_a_fresh_stack(looks).expect("the thread ends");
    let stack = stack.expect("the stack can be read");
    assert!(!holds(&stack, &out), "the output");
    assert!(!holds(&stack, &password[..16]), "the password");
    only_the_wipe_left_bytes(&stack);
}

/// Runs `work` on a thread whose stack nothing used before.
fn on_a_fresh_stack<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let looking = thread::Builder::new().stack_size(8 * LOOKED_AT);
    looking.spawn(work).ok()?.join().ok()
}

/// Fails when more than the wipe's own calls left anything in `stack`, below
/// what the calls that looked at it use.
fn only_the_wipe_left_bytes(stack: &[u8]) {
    let deeper = stack.iter().take(LOOKED_AT.saturating_sub(OWN));
    let left = deeper.filter(|&&byte| byte != 0).count();
    assert!(left <= WIPES_OWN, "{left} bytes of the stack are not wiped");
}

/// Work that fills 16 KiB of stack at each of `levels`.
fn works_deep(byte: u8, levels: u8) -> u8 {
    let worked = black_box([byte; 16 * 1024]);
    let deeper = levels.checked_sub(1).map(|left| works_deep(byte, left));
    deeper.unwrap_or_default() | worked.iter().fold(0, |all, byte| all | byte)
}

#[test]
#[cfg_attr(miri, ignore = "reads its own memory through /proc")]
fn work_that_is_then_wiped_leaves_nothing_on_the_stack() {
    let byte = black_box(0xa7);
    let (done, stack) = on_a_fresh_stack(move || {
        let done = then_wiped::<{ 12 * 1024 }, _>(|| works_deep(byte, 1));
        (done, stack_below())
    })
    .expect("the thread ends");
    assert_eq!(done, byte);
    let stack = stack.expect("the stack can be read");
    assert!(!holds(&stack, &[byte; 16]), "the work");
    only_the_wipe_left_bytes(&stack);
}
