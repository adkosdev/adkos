//! Argon2id wipes the stack it used, which holds what the password became:
//! a thread with a fresh stack, all zeros, looks at the memory below it once
//! the call returned.
#![cfg(target_os = "linux")]

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::thread;

use adkos_crypto::{Cost, argon2id};

const LOOKED_AT: usize = 256 * 1024;
/// What this test's own calls use of the stack they look at.
const OWN: usize = 4 * 1024;
const PASSWORD: &[u8] = b"a password long enough to be told from noise";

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
    let looks = move || {
        let mut out = [0; 32];
        assert_eq!(argon2id(PASSWORD, b"saltsaltsalt", cost, &mut out), Ok(()));
        (stack_below(), out)
    };
    let looking = thread::Builder::new().stack_size(8 * LOOKED_AT);
    let looked = looking.spawn(looks).expect("a thread starts").join();
    let (stack, out) = looked.expect("the thread ends");
    let stack = stack.expect("the stack can be read");
    assert!(!holds(&stack, &out), "the output");
    assert!(!holds(&stack, &PASSWORD[..16]), "the password");
    let used = stack.iter().position(|&byte| byte != 0);
    let used = used.map_or(0, |first| LOOKED_AT.saturating_sub(first));
    assert!(used <= OWN, "{used} bytes of the stack are not wiped");
}
