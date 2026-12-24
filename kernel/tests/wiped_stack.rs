//! `Pool::fill` wipes the stack where it drew random bytes, which may become
//! keys: a thread clears the stack below it, draws, and looks at that stack
//! once the call returned. Not under a sanitizer, whose code takes more stack
//! than the wipe covers.
#![cfg(all(target_os = "linux", not(adkos_sanitized)))]

use std::fs::File;
use std::hint::black_box;
use std::io;
use std::os::unix::fs::FileExt;
use std::thread;

use adkos_kernel::random::{Pool, Sources};

const LOOKED_AT: usize = 128 * 1024;
/// Stack between the call and the look, more than the look itself uses.
const APART: usize = 16 * 1024;
/// The bytes that the wipe's own calls may leave: more in debug builds, which
/// call a function for each word.
const WIPES_OWN: usize = if cfg!(debug_assertions) { 512 } else { 64 };

struct Processor;

impl Sources for Processor {
    fn seed(&mut self) -> Option<u64> {
        Some(0x5eed_5eed_5eed_5eed)
    }

    fn random(&mut self) -> Option<u64> {
        None
    }

    fn jitter(&mut self) -> u64 {
        0
    }
}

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

/// Fills the stack below with zeros.
#[inline(never)]
#[expect(
    clippy::large_stack_arrays,
    reason = "smaller arrays would leave return addresses between them"
)]
fn clear_below() {
    black_box([0_u8; 2 * LOOKED_AT]);
}

/// Does `work` below [`APART`] bytes of stack that hold only zeros.
#[inline(never)]
fn apart<T>(work: impl FnOnce() -> T) -> T {
    let between = black_box([0_u8; APART]);
    let done = work();
    black_box(&between);
    done
}

/// How many bytes `work` left on a stack that held only zeros.
fn left_by(work: impl FnOnce() + Send + 'static) -> io::Result<usize> {
    let looks = move || {
        clear_below();
        apart(work);
        stack_below()
    };
    let looking = thread::Builder::new().stack_size(8 * LOOKED_AT);
    let ended = looking.spawn(looks)?.join();
    let stack = ended.map_err(|_| io::Error::other("the thread panicked"))??;
    let deeper = stack.iter().take(LOOKED_AT.saturating_sub(APART));
    Ok(deeper.filter(|&&byte| byte != 0).count())
}

#[test]
#[cfg_attr(miri, ignore = "reads its own memory through /proc")]
fn a_draw_leaves_nothing_on_the_stack() {
    let mut pool = Pool::new();
    pool.harvest(&mut Processor);
    let draws = move || {
        let mut out = [0; 32];
        assert!(pool.fill(&mut out));
        assert_ne!(out, [0; 32]);
    };
    let left = left_by(draws).expect("the stack can be read");
    assert!(left <= WIPES_OWN, "{left} bytes of the stack are not wiped");
}

#[test]
#[cfg_attr(miri, ignore = "reads its own memory through /proc")]
fn what_is_not_wiped_is_seen() {
    let left = left_by(|| {
        black_box([0xa7_u8; 4096]);
    });
    assert!(left.expect("the stack can be read") > WIPES_OWN);
}
