//! Attack: pending LF-9, test programs leave the release image

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use adkos_user::{
    Cause, Ended, Error, FOREVER, MAX_MESSAGE, Options, PAGE, Shared, VERSION, call, clock, close,
    deadline, duplicate, duplicate_until, endorse, endorsed, entropy, fill, pressure,
    pressure_level, raw_call, rights, share, sleep, spawn, version, wait_any, write,
};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
/// Given only to the copy the kernel starts itself, whose `start` is 0.
const LAUNCHER: u64 = 1;
/// Given with the launcher.
const ENDORSER: u64 = 2;
/// The argument of the copy that [`killed_before_it_exits`] kills.
const TO_BE_KILLED: &str = "1";
/// The argument of a run that keeps its CPU busy for a while and then sleeps, so that the other
/// CPUs are at rest when it asks to be woken.
const SLEEPS_LATE: u64 = 2;
/// How long that run is busy, in milliseconds: several ticks of the kernel's timer.
const BUSY: u64 = 60;
/// How long its sleep of [`SLEPT`] may take, in milliseconds, on a busy host.
const TOO_LATE: u64 = 2_000;
const MESSAGE: &[u8] = b"hello from user mode";
/// Milliseconds of the pauses below, which every boot waits for: each no longer
/// than a check of a sleep, or of a handle that expires, needs.
const SLEPT: u64 = 10;
const BRIEF: u64 = 20;
const PAST_BRIEF: u64 = 25;
const BRIEF_MAPPING: u64 = 40;
const PAST_BRIEF_MAPPING: u64 = 45;
/// An hour, in the clock's milliseconds: longer than any run of this program.
const LASTING: u64 = 3_600_000;
/// What the word shared with the copy says.
const RUNS: u32 = 1;
const KILLED: u32 = 2;
/// How many times a mapping is tried through a handle that expires soon.
const BRIEF_TRIES: u32 = 3;
const KERNEL: u64 = 0xffff_ffff_8000_0000;
const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;
/// Holds an address, so the kernel relocates it before the program starts.
static RELOCATED: &[u8] = MESSAGE;

fn main(start: u64) -> u64 {
    let by_the_kernel = start == 0;
    match (!by_the_kernel)
        .then(|| adkos_user::number(start))
        .flatten()
    {
        Some(1) => return exits_once_killed(),
        Some(SLEEPS_LATE) => return u64::from(!sleeps_late()),
        _ => {}
    }
    let (mut first, mut second) = ([0; 32], [0; 32]);
    let began = clock();
    let copy = duplicate(CONSOLE, rights::WRITE);
    let limited = duplicate(CONSOLE, rights::DUPLICATE);
    let (one, two) = (copy.unwrap_or(u64::MAX), limited.unwrap_or(u64::MAX));
    let checks = [
        entropy(&mut first) == Ok(32) && entropy(&mut second) == Ok(32) && first != second,
        entropy(&mut [0; 257]) == Err(Error::BadAddress),
        raw(call::ENTROPY, [KERNEL, 8, 0, 0]) == Err(Error::BadAddress),
        raw(call::ENTROPY, [relocated(), 8, 0, 0]) == Err(Error::BadAddress),
        clock() >= began,
        slept(),
        wait_any(&[], 0) == Err(Error::TimedOut),
        wait_any(&[CONSOLE], FOREVER) == Err(Error::WrongObject),
        raw(call::WAIT, [KERNEL, 1, FOREVER, 0]) == Err(Error::BadAddress),
        heap(),
        own_pressure(),
        version() == VERSION,
        copy.is_ok() && one.checked_add(1).map(Ok) == Some(limited),
        write(one, MESSAGE) == Ok(MESSAGE.len() as u64),
        duplicate(one, rights::ALL) == Err(Error::AccessDenied),
        duplicate(two, rights::ALL) == Err(Error::AccessDenied),
        raw(call::WRITE, [CONSOLE, KERNEL, 8, 0]) == Err(Error::BadAddress),
        raw(call::WRITE, [CONSOLE, KERNEL, 0, 0]) == Err(Error::BadAddress),
        close(one) == Ok(0),
        write(one, MESSAGE) == Err(Error::BadHandle),
        raw(99, [0; 4]) == Err(Error::BadCall),
        expires(),
        mapping_expires(),
        heap_returns(),
        !by_the_kernel || killed_before_it_exits(),
        !by_the_kernel || tells_how_a_program_failed(),
        !by_the_kernel || endorses(),
    ];
    checks
        .iter()
        .position(|passed| !passed)
        .map_or(0, |failed| (failed as u64).saturating_add(1))
}

fn relocated() -> u64 {
    (&raw const RELOCATED).addr() as u64
}

/// Makes a system call as it is, to see how the kernel answers calls the
/// runtime's safe functions never make.
fn raw(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {
    // SAFETY: the calls here write only to the kernel half or relocated data (both refused), to a stack word or a heap `Vec` that nothing borrows while the kernel writes it, or to mappings no Rust value wraps; a dropped `Vec`'s address is only read, by WAIT.
    unsafe { raw_call(number, arguments) }
}

/// A program that exits right after another killed it ends as killed. The two
/// share a word: the copy says there that it runs, and spins until it reads
/// that `kill` returned. This side never sleeps before that, so that the two
/// run at once where there is more than one CPU: a program that is not running
/// when it is killed never gets to exit, and the check passes without having
/// tried anything.
fn killed_before_it_exits() -> bool {
    let Ok((memory, shared)) = Shared::create(PAGE) else {
        return false;
    };
    let Ok(lent) = duplicate(memory, rights::MAP | rights::WRITE | rights::TRANSFER) else {
        return false;
    };
    let options = Options {
        arguments: TO_BE_KILLED,
        handles: &[lent],
        ..Options::default()
    };
    let (Ok(child), Some(state)) = (spawn(LAUNCHER, "hello", &options), shared.words().first())
    else {
        return false;
    };
    while state.load(Ordering::Acquire) != RUNS {
        if wait_any(&[child.process], 0) != Err(Error::TimedOut) {
            return false;
        }
    }
    let killed = child.kill();
    state.store(KILLED, Ordering::Release);
    let ended = wait_any(&[child.process], FOREVER);
    let mut buffer = [0; 256];
    let as_killed = matches!(
        child.ended(&mut buffer),
        Ok(Ended::Killed(killed)) if killed.cause == Cause::Stopped
    );
    child.close();
    killed == Ok(0) && ended == Ok(0) && as_killed && close(memory) == Ok(0)
}

/// Whoever started a program learns why it failed, and where in it: at the
/// same place in two runs, and at another for another instruction.
fn tells_how_a_program_failed() -> bool {
    let [read, again] = [(); 2].map(|()| failure("1"));
    let Some((Cause::Memory, Some(place), Some(KERNEL_HALF..))) = read else {
        return false;
    };
    let others = [
        ("2", Cause::Other),
        ("7", Cause::Instruction),
        ("8", Cause::Instruction),
    ];
    again == read
        && others.iter().all(|&(argument, expected)| {
            matches!(failure(argument), Some((cause, Some(at), None)) if cause == expected && at != place)
        })
}

/// The kernel takes sealed memory with the right hash after the image, and
/// then finds that the image is no program; with another hash it refuses it.
/// The image spans two pages, so that the kernel reads both.
fn endorses() -> bool {
    const IMAGE: usize = 4096 + 100;
    /// The SHA-512 of the image below.
    const HASH: [u8; endorsed::HASH] = [
        0x23, 0x8c, 0xb8, 0x16, 0x06, 0xad, 0xe6, 0xa7, 0x30, 0x69, 0xd3, 0x43, 0x7e, 0x0d, 0x61,
        0x6f, 0x4a, 0xc5, 0x66, 0xc9, 0xae, 0x6b, 0xc6, 0x33, 0xe7, 0xd8, 0x18, 0x79, 0xef, 0x87,
        0x1d, 0x41, 0xd1, 0xa0, 0xf9, 0xbe, 0x27, 0x09, 0x49, 0x9c, 0xd8, 0xf0, 0x22, 0xe1, 0xe5,
        0xac, 0x65, 0xbb, 0x39, 0x13, 0x07, 0xfa, 0xf4, 0x72, 0x74, 0x1c, 0xd6, 0x98, 0x8d, 0x0b,
        0x10, 0x99, 0x76, 0x98,
    ];
    let mut bytes: Vec<u8> = (0..=250).cycle().take(IMAGE).collect();
    bytes.extend_from_slice(&HASH);
    let start = |bytes: &[u8]| {
        let (memory, shared) = Shared::create(bytes.len() as u64)?;
        for (offset, piece) in (0..).step_by(MAX_MESSAGE).zip(bytes.chunks(MAX_MESSAGE)) {
            fill(memory, offset, piece)?;
        }
        shared.seal(memory)?;
        let child = endorse(ENDORSER, memory, bytes.len() as u64, &Options::default());
        close(memory)?;
        child
    };
    let Ok(child) = start(&bytes) else {
        return false;
    };
    let mut buffer = [0; 256];
    let ended = wait_any(&[child.process], FOREVER).and_then(|_| child.ended(&mut buffer));
    let never_ran = matches!(ended, Ok(Ended::Killed(_)));
    child.close();
    if let Some(first) = bytes.first_mut() {
        *first ^= 1;
    }
    never_ran && matches!(start(&bytes), Err(Error::AccessDenied))
}

/// The cause, the place and the address of what ends `fault` when it gets
/// `argument`.
fn failure(argument: &str) -> Option<(Cause, Option<u64>, Option<u64>)> {
    let options = Options {
        arguments: argument,
        ..Options::default()
    };
    let child = spawn(LAUNCHER, "fault", &options).ok()?;
    let ended = wait_any(&[child.process], FOREVER);
    let mut buffer = [0; 256];
    let failure = match child.ended(&mut buffer) {
        Ok(Ended::Killed(killed)) => Some((killed.cause, killed.at, killed.address)),
        _ => None,
    };
    child.close();
    failure.filter(|_| ended == Ok(0))
}

/// What the copy of [`killed_before_it_exits`] does.
fn exits_once_killed() -> u64 {
    let shared = Shared::map(0);
    let Some(state) = shared
        .as_ref()
        .ok()
        .and_then(|shared| shared.words().first())
    else {
        return 1;
    };
    state.store(RUNS, Ordering::Release);
    while state.load(Ordering::Acquire) != KILLED {
        core::hint::spin_loop();
    }
    adkos_user::exit(0)
}

fn own_pressure() -> bool {
    pressure().is_ok_and(|handle| {
        pressure_level(handle) == Ok(adkos_user::pressure::NONE)
            && wait_any(&[handle], 0) == Err(Error::TimedOut)
            && close(handle) == Ok(0)
    })
}

fn slept() -> bool {
    let start = clock();
    sleep(SLEPT);
    clock() >= start.saturating_add(SLEPT)
}

/// Keeps this CPU busy for [`BUSY`], then sleeps.
fn sleeps_late() -> bool {
    let end = deadline(BUSY);
    while clock() < end {
        core::hint::spin_loop();
    }
    let start = clock();
    slept() && clock() < start.saturating_add(TOO_LATE)
}

/// A handle lent until a moment is there before the moment and gone once it
/// passes, and one lent for much longer is still there. A machine that
/// stalls between two calls cannot change the answer: the first look counts
/// only if the clock says it came in time, and the lasting handle is lent
/// first so that it cannot take the place of the brief one.
fn expires() -> bool {
    let until = deadline(BRIEF);
    let lend = |until| duplicate_until(CONSOLE, rights::READ, until);
    let (Ok(lasting), Ok(brief)) = (lend(deadline(LASTING)), lend(until)) else {
        return false;
    };
    let first_look = wait_any(&[brief], 0);
    let in_time = clock() < until;
    sleep(PAST_BRIEF);
    (!in_time || first_look == Err(Error::WrongObject))
        && wait_any(&[brief], 0) == Err(Error::BadHandle)
        && wait_any(&[lasting], 0) == Err(Error::WrongObject)
        && close(lasting) == Ok(0)
}

/// Memory mapped through a handle lent until a moment is unmapped once the
/// moment passes, and memory mapped through one lent for much longer stays.
/// Both are written after the sleep only, as in `expires`. The brief handle
/// may be gone before it is mapped on a machine that stalls, so it gets a
/// few tries.
fn mapping_expires() -> bool {
    let Ok(memory) = share(PAGE) else {
        return false;
    };
    let map_until = |after| {
        let lent = duplicate_until(memory, rights::MAP | rights::WRITE, deadline(after))?;
        let mut bytes = 0_u64;
        let bytes_at = (&raw mut bytes).addr() as u64;
        raw(call::MAP, [lent, 0, bytes_at, 0])
    };
    let lasting = map_until(LASTING);
    let brief = (0..BRIEF_TRIES).find_map(|_| map_until(BRIEF_MAPPING).ok());
    let (Ok(lasting), Some(brief)) = (lasting, brief) else {
        return false;
    };
    let fill = |address| raw(call::ENTROPY, [address, 8, 0, 0]);
    sleep(PAST_BRIEF_MAPPING);
    fill(brief) == Err(Error::BadAddress)
        && fill(lasting) == Ok(8)
        && raw(call::UNMAP, [lasting, 0, 0, 0]) == Ok(0)
        && close(memory) == Ok(0)
}

fn heap_returns() -> bool {
    let mut large = alloc::vec![7_u8; 3 << 20];
    let address = large.as_mut_ptr().addr() as u64;
    let filled = raw(call::ENTROPY, [address, 8, 0, 0]) == Ok(8);
    drop(large);
    filled && raw(call::WAIT, [address, 1, 0, 0]) == Err(Error::BadAddress)
}

#[expect(
    clippy::indexing_slicing,
    reason = "fixed offsets inside allocations of known size"
)]
fn heap() -> bool {
    let small: alloc::vec::Vec<u64> = (0..1000).collect();
    let mut large = alloc::vec![7_u8; 3 << 20];
    let again = alloc::boxed::Box::new([1_u8; 64]);
    let border = (2 << 20) - 16;
    let filled = entropy(&mut large[..32]) == Ok(32)
        && entropy(&mut large[border..border + 32]) == Ok(32)
        && large[border..border + 32].iter().any(|&byte| byte != 7);
    large[..32].fill(7);
    large[border..border + 32].fill(7);
    small.iter().sum::<u64>() == 499_500
        && filled
        && large.iter().all(|&byte| byte == 7)
        && again[63] == 1
}
