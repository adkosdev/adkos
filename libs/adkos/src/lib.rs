//! The library every adkos program uses: system calls, the app interface and
//! the clients of the base's protocols.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

#![no_std]

#[expect(
    unused_imports,
    reason = "cargo-mutants replaces function bodies with `vec![...]`"
)]
#[macro_use]
extern crate alloc;

pub mod app;
mod arch;
pub mod files;
pub mod input;
mod interrupts;
pub mod lane;
pub mod protocol;
mod region;
pub mod screen;
pub mod socket;
pub mod time;
pub mod udp;
pub mod wait_set;
mod waiting;

use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

#[cfg(target_os = "none")]
use adkos_abi::MAX_ALLOCATION;
use adkos_abi::map;
pub use adkos_abi::process::Start;
pub use adkos_abi::{
    CHANNEL_DEPTH, Error, FOREVER, MAX_MAPPINGS, MAX_MESSAGE, MAX_MESSAGE_HANDLES, MAX_SHARED,
    NO_HANDLE, PAGE, Quota, SERVICE_MESSAGES, VERSION, call, display, endorsed, message, pressure,
    process, queue, rights,
};
use adkos_bytes::{Fields, le};
use adkos_protocols::process::Event as ProcessEvent;
pub use adkos_protocols::process::{Cause, Fault as Killed};
pub use adkos_protocols::volume;
pub use adkos_ring::Ring;
const _: () = assert!(
    MAX_MESSAGE == adkos_wire::MAX_MESSAGE && MAX_MESSAGE_HANDLES == adkos_wire::MAX_HANDLES
);

pub use arch::{Fault, NAME as ARCH, cycles, fault};
pub use interrupts::{Interrupts, pause};
use region::Region;

#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        extern "C" fn _start(argument: u64) -> ! {
            $crate::exit($main(argument))
        }
    };
}

#[repr(C, align(4096))]
struct Queue([AtomicU64; queue::WORDS]);

static QUEUE: Queue = Queue([const { AtomicU64::new(0) }; queue::WORDS]);
static PLACED: AtomicBool = AtomicBool::new(false);
static ENTRIES: AtomicU64 = AtomicU64::new(0);

/// How many times this process entered the kernel through a system call,
/// which test mode's measurements read. A process has one thread, so the
/// count is kept without a locked instruction.
#[must_use]
pub fn kernel_entries() -> u64 {
    ENTRIES.load(Ordering::Relaxed)
}

/// Enters the kernel with system call `number`, counting the entry.
fn enter(number: u64, arguments: [u64; 4]) -> u64 {
    ENTRIES.store(
        ENTRIES.load(Ordering::Relaxed).wrapping_add(1),
        Ordering::Relaxed,
    );
    arch::enter(number, arguments)
}

fn syscall(number: u64, arguments: [u64; 4]) -> u64 {
    if number == call::EXIT {
        return enter(number, arguments);
    }
    if !PLACED.load(Ordering::Relaxed) {
        let placed = enter(
            call::QUEUE,
            [core::ptr::from_ref(&QUEUE.0).addr() as u64, 0, 0, 0],
        );
        if placed != 0 {
            return placed;
        }
        PLACED.store(true, Ordering::Relaxed);
    }
    let [value] = submit([(number, arguments)]);
    value
}

/// Runs `calls` in order in one entry to the kernel and returns what each
/// answers. The kernel leaves those after one that yields unrun, so only the
/// last may; one it did not run answers with what stopped it.
fn submit<const N: usize>(calls: [(u64, [u64; 4]); N]) -> [u64; N] {
    let head = word(queue::SUBMITTED).load(Ordering::Relaxed);
    let mut last = head;
    for (number, arguments) in calls {
        for (index, value) in (submission(last)..).zip([last, number].into_iter().chain(arguments))
        {
            word(index).store(value, Ordering::Relaxed);
        }
        last = last.wrapping_add(1);
    }
    word(queue::SUBMITTED).store(last, Ordering::Release);
    let submitted = enter(call::SUBMIT, [0; 4]);
    let (mut taken, mut read) = (head, word(queue::READ).load(Ordering::Relaxed));
    let completed = word(queue::COMPLETED).load(Ordering::Acquire);
    let values = calls.map(|_| {
        if read == completed {
            return submitted;
        }
        let value = word(completion_value(read)).load(Ordering::Relaxed);
        (taken, read) = (taken.wrapping_add(1), read.wrapping_add(1));
        value
    });
    word(queue::READ).store(read, Ordering::Release);
    word(queue::SUBMITTED).store(taken, Ordering::Relaxed);
    values
}

/// The first word of the submission entry that `head` fills.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "`head % SLOTS` keeps the entry inside the queue"
)]
const fn submission(head: u64) -> u64 {
    queue::SUBMISSIONS + head % queue::SLOTS * queue::ENTRY_WORDS as u64
}

/// The word that holds the result in the completion entry at `tail`.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "`tail % SLOTS` keeps the entry inside the queue"
)]
const fn completion_value(tail: u64) -> u64 {
    queue::COMPLETIONS + tail % queue::SLOTS * 2 + 1
}

/// The queue word at `index`: a header word, or one that `submission` or
/// `completion_value` names.
#[expect(
    clippy::indexing_slicing,
    reason = "the header and the slot formulas stay below queue::WORDS"
)]
fn word(index: u64) -> &'static AtomicU64 {
    &QUEUE.0[usize::try_from(index).unwrap_or(0)]
}

fn checked(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {
    Error::decode(syscall(number, arguments))
}

/// Makes system call `number` with `arguments` as they are, for test
/// programs that check how the kernel answers calls the safe functions here
/// never make.
///
/// # Safety
///
/// Memory the call writes, frees or unmaps must be the caller's alone: no
/// reference to it may be live, and no runtime value (the heap, a `Dma`,
/// `Shared`, `Registers` or `Framebuffer`) may still use it. The kernel
/// checks that an address is mapped, not that changing what is there leaves
/// this process sound.
pub unsafe fn raw_call(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {
    checked(number, arguments)
}

/// Creates shared memory of `bytes`, rounded up to whole pages, and returns
/// its handle, unmapped.
pub fn share(bytes: u64) -> Result<u64, Error> {
    checked(call::SHARE, [whole_pages(bytes)?, 0, 0, 0])
}

/// The bytes of the pages that hold `bytes`.
fn whole_pages(bytes: u64) -> Result<u64, Error> {
    bytes
        .checked_next_multiple_of(PAGE)
        .ok_or(Error::BadAddress)
}

pub fn exit(code: u64) -> ! {
    syscall(call::EXIT, [code, 0, 0, 0]);
    loop {
        core::hint::spin_loop();
    }
}

#[must_use]
pub fn version() -> u64 {
    syscall(call::VERSION, [0; 4])
}

pub fn write(handle: u64, bytes: &[u8]) -> Result<u64, Error> {
    checked(call::WRITE, [handle, address(bytes), bytes.len() as u64, 0])
}

/// Writes up to 4 KiB into shared memory at `offset` through its handle.
pub fn fill(handle: u64, offset: u64, bytes: &[u8]) -> Result<u64, Error> {
    checked(
        call::FILL,
        [handle, address(bytes), bytes.len() as u64, offset],
    )
}

pub fn duplicate(handle: u64, rights: u64) -> Result<u64, Error> {
    duplicate_until(handle, rights, FOREVER)
}

pub fn duplicate_until(handle: u64, rights: u64, expires: u64) -> Result<u64, Error> {
    checked(call::DUPLICATE, [handle, rights, expires, 0])
}

/// Leaves `handle` with `rights` alone; see `call::NARROW`.
pub fn narrow(handle: u64, rights: u64) -> Result<u64, Error> {
    narrow_until(handle, rights, FOREVER)
}

pub fn narrow_until(handle: u64, rights: u64, expires: u64) -> Result<u64, Error> {
    checked(call::NARROW, [handle, rights, expires, 0])
}

pub fn close(handle: u64) -> Result<u64, Error> {
    checked(call::CLOSE, [handle, 0, 0, 0])
}

/// Closes `handle` when nothing depends on it: a handle that cannot be closed
/// is one this program no longer holds.
pub fn release(handle: u64) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "close fails only for a handle this program does not hold, which leaves nothing to undo"
    )]
    let _ = close(handle);
}

/// Writes `line` to the `console`, for a line no later step depends on.
pub fn log(console: u64, line: &[u8]) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a lost console line changes nothing the program does"
    )]
    let _ = write(console, line);
}

pub fn send(handle: u64, bytes: &[u8], transfer: Option<u64>) -> Result<u64, Error> {
    send_handles(handle, bytes, transfer.as_slice())
}

/// Sends `bytes` with the handles `listed`, up to `MAX_MESSAGE_HANDLES`: all
/// of them, or none and an error; see `call::SEND`.
pub fn send_handles(handle: u64, bytes: &[u8], listed: &[u64]) -> Result<u64, Error> {
    let word = message::word(bytes.len(), listed.len());
    let list = if listed.is_empty() {
        0
    } else {
        address_of(listed)
    };
    checked(call::SEND, [handle, address(bytes), word, list])
}

/// What came in a message, besides its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arrived {
    pub len: usize,
    /// How many handles came, first in the list.
    pub handles: usize,
    /// The protocol rights (`rights::PROTOCOL`) of the handle it was sent
    /// through.
    pub rights: u64,
}

/// Receives a message and its handles, which go first in `list`; one that
/// expired on its way is `NO_HANDLE` there. A message `buffer`, `list` or the
/// program's quota has no room for fails with [`Error::NoMemory`] and stays
/// first, until there is room or [`discard`] drops it.
pub fn receive_handles(
    handle: u64,
    buffer: &mut [u8],
    list: &mut [u64; MAX_MESSAGE_HANDLES],
) -> Result<Arrived, Error> {
    let result = checked(
        call::RECEIVE,
        [
            handle,
            buffer.as_mut_ptr().addr() as u64,
            message::word(buffer.len(), list.len()),
            list.as_mut_ptr().addr() as u64,
        ],
    )?;
    let rights = result & rights::PROTOCOL;
    let (len, handles) = message::counts(result ^ rights).ok_or(Error::BadAddress)?;
    Ok(Arrived {
        len,
        handles,
        rights,
    })
}

/// Drops the next message unread, with its handles; see `call::DISCARD`.
pub fn discard(handle: u64) -> Result<u64, Error> {
    checked(call::DISCARD, [handle, 0, 0, 0])
}

/// Sets the most handles a message to this end of `channel` may bring; see
/// `call::ADMIT`. A server sets what its protocol says
/// (`MESSAGE_HANDLES`) before it serves, so a client that sends more keeps
/// them and gets [`Error::AccessDenied`].
pub fn limit_handles(channel: u64, most: usize) -> Result<u64, Error> {
    checked(call::ADMIT, [channel, most as u64, 0, 0])
}

/// Receives a message that brings at most one handle: any other in it is
/// closed, and `None` stands for one that expired on its way.
pub fn receive(handle: u64, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
    let mut list = [NO_HANDLE; MAX_MESSAGE_HANDLES];
    let arrived = receive_handles(handle, buffer, &mut list)?;
    let [first, rest @ ..] = list;
    let held = |handle: &u64| *handle != NO_HANDLE;
    rest.into_iter().filter(held).for_each(release);
    Ok((arrived.len, Some(first).filter(held)))
}

pub fn wait(handle: u64, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
    loop {
        match receive(handle, buffer) {
            Err(Error::WouldBlock) => {
                wait_any(&[handle], FOREVER)?;
            }
            result => return result,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Options<'a> {
    pub arguments: &'a str,
    pub handles: &'a [u64],
    pub quota: Quota,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Child {
    pub process: u64,
    pub channel: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Ended<'a> {
    Exited(u64),
    Killed(Killed<'a>),
}

impl Child {
    pub fn kill(self) -> Result<u64, Error> {
        checked(call::KILL, [self.process, 0, 0, 0])
    }

    /// A handle that wakes a waiter when the child's memory pressure rises.
    pub fn pressure(self) -> Result<u64, Error> {
        checked(call::PRESSURE, [self.process, 0, 0, 0])
    }

    pub fn ended(self, buffer: &mut [u8]) -> Result<Ended<'_>, Error> {
        let (len, _) = receive(self.process, buffer)?;
        match process_event(buffer.get(..len).ok_or(Error::BadAddress)?)? {
            ProcessEvent::Exited(event) => Ok(Ended::Exited(event.code)),
            ProcessEvent::Killed(event) => Ok(Ended::Killed(event.fault)),
            _ => Err(Error::BadAddress),
        }
    }

    pub fn close(self) {
        release(self.process);
        release(self.channel);
    }
}

fn launch(
    number: u64,
    launcher: u64,
    (image, len): (u64, u64),
    options: &Options<'_>,
) -> Result<Child, Error> {
    let launch = process::Launch {
        arguments: (
            address(options.arguments.as_bytes()),
            options.arguments.len() as u64,
        ),
        handles: (address_of(options.handles), options.handles.len() as u64),
        quota: options.quota,
    };
    let options = launch.encode();
    let pair = checked(number, [launcher, image, len, address(&options)])?;
    Ok(Child {
        process: pair & u64::from(u32::MAX),
        channel: pair >> 32,
    })
}

pub fn load(launcher: u64, image: &[u8], options: &Options<'_>) -> Result<Child, Error> {
    launch(call::LOAD, launcher, in_memory(image), options)
}

/// Starts a program that is not the project's from `memory`, sealed, whose
/// first `len` bytes are its image and the SHA-512 its package gives for it;
/// see `call::ENDORSE`.
pub fn endorse(
    endorser: u64,
    memory: u64,
    len: u64,
    options: &Options<'_>,
) -> Result<Child, Error> {
    launch(call::ENDORSE, endorser, (memory, len), options)
}

/// Has the kernel describe `handle` in the `room` bytes at `answer`, which an
/// object of the kind the caller expects fills.
fn describe(handle: u64, answer: u64, room: u64) -> Result<(), Error> {
    let written = checked(call::DESCRIBE, [handle, answer, room, 0])?;
    (written == room).then_some(()).ok_or(Error::WrongObject)
}

/// Who vouched for the program of `process` and the SHA-512 of its image, or
/// `None` for a program of the project; see [`endorsed`].
pub fn endorsement(process: u64) -> Result<Option<(u64, [u8; endorsed::HASH])>, Error> {
    let mut told = [0_u8; endorsed::BYTES];
    let answer = (&raw mut told).addr() as u64;
    describe(process, answer, endorsed::BYTES as u64)?;
    if told == [0; endorsed::BYTES] {
        return Ok(None);
    }
    let fields = Fields::new(&told);
    Ok(fields.u64_le(0).zip(fields.array(8)))
}

fn in_memory(bytes: &[u8]) -> (u64, u64) {
    (address(bytes), bytes.len() as u64)
}

pub fn spawn(launcher: u64, name: &str, options: &Options<'_>) -> Result<Child, Error> {
    launch(call::SPAWN, launcher, in_memory(name.as_bytes()), options)
}

/// Why a program did not start, and what to type instead.
#[must_use]
pub const fn unstarted(error: Error) -> &'static str {
    match error {
        Error::NotFound => {
            "no command or program has that name; type help, or run <path> for a signed program"
        }
        Error::AccessDenied => "the program's signature does not verify, so it does not run",
        Error::NoMemory => {
            "the shell has too little memory or too few handles left to lend; end a program or ask for less memory"
        }
        Error::BadAddress | Error::BadCall | Error::WrongObject => {
            "the program is not a valid adkos program"
        }
        _ => "the launcher could not start it",
    }
}

pub fn arguments(start: u64, buffer: &mut [u8]) -> Result<&str, Error> {
    let start = Start::decode(start);
    if start.arguments == 0 {
        return Ok("");
    }
    let (len, _) = wait(u64::from(start.parent), buffer)?;
    match process_event(buffer.get(..len).ok_or(Error::BadAddress)?)? {
        ProcessEvent::Arguments(event) => Ok(event.text.0),
        _ => Err(Error::BadAddress),
    }
}

fn process_event(bytes: &[u8]) -> Result<ProcessEvent<'_>, Error> {
    let (header, body) = adkos_wire::Header::decode(bytes).map_err(|_| Error::BadAddress)?;
    ProcessEvent::decode(&header, body, &[], adkos_protocols::process::SINCE)
        .map_err(|_| Error::BadAddress)
}

/// Whether `message` is the arguments a parent sends the program it starts.
fn is_arguments(message: &[u8]) -> bool {
    adkos_wire::Header::decode(message).is_ok_and(|(header, _)| {
        header.protocol == adkos_protocols::process::PROTOCOL
            && header.kind == adkos_wire::Kind::Event
            && header.method == adkos_protocols::process::ARGUMENTS
    })
}

#[must_use]
pub fn number(start: u64) -> Option<u64> {
    let mut buffer = [0; MAX_MESSAGE];
    arguments(start, &mut buffer).ok()?.trim().parse().ok()
}

pub fn channel() -> Result<(u64, u64), Error> {
    let pair = checked(call::CHANNEL, [0; 4])?;
    Ok((pair & u64::from(u32::MAX), pair >> 32))
}

/// A handle that wakes a waiter when this process's memory pressure rises.
pub fn pressure() -> Result<u64, Error> {
    checked(call::PRESSURE, [NO_HANDLE, 0, 0, 0])
}

/// The current level behind a pressure handle (`pressure::NONE`, `LOW` or `CRITICAL`); reading it
/// acknowledges it, so a wait on the handle blocks until the level rises above it.
pub fn pressure_level(handle: u64) -> Result<u64, Error> {
    let mut level = [0; 8];
    receive(handle, &mut level)?;
    Ok(le::u64(level))
}

/// Copies bytes of a record (the boot log, the TPM event log, the loader or
/// the configuration space of the caller's device) from `offset` into
/// `buffer`, up to 4 KiB, through the record's handle, and returns how many;
/// 0 at its end.
pub fn read_record(handle: u64, offset: u64, buffer: &mut [u8]) -> Result<usize, Error> {
    let len = checked(
        call::READ,
        [
            handle,
            offset,
            buffer.as_mut_ptr().addr() as u64,
            buffer.len() as u64,
        ],
    )?;
    usize::try_from(len).map_err(|_| Error::BadAddress)
}

/// The address of the next DMA of the caller's device that its IOMMU
/// blocked, or `0xfee0_0000` for an interrupt request it blocked, read
/// through the DMA `handle`, which needs the read right
/// (granted in test mode only); `None` when there is none, and
/// `Error::NotFound` when no IOMMU serves the device.
pub fn blocked_dma(handle: u64) -> Result<Option<u64>, Error> {
    let mut bytes = [0; 8];
    let read = read_record(handle, 0, &mut bytes)?;
    Ok((read == bytes.len()).then(|| le::u64(bytes)))
}

/// Waits until `deadline` for one of `handles` and returns its position. Wait
/// for an interrupt through [`Interrupts`], which confirms it: the kernel
/// gives no other until then.
pub fn wait_any(handles: &[u64], deadline: u64) -> Result<usize, Error> {
    let index = checked(
        call::WAIT,
        [address_of(handles), handles.len() as u64, deadline, 0],
    )?;
    usize::try_from(index).map_err(|_| Error::BadAddress)
}

pub fn sleep(milliseconds: u64) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "waiting on no handle ends only at the deadline"
    )]
    let _ = wait_any(&[], clock().saturating_add(milliseconds));
}

pub fn port_in(handle: u64, offset: u64) -> Result<u8, Error> {
    port_read(handle, offset, 1).map(|value| value.to_le_bytes()[0])
}

pub fn port_out(handle: u64, offset: u64, value: u8) -> Result<u64, Error> {
    port_write(handle, offset, value.into(), 1)
}

pub fn port_read(handle: u64, offset: u64, width: u64) -> Result<u32, Error> {
    let value = checked(call::PORT_IN, [handle, offset, width, 0])?;
    u32::try_from(value).map_err(|_| Error::BadAddress)
}

pub fn port_write(handle: u64, offset: u64, value: u32, width: u64) -> Result<u64, Error> {
    checked(call::PORT_OUT, [handle, offset, value.into(), width])
}

/// How many bytes [`Dma`] copies at a time; what is left goes in runs of
/// eight and then single bytes.
const RUN: usize = 64;

/// Where the bytes after `runs`, which start at `offset`, do.
const fn after<const N: usize>(offset: usize, runs: &[[u8; N]]) -> usize {
    offset.saturating_add(runs.as_flattened().len())
}

#[derive(Debug)]
pub struct Dma {
    memory: Region,
    address: u64,
}

impl Dma {
    /// How many bytes are mapped.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.memory.len()
    }

    /// Whether no byte is mapped, which `allocate` never gives.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The address a device uses for the first byte.
    #[must_use]
    pub const fn address(&self) -> u64 {
        self.address
    }

    /// The address a device uses for byte `offset` of this memory, or
    /// `BadAddress` when `offset` lies past its end.
    pub fn bus(&self, offset: usize) -> Result<u64, Error> {
        (offset <= self.len())
            .then(|| self.address.checked_add(offset as u64))
            .flatten()
            .ok_or(Error::BadAddress)
    }

    /// Hands `bytes` to the device: it sees what the driver wrote there
    /// before it sees any later write, such as the index or the doorbell
    /// that makes it look. The driver takes back what the device writes
    /// before it reads it, and leaves alone what the device reads until it is
    /// done. New memory is already handed over. `BadAddress`, and nothing
    /// handed over, when they pass the end.
    pub fn hand_over(&mut self, bytes: Range<usize>) -> Result<(), Error> {
        arch::hand_to_device(self.part(&bytes)?);
        Ok(())
    }

    /// Takes `bytes` back from the device once it said it is done with them:
    /// the driver then reads what the device wrote there before it said so.
    /// Also taken before each look at a status in memory. `BadAddress` when
    /// they pass the end.
    pub fn take_back(&mut self, bytes: Range<usize>) -> Result<(), Error> {
        arch::take_from_device(self.part(&bytes)?);
        Ok(())
    }

    fn part(&self, bytes: &Range<usize>) -> Result<*const [u8], Error> {
        self.memory.part(bytes).ok_or(Error::BadAddress)
    }

    /// `bytes`, rounded up to whole pages, for a device that reaches every
    /// address.
    pub fn allocate(handle: u64, bytes: u64) -> Result<Self, Error> {
        Self::allocate_within(handle, bytes, 64)
    }

    /// `bytes`, rounded up to whole pages, for a device that reaches
    /// `address_bits` bits of address, up to 64: `NoMemory` when none so low
    /// are left.
    pub fn allocate_within(handle: u64, bytes: u64, address_bits: u64) -> Result<Self, Error> {
        let (memory, address) = Region::dma(handle, bytes, address_bits)?;
        let mut dma = Self { memory, address };
        dma.hand_over(0..dma.len())?;
        Ok(dma)
    }

    #[must_use]
    pub fn read<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        self.memory.load(offset)
    }

    /// The 32 bits at `offset`, a multiple of 4, read in one access that a
    /// device cannot tear.
    #[must_use]
    pub fn word(&self, offset: usize) -> Option<u32> {
        self.memory.load(offset)
    }

    pub fn read_into(&self, offset: usize, bytes: &mut [u8]) -> bool {
        if !self.memory.holds(offset, bytes.len()) {
            return false;
        }
        let (runs, rest) = bytes.as_chunks_mut::<RUN>();
        let words_at = after(offset, runs);
        let (words, tail) = rest.as_chunks_mut::<8>();
        let tail_at = after(words_at, words);
        self.read_runs(offset, runs)
            && self.read_runs(words_at, words)
            && self.read_runs(tail_at, tail.as_chunks_mut::<1>().0)
    }

    pub fn write(&mut self, offset: usize, bytes: &[u8]) -> bool {
        if !self.memory.holds(offset, bytes.len()) {
            return false;
        }
        let (runs, rest) = bytes.as_chunks::<RUN>();
        let words_at = after(offset, runs);
        let (words, tail) = rest.as_chunks::<8>();
        let tail_at = after(words_at, words);
        self.write_runs(offset, runs)
            && self.write_runs(words_at, words)
            && self.write_runs(tail_at, tail.as_chunks::<1>().0)
    }

    fn read_runs<const N: usize>(&self, offset: usize, runs: &mut [[u8; N]]) -> bool {
        runs.iter_mut()
            .zip((offset..).step_by(N))
            .all(|(run, at)| self.read(at).map(|read| *run = read).is_some())
    }

    fn write_runs<const N: usize>(&mut self, offset: usize, runs: &[[u8; N]]) -> bool {
        runs.iter()
            .zip((offset..).step_by(N))
            .all(|(run, at)| self.memory.store(at, *run))
    }

    /// Stores `value`, little-endian, in one access, so that a device that
    /// reads it meanwhile sees the old value or the new one, never half of
    /// each. False, and nothing stored, at an odd offset or past the end.
    pub fn store_u16(&mut self, offset: usize, value: u16) -> bool {
        self.memory.store(offset, value.to_le())
    }

    /// The same for 32 bits; false at an offset not a multiple of 4.
    pub fn store_u32(&mut self, offset: usize, value: u32) -> bool {
        self.memory.store(offset, value.to_le())
    }
}

/// The bytes of a word of [`Shared`] memory.
const WORD: usize = size_of::<AtomicU32>();

/// Shared memory mapped into this process, unmapped when dropped.
#[derive(Debug)]
pub struct Shared {
    base: *const AtomicU32,
    words: usize,
}

impl Drop for Shared {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "memory that cannot be unmapped stays mapped until the program ends"
        )]
        let _ = checked(call::UNMAP, [self.base.addr() as u64, 0, 0, 0]);
    }
}

impl Shared {
    /// New shared memory of `bytes`, rounded up to whole pages, and its
    /// handle.
    pub fn create(bytes: u64) -> Result<(u64, Self), Error> {
        let handle = share(bytes)?;
        let shared = Self::map(handle).inspect_err(|_| release(handle))?;
        Ok((handle, shared))
    }

    /// Maps memory with the rights of `handle`. A write to it ends this
    /// program when the handle has no write right or the memory is sealed, so
    /// memory of a peer to write in takes [`Self::map_lent`].
    pub fn map(handle: u64) -> Result<Self, Error> {
        Self::map_as(handle, map::MEMORY)
    }

    /// Maps memory a peer lent, which the peer cannot then take away: one
    /// lent to read only, or for a time, is [`Error::AccessDenied`], as
    /// using it would sooner or later end this program.
    pub fn map_lent(handle: u64) -> Result<Self, Error> {
        Self::map_as(handle, map::LENT)
    }

    /// Unmaps this memory, whose `handle` is the one it was created with, and
    /// makes it read-only for good, for every handle to it; see `call::SEAL`.
    /// It is [`Error::WouldBlock`] while a peer still has it mapped to write;
    /// this mapping is gone all the same.
    pub fn seal(self, handle: u64) -> Result<u64, Error> {
        drop(self);
        checked(call::SEAL, [handle, 0, 0, 0])
    }

    fn map_as(handle: u64, kind: u64) -> Result<Self, Error> {
        let mut bytes = 0_u64;
        let address = checked(call::MAP, [handle, 0, (&raw mut bytes).addr() as u64, kind])?;
        Ok(Self {
            base: core::ptr::with_exposed_provenance(
                usize::try_from(address).map_err(|_| Error::BadAddress)?,
            ),
            words: usize::try_from(bytes).map_err(|_| Error::BadAddress)? / WORD,
        })
    }

    /// Copies the bytes from `offset` into `out`, as many as fit and exist, and returns how many.
    #[must_use]
    pub fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        let (head, rest) = out.split_at_mut(before_word(offset).min(out.len()));
        let (body, tail) = rest.as_chunks_mut::<WORD>();
        let (body_at, tail_at) = parts_at(offset, head.len(), body.len());
        let words = self.words_from(body_at);
        let whole = body.len().min(words.len());
        for (bytes, word) in body.iter_mut().zip(words) {
            *bytes = word.load(Ordering::Relaxed).to_le_bytes();
        }
        self.read_each(offset, head)
            .saturating_add(whole.saturating_mul(WORD))
            .saturating_add(self.read_each(tail_at, tail))
    }

    /// Stores `bytes` from `offset`, as many as fit, and returns how many.
    #[must_use]
    pub fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        let (head, rest) = bytes.split_at(before_word(offset).min(bytes.len()));
        let (body, tail) = rest.as_chunks::<WORD>();
        let (body_at, tail_at) = parts_at(offset, head.len(), body.len());
        let words = self.words_from(body_at);
        let whole = body.len().min(words.len());
        for (bytes, word) in body.iter().zip(words) {
            word.store(le::u32(*bytes), Ordering::Relaxed);
        }
        self.write_each(offset, head)
            .saturating_add(whole.saturating_mul(WORD))
            .saturating_add(self.write_each(tail_at, tail))
    }

    /// As [`Self::read_bytes`], a byte at a time.
    #[expect(
        clippy::indexing_slicing,
        reason = "`at % WORD` picks one of a word's four bytes"
    )]
    fn read_each(&self, offset: usize, out: &mut [u8]) -> usize {
        let words = self.words();
        let mut read = 0_usize;
        for (index, byte) in out.iter_mut().enumerate() {
            let Some((at, word)) = word_at(words, offset, index) else {
                break;
            };
            *byte = word.load(Ordering::Relaxed).to_le_bytes()[at % WORD];
            read = read.saturating_add(1);
        }
        read
    }

    /// As [`Self::write_bytes`], a byte at a time.
    #[expect(
        clippy::indexing_slicing,
        reason = "`at % WORD` picks one of a word's four bytes"
    )]
    fn write_each(&self, offset: usize, bytes: &[u8]) -> usize {
        let words = self.words();
        let mut written = 0_usize;
        for (index, &byte) in bytes.iter().enumerate() {
            let Some((at, word)) = word_at(words, offset, index) else {
                break;
            };
            let mut value = word.load(Ordering::Relaxed).to_le_bytes();
            value[at % WORD] = byte;
            word.store(le::u32(value), Ordering::Relaxed);
            written = written.saturating_add(1);
        }
        written
    }

    /// The words from the one that holds byte `offset` on.
    fn words_from(&self, offset: usize) -> &[AtomicU32] {
        self.words().get(offset / WORD..).unwrap_or_default()
    }

    #[must_use]
    pub fn words(&self) -> &[AtomicU32] {
        // SAFETY: the kernel mapped `words` aligned words at `base` until this value is dropped, or until the handle it was mapped through expires, after which the range stays reserved and an access faults and ends the process; the kernel only touches them through atomics shared with other processes.
        unsafe { core::slice::from_raw_parts(self.base, self.words) }
    }
}

/// Shared memory that nobody writes any more, which [`Shared::seal`] made so:
/// what a program checks in it stays as it was, so it needs no copy.
#[derive(Debug)]
pub struct Sealed(Shared);

impl Sealed {
    /// Maps memory a peer sealed. One it may still write, or lent for a time,
    /// is [`Error::AccessDenied`].
    pub fn map(handle: u64) -> Result<Self, Error> {
        Shared::map_as(handle, map::SEALED).map(Self)
    }

    /// All of it, in whole pages.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        let len = self.0.words.saturating_mul(WORD);
        // SAFETY: the kernel mapped `len` readable bytes at `base` until this value is dropped, and maps memory as sealed only when no one can write it again nor take it away.
        unsafe { core::slice::from_raw_parts(self.0.base.cast(), len) }
    }
}

/// How many bytes from `offset` on lie before the next whole word.
const fn before_word(offset: usize) -> usize {
    offset.wrapping_neg() % WORD
}

/// Where the whole words start in a copy from `offset` whose first `head`
/// bytes come before them, and where the bytes after those `body` words do.
const fn parts_at(offset: usize, head: usize, body: usize) -> (usize, usize) {
    let body_at = offset.saturating_add(head);
    (body_at, body_at.saturating_add(body.saturating_mul(WORD)))
}

/// The byte position `offset + index` and the word of `words` that holds it.
fn word_at(words: &[AtomicU32], offset: usize, index: usize) -> Option<(usize, &AtomicU32)> {
    let at = offset.checked_add(index)?;
    Some((at, words.get(at / WORD)?))
}

#[derive(Debug)]
pub struct Text<const N: usize> {
    pub bytes: [u8; N],
    pub len: usize,
}

impl<const N: usize> Text<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Adds `text`; the pieces from the first one that does not fit are left
    /// out.
    pub fn add(&mut self, text: core::fmt::Arguments<'_>) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a line cut short is still worth its start"
        )]
        let _ = core::fmt::Write::write_fmt(self, text);
    }
}

impl<const N: usize> Default for Text<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> core::fmt::Write for Text<N> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.len.checked_add(text.len()).ok_or(core::fmt::Error)?;
        self.bytes
            .get_mut(self.len..end)
            .ok_or(core::fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// A block of `bytes`, taken [`MAX_ALLOCATION`] at a time, each
/// call growing what the ones before it gave.
#[cfg(target_os = "none")]
fn allocate(bytes: u64) -> Option<u64> {
    let first = bytes.min(MAX_ALLOCATION);
    let start = checked(call::ALLOCATE, [first, 0, 0, 0]).ok()?;
    let mut taken = first;
    while taken < bytes {
        let piece = bytes.saturating_sub(taken).min(MAX_ALLOCATION);
        let end = start.saturating_add(taken);
        if checked(call::ALLOCATE, [piece, end, 0, 0]).is_err() {
            free(start, taken);
            return None;
        }
        taken = taken.saturating_add(piece);
    }
    Some(start)
}

/// Gives back the `bytes` from `start` in the pieces [`allocate`] took;
/// false when the kernel took none. Those it refuses past the first piece are
/// never used again.
#[cfg(target_os = "none")]
fn free(start: u64, bytes: u64) -> bool {
    let mut freed = false;
    let mut left = bytes;
    while left != 0 {
        let piece = left.min(MAX_ALLOCATION);
        let done = bytes.saturating_sub(left);
        if checked(call::FREE, [start.saturating_add(done), piece, 0, 0]).is_err() {
            return freed;
        }
        freed = true;
        left = left.saturating_sub(piece);
    }
    freed
}

#[cfg(target_os = "none")]
struct Kernel;

#[cfg(target_os = "none")]
const _: () = assert!(adkos_heap::PAGE as u64 == PAGE);

#[cfg(target_os = "none")]
// SAFETY: ALLOCATE maps `count` fresh, page-aligned, writable pages into this process alone, which stay until FREE.
unsafe impl adkos_heap::Source for Kernel {
    fn pages(&mut self, count: usize) -> Option<core::ptr::NonNull<u8>> {
        let address = allocate((count as u64).checked_mul(PAGE)?)?;
        core::ptr::NonNull::new(core::ptr::with_exposed_provenance_mut(
            usize::try_from(address).ok()?,
        ))
    }

    fn release(&mut self, block: core::ptr::NonNull<u8>, count: usize) -> bool {
        free(
            block.addr().get() as u64,
            (count as u64).saturating_mul(PAGE),
        )
    }
}

#[cfg(any(test, target_os = "none"))]
struct Global<S> {
    busy: AtomicBool,
    heap: core::cell::UnsafeCell<adkos_heap::Heap<S>>,
}

#[cfg(any(test, target_os = "none"))]
// SAFETY: `busy` gives one caller at a time exclusive access to `heap`, which may move between threads.
unsafe impl<S: Send> Sync for Global<S> {}

#[cfg(any(test, target_os = "none"))]
impl<S: adkos_heap::Source> Global<S> {
    const fn new(source: S) -> Self {
        Self {
            busy: AtomicBool::new(false),
            heap: core::cell::UnsafeCell::new(adkos_heap::Heap::new(source)),
        }
    }

    fn with<T>(&self, work: impl FnOnce(&mut adkos_heap::Heap<S>) -> T) -> T {
        while self.busy.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        // SAFETY: `busy` is held, so no other reference to the heap exists.
        let result = work(unsafe { &mut *self.heap.get() });
        self.busy.store(false, Ordering::Release);
        result
    }
}

#[cfg(any(test, target_os = "none"))]
// SAFETY: the heap hands out distinct blocks that fit the layout and takes back only what it gave.
unsafe impl<S: adkos_heap::Source> core::alloc::GlobalAlloc for Global<S> {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        self.with(|heap| heap.allocate(layout))
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: core::alloc::Layout) {
        // SAFETY: the caller returns a block from `alloc` with the same layout.
        self.with(|heap| unsafe { heap.release(block, layout) });
    }
}

#[cfg(target_os = "none")]
#[global_allocator]
static HEAP: Global<Kernel> = Global::new(Kernel);

#[derive(Debug)]
pub struct Framebuffer {
    pixels: Region,
    width: usize,
    height: usize,
    stride: usize,
    format: u64,
}

static MAPPED: AtomicBool = AtomicBool::new(false);

impl Framebuffer {
    pub fn open(handle: u64) -> Result<Self, Error> {
        if MAPPED.swap(true, Ordering::AcqRel) {
            return Err(Error::AccessDenied);
        }
        Self::map(handle).inspect_err(|_| MAPPED.store(false, Ordering::Release))
    }

    fn map(handle: u64) -> Result<Self, Error> {
        let (pixels, [width, height, stride, format]) = Region::display(handle)?;
        let field = |value: u64| usize::try_from(value).map_err(|_| Error::BadAddress);
        Ok(Self {
            pixels,
            width: field(width)?,
            height: field(height)?,
            stride: field(stride)?,
            format,
        })
    }

    #[must_use]
    pub const fn width(&self) -> usize {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> usize {
        self.height
    }

    /// The pixel format, one of `display`'s.
    #[must_use]
    pub const fn format(&self) -> u64 {
        self.format
    }

    /// Where the pixel at `x`, `y` lies in the memory, which ends after the
    /// last row; `None` past the right edge.
    fn pixel(&self, x: usize, y: usize) -> Option<usize> {
        (x < self.width).then_some(())?;
        let index = y.checked_mul(self.stride)?.checked_add(x)?;
        index.checked_mul(size_of::<u32>())
    }

    pub fn set(&mut self, x: usize, y: usize, color: u32) {
        self.set_row(x, y, &[color]);
    }

    /// Writes `pixels` from `x`, `y` rightwards, dropping those past the
    /// right edge, with one bounds check for the whole row.
    pub fn set_row(&mut self, x: usize, y: usize, pixels: &[u32]) {
        let count = pixels.len().min(self.width.saturating_sub(x));
        if let (Some(start), Some(pixels)) = (self.pixel(x, y), pixels.get(..count)) {
            self.pixels.store_all(start, pixels);
        }
    }

    #[must_use]
    pub fn get(&self, x: usize, y: usize) -> Option<u32> {
        self.pixels.load(self.pixel(x, y)?)
    }
}

/// The registers of a device. One outside the mapping, or not aligned, reads
/// as all ones and is not written.
#[derive(Debug)]
pub struct Registers(Region);

impl Registers {
    pub fn map(handle: u64) -> Result<Self, Error> {
        Region::registers(handle).map(Self)
    }

    /// How many bytes of registers are mapped.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn read_byte(&self, offset: usize) -> u8 {
        self.0.load::<u8>(offset).unwrap_or(u8::MAX)
    }

    pub fn write_byte(&mut self, offset: usize, value: u8) {
        self.0.store(offset, value);
    }

    /// The little-endian 16-bit register at `offset`.
    #[must_use]
    pub fn read_u16(&self, offset: usize) -> u16 {
        self.0.load::<u16>(offset).map_or(u16::MAX, u16::from_le)
    }

    pub fn write_u16(&mut self, offset: usize, value: u16) {
        self.0.store(offset, value.to_le());
    }

    /// The little-endian 32-bit register at `offset`.
    #[must_use]
    pub fn read(&self, offset: usize) -> u32 {
        self.0.load::<u32>(offset).map_or(u32::MAX, u32::from_le)
    }

    pub fn write(&mut self, offset: usize, value: u32) {
        self.0.store(offset, value.to_le());
    }
}

pub fn query<'a>(
    handle: u64,
    path: &str,
    reply: &'a mut [u8; MAX_MESSAGE],
) -> Result<&'a [u8], Error> {
    let len = checked(
        call::QUERY,
        [
            handle,
            address(path.as_bytes()),
            path.len() as u64,
            reply.as_mut_ptr().addr() as u64,
        ],
    )?;
    reply
        .get(..usize::try_from(len).map_err(|_| Error::BadAddress)?)
        .ok_or(Error::BadAddress)
}

#[must_use]
pub fn clock() -> u64 {
    syscall(call::CLOCK, [0; 4])
}

/// The clock reading `after` milliseconds from now, saturating at
/// `FOREVER`: a deadline for `wait_any` and `duplicate_until`, or a limit
/// for polling.
#[must_use]
pub fn deadline(after: u64) -> u64 {
    clock().saturating_add(after)
}

/// The most a wait for a device counts between two looks, in milliseconds.
const LONGEST_STEP: u64 = 100;

/// The time limit of a wait for a device, counted in the waiter's own
/// steps: between two looks it counts at most 100 ms. A clock
/// that jumped, because the machine stood still or its host ran other work,
/// costs the wait one step instead of its whole limit, so the device still
/// gets time to answer once the machine runs again.
#[derive(Clone, Copy, Debug)]
pub struct Patience {
    left: u64,
    last: u64,
}

impl Patience {
    /// A wait of `limit` milliseconds, from now.
    #[must_use]
    pub fn new(limit: u64) -> Self {
        Self::starting(limit, clock())
    }

    /// A wait of `limit` milliseconds from the clock reading `now`.
    #[must_use]
    pub const fn starting(limit: u64, now: u64) -> Self {
        Self {
            left: limit,
            last: now,
        }
    }

    /// Counts the time since the last look, at most one step, and says
    /// whether the wait has used up its limit.
    pub fn ran_out(&mut self) -> bool {
        self.ran_out_at(clock())
    }

    /// As [`Self::ran_out`], with the clock reading `now`.
    pub fn ran_out_at(&mut self, now: u64) -> bool {
        let spent = now.saturating_sub(self.last).min(LONGEST_STEP);
        self.last = now;
        self.left = self.left.saturating_sub(spent);
        self.left == 0
    }
}

pub fn entropy(buffer: &mut [u8]) -> Result<u64, Error> {
    checked(
        call::ENTROPY,
        [buffer.as_mut_ptr().addr() as u64, buffer.len() as u64, 0, 0],
    )
}

pub fn yield_now() {
    syscall(call::YIELD, [0; 4]);
}

fn address_of(handles: &[u64]) -> u64 {
    handles.as_ptr().addr() as u64
}

fn address(bytes: &[u8]) -> u64 {
    bytes.as_ptr().addr() as u64
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(255)
}

#[cfg(test)]
mod tests;
