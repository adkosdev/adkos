//! Sending and receiving take nothing from the kernel heap once each
//! sender holds slots for the messages it has in flight: a message travels
//! in a slot of its sender's, which goes back to the sender when it is
//! received. A program's launch arguments may hold a secret, so no block
//! the kernel frees may still hold them. Wait sets take no more of the heap
//! than the quota that holds them sets aside. These tests watch the heap
//! during whole system calls.

use std::alloc::{GlobalAlloc, Layout, System as Heap};
use std::cell::Cell;
use std::fmt;
use std::ops::Range;
use std::sync::{Mutex, OnceLock, PoisonError};

use adkos_abi::process::Launch;
use adkos_abi::rights;
use adkos_abi::wait_set::Registration;
use adkos_kernel::lock::{Lock, Locks};
use adkos_kernel::process::{
    CONFIG_BYTES, CallQueue, Error, GrantedPort, Image, NO_HANDLE, Object, Outcome, Pci, Quota,
    Rights, Stats, System, UserAccess, call, kernel_pages, queue,
};

std::thread_local! {
    /// Allocations this thread made while counting, or `None`.
    static ALLOCATIONS: Cell<Option<u64>> = const { Cell::new(None) };
    /// Byte buffers this thread freed with [`SECRET`] in them while looking,
    /// or `None`.
    static LEAKS: Cell<Option<u64>> = const { Cell::new(None) };
    /// The blocks of each size of the kernel heap this thread holds and the
    /// most it held at once while measuring, or `None`.
    static BLOCKS: Cell<Option<[Blocks; 32]>> = const { Cell::new(None) };
    static HELD: Cell<u8> = const { Cell::new(0) };
}

#[derive(Clone, Copy, Default)]
struct Blocks {
    held: u64,
    most: u64,
}

const SECRET: &[u8] = b"CANARY-7f3a1c";

/// The host heap, counting the allocations of a thread that asks to and the
/// byte buffers it frees with [`SECRET`] in them. Every block starts zeroed,
/// so that a buffer can be read whole when it is freed.
struct Counting;

fn count() {
    let next = |count: Option<u64>| count.map(|count| count.wrapping_add(1));
    ALLOCATIONS
        .try_with(|count| count.set(next(count.get())))
        .unwrap_or_default();
}

/// Notes that a block of `layout` was taken, or given back. The kernel heap
/// rounds blocks up to a power of two, and a page split for one size stays
/// with it.
fn hold(layout: Layout, taken: bool) {
    let size = layout.size().max(layout.align()).max(16);
    BLOCKS
        .try_with(|blocks| {
            let Some(mut sizes) = blocks.get() else {
                return;
            };
            let class = size.next_power_of_two().trailing_zeros() as usize;
            if let Some(of) = sizes.get_mut(class) {
                of.held = if taken {
                    of.held.saturating_add(1)
                } else {
                    of.held.saturating_sub(1)
                };
                of.most = of.most.max(of.held);
            }
            blocks.set(Some(sizes));
        })
        .unwrap_or_default();
}

/// Counts a freed `buffer` that still holds [`SECRET`].
fn look(buffer: &[u8]) {
    let holds = |buffer: &[u8]| buffer.windows(SECRET.len()).any(|part| part == SECRET);
    LEAKS
        .try_with(|leaks| {
            if let Some(count) = leaks.get()
                && holds(buffer)
            {
                leaks.set(Some(count.wrapping_add(1)));
            }
        })
        .unwrap_or_default();
}

// SAFETY: every block comes from the host heap and goes back to it with the caller's layout; a block that grows or shrinks is a new one, as the trait does by default.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        hold(layout, true);
        // SAFETY: the caller's layout goes on to the host heap as it came.
        unsafe { Heap.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        hold(layout, false);
        if layout.align() == 1 {
            // SAFETY: `block` has `layout`'s size, was zeroed when allocated and, with an alignment of 1, has held only bytes.
            look(unsafe { std::slice::from_raw_parts(block, layout.size()) });
        }
        // SAFETY: `block` came from `alloc`, so from the host heap, with `layout`.
        unsafe { Heap.dealloc(block, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// How many allocations `work` makes on this thread.
fn allocations(work: impl FnOnce()) -> u64 {
    ALLOCATIONS.with(|count| count.set(Some(0)));
    work();
    ALLOCATIONS.with(|count| count.replace(None)).unwrap_or(0)
}

/// How many byte buffers `work` frees on this thread with [`SECRET`] in them.
fn leaks(work: impl FnOnce()) -> u64 {
    LEAKS.with(|leaks| leaks.set(Some(0)));
    work();
    LEAKS.with(|leaks| leaks.replace(None)).unwrap_or(0)
}

/// The standard mutex as a kernel lock.
struct Locked<T>(Mutex<T>);

impl<T> fmt::Debug for Locked<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Locked")
    }
}

impl<T: Send> Lock<T> for Locked<T> {
    fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    fn with<R>(&self, work: impl FnOnce(&mut T) -> R) -> R {
        work(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn get_mut(&mut self) -> &mut T {
        self.0.get_mut().unwrap_or_else(PoisonError::into_inner)
    }

    fn into_inner(self) -> T {
        self.0.into_inner().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug, Default)]
struct Host;

impl Locks for Host {
    type Of<T: Send> = Locked<T>;

    fn held() -> u8 {
        HELD.with(Cell::get)
    }

    fn set_held(ranks: u8) {
        HELD.with(|held| held.set(ranks));
    }
}

const PAGE: usize = 4096;
const MEMORY_AT: u64 = 0x10_0000;
/// Each process's call queue, one page.
const QUEUE_AT: u64 = MEMORY_AT;
const BODY: u64 = MEMORY_AT + PAGE as u64;
const RECEIVED: u64 = MEMORY_AT + 2 * PAGE as u64;
const SIZE: usize = 3 * PAGE;
const LEN: u64 = 64;

/// The bytes of the kernel heap that `work` makes it keep.
fn heap_bytes(work: impl FnOnce()) -> u64 {
    BLOCKS.with(|blocks| blocks.set(Some([Blocks::default(); 32])));
    work();
    let sizes = BLOCKS.with(|blocks| blocks.replace(None));
    let bytes = |(size, blocks): (u32, Blocks)| blocks.most << size;
    (0..).zip(sizes.unwrap_or_default()).map(bytes).sum()
}

/// User memory of three pages, read and written in place so that it
/// allocates nothing itself. Both processes share it; each submits its
/// calls one at a time.
struct Memory(Vec<u8>, CallQueue);

impl Memory {
    fn range(&self, address: u64, len: usize) -> Option<Range<usize>> {
        let start = usize::try_from(address.checked_sub(MEMORY_AT)?).ok()?;
        let end = start.checked_add(len)?;
        (end <= self.0.len()).then_some(start..end)
    }

    /// The address of word `index` of the call queue.
    const fn queue_word(index: u64) -> u64 {
        QUEUE_AT.wrapping_add(index.wrapping_mul(8))
    }

    fn word(&mut self, index: u64) -> u64 {
        let mut word = [0; 8];
        assert!(self.read_into(Self::queue_word(index), &mut word));
        let byte = |word: u64, &byte: &u8| word.wrapping_shl(8) | u64::from(byte);
        word.iter().rev().fold(0, byte)
    }

    fn set_word(&mut self, index: u64, value: u64) {
        assert!(self.write(Self::queue_word(index), &value.to_le_bytes()));
    }

    /// Enters the kernel as process `id`.
    fn enter(
        &mut self,
        system: &mut System<Host>,
        id: u32,
        number: u64,
        arguments: [u64; 4],
    ) -> Outcome {
        let mut calls = self.1;
        let outcome = calls.enter(self, number, arguments, |memory, number, arguments| {
            system.run(id, memory, number, arguments)
        });
        self.1 = calls;
        outcome
    }

    /// Makes call `number` through the queue and answers its value.
    fn call(
        &mut self,
        system: &mut System<Host>,
        id: u32,
        number: u64,
        arguments: [u64; 4],
    ) -> u64 {
        let submitted = self.word(0);
        let slot = submitted.wrapping_rem(queue::SLOTS);
        let entry = queue::SUBMISSIONS.wrapping_add(slot.wrapping_mul(queue::ENTRY_WORDS as u64));
        let [first, second, third, fourth] = arguments;
        let words = [submitted, number, first, second, third, fourth];
        for (offset, word) in (0..).zip(words) {
            self.set_word(entry.wrapping_add(offset), word);
        }
        self.set_word(0, submitted.wrapping_add(1));
        assert_eq!(
            self.enter(system, id, call::SUBMIT, [0; 4]),
            Outcome::Return(1)
        );
        let completed = self.word(3);
        let slot = completed.wrapping_rem(queue::SLOTS).wrapping_mul(2);
        let value = self.word(queue::COMPLETIONS.wrapping_add(slot).wrapping_add(1));
        self.set_word(3, completed.wrapping_add(1));
        value
    }
}

impl UserAccess for Memory {
    const USER_END: u64 = (1 << 47) - 4096;
    fn own_calls(&self) -> core::ops::Range<u64> {
        call::PORT_IN..call::PORT_OUT + 1
    }
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        self.range(address, len)
            .and_then(|range| self.0.get(range))
            .map(<[u8]>::to_vec)
    }

    fn read_into(&mut self, address: u64, buffer: &mut [u8]) -> bool {
        let range = self.range(address, buffer.len());
        let bytes = range.and_then(|range| self.0.get(range));
        bytes.map(|bytes| buffer.copy_from_slice(bytes)).is_some()
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        let range = self.range(address, bytes.len());
        let place = range.and_then(|range| self.0.get_mut(range));
        place.map(|place| place.copy_from_slice(bytes)).is_some()
    }

    fn write_frame(&mut self, _: u64, _: u64, _: &[u8]) {}
    fn device_config(&mut self, _: Pci) -> [u8; CONFIG_BYTES] {
        [0; CONFIG_BYTES]
    }
    fn console(&mut self, _: u32, _: &[u8]) {}
    fn log(&mut self, _: u64, _: usize) -> Vec<u8> {
        Vec::new()
    }
    fn map_device(&mut self, _: u64, _: u64) -> Option<u64> {
        None
    }
    fn map_registers(&mut self, _: u64, _: u64) -> Option<u64> {
        None
    }
    fn port_in(&mut self, _: GrantedPort) -> u32 {
        0
    }
    fn port_out(&mut self, _: GrantedPort, _: u32) {}
    fn map_memory(&mut self, _: u64, _: u64, _: Option<Pci>) -> Result<(u64, u64), bool> {
        Err(false)
    }
    fn map_heap(&mut self, _: u64, _: Option<u64>) -> Option<u64> {
        None
    }
    fn audit(&mut self, _: fmt::Arguments<'_>) {}
    fn stats(&mut self) -> Stats {
        Stats {
            free_kib: 1 << 30,
            available: 1 << 28,
            ticks: 0,
            usage: (0, 0),
            cpus: 1,
        }
    }
    fn clock(&mut self) -> u64 {
        0
    }
    fn entropy(&mut self, _: &mut adkos_kernel::random::Pool) {}
    fn interrupted(&mut self, _: u32) -> bool {
        false
    }
    fn share(&mut self, _: u64) -> Option<Vec<u64>> {
        None
    }
    fn map_shared(&mut self, _: &[u64], _: bool) -> Option<u64> {
        None
    }
    fn reserve_shared(&mut self, _: u64, _: u64) -> bool {
        false
    }
    fn release_shared(&mut self, _: u64, _: u64) -> bool {
        false
    }
    fn unmap_heap(&mut self, _: u64, _: u64) -> bool {
        false
    }
    fn held(&mut self) -> u64 {
        0
    }
    fn tables(&mut self) -> u64 {
        0
    }
    fn start(&mut self, _: u32, _: Image, _: u64) -> bool {
        true
    }
    fn blocked_dma(&mut self, _: Pci) -> Result<Option<u64>, Error> {
        Err(Error::NotFound)
    }
}

const CLIENT: u32 = 7;
const SERVER: u32 = 8;
const DEPTH: usize = 16;

/// `from` sends `count` messages on its handle 0, then `to` receives them
/// on its handle 0.
fn deliver(system: &mut System<Host>, memory: &mut Memory, (from, to): (u32, u32), count: usize) {
    for _ in 0..count {
        assert_eq!(
            memory.call(system, from, call::SEND, [0, BODY, LEN, NO_HANDLE]),
            LEN
        );
    }
    for _ in 0..count {
        assert_eq!(
            memory.call(system, to, call::RECEIVE, [0, BODY, LEN, RECEIVED]),
            rights::PROTOCOL | LEN
        );
    }
}

#[test]
fn round_trips_reuse_the_senders_slots_and_allocate_nothing() {
    let mut system = System::<Host>::new();
    let quota = Quota {
        pages: u64::MAX,
        handles: 16,
        messages: 64,
        programs: 1,
    };
    let mut memory = Memory(vec![b'x'; SIZE], CallQueue::default());
    memory.0[..PAGE].fill(0);
    let [client, server] = system.channel();
    for (id, end) in [(CLIENT, client), (SERVER, server)] {
        assert!(system.create(id, quota));
        assert_eq!(
            system.grant(id, end, Rights::READ.with(Rights::WRITE)),
            Some(0)
        );
        assert_eq!(
            memory.enter(&mut system, id, call::QUEUE, [QUEUE_AT, 0, 0, 0]),
            Outcome::Return(0)
        );
    }
    assert!(matches!(client, Object::Channel { .. }));
    deliver(&mut system, &mut memory, (CLIENT, SERVER), DEPTH);
    deliver(&mut system, &mut memory, (SERVER, CLIENT), 1);
    let made = allocations(|| {
        for burst in [1, DEPTH, 3, 1] {
            deliver(&mut system, &mut memory, (CLIENT, SERVER), burst);
            deliver(&mut system, &mut memory, (SERVER, CLIENT), 1);
        }
    });
    assert_eq!(made, 0);
}

#[test]
fn launch_arguments_leave_no_copy_in_freed_memory() {
    static INITRD: OnceLock<Vec<u8>> = OnceLock::new();
    let quota = Quota {
        pages: u64::MAX,
        handles: 16,
        messages: 64,
        programs: 4,
    };
    let initrd = adkos_initrd::archive(&[("hello", b"xyz")]).expect("the archive is valid");
    let mut system = System::<Host>::new();
    system.programs(INITRD.get_or_init(|| initrd), None);
    system.set_testing(true);
    assert!(system.create(CLIENT, quota));
    assert_eq!(
        system.grant(CLIENT, Object::Launcher, Rights::WRITE),
        Some(0)
    );
    let mut memory = Memory(vec![0; SIZE], CallQueue::default());
    assert_eq!(
        memory.enter(&mut system, CLIENT, call::QUEUE, [QUEUE_AT, 0, 0, 0]),
        Outcome::Return(0)
    );
    let (name, options, text) = (BODY, BODY + 0x100, RECEIVED);
    assert!(memory.write(name, b"hello"));
    assert!(memory.write(text, SECRET));
    assert!(memory.write(text + SECRET.len() as u64, &[0xff]));
    let mut launch = |system: &mut System<Host>, len: usize| {
        let arguments = Launch {
            arguments: (text, len as u64),
            ..Launch::default()
        };
        assert!(memory.write(options, &arguments.encode()));
        let launched = memory.call(system, CLIENT, call::SPAWN, [0, name, 5, options]);
        Error::decode(launched).is_ok()
    };
    let left = leaks(|| {
        assert!(launch(&mut system, SECRET.len()));
        assert!(!launch(&mut system, SECRET.len() + 1), "not text");
        drop(system);
    });
    assert_eq!(left, 0);
}

#[test]
fn wait_sets_take_no_more_of_the_heap_than_their_handles_set_aside() {
    let (handles, shapes) = if cfg!(miri) { (96, 3) } else { (1024, 8) };
    let quota = Quota {
        pages: 0,
        handles,
        messages: 0,
        programs: 0,
    };
    let aside = kernel_pages(quota) * PAGE as u64;
    let tried = [
        (0, 1),
        (1, 8),
        (40, 1),
        (1, 1),
        (1, 2),
        (2, 1),
        (6, 1),
        (3, 8),
    ];
    let kinds: [(&str, Source); 2] = [
        ("channels", (channel_end, 3)),
        ("timelines", (timeline_end, 1)),
    ];
    let all = kinds.iter().flat_map(|kind| {
        tried
            .into_iter()
            .take(shapes)
            .map(move |shape| (kind, shape))
    });
    for (&(name, source), (sources, sets)) in all {
        let taken = heap_bytes(|| {
            let mut system = System::<Host>::new();
            let mut memory = Memory(vec![0; SIZE], CallQueue::default());
            assert!(system.create(SERVER, quota));
            let placed = memory.enter(&mut system, SERVER, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
            assert_eq!(placed, Outcome::Return(0));
            for _ in 0..handles / (sources + sets + sources * sets) {
                watch(&mut system, &mut memory, source, (sources, sets));
            }
        });
        assert!(
            taken <= aside,
            "{sets} sets of {sources} {name} took {taken} bytes, {aside} are set aside"
        );
    }
}

/// Makes a source `SERVER` holds one handle of, and all it can signal.
type Source = (fn(&mut System<Host>, &mut Memory) -> u64, u64);

fn channel_end(system: &mut System<Host>, _: &mut Memory) -> u64 {
    let [end, _] = system.channel();
    system.grant(SERVER, end, Rights::ALL).unwrap_or(NO_HANDLE)
}

/// A timeline that only the waiting handle keeps.
fn timeline_end(system: &mut System<Host>, memory: &mut Memory) -> u64 {
    let ends = memory.call(system, SERVER, call::TIMELINE, [0; 4]);
    let signals = ends & u64::from(u32::MAX);
    assert_eq!(
        memory.call(system, SERVER, call::CLOSE, [signals, 0, 0, 0]),
        0
    );
    ends >> 32
}

/// `SERVER` watches `sources` new ones of a kind in each of `sets` new
/// sets.
fn watch(
    system: &mut System<Host>,
    memory: &mut Memory,
    (source, signals): Source,
    (sources, sets): (u64, u64),
) {
    let ends: Vec<u64> = (0..sources).map(|_| source(system, memory)).collect();
    for _ in 0..sets {
        let set = memory.call(system, SERVER, call::WAIT_SET, [0; 4]);
        for &handle in &ends {
            let asked = Registration {
                handle,
                key: 0,
                signals,
                mode: 0,
                point: 0,
            };
            let words = asked.words().map(u64::to_le_bytes);
            assert!(memory.write(BODY, words.as_flattened()));
            let number = memory.call(system, SERVER, call::REGISTER, [set, BODY, 0, 0]);
            assert!(Error::decode(number).is_ok());
        }
    }
}
