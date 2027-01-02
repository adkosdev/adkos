//! Processes and the system that runs them: the objects a handle can name,
//! the quotas charged to each process, the system call entry and handle
//! checks. Each group of system calls lives in a module of its own.
//!
//! Attack: `mutants kernel/src/process.rs`,
//! `kernel/src/process/proofs.rs::check_grants_only_held_rights`

use alloc::collections::{BTreeMap, BTreeSet, LinkedList};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use adkos_abi::process::{Launch, Start};
pub use adkos_abi::{
    Error, FOREVER, MAX_ALLOCATION, MAX_IMAGE, MAX_MAPPINGS, MAX_MESSAGE, MAX_MESSAGE_HANDLES,
    MAX_SHARED, NO_HANDLE, PROGRAM_DOMAIN, VERSION, call, message, options_size, pressure, queue,
    wait_set,
};
use adkos_protocols::process::{ArgumentsEvent, Event, ExitedEvent, KilledEvent};
use zeroize::{Zeroize, Zeroizing};

mod audit;
mod calls;
mod collect;
mod handles;
mod ipc;
mod launch;
mod memory;
mod processes;
mod query;
mod waits;

use audit::Quiet;
pub use calls::{CallQueue, answer_alone};
use handles::Table;

use crate::lock::{Locks, Rank, Ranked};
pub use processes::MAX_PROCESSES;
use processes::Processes;
pub use query::GrantedPort;
use waits::{WaitSet, Watcher};

use crate::speculation;

/// The first id of a process the shell launches; lower ids are the base's.
pub(crate) const FIRST_LAUNCHED: u32 = 100;
/// Kernel heap bytes that one handle of a quota can take at most: its slot,
/// its place in a wait list and on the waited channel end's list of waiters,
/// its place in a message that carries it,
/// arrays that grow by doubling and leave their old blocks in the kernel
/// heap, and its share of a channel or exit. A registration in a wait set
/// takes a handle of the quota instead, and its places in the trees that
/// list it take less.
const HANDLE_BYTES: u64 = 832;
/// Kernel heap bytes that one message slot takes: a body that always
/// holds `MAX_MESSAGE` bytes, so every body reuses blocks of one size, and
/// its place in an inbox or among its sender's spare slots.
const MESSAGE_BYTES: u64 = MAX_MESSAGE as u64 + 256;
/// Kernel bytes that one process takes at most: its records and its 96 KiB
/// kernel stack (384 KiB under KASAN, whose test builds may run short).
const PROCESS_BYTES: u64 = 112 << 10;
/// Budget pages that can make the kernel keep one page of records (heap
/// ranges, mappings, frame lists), at most 64 bytes for each page.
pub const RECORDS_PER_PAGE: u64 = PAGE_BYTES / 64;

/// Kernel heap pages that a process and its descendants can take with
/// `quota`, since a parent lends its children only out of its own.
#[must_use]
pub const fn kernel_pages(quota: Quota) -> u64 {
    let handles = quota.handles.saturating_mul(HANDLE_BYTES);
    let messages = quota.messages.saturating_mul(MESSAGE_BYTES);
    let processes = quota
        .programs
        .saturating_add(1)
        .saturating_mul(PROCESS_BYTES);
    let bytes = handles.saturating_add(messages).saturating_add(processes);
    bytes.div_ceil(PAGE_BYTES)
}

/// Pages of the stack each process starts with.
pub const USER_STACK_PAGES: u64 = 32;

/// Page table roots of one address space: its own and, under page table
/// isolation, the user root.
const ROOT_PAGES: u64 = 2;

/// Budget pages that always start a process whose loaded image spans
/// `image_pages`: the image and its stack.
#[must_use]
pub const fn start_pages(image_pages: u64) -> u64 {
    image_pages.saturating_add(USER_STACK_PAGES)
}

/// The most page tables that starting such a process can take: those of its
/// image and its stack wherever they are placed, and the roots.
#[must_use]
pub const fn start_tables(image_pages: u64) -> u64 {
    tables_for(image_pages)
        .saturating_add(tables_for(USER_STACK_PAGES))
        .saturating_add(ROOT_PAGES)
}

/// Pages no charge may take, kept for the kernel itself.
pub const RESERVE_PAGES: u64 = 2048;
use adkos_abi::CHANNEL_DEPTH;
pub use adkos_abi::CONFIG_BYTES;
/// Frames of the table zone lent to no process, kept for the kernel's own
/// page tables: those of its heap and its thread stacks.
pub const RESERVE_TABLES: u64 = 64;
/// The least page tables lent to a program: the most that starting a small
/// one and its first allocation can take, wherever they are placed.
const LEAST_TABLES: u64 = start_tables(1) + tables_for(1);
const LAUNCH_SHARE: u64 = 4;
const PAGE_BYTES: u64 = adkos_abi::PAGE;

/// The pages that `bytes` of memory are, up to `most` bytes: the sizes of
/// the ABI are whole pages, so that none is rounded without a word.
fn pages_in(bytes: u64, most: u64) -> Result<u64, Error> {
    ((1..=most).contains(&bytes) && bytes.is_multiple_of(PAGE_BYTES))
        .then_some(bytes / PAGE_BYTES)
        .ok_or(Error::BadAddress)
}

/// What a process may use, with its memory in pages.
#[derive(Debug, Clone, Copy, Default)]
pub struct Quota {
    pub pages: u64,
    pub handles: u64,
    pub messages: u64,
    pub programs: u64,
}

/// One past the highest number of the calls every architecture has.
const CALLS: u64 = call::COLLECT + 1;
pub const UNBOUNDED: u64 = u64::MAX;

/// Page table frames that mapping a run of `pages` can add: at each of the
/// three levels below the root, one per range a table covers, plus one.
const fn tables_for(pages: u64) -> u64 {
    let span = crate::LARGE_FRAMES as u64;
    if pages == 0 {
        0
    } else {
        let leaves = pages.div_ceil(span);
        let middles = pages.div_ceil(span.saturating_mul(span));
        let tops = pages.div_ceil(span.saturating_pow(3));
        leaves
            .saturating_add(middles)
            .saturating_add(tops)
            .saturating_add(3)
    }
}

/// The pressure a process feels with `used` of its `budget` pages taken. The
/// free memory of the system has no part in it: it would tell a process what
/// the others use.
#[must_use]
pub const fn pressure_level(used: u64, budget: u64) -> u64 {
    if used.saturating_mul(16) >= budget.saturating_mul(15) {
        pressure::CRITICAL
    } else if used.saturating_mul(4) >= budget.saturating_mul(3) {
        pressure::LOW
    } else {
        pressure::NONE
    }
}
const RUNNABLE: &[&str] = &["hello", "fault", "shout", "fetch", "crowd"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object {
    Console,
    Channel { id: usize, end: usize },
    Display(Display),
    Ports { base: u16, count: u16 },
    Namespace,
    Dma,
    Pci(Pci),
    Interrupt { number: u32 },
    Memory { id: usize },
    Launcher,
    Registers { base: u64, size: u64 },
    Process { id: usize },
    Pressure { id: u32, serial: u64 },
    WaitSet { id: usize },
    Record(Record),
}

/// A record the kernel keeps from boot, read through `read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// The boot log of the `selftest` option.
    BootLog,
    /// The loader's copy of the TPM event log.
    EventLog,
    /// The loader the release signature covers.
    Loader,
    /// The first 256 bytes of the configuration space of the reader's own
    /// device, which a driver reads to find its registers.
    Config,
}

#[derive(Debug, Clone)]
pub enum Image {
    Static(&'static [u8]),
    Loaded(Arc<[u8]>),
}

impl Image {
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Static(bytes) => bytes,
            Self::Loaded(bytes) => bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pci {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor: u16,
    pub id: u16,
    pub class: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub free_kib: u64,
    /// Free pages programs can be charged for, the kernel's reserve
    /// included ([`crate::FreeFrames::available`]).
    pub available: u64,
    pub ticks: u64,
    pub usage: (u64, u64),
    /// The CPUs whose time `usage` counts, busy and idle, in milliseconds.
    pub cpus: u64,
    /// How many times idle CPUs woke since boot.
    pub wakes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Display {
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(u64);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const WRITE: Self = Self(adkos_abi::rights::WRITE);
    pub const READ: Self = Self(adkos_abi::rights::READ);
    pub const DUPLICATE: Self = Self(adkos_abi::rights::DUPLICATE);
    pub const TRANSFER: Self = Self(adkos_abi::rights::TRANSFER);
    pub const MAP: Self = Self(adkos_abi::rights::MAP);
    pub const ALL: Self = Self(adkos_abi::rights::ALL);
    pub const DEBUG: Self = Self(adkos_abi::rights::DEBUG);
    pub const PROTOCOL: Self = Self(adkos_abi::rights::PROTOCOL);

    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// The protocol's half alone, the kernel's half zero.
    const fn protocol(self) -> u64 {
        self.0 & Self::PROTOCOL.0
    }

    /// These rights as a handle holds them: what lets it debug a process
    /// stays with who was given it.
    const fn held(self) -> Self {
        if self.contains(Self::DEBUG) {
            self.without(Self::DUPLICATE.with(Self::TRANSFER))
        } else {
            self
        }
    }

    const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

type Handle = handles::Entry<Object>;

pub trait UserAccess {
    /// One past the highest user address, which the architecture layer
    /// sets: no call places anything of a program's at or above it.
    const USER_END: u64;
    /// The numbers of the calls only the CPU's architecture has
    /// (`call::own`), which the architecture layer gives.
    fn own_calls(&self) -> Range<u64>;
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>>;
    /// Fills `buffer` from user memory at `address`; false, with `buffer`
    /// in any state, if any of it is not readable user memory. Override it
    /// to read without allocating.
    fn read_into(&mut self, address: u64, buffer: &mut [u8]) -> bool {
        let Some(bytes) = self.read(address, buffer.len()) else {
            return false;
        };
        let read = bytes.len() == buffer.len();
        if read {
            buffer.copy_from_slice(&bytes);
        }
        read
    }
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool;
    /// Copies `bytes` into the frame at `physical` from `offset`; they fit.
    fn write_frame(&mut self, physical: u64, offset: u64, bytes: &[u8]);
    fn console(&mut self, process: u32, bytes: &[u8]);
    /// Up to `len` bytes of the boot log from `offset`; none past its end.
    fn log(&mut self, offset: u64, len: usize) -> Vec<u8>;
    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64>;
    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64>;
    fn port_in(&mut self, port: GrantedPort) -> u32;
    fn port_out(&mut self, port: GrantedPort, value: u32);
    /// Maps `pages` new zeroed frames as one buffer for the caller and, if
    /// any, its `device`, and answers its address and the one the device
    /// uses, which is the physical one only where no IOMMU domain holds the
    /// device's DMA back. The device reaches no address past `last`, so none
    /// of the buffer may lie there. Fails with whether the caller holds the
    /// frames all the same.
    fn map_memory(
        &mut self,
        pages: u64,
        last: u64,
        device: Option<Pci>,
    ) -> Result<(u64, u64), bool>;
    /// Maps `pages` zeroed pages at `place`, if it is free, or at a random
    /// place, and answers their address.
    fn map_heap(&mut self, pages: u64, place: Option<u64>) -> Option<u64>;
    fn audit(&mut self, event: fmt::Arguments<'_>);
    fn stats(&mut self) -> Stats;
    fn clock(&mut self) -> u64;
    /// Feeds the pool from the machine's sources (`random::Pool::harvest`).
    fn entropy(&mut self, pool: &mut crate::random::Pool);
    fn interrupted(&mut self, interrupt: u32) -> bool;
    fn share(&mut self, pages: u64) -> Option<Vec<u64>>;
    fn map_shared(&mut self, frames: &[u64], writable: bool) -> Option<u64>;
    fn reserve_shared(&mut self, address: u64, pages: u64) -> bool;
    /// Unmaps shared pages, or pages `reserve_shared` left reserved, so that
    /// the range can be mapped again, and frees the page tables left empty.
    fn release_shared(&mut self, address: u64, pages: u64) -> bool;
    fn unmap_heap(&mut self, address: u64, pages: u64) -> bool;
    /// Pages the caller's address space holds, its page tables apart.
    fn held(&mut self) -> u64;
    /// Its page tables and the IOMMU tables of its device.
    fn tables(&mut self) -> u64;
    fn start(&mut self, id: u32, image: Image, argument: u64) -> bool;
    /// The address of the next DMA of `device` that its IOMMU blocked, if
    /// any, from its unit's fault log, or `0xfee0_0000` for an interrupt it
    /// blocked; faults of other devices read on the
    /// way are dropped. `Error::NotFound` when no IOMMU unit serves
    /// `device`.
    fn blocked_dma(&mut self, device: Pci) -> Result<Option<u64>, Error>;
    /// The first [`CONFIG_BYTES`] bytes of `device`'s configuration space.
    fn device_config(&mut self, device: Pci) -> [u8; CONFIG_BYTES];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Return(u64),
    Exit(u64),
    Yield,
    Block(u64),
    Killed,
}

type Owner = (u32, u64);

/// The messages waiting at one end of a channel, or a process's spare
/// message slots: a list, so that a drained inbox keeps no buffer and a
/// slot moves between lists without the kernel heap.
type Inbox = LinkedList<Message>;

/// The handles a message carries, `None` for one that expired on its way:
/// one block for each, all of one size, so that lists of every length reuse
/// the same blocks.
type Carried = LinkedList<Option<Handle>>;

/// A queued message. Its bytes are wiped when it is dropped, received or
/// not, so a secret it carried is not left in the kernel's freed heap.
#[derive(Debug)]
struct Message {
    bytes: Vec<u8>,
    /// They count in its sender's quota, which pays for this list.
    handles: Carried,
    sender: Option<Owner>,
    /// The rights of the handle it was sent through.
    rights: Rights,
}

impl Message {
    /// An empty slot with room for the longest message.
    fn slot() -> Self {
        Self {
            bytes: Vec::with_capacity(MAX_MESSAGE),
            handles: Carried::new(),
            sender: None,
            rights: Rights::NONE,
        }
    }

    /// Wipes the body and forgets the handles and sender, keeping the room
    /// for the body alone.
    fn wipe(&mut self) {
        self.bytes.as_mut_slice().zeroize();
        self.bytes.clear();
        self.handles.clear();
        self.sender = None;
        self.rights = Rights::NONE;
    }
}

/// Takes the first message of `list` as a list of its own, so that it can
/// move to another list without freeing or allocating.
fn take_first(list: &mut Inbox) -> Inbox {
    let rest = list.split_off(list.len().min(1));
    core::mem::replace(list, rest)
}

impl Drop for Message {
    fn drop(&mut self) {
        self.bytes.as_mut_slice().zeroize();
    }
}

/// Each queued message is a heap block of its own, so an inbox that drains
/// keeps no buffer sized for the most it ever held.
#[derive(Debug)]
struct Channel {
    inbox: [Inbox; 2],
    references: [usize; 2],
    /// The processes waiting on each end, each once, so a message wakes
    /// them without looking at any other waiter.
    waiters: [Vec<u32>; 2],
    /// The registrations in wait sets that watch each end.
    watchers: [BTreeSet<Watcher>; 2],
    /// The most handles a message to each end may bring.
    most_handles: [usize; 2],
}

/// Puts `value` in the first empty slot of `slots`, or in a new one, and
/// returns its index.
fn store<T>(slots: &mut Vec<Option<T>>, value: T) -> usize {
    let index = slots
        .iter()
        .position(Option::is_none)
        .unwrap_or(slots.len());
    if let Some(slot) = slots.get_mut(index) {
        *slot = Some(value);
    } else {
        slots.push(Some(value));
    }
    index
}

/// The other end of a channel whose ends are 0 and 1.
const fn peer(end: usize) -> usize {
    end ^ 1
}

#[expect(clippy::indexing_slicing, reason = "a channel end is 0 or 1")]
impl Channel {
    fn new() -> Self {
        Self {
            inbox: Default::default(),
            references: [0; 2],
            waiters: Default::default(),
            most_handles: [MAX_MESSAGE_HANDLES; 2],
            watchers: Default::default(),
        }
    }

    /// The soonest expiry of a handle travelling in either inbox.
    fn next_expiry(&self) -> Option<u64> {
        self.inbox
            .iter()
            .flatten()
            .flat_map(|message| message.handles.iter().flatten())
            .map(|&(_, _, until)| until)
            .min()
    }

    /// The messages waiting to be received at `end`.
    fn inbox(&self, end: usize) -> &Inbox {
        &self.inbox[end]
    }

    fn inbox_mut(&mut self, end: usize) -> &mut Inbox {
        &mut self.inbox[end]
    }

    /// The most handles a message to `end` may bring.
    fn most_handles(&self, end: usize) -> usize {
        self.most_handles[end]
    }

    fn set_most_handles(&mut self, end: usize, most: usize) {
        self.most_handles[end] = most;
    }

    /// The handles that still name `end`.
    fn references(&mut self, end: usize) -> &mut usize {
        &mut self.references[end]
    }

    fn waiters_mut(&mut self, end: usize) -> &mut Vec<u32> {
        &mut self.waiters[end]
    }

    fn watchers_mut(&mut self, end: usize) -> &mut BTreeSet<Watcher> {
        &mut self.watchers[end]
    }

    /// Whether no handle names the end that sends to `end`.
    fn peer_closed(&self, end: usize) -> bool {
        self.references[peer(end)] == 0
    }
}

#[derive(Debug, Clone, Copy)]
struct Launched {
    channel: Object,
    exit: usize,
    parent: Owner,
    lent: Quota,
    /// Page tables lent with `lent`.
    tables: u64,
}

/// One process's handles and the quotas charged to it, in pages for memory.
///
/// Invariant: `used == lent + owned + overhead` at every point except
/// between `charge` and the `own` or `refund` that settles it, and
/// `used <= budget` except after [`System::admit`] reports that it does not
/// hold. `admit` checks the sum in debug builds.
#[derive(Debug)]
struct Process<L: Locks> {
    handles: Ranked<L, Table<Object>>,
    /// Every page charged: `lent`, `owned` and `overhead`.
    used: u64,
    /// Pages charged that lie outside the address space: shared memory it
    /// created or adopted from programs that ended, and quota lent to the
    /// programs it started.
    lent: u64,
    budget: u64,
    /// The page tables it may hold or lend. They come from the table zone all
    /// processes share, apart from the pages of `budget`.
    table_budget: u64,
    /// Its page tables and IOMMU tables, as last counted by `admit`.
    tables: u64,
    /// Page tables lent to the programs it started.
    lent_tables: u64,
    /// Pages of the address space it asked for: heap and DMA buffers.
    owned: u64,
    /// Pages held for it that it did not ask for, its image and its stack,
    /// as last counted by `admit`.
    overhead: u64,
    /// Messages it may still send.
    messages: u64,
    /// Messages charged to it that wait to be received.
    unread: u64,
    /// Slots of messages it sent that were received, kept for its next
    /// sends so that sending does not allocate; never more than `messages`.
    spare: Inbox,
    programs: u64,
    serial: u64,
    mapped: Vec<Mapping>,
    revoked: Vec<Mapping>,
    /// Expired mappings unmapped but left reserved: (address, pages).
    reserved: Vec<(u64, u64)>,
    heap: BTreeMap<u64, u64>,
    seen: BTreeMap<u64, u64>,
    /// Its registrations in wait sets: the handle each watches, the set and
    /// the number there.
    registered: BTreeSet<(u64, usize, u64)>,
    /// Those of channels where none of its messages wait, until it has
    /// `messages` to send again.
    starved: BTreeSet<Watcher>,
    /// Those of channels where some do, until more `messages` are left than
    /// `unread` ones wait, or none waits there.
    crowded: BTreeSet<Watcher>,
    /// The registrations in wait sets that watch its memory pressure.
    watchers: BTreeSet<Watcher>,
    /// Its memory pressure when last looked at, so that those hear of a
    /// level once each time it is reached.
    level: u64,
    quiet: Quiet,
}

impl<L: Locks> Process<L> {
    /// Takes `count` from the messages it may send, and frees the spare
    /// slots left without a message to carry.
    fn lend_messages(&mut self, count: u64) {
        self.messages = self.messages.saturating_sub(count);
        let kept = usize::try_from(self.messages).unwrap_or(usize::MAX);
        let _freed = self.spare.split_off(kept.min(self.spare.len()));
    }

    /// Whether it may send on a channel where `queued` of its messages wait.
    /// The first there needs only one left to send. More need more left than
    /// wait on all its channels, so peers that read nothing take at most half
    /// of its messages in depth and then one for each channel.
    const fn may_queue(&self, queued: usize) -> bool {
        match queued {
            0 => self.messages > 0,
            _ if queued < CHANNEL_DEPTH => self.messages > self.unread,
            _ => false,
        }
    }

    /// Counts one more of its messages as waiting to be received.
    const fn charge_message(&mut self) {
        self.messages = self.messages.saturating_sub(1);
        self.unread = self.unread.saturating_add(1);
    }

    /// The page tables it may still take or lend.
    const fn spare_tables(&self) -> u64 {
        self.table_budget
            .saturating_sub(self.lent_tables)
            .saturating_sub(self.tables)
    }

    fn check_charges(&self) {
        debug_assert_eq!(
            Some(self.used),
            self.lent
                .checked_add(self.owned)
                .and_then(|sum| sum.checked_add(self.overhead)),
            "used must be lent + owned + overhead"
        );
    }
}

#[derive(Debug, Clone, Copy)]
struct Mapping {
    memory: usize,
    address: u64,
    pages: u64,
    until: u64,
    writable: bool,
}

#[derive(Debug)]
struct Memory {
    frames: Vec<u64>,
    references: usize,
    owner: Owner,
    /// Nobody writes it any more.
    sealed: bool,
}

#[derive(Debug)]
struct Exit {
    child: Option<u32>,
    report: Option<Vec<u8>>,
    references: usize,
    /// The registrations in wait sets that watch it.
    watchers: BTreeSet<Watcher>,
}

/// How far the service of an interrupt is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Service {
    /// It arrived, and no wait gave it yet.
    Arrived,
    /// A wait gave it to its driver, which did not confirm it yet.
    Given,
}

#[derive(Debug, Default)]
pub struct System<L: Locks> {
    processes: Processes<Process<L>>,
    channels: Vec<Option<Ranked<L, Channel>>>,
    devices: Vec<(&'static str, Object)>,
    finished: BTreeMap<u32, Option<crate::UserRun>>,
    random: crate::random::Pool,
    supervised: BTreeMap<u32, Supervision>,
    waiting: BTreeMap<u32, Vec<Object>>,
    wakes: Vec<u32>,
    wait_sets: Vec<Option<WaitSet>>,
    /// The interrupts that a wait found and that are not confirmed yet.
    interrupts: BTreeMap<u32, Service>,
    memories: Vec<Option<Memory>>,
    freed: Vec<u64>,
    programs: &'static [u8],
    program_keys: Option<adkos_keys::List<'static>>,
    launched: BTreeMap<u32, Launched>,
    exits: Vec<Option<Exit>>,
    doomed: BTreeSet<u32>,
    /// The processes with mappings in [`Process::revoked`]: every call asks
    /// whether there are any, which must not take longer with more processes.
    revoking: BTreeSet<u32>,
    serial: u64,
    testing: bool,
    expiry: u64,
    release: Option<adkos_bootinfo::Release>,
    boot_time: Option<adkos_bootinfo::Clock>,
    tpm: Option<Result<crate::tpm::Tpm, crate::tpm::Missing>>,
    secure_boot: Option<adkos_bootinfo::SecureBoot>,
    event_log: &'static [u8],
    loader: &'static [u8],
    machine: Option<Machine>,
}

/// What `sys/machine` shows: whether the machine has the TPM and the IOMMU
/// the base requires, which the installer checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    /// A TPM 2.0 interface the firmware's tables list, which the kernel
    /// passes to `users`; whether the TPM answers, `users` finds out.
    pub tpm: bool,
    /// An IOMMU the firmware lists.
    pub iommu: bool,
    /// Whether every IOMMU unit remaps interrupts, which DMA needs.
    pub remapping: bool,
    /// The install mode the loader named (`adkos_bootinfo::BootInfo::mode`),
    /// which `users` checks against the mode the TPM says the loader
    /// measured, since a device answering for the TPM could say another.
    pub mode: Option<u32>,
}

impl Machine {
    /// A machine with a TPM if `tpm`, an IOMMU and interrupt remapping
    /// as [`crate::Platform::iommu`] reports them, installed in `mode`.
    #[must_use]
    pub const fn new(tpm: bool, (iommu, remapping): (bool, bool), mode: Option<u32>) -> Self {
        Self {
            tpm,
            iommu,
            remapping,
            mode,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Supervision {
    left: u8,
    attempts: u8,
    device: Option<Pci>,
    /// How many handles it was granted before it first ran.
    granted: usize,
}

struct Call<'a, U> {
    id: u32,
    user: &'a mut U,
}

impl<L: Locks> System<L> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            processes: Processes::new(),
            channels: Vec::new(),
            devices: Vec::new(),
            finished: BTreeMap::new(),
            random: crate::random::Pool::new(),
            supervised: BTreeMap::new(),
            waiting: BTreeMap::new(),
            wakes: Vec::new(),
            wait_sets: Vec::new(),
            interrupts: BTreeMap::new(),
            memories: Vec::new(),
            freed: Vec::new(),
            programs: &[],
            program_keys: None,
            launched: BTreeMap::new(),
            exits: Vec::new(),
            doomed: BTreeSet::new(),
            revoking: BTreeSet::new(),
            serial: 0,
            testing: false,
            expiry: FOREVER,
            release: None,
            boot_time: None,
            tpm: None,
            secure_boot: None,
            event_log: &[],
            loader: &[],
            machine: None,
        }
    }

    pub fn create(&mut self, id: u32, quota: Quota) -> bool {
        if self.processes.contains_key(id) {
            return false;
        }
        self.serial = self.serial.saturating_add(1);
        let created = self.processes.insert(
            id,
            Process {
                handles: Ranked::new(
                    Rank::Process,
                    Table::new(usize::try_from(quota.handles).unwrap_or(usize::MAX)),
                ),
                used: 0,
                lent: 0,
                budget: quota.pages,
                table_budget: quota.pages,
                tables: 0,
                lent_tables: 0,
                owned: 0,
                overhead: 0,
                messages: quota.messages,
                unread: 0,
                spare: Inbox::new(),
                programs: quota.programs,
                serial: self.serial,
                mapped: Vec::new(),
                revoked: Vec::new(),
                reserved: Vec::new(),
                heap: BTreeMap::new(),
                seen: BTreeMap::new(),
                registered: BTreeSet::new(),
                starved: BTreeSet::new(),
                crowded: BTreeSet::new(),
                watchers: BTreeSet::new(),
                level: pressure::NONE,
                quiet: Quiet::new(),
            },
        );
        created.is_ok()
    }

    /// Lets process `id` have at most `tables` page tables; until then, as
    /// many as its quota has pages.
    pub fn limit_tables(&mut self, id: u32, tables: u64) {
        if let Some(process) = self.processes.get_mut(id) {
            process.table_budget = tables;
        }
    }

    /// Gives process `id` the first handle to `object`, with `rights` and, to
    /// a channel, every right of the protocol spoken there.
    pub fn grant(&mut self, id: u32, object: Object, rights: Rights) -> Option<u64> {
        let rights = match object {
            Object::Channel { .. } => rights.with(Rights::PROTOCOL),
            _ => rights,
        };
        let slot = self
            .processes
            .get_mut(id)?
            .handles
            .with(|handles| handles.insert((object, rights, FOREVER)))?;
        self.retain(object);
        Some(slot)
    }

    #[must_use]
    pub fn doomed(&self, id: u32) -> bool {
        self.doomed.contains(&id)
    }

    #[must_use]
    pub fn killing(&self) -> bool {
        !self.doomed.is_empty()
    }

    /// The lock of channel `id`, unless the channel was freed.
    fn channel_lock(&self, id: usize) -> Option<&Ranked<L, Channel>> {
        self.channels.get(id).and_then(Option::as_ref)
    }

    /// Runs `work` on channel `id` under its lock, unless it was freed.
    fn with_channel<R>(&self, id: usize, work: impl FnOnce(&mut Channel) -> R) -> Option<R> {
        self.channel_lock(id).map(|channel| channel.with(work))
    }

    pub fn channel(&mut self) -> [Object; 2] {
        let id = store(
            &mut self.channels,
            Ranked::new(Rank::Channel, Channel::new()),
        );
        [
            Object::Channel { id, end: 0 },
            Object::Channel { id, end: 1 },
        ]
    }

    /// A new channel to process `id`, which gets one end; answers the other.
    pub fn channel_to(&mut self, id: u32) -> Object {
        let [served, client] = self.channel();
        self.grant(id, served, Rights::READ.with(Rights::WRITE));
        client
    }

    pub fn remove(&mut self, id: u32) {
        self.stop_waiting(id);
        self.revoking.remove(&id);
        if let Some(process) = self.processes.remove(id) {
            let objects: Vec<Object> = process.handles.with(|handles| handles.drain().collect());
            for object in objects {
                self.release(object);
            }
            for mapping in process.mapped.into_iter().chain(process.revoked) {
                self.release(Object::Memory { id: mapping.memory });
            }
        }
    }

    pub fn register(&mut self, name: &'static str, object: Object) {
        self.devices.push((name, object));
    }

    pub fn supervise(&mut self, id: u32, device: Option<Pci>, restarts: u8) {
        let granted = self
            .processes
            .get(id)
            .map_or(0, |process| process.handles.with(|handles| handles.given()));
        self.supervised.insert(
            id,
            Supervision {
                left: restarts,
                attempts: restarts,
                device,
                granted,
            },
        );
    }

    #[must_use]
    pub fn device(&self, id: u32) -> Option<Pci> {
        self.supervised
            .get(&id)
            .and_then(|supervision| supervision.device)
    }

    /// Readies a supervised process that `failed`, killed or never
    /// started, to start again, and returns which attempt this is and of
    /// how many; `None` when it is not to start again. It starts with the handles it
    /// was granted at boot and still held: those it got since are closed, so that
    /// whoever is at the other end of one learns that it crashed.
    pub fn restart(&mut self, id: u32, failed: bool) -> Option<(u8, u8)> {
        let supervision = self
            .supervised
            .get_mut(&id)
            .filter(|supervision| failed && supervision.left > 0)?;
        let process = self.processes.get_mut(id)?;
        process.used = process.lent;
        (process.owned, process.overhead, process.tables) = (0, 0, 0);
        process.heap.clear();
        process.seen.clear();
        self.doomed.remove(&id);
        let mut mapped = core::mem::take(&mut process.mapped);
        mapped.append(&mut process.revoked);
        self.revoking.remove(&id);
        process.reserved.clear();
        supervision.left = supervision.left.saturating_sub(1);
        let attempt = supervision.attempts.saturating_sub(supervision.left);
        let attempts = supervision.attempts;
        let granted = supervision.granted;
        let interrupts = &mut self.interrupts;
        let later = process.handles.with(|handles| {
            for object in handles.objects() {
                if let Object::Interrupt { number } = object {
                    interrupts.remove(&number);
                }
            }
            handles.take_later(granted)
        });
        for mapping in mapped {
            self.release(Object::Memory { id: mapping.memory });
        }
        if self.drop_references(later) {
            self.collect();
        }
        self.pressure_changed(id);
        Some((attempt, attempts))
    }

    #[cfg(test)]
    pub fn freed(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.freed)
    }

    #[cfg(test)]
    pub fn wakes(&mut self) -> Vec<u32> {
        core::mem::take(&mut self.wakes)
    }

    /// Moves the processes to wake and the frames to free onto the ends of
    /// `wakes` and `freed`. Each list keeps its room, so once warm a call
    /// moves them without allocating.
    pub fn move_events(&mut self, wakes: &mut Vec<u32>, freed: &mut Vec<u64>) {
        wakes.append(&mut self.wakes);
        freed.append(&mut self.freed);
    }

    pub fn watch(&mut self, id: u32) {
        self.finished.insert(id, None);
    }

    /// Whether the system is testing: its own boot checks, or a boot for
    /// testing. Only then does what programs write to the console reach it,
    /// and can a launcher start the test programs built into the initrd;
    /// outside it, as it starts, the console carries the kernel's own
    /// messages alone.
    pub const fn set_testing(&mut self, testing: bool) {
        self.testing = testing;
    }

    /// Whether the system is testing (see [`Self::set_testing`]).
    #[must_use]
    pub const fn testing(&self) -> bool {
        self.testing
    }

    /// Audits an event of the caller (see [`audit::audit`]).
    fn audit(&self, call: &mut Call<'_, impl UserAccess>, kind: &str, detail: fmt::Arguments<'_>) {
        let quiet = self.processes.get(call.id).map(|process| &process.quiet);
        audit::audit(call.user, (call.id, quiet), self.testing, kind, detail);
    }

    pub fn programs(&mut self, initrd: &'static [u8], keys: Option<adkos_keys::List<'static>>) {
        self.programs = initrd;
        self.program_keys = keys;
    }

    /// Keeps what the loader reported: the `release` it enforced, which
    /// `sys/release` shows, and the firmware `clock` at boot, which `sys/time`
    /// shows.
    pub const fn keep_boot(
        &mut self,
        release: Option<adkos_bootinfo::Release>,
        clock: Option<adkos_bootinfo::Clock>,
    ) {
        self.release = release;
        self.boot_time = clock;
    }

    /// Keeps what `sys/machine` shows.
    pub const fn keep_machine(&mut self, machine: Machine) {
        self.machine = Some(machine);
    }

    /// Keeps the TPM handed to `users`, or why there is none, which
    /// `sys/tpm` shows.
    pub const fn keep_tpm(&mut self, tpm: Result<crate::tpm::Tpm, crate::tpm::Missing>) {
        self.tpm = Some(tpm);
    }

    /// Keeps the firmware's Secure Boot state, which `sys/secureboot`
    /// shows, and the TPM event log and the loader the release signature
    /// covers, which `read` gives.
    pub const fn keep_secure_boot(
        &mut self,
        state: Option<adkos_bootinfo::SecureBoot>,
        event_log: &'static [u8],
        loader: &'static [u8],
    ) {
        self.secure_boot = state;
        self.event_log = event_log;
        self.loader = loader;
    }

    /// Ends process `id` with `run`. Answers whether its end is told
    /// elsewhere, so the caller prints no line for it: to the kernel's check
    /// that watches it, or, outside test mode, to the parent that launched it
    /// alone, so a parent cannot write one serial line per child it ends.
    pub fn finish(&mut self, id: u32, run: crate::UserRun) -> bool {
        let launched = self.launched.remove(&id);
        let told_to_parent = launched.is_some() && !self.testing;
        if let Some(launched) = launched {
            self.report(launched.exit, &run);
            self.release(launched.channel);
            self.release(Object::Process { id: launched.exit });
            let kept = self.hand_over(id, launched.parent);
            let lent = Quota {
                pages: launched.lent.pages.saturating_sub(kept.pages),
                handles: launched.lent.handles.saturating_sub(kept.handles),
                messages: launched.lent.messages.saturating_sub(kept.messages),
                ..launched.lent
            };
            self.repay_tables(launched.parent, launched.tables);
            if let Some(parent) = self
                .processes
                .get_mut(launched.parent.0)
                .filter(|parent| parent.serial == launched.parent.1)
            {
                parent.unread = parent.unread.saturating_add(kept.messages);
            }
            self.repay(launched.parent, lent);
        }
        self.doomed.remove(&id);
        let serial = self.processes.get(id).map(|process| process.serial);
        if let Some(serial) = serial {
            self.signal(Object::Pressure { id, serial }, wait_set::CLOSED);
        }
        self.remove(id);
        if let Some(serial) = serial {
            for process in self.processes.values_mut() {
                process.seen.remove(&serial);
            }
            self.notify(Object::Pressure { id, serial });
        }
        self.supervised.remove(&id);
        let watched = self.finished.get_mut(&id).map(|slot| *slot = Some(run));
        watched.is_some() || told_to_parent
    }

    pub fn finished(&mut self, id: u32) -> Option<crate::UserRun> {
        let run = self.finished.get(&id).copied().flatten();
        if run.is_some() {
            self.finished.remove(&id);
        }
        run
    }

    /// The objects `id` holds, for tests that check what boot granted.
    #[cfg(test)]
    #[must_use]
    pub fn held(&self, id: u32) -> Vec<Object> {
        self.processes
            .get(id)
            .map_or_default(|process| process.handles.with(|handles| handles.objects().collect()))
    }

    #[must_use]
    pub fn live(&self) -> (usize, usize) {
        (
            self.processes.len(),
            self.channels
                .iter()
                .filter(|channel| channel.is_some())
                .count(),
        )
    }

    fn check(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        needed: Rights,
        operation: &str,
    ) -> Result<(Object, Rights), Error> {
        let checked = self
            .processes
            .get(call.id)
            .ok_or(Error::BadHandle)
            .and_then(|process| {
                process
                    .handles
                    .with(|handles| handles.check(handle, needed))
            });
        match checked {
            Err(Error::AccessDenied) => self.audit(
                call,
                "denied a handle",
                format_args!("denied {operation} on handle {handle}"),
            ),
            Err(_) => self.audit(
                call,
                "used a bad handle",
                format_args!("used bad handle {handle} to {operation}"),
            ),
            Ok(_) => {}
        }
        checked
    }

    /// Writes `len` bytes at `address` to the console, or with an `offset`
    /// into shared memory there (`fill`).
    fn write(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        (address, len): (u64, u64),
        offset: Option<u64>,
    ) -> Result<u64, Error> {
        let (object, _) = self.check(call, handle, Rights::WRITE, "write")?;
        let bytes = read_message(call, address, len)?;
        match (object, offset) {
            (Object::Console, None) if self.testing => call.user.console(call.id, &bytes),
            (Object::Console, None) => {}
            (Object::Memory { id }, Some(offset)) => {
                let memory = self.memories.get(id).and_then(Option::as_ref);
                let memory = memory.ok_or(Error::BadHandle)?;
                if memory.sealed {
                    return Err(Error::AccessDenied);
                }
                fill(call.user, &memory.frames, offset, &bytes)?;
            }
            _ => return Err(Error::WrongObject),
        }
        Ok(len)
    }

    fn duplicate(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        rights: Rights,
        expires: u64,
    ) -> Result<u64, Error> {
        let object = self.check_fewer(call, handle, Rights::DUPLICATE, rights, "duplicate")?;
        if matches!(object, Object::Channel { .. }) {
            return Err(Error::AccessDenied);
        }
        let process = self.processes.get_mut(call.id).ok_or(Error::BadHandle)?;
        let slot = process
            .handles
            .with(|handles| handles.duplicate(handle, rights, expires))?;
        self.expiry = self.expiry.min(expires);
        self.retain(object);
        Ok(slot)
    }

    fn narrow(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        rights: Rights,
        expires: u64,
    ) -> Result<u64, Error> {
        self.check_fewer(call, handle, Rights::NONE, rights, "narrow")?;
        let process = self.processes.get_mut(call.id).ok_or(Error::BadHandle)?;
        process
            .handles
            .with(|handles| handles.narrow(handle, rights, expires))?;
        self.forget_lost(call.id, handle);
        self.expiry = self.expiry.min(expires);
        Ok(0)
    }

    /// The object of `handle`, if it has the right `needed` and all of `rights`.
    fn check_fewer(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        needed: Rights,
        rights: Rights,
        operation: &str,
    ) -> Result<Object, Error> {
        let (object, held) = self.check(call, handle, needed, operation)?;
        if held.contains(rights) {
            return Ok(object);
        }
        let detail = format_args!("denied widening handle {handle}");
        self.audit(call, "denied a handle", detail);
        Err(Error::AccessDenied)
    }

    fn expire(&mut self, call: &mut Call<'_, impl UserAccess>, now: u64) {
        let mut expired = Vec::new();
        let mut affected = Vec::new();
        for (id, process) in self.processes.iter_mut() {
            let revoked = process
                .mapped
                .extract_if(.., |mapping| mapping.until <= now);
            process.revoked.extend(revoked);
            if !process.revoked.is_empty() {
                self.revoking.insert(id);
            }
            let objects = process.handles.with(|handles| handles.expire(now));
            if !objects.is_empty() {
                let quiet = (id, Some(&process.quiet));
                let detail = format_args!("handles expired: {}", objects.len());
                audit::audit(call.user, quiet, self.testing, "had handles expire", detail);
            }
            if !objects.is_empty() || !process.revoked.is_empty() {
                affected.push(id);
            }
            expired.extend(objects);
        }
        for id in affected {
            self.forget_expired(id);
            if self.stop_waiting(id) {
                self.wakes.push(id);
            }
        }
        let inboxes = self
            .channels
            .iter_mut()
            .flatten()
            .flat_map(|channel| &mut channel.get_mut().inbox);
        for handle in inboxes.flatten().flat_map(|message| &mut message.handles) {
            if let Some((object, ..)) =
                handle.take_if(|&mut (_, _, until)| until <= now && until != FOREVER)
            {
                expired.push(object);
            }
        }
        if self.drop_references(expired) {
            self.collect();
        }
        self.expiry = self.next_expiry();
    }

    fn next_expiry(&self) -> u64 {
        let held = self.processes.values().flat_map(|process| {
            let mapped = process.mapped.iter().map(|mapping| mapping.until);
            mapped.chain([process.handles.with(|handles| handles.next_expiry())])
        });
        let queued = self
            .channels
            .iter()
            .flatten()
            .filter_map(|channel| channel.with(|channel| channel.next_expiry()));
        held.chain(queued).fold(FOREVER, u64::min)
    }
}

#[expect(clippy::disallowed_types, reason = "a message may hold a secret")]
fn read_message(
    call: &mut Call<'_, impl UserAccess>,
    address: u64,
    len: u64,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    usize::try_from(len)
        .ok()
        .filter(|&len| len <= MAX_MESSAGE)
        .and_then(|len| call.user.read(address, len))
        .map(Zeroizing::new)
        .ok_or(Error::BadAddress)
}

/// Copies `bytes` into `frames` from offset `at`, a frame at a time.
fn fill(user: &mut impl UserAccess, frames: &[u64], at: u64, bytes: &[u8]) -> Result<(), Error> {
    let mut at = usize::try_from(at).map_err(|_| Error::BadAddress)?;
    let end = at.checked_add(bytes.len());
    if end.is_none_or(|end| end > frames.len().saturating_mul(crate::FRAME_SIZE)) {
        return Err(Error::BadAddress);
    }
    if bytes.is_empty() {
        return Ok(());
    }
    let room = crate::FRAME_SIZE.saturating_sub(at % crate::FRAME_SIZE);
    let (first, rest) = bytes.split_at(bytes.len().min(room));
    for piece in core::iter::once(first).chain(rest.chunks(crate::FRAME_SIZE)) {
        #[expect(clippy::indexing_slicing, reason = "`at` stays below `end`")]
        let frame = frames[at / crate::FRAME_SIZE];
        user.write_frame(frame, (at % crate::FRAME_SIZE) as u64, piece);
        at = at.saturating_add(piece.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod fuzz;

#[cfg(kani)]
mod proofs;
