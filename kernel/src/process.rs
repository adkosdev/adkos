//! Processes and the system that runs them: the objects a handle can name,
//! the quotas charged to each process, the system call entry and handle
//! checks. Each group of system calls lives in a module of its own.

use alloc::collections::{BTreeMap, BTreeSet, LinkedList};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::Cell;
use core::fmt;

use adkos_abi::process::{Launch, Start};
pub use adkos_abi::{
    Error, FOREVER, MAX_ALLOCATION_PAGES, MAX_DMA_PAGES, MAX_IMAGE, MAX_MAPPINGS, MAX_MESSAGE,
    MAX_SHARED_PAGES, NO_HANDLE, PROGRAM_DOMAIN, Quota, VERSION, call, pressure, queue,
};
use adkos_protocols::process::{ArgumentsEvent, Event, ExitedEvent, KilledEvent};

mod calls;
mod collect;
mod handles;
mod ipc;
mod launch;
mod memory;
mod query;

use handles::Table;

use crate::speculation;

/// The first id of a process the shell launches; lower ids are the base's.
pub(crate) const FIRST_LAUNCHED: u32 = 100;
/// Kernel heap bytes that one handle of a quota can take at most: its slot
/// and its place in a wait list, both arrays that grow by doubling and leave
/// their old blocks in the kernel heap, and its share of a channel or exit.
const HANDLE_BYTES: u64 = 768;
/// Kernel heap bytes that one queued message takes: a body that always
/// holds `MAX_MESSAGE` bytes, so every body reuses blocks of one size, and
/// its place in an inbox.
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

/// Pages no charge may take, kept for the kernel itself.
pub const RESERVE_PAGES: u64 = 2048;
const LAUNCH_SHARE: u64 = 4;
/// The most messages one sender keeps queued in one direction of a
/// channel. A peer that reads slowly then holds at most this many of the
/// sender's message quota, the sender's other channels keep working, and a
/// sender that floods an end shared with others leaves them their own room.
const CHANNEL_DEPTH: usize = 16;
/// The most audit lines one process makes the kernel write at once, so
/// that refused calls in a loop cannot flood the console and the log. It
/// regains one line every `AUDIT_REFILL` milliseconds, and the lines it
/// loses meanwhile are counted in the next one written.
const MAX_AUDIT_LINES: u64 = 16;
const AUDIT_REFILL: u64 = 100;
const PAGE_BYTES: u64 = 4096;
const USER_END: u64 = 1 << 47;
/// One past the highest call number.
const CALLS: u64 = call::UNMAP + 1;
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

/// The pressure a process feels with `used` of its `budget` pages taken and `free` pages left in the system.
#[must_use]
pub fn pressure_level(used: u64, budget: u64, free: u64) -> u64 {
    let share = |parts: u64, whole: u64| {
        budget != UNBOUNDED && used.saturating_mul(whole) >= budget.saturating_mul(parts)
    };
    if share(15, 16) || free < 2 * RESERVE_PAGES {
        pressure::CRITICAL
    } else if share(3, 4) || free < 4 * RESERVE_PAGES {
        pressure::LOW
    } else {
        pressure::NONE
    }
}
const RUNNABLE: [&str; 4] = ["hello", "fault", "shout", "fetch"];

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
    pub ticks: u64,
    pub usage: (u64, u64),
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

    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

type Handle = handles::Entry<Object>;

pub trait UserAccess {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>>;
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool;
    /// Copies `bytes` into the frame at `physical` from `offset`; they fit.
    fn write_frame(&mut self, physical: u64, offset: u64, bytes: &[u8]);
    fn console(&mut self, process: u32, bytes: &[u8]);
    /// Up to `len` bytes of the boot log from `offset`; none past its end.
    fn log(&mut self, offset: u64, len: usize) -> Vec<u8>;
    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64>;
    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64>;
    fn port_in(&mut self, port: u16, width: u8) -> u32;
    fn port_out(&mut self, port: u16, value: u32, width: u8);
    fn map_memory(&mut self, pages: u64, device: Option<Pci>) -> Result<(u64, u64), bool>;
    fn map_heap(&mut self, pages: u64) -> Option<u64>;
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
    /// Frames the caller's address space holds, page tables included, and
    /// the IOMMU tables of its device.
    fn held(&mut self) -> u64;
    fn start(&mut self, id: u32, image: Image, argument: u64) -> bool;
    /// The address of the next DMA of `device` that its IOMMU blocked, if
    /// any, from its unit's fault log; faults of other devices read on the
    /// way are dropped. `Error::NotFound` when no IOMMU unit serves
    /// `device`.
    fn blocked_dma(&mut self, device: Pci) -> Result<Option<u64>, Error>;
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

/// The messages waiting at one end of a channel, a list so that a drained
/// inbox keeps no buffer.
type Inbox = LinkedList<Message>;

#[derive(Debug)]
struct Message {
    bytes: Vec<u8>,
    handle: Option<Handle>,
    sender: Option<Owner>,
}

/// Each queued message is a heap block of its own, so an inbox that drains
/// keeps no buffer sized for the most it ever held.
#[derive(Debug, Default)]
struct Channel {
    inbox: [Inbox; 2],
    references: [usize; 2],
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
    /// The messages waiting to be received at `end`.
    fn inbox(&self, end: usize) -> &Inbox {
        &self.inbox[end]
    }

    fn inbox_mut(&mut self, end: usize) -> &mut Inbox {
        &mut self.inbox[end]
    }

    /// The handles that still name `end`.
    fn references(&mut self, end: usize) -> &mut usize {
        &mut self.references[end]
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
}

/// One process's handles and the quotas charged to it, in pages for memory.
///
/// Invariant: `used == lent + owned + overhead` at every point except
/// between `charge` and the `own` or `refund` that settles it, and
/// `used <= budget` except after [`System::admit`] reports that it does not
/// hold. `admit` checks the sum in debug builds.
#[derive(Debug)]
struct Process {
    handles: Table<Object>,
    /// Every page charged: `lent`, `owned` and `overhead`.
    used: u64,
    /// Pages charged that lie outside the address space: shared memory it
    /// created or adopted from programs that ended, and quota lent to the
    /// programs it started.
    lent: u64,
    budget: u64,
    /// Pages of the address space it asked for: heap and DMA buffers.
    owned: u64,
    /// Frames held for it that it did not ask for: page tables and roots, its
    /// image, its stack and its device's IOMMU tables, as last counted by
    /// `admit`.
    overhead: u64,
    messages: u64,
    programs: u64,
    serial: u64,
    mapped: Vec<Mapping>,
    revoked: Vec<Mapping>,
    /// Expired mappings unmapped but left reserved: (address, pages).
    reserved: Vec<(u64, u64)>,
    heap: BTreeMap<u64, u64>,
    queue: Option<u64>,
    seen: BTreeMap<u64, u64>,
    audits: Cell<AuditBudget>,
}

/// The audit lines a process has spent of `MAX_AUDIT_LINES`, since when,
/// and how many it lost for want of budget.
#[derive(Debug, Default, Clone, Copy)]
struct AuditBudget {
    spent: u64,
    since: u64,
    lost: u64,
}

impl AuditBudget {
    /// Spends one line at `now` if the budget has one; otherwise counts it
    /// as lost.
    fn spend(&mut self, now: u64) -> bool {
        self.since = self.since.min(now);
        let regained = now.saturating_sub(self.since) / AUDIT_REFILL;
        if regained > 0 {
            self.spent = self.spent.saturating_sub(regained);
            self.since = now;
        }
        if self.spent >= MAX_AUDIT_LINES {
            self.lost = self.lost.saturating_add(1);
            return false;
        }
        self.spent = self.spent.saturating_add(1);
        true
    }
}

impl Process {
    /// Writes an audit line `event` about this process `id`, within its
    /// budget of `MAX_AUDIT_LINES`; the first line after some were lost
    /// says how many.
    fn audit(&self, id: u32, user: &mut impl UserAccess, event: fmt::Arguments<'_>) {
        let mut budget = self.audits.get();
        if budget.spend(user.clock()) {
            if budget.lost > 0 {
                let lost = core::mem::take(&mut budget.lost);
                user.audit(format_args!("process {id} lost {lost} audit lines"));
            }
            user.audit(event);
        }
        self.audits.set(budget);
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
}

#[derive(Debug)]
struct Memory {
    frames: Vec<u64>,
    references: usize,
    owner: Owner,
}

#[derive(Debug)]
struct Exit {
    child: Option<u32>,
    report: Option<Vec<u8>>,
    references: usize,
}

#[derive(Debug, Default)]
pub struct System {
    processes: BTreeMap<u32, Process>,
    channels: Vec<Option<Channel>>,
    devices: Vec<(&'static str, Object)>,
    finished: BTreeMap<u32, Option<crate::UserRun>>,
    random: crate::random::Pool,
    supervised: BTreeMap<u32, Supervision>,
    waiting: BTreeMap<u32, Vec<Object>>,
    wakes: Vec<u32>,
    memories: Vec<Option<Memory>>,
    freed: Vec<u64>,
    programs: &'static [u8],
    program_keys: Option<adkos_keys::List<'static>>,
    launched: BTreeMap<u32, Launched>,
    exits: Vec<Option<Exit>>,
    doomed: BTreeSet<u32>,
    serial: u64,
    testing: bool,
    expiry: u64,
    release: Option<adkos_bootinfo::Release>,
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
}

impl Machine {
    /// A machine with a TPM if `tpm`, and an IOMMU and interrupt remapping
    /// as [`crate::Platform::iommu`] reports them.
    #[must_use]
    pub const fn new(tpm: bool, (iommu, remapping): (bool, bool)) -> Self {
        Self {
            tpm,
            iommu,
            remapping,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Supervision {
    left: u8,
    attempts: u8,
    device: Option<Pci>,
}

struct Call<'a, U> {
    id: u32,
    user: &'a mut U,
}

impl System {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            processes: BTreeMap::new(),
            channels: Vec::new(),
            devices: Vec::new(),
            finished: BTreeMap::new(),
            random: crate::random::Pool::new(),
            supervised: BTreeMap::new(),
            waiting: BTreeMap::new(),
            wakes: Vec::new(),
            memories: Vec::new(),
            freed: Vec::new(),
            programs: &[],
            program_keys: None,
            launched: BTreeMap::new(),
            exits: Vec::new(),
            doomed: BTreeSet::new(),
            serial: 0,
            testing: false,
            expiry: FOREVER,
            release: None,
            tpm: None,
            secure_boot: None,
            event_log: &[],
            loader: &[],
            machine: None,
        }
    }

    pub fn create(&mut self, id: u32, quota: Quota) -> bool {
        if self.processes.contains_key(&id) {
            return false;
        }
        self.serial = self.serial.saturating_add(1);
        self.processes.insert(
            id,
            Process {
                handles: Table::new(usize::try_from(quota.handles).unwrap_or(usize::MAX)),
                used: 0,
                lent: 0,
                budget: quota.pages,
                owned: 0,
                overhead: 0,
                messages: quota.messages,
                programs: quota.programs,
                serial: self.serial,
                mapped: Vec::new(),
                revoked: Vec::new(),
                reserved: Vec::new(),
                heap: BTreeMap::new(),
                queue: None,
                seen: BTreeMap::new(),
                audits: Cell::default(),
            },
        );
        true
    }

    pub fn grant(&mut self, id: u32, object: Object, rights: Rights) -> Option<u64> {
        let slot = self
            .processes
            .get_mut(&id)?
            .handles
            .insert((object, rights, FOREVER))?;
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

    /// The channel `id`, unless it was freed.
    fn channel_at(&self, id: usize) -> Option<&Channel> {
        self.channels.get(id).and_then(Option::as_ref)
    }

    fn channel_at_mut(&mut self, id: usize) -> Option<&mut Channel> {
        self.channels.get_mut(id).and_then(Option::as_mut)
    }

    pub fn channel(&mut self) -> [Object; 2] {
        let id = store(&mut self.channels, Channel::default());
        [
            Object::Channel { id, end: 0 },
            Object::Channel { id, end: 1 },
        ]
    }

    pub fn remove(&mut self, id: u32) {
        self.waiting.remove(&id);
        if let Some(mut process) = self.processes.remove(&id) {
            let objects: Vec<Object> = process.handles.drain().collect();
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
        self.supervised.insert(
            id,
            Supervision {
                left: restarts,
                attempts: restarts,
                device,
            },
        );
    }

    #[must_use]
    pub fn device(&self, id: u32) -> Option<Pci> {
        self.supervised
            .get(&id)
            .and_then(|supervision| supervision.device)
    }

    pub fn restart(&mut self, id: u32, killed: bool) -> Option<(u8, u8)> {
        let supervision = self
            .supervised
            .get_mut(&id)
            .filter(|supervision| killed && supervision.left > 0)?;
        let process = self.processes.get_mut(&id)?;
        process.used = process.lent;
        (process.owned, process.overhead) = (0, 0);
        process.heap.clear();
        self.doomed.remove(&id);
        let mut mapped = core::mem::take(&mut process.mapped);
        mapped.append(&mut process.revoked);
        process.reserved.clear();
        supervision.left = supervision.left.saturating_sub(1);
        let attempt = supervision.attempts.saturating_sub(supervision.left);
        let attempts = supervision.attempts;
        for mapping in mapped {
            self.release(Object::Memory { id: mapping.memory });
        }
        Some((attempt, attempts))
    }

    pub fn freed(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.freed)
    }

    pub fn wakes(&mut self) -> Vec<u32> {
        core::mem::take(&mut self.wakes)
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

    pub fn programs(&mut self, initrd: &'static [u8], keys: Option<adkos_keys::List<'static>>) {
        self.programs = initrd;
        self.program_keys = keys;
    }

    /// Keeps the key list version and security floor the loader enforced,
    /// which `sys/release` shows.
    pub const fn keep_release(&mut self, release: Option<adkos_bootinfo::Release>) {
        self.release = release;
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

    pub fn finish(&mut self, id: u32, run: crate::UserRun) -> bool {
        if let Some(launched) = self.launched.remove(&id) {
            self.report(launched.exit, run.outcome);
            self.release(launched.channel);
            self.release(Object::Process { id: launched.exit });
            let kept = self.hand_over(id, launched.parent);
            let lent = Quota {
                messages: launched.lent.messages.saturating_sub(kept.messages),
                ..launched.lent
            };
            self.repay(launched.parent, lent);
            if let Some(parent) = self
                .processes
                .get_mut(&launched.parent.0)
                .filter(|parent| parent.serial == launched.parent.1)
            {
                parent.used = parent.used.saturating_add(kept.pages);
                parent.lent = parent.lent.saturating_add(kept.pages);
            }
        }
        self.doomed.remove(&id);
        let serial = self.processes.get(&id).map(|process| process.serial);
        self.remove(id);
        if let Some(serial) = serial {
            for process in self.processes.values_mut() {
                process.seen.remove(&serial);
            }
            self.notify(Object::Pressure { id, serial });
        }
        self.supervised.remove(&id);
        self.finished
            .get_mut(&id)
            .map(|slot| *slot = Some(run))
            .is_some()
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
            .get(&id)
            .map(|process| process.handles.objects().collect())
            .unwrap_or_default()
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
        let id = call.id;
        let checked = self
            .processes
            .get(&id)
            .ok_or(Error::BadHandle)
            .and_then(|process| process.handles.check(handle, needed));
        match checked {
            Err(Error::AccessDenied) => self.audit(
                call,
                format_args!("process {id} denied {operation} on handle {handle}"),
            ),
            Err(_) => self.audit(
                call,
                format_args!("process {id} used bad handle {handle} to {operation}"),
            ),
            Ok(_) => {}
        }
        checked
    }

    /// Writes an audit line `event` that the calling process caused, within
    /// its budget (`Process::audit`).
    fn audit(&self, call: &mut Call<'_, impl UserAccess>, event: fmt::Arguments<'_>) {
        self.audit_for(call.id, call.user, event);
    }

    /// Writes an audit line about process `id` within the budget of the
    /// first process of its line (`first_launcher`), which its launched
    /// programs share, so that launching programs in a loop gains nothing.
    fn audit_for(&self, id: u32, user: &mut impl UserAccess, event: fmt::Arguments<'_>) {
        match self.processes.get(&self.first_launcher(id)) {
            Some(process) => process.audit(id, user, event),
            None => user.audit(event),
        }
    }

    /// The process that started the line `id` belongs to: `id` itself when
    /// the base created it, otherwise the first launcher up the chain of
    /// parents still running. A parent counts only while its serial is the
    /// one recorded at launch, and serials only grow, so the walk ends.
    fn first_launcher(&self, id: u32) -> u32 {
        let mut current = id;
        while let Some(&(parent, serial)) = self.launched.get(&current).map(|run| &run.parent) {
            if self.processes.get(&parent).map(|process| process.serial) != Some(serial) {
                break;
            }
            current = parent;
        }
        current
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
                fill(
                    call.user,
                    &memory.ok_or(Error::BadHandle)?.frames,
                    offset,
                    &bytes,
                )?;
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
        let (object, held) = self.check(call, handle, Rights::DUPLICATE, "duplicate")?;
        if !held.contains(rights) {
            let id = call.id;
            self.audit(
                call,
                format_args!("process {id} denied widening handle {handle}"),
            );
            return Err(Error::AccessDenied);
        }
        let process = self.processes.get_mut(&call.id).ok_or(Error::BadHandle)?;
        let slot = process.handles.duplicate(handle, rights, expires)?;
        self.expiry = self.expiry.min(expires);
        self.retain(object);
        Ok(slot)
    }

    fn expire(&mut self, call: &mut Call<'_, impl UserAccess>, now: u64) {
        let mut expired = Vec::new();
        let mut expired_counts = Vec::new();
        for (&id, process) in &mut self.processes {
            let revoked = process
                .mapped
                .extract_if(.., |mapping| mapping.until <= now);
            process.revoked.extend(revoked);
            let objects = process.handles.expire(now);
            if !objects.is_empty() {
                expired_counts.push((id, objects.len()));
            }
            if (!objects.is_empty() || !process.revoked.is_empty())
                && self.waiting.remove(&id).is_some()
            {
                self.wakes.push(id);
            }
            expired.extend(objects);
        }
        for (id, count) in expired_counts {
            self.audit_for(
                id,
                call.user,
                format_args!("process {id} handles expired: {count}"),
            );
        }
        let inboxes = self
            .channels
            .iter_mut()
            .flatten()
            .flat_map(|channel| &mut channel.inbox);
        for message in inboxes.flatten() {
            if let Some((object, ..)) = message
                .handle
                .take_if(|&mut (_, _, until)| until <= now && until != FOREVER)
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
            mapped.chain([process.handles.next_expiry()])
        });
        let queued = self
            .channels
            .iter()
            .flatten()
            .flat_map(|channel| channel.inbox.iter().flatten())
            .filter_map(|message| message.handle.map(|(_, _, until)| until));
        held.chain(queued).fold(FOREVER, u64::min)
    }
}

fn read_message(
    call: &mut Call<'_, impl UserAccess>,
    address: u64,
    len: u64,
) -> Result<Vec<u8>, Error> {
    usize::try_from(len)
        .ok()
        .filter(|&len| len <= MAX_MESSAGE)
        .and_then(|len| call.user.read(address, len))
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
