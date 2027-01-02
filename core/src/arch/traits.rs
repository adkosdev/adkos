//! What every architecture's layer gives the rest of the kernel: one trait
//! for each part of the CPU, implemented by the [`Arch`](super::Arch) of the
//! architecture the kernel is built for. Common code reaches a part that has
//! a trait only through it; the parts without one yet are still free
//! functions of the `x86_64` layer (`docs/debt.md`). The traits stay thin:
//! logic that can be tested on the host goes into the `kernel` crate behind
//! its own traits, and each method has a name no other trait of this layer
//! uses, so a call reads `Arch::name()`.
//!
//! Attack: none, declares the traits each architecture implements, with no
//! logic

use adkos_acpi::ResetRegister;
use adkos_acpi::spcr::Uart;
use adkos_kernel::Message;
use adkos_kernel::process::{GrantedPort, Pci};
use alloc::vec::Vec;

use crate::iommu::Unit;

/// The CPU's own sources of randomness, which feed the kernel's pools.
pub trait Entropy {
    /// A word from the CPU's random number generator, or `None` when it has
    /// none or the generator failed.
    fn random() -> Option<u64>;

    /// A word straight from the CPU's entropy source, which may run dry, or
    /// `None` when it has none or it is dry.
    fn seed() -> Option<u64>;

    /// Counter ticks taken by a short walk over memory, whose timing varies
    /// with caches, pipelines and interrupts.
    fn jitter() -> u64;
}

/// The CPU's clocks: the counter that runs at a steady rate, the time since
/// boot and the periodic tick each CPU takes.
pub trait Timer {
    /// The CPU's free-running counter, in counts whose rate the layer may
    /// not know; meant for short spans, which read alike on every CPU only
    /// where the counters run in step.
    fn timestamp() -> u64;

    /// Milliseconds since the clock started, never going back, or `None`
    /// when the clock has not started or cannot keep the time.
    fn milliseconds() -> Option<u64>;

    /// The milliseconds between two readings of [`Self::timestamp`] on one
    /// CPU, 0 when `end` is not later, or `None` when the clock has not
    /// started or cannot keep the time.
    fn milliseconds_between(start: u64, end: u64) -> Option<u64>;

    /// The ticks the boot CPU has taken: a clock only until the CPUs may rest.
    fn ticks() -> u64;

    /// How many CPUs have taken at least one tick.
    fn ticking_cpus() -> u64;

    /// Stops this idle CPU's periodic tick and takes one `milliseconds` later instead, or
    /// sooner where the timer cannot wait as long. Called again, it starts that wait over.
    /// Call it with interrupts masked.
    fn rest(milliseconds: u64);

    /// Starts this CPU's periodic tick again after [`Self::rest`], the time since counted as idle.
    /// Call it with interrupts masked.
    fn tick_again();

    /// Counts the time since this CPU's last tick, or since [`Self::tick_again`], as busy.
    /// Call it with interrupts masked.
    fn count_busy();

    /// The milliseconds all CPUs were busy and idle, in that order, leaving
    /// out time a hypervisor took from them where the layer can tell.
    fn usage() -> (u64, u64);
}

/// The CPU itself: starting the boot CPU, which CPU runs the code, masking
/// its interrupts and stopping it.
pub trait Cpu {
    /// Sets up the boot CPU before the kernel uses memory or interrupts:
    /// its descriptor and interrupt tables, its number, the kernel's page
    /// tables and attributes, and the CPU's protections and mitigations.
    /// `physical_offset` is where the loader mapped all physical memory.
    fn start_boot_cpu(physical_offset: u64);

    /// The number of the CPU running the call, from 0 to `MAX_CPUS - 1`.
    fn cpu() -> usize;

    /// Masks this CPU's interrupts and says whether they were unmasked.
    fn disable_interrupts() -> bool;

    /// Unmasks this CPU's interrupts if `enabled`, undoing the matching
    /// [`Cpu::disable_interrupts`].
    fn restore_interrupts(enabled: bool);

    /// Unmasks this CPU's interrupts, once its handlers are in place.
    fn enable_interrupts();

    /// Sleeps until an interrupt arrives, called and returning with
    /// interrupts masked: an interrupt that arrives after the call wakes it
    /// and is never lost, and its handler runs before the call returns.
    fn wait_for_interrupt();

    /// Stops this CPU for good, with its interrupts masked.
    fn halt() -> !;

    /// Interrupts every other CPU that has started, even one that masked its
    /// interrupts, with the exception whose handler halts it when the
    /// machine stops.
    fn stop_others();

    /// Restarts the machine through `register`, the firmware's reset
    /// register, and without one, or when it does nothing, by a fault that
    /// the CPU cannot report, on which every machine restarts.
    fn restart(register: Option<ResetRegister>) -> !;
}

/// The console the kernel writes its log to from the first lines of boot,
/// before any driver runs.
pub trait EarlyConsole {
    /// Uses `uart`, the firmware's console UART that the kernel accepted,
    /// as the console from now on, or a fallback the layer may keep for
    /// test images; returns the UART used, if it answers.
    /// `physical_offset` is where the loader mapped all physical memory,
    /// for a UART whose registers are memory.
    fn start_console(uart: Option<Uart>, physical_offset: u64) -> Option<Uart>;

    /// Sends `bytes` to the console, or nothing when none answered; never
    /// waits for long on a console that stopped.
    fn write_console(bytes: &[u8]);
}

/// Threads: the first frame of a new kernel thread, switching between
/// kernel threads, and entering and leaving user mode.
///
/// An architecture that runs programs keeps one list, as the `state` module of
/// `x86_64` does, of the state of a CPU that a program could use or read: set whole at boot, never from what
/// the firmware left, then changed with the process or turned off.
pub trait Context {
    /// The words a new thread's stack starts with, written from the stack
    /// pointer [`Context::initial_frame`] returns up to its `top`.
    type Frame: AsRef<[u64]>;

    /// The frame that starts a new kernel thread on the stack below `top`,
    /// calling the scheduler's thread entry with `argument`, and the stack
    /// pointer to give [`Context::switch`] once the frame is written there.
    fn initial_frame(top: u64, argument: u64) -> (Self::Frame, u64);

    /// Saves this thread's registers and stack pointer at `from` and runs
    /// the thread whose stack pointer is `to`, until another switch comes
    /// back.
    ///
    /// # Safety
    ///
    /// `from` is writable, and `to` was saved by a switch or points at a
    /// frame from [`Context::initial_frame`] written below its `top`.
    unsafe fn switch(from: *mut u64, to: u64);

    /// Runs user code at `entry` with the stack `stack` and `argument`,
    /// saving the kernel stack at `saved`; returns when
    /// [`Context::leave_user`] is called with it.
    ///
    /// # Safety
    ///
    /// Interrupts are masked, the process's page tables are loaded and
    /// `saved` stays valid until user mode is left.
    unsafe fn enter_user(saved: *mut u64, entry: u64, stack: u64, argument: u64);

    /// Leaves user mode for good, back to where [`Context::enter_user`]
    /// was called.
    ///
    /// # Safety
    ///
    /// `saved` is the kernel stack that `enter_user` saved for the thread
    /// running this call.
    unsafe fn leave_user(saved: u64) -> !;

    /// Makes `stack_top` the kernel stack that interrupts and system calls
    /// from user mode on this CPU use, for the thread about to run here.
    ///
    /// # Safety
    ///
    /// `stack_top` is zero or the stack top that `enter_user` saved for a
    /// thread that is not running, and interrupts are masked.
    unsafe fn set_kernel_stack(stack_top: u64);
}

/// The address space. Its functions are the kernel half: the pages the
/// kernel maps for itself, which every process's root shares, each for the
/// kernel only, never reachable from user mode, never executable, and not
/// global or tagged with an address space id, so loading a root drops a
/// stale translation. A process's own half is a [`Paging::Space`], which
/// [`Paging::set_root`] loads.
pub trait Paging {
    /// The page tables of one process, its own half of the address space.
    type Space: ProcessSpace<Roots = Self::Roots>;
    /// What [`Paging::set_root`] loads to run a process: its root tables.
    type Roots: Copy + core::fmt::Debug;

    /// Loads the roots of a process on this CPU, or the kernel's for `None`,
    /// with interrupts masked. Loading a process's roots also keeps what
    /// the previous process taught the branch predictors from steering it,
    /// no translation of the previous space survives, and any register that
    /// a program may load and the kernel does not save is cleared.
    fn set_root(roots: Option<Self::Roots>);

    /// Maps a frame of `allocate` at `virtual_address`, writable
    /// and cached, with the page tables missing above it from `tables`.
    /// True if a page is mapped there afterwards, this one or one that
    /// already was, which is kept; false if a table or the frame cannot be
    /// had, or a large page covers the address.
    fn map_page(
        virtual_address: u64,
        tables: impl FnMut() -> Option<u64>,
        allocate: impl FnOnce() -> Option<u64>,
    ) -> bool;

    /// Maps the page of device registers at `physical` at
    /// `virtual_address`, writable and uncached, in the strictest order the
    /// architecture has for devices. False if anything is mapped there
    /// already or a table from `tables` cannot be had.
    fn map_registers(
        virtual_address: u64,
        physical: u64,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool;

    /// Maps a page of the firmware's framebuffer at `physical` at
    /// `virtual_address`, writable, uncached and with writes combined.
    /// A CPU touches the page only once its memory types are set up, which
    /// the layer does as it starts each CPU. False if anything is mapped there
    /// already or a table from `tables` cannot be had.
    fn map_framebuffer(
        virtual_address: u64,
        physical: u64,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool;

    /// Maps `physical` read-only at `virtual_address`, unless something is
    /// mapped there; false if a table from `tables` cannot be had. KASAN
    /// maps its shadow of memory it never checks this way.
    #[cfg(kasan)]
    fn map_read_only(
        virtual_address: u64,
        physical: u64,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool;

    /// Unmaps a page of the kernel half that nothing uses any more. False
    /// if a table above it is missing or a large page covers the address.
    /// Another CPU may keep the translation until it next loads a root.
    fn unmap_page(virtual_address: u64) -> bool;

    /// Gives the kernel root a table for every top-level entry the kernel
    /// may still map something under, so every process's root shares the
    /// kernel half. Called once, before any process's root is made.
    fn share_kernel_half(tables: impl FnMut() -> Option<u64>) -> bool;

    /// Whether the running page tables map every page from `start` to `end`
    /// and the kernel itself cannot write any of them, there or through the
    /// physical window; other mappings of the same frames are not checked,
    /// and a page inside a large page counts as writable. It only reads the
    /// tables.
    fn is_read_only(start: u64, end: u64) -> bool;
}

/// How the CPU caches a mapping of physical memory.
#[derive(Debug, Clone, Copy)]
pub enum Caching {
    /// A framebuffer: uncached, with writes gathered and sent in bursts.
    WriteCombining,
    /// Device registers: every access reaches the device, in order.
    Uncached,
}

/// A process's own half of the address space: its page tables and the
/// frames they hold. Every page here is reachable from user mode, at
/// addresses below the layer's user end (`layout::USER_END`); anything
/// else is refused. A page is the space's own (its frames came from the
/// kernel's allocators, are zeroed when mapped and freed with the space)
/// or borrowed (from another space, the kernel or a device, and never
/// freed here). The kernel copies only through memory mapped write-back.
/// The allocators a method takes give frames for page tables (`tables`)
/// and for the pages themselves (`allocate`), not zeroed; `free` takes
/// back each frame the space lets go of. Methods that change a space
/// another CPU may have run refuse unless it is loaded on the running CPU,
/// and drop this CPU's stale translations of each page they change.
pub trait ProcessSpace: Sized {
    /// What [`Paging::set_root`] loads to run this space.
    type Roots;

    /// An empty space that shares the kernel half, or `None` if its roots
    /// cannot be had; what it took is given back to `free` then.
    fn new(tables: impl FnMut() -> Option<u64>, free: impl FnOnce(u64)) -> Option<Self>;

    /// Its roots, to load with [`Paging::set_root`].
    fn roots(&self) -> Self::Roots;

    /// The top-level entries in use, or `None` if the roots disagree on any
    /// of them: a check that the space is consistent.
    fn top_entries(&mut self) -> Option<usize>;

    /// Pages this space owns, its page tables apart.
    fn held(&self) -> u64;

    /// Its page tables, the roots included.
    fn tables(&self) -> u64;

    /// Large pages it has mapped.
    fn large_pages(&self) -> u64;

    /// Maps a frame of `allocate`, zeroed, at the page `address` with the
    /// given access, as the space's own, and answers its bytes for the
    /// kernel to fill. `None` if the address is not a user page, something
    /// is mapped or reserved there, or a table or the frame cannot be had.
    fn map(
        &mut self,
        address: u64,
        writable: bool,
        executable: bool,
        tables: impl FnMut() -> Option<u64>,
        allocate: impl FnOnce() -> Option<u64>,
    ) -> Option<&mut [u8]>;

    /// Makes the page at `address` read only; false if this space maps no
    /// small page of its own there. No CPU may have run the space yet.
    fn protect(&mut self, address: u64) -> bool;

    /// Maps the frames from `physical`, aligned to a large page and handed
    /// to this space, zeroed, as one writable, never executable large page
    /// of its own at `address`. False if either is not aligned, the range
    /// is not free user space, or a table cannot be had.
    fn map_large(
        &mut self,
        address: u64,
        physical: u64,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool;

    /// The `len` bytes at `address`, if every one is in a user page mapped
    /// write-back; `None` otherwise or if the buffer cannot be had.
    fn read(&self, address: u64, len: usize) -> Option<Vec<u8>>;

    /// Fills `buffer` from `address`, without allocating; false if any of
    /// it is not in a user page mapped write-back.
    fn read_into(&self, address: u64, buffer: &mut [u8]) -> bool;

    /// Copies `bytes` to `address`; false, with nothing written, if any of
    /// it is not in a writable user page mapped write-back.
    fn write(&self, address: u64, bytes: &[u8]) -> bool;

    /// Whether `end` is at most the user end and nothing is mapped or
    /// reserved from `address` to it.
    fn is_unmapped(&self, address: u64, end: u64) -> bool;

    /// Maps `size` bytes of physical memory from the page-aligned
    /// `physical` at `address`, borrowed from a device, writable and never
    /// executable. False if the range is not free user space or a table
    /// cannot be had.
    fn map_physical(
        &mut self,
        address: u64,
        physical: u64,
        size: u64,
        caching: Caching,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool;

    /// Maps `frames` at `address`, zeroed, writable and never executable;
    /// they become the space's own, released with it. False, with none
    /// taken, if the range is not free user space or a table cannot be had.
    fn map_owned(
        &mut self,
        address: u64,
        frames: &[u64],
        tables: impl FnMut() -> Option<u64>,
    ) -> bool;

    /// Maps `frames`, borrowed from another space or the kernel, at
    /// `address`, never executable; they stay their owner's. False if the
    /// range is not free user space or a table cannot be had.
    fn map_shared(
        &mut self,
        address: u64,
        frames: &[u64],
        writable: bool,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool;

    /// Unmaps borrowed pages and leaves them reserved, so that an access
    /// faults instead of reaching memory mapped there later. False, with
    /// nothing changed, unless the space is loaded here and every page is
    /// borrowed.
    fn reserve_shared(&mut self, address: u64, pages: u64) -> bool;

    /// Unmaps borrowed pages, or pages [`ProcessSpace::reserve_shared`]
    /// left reserved, so that the range can be mapped again, and frees the
    /// page tables left empty. False, with nothing changed, unless the
    /// space is loaded here and every page is borrowed or reserved.
    fn release_shared(&mut self, address: u64, pages: u64, free: impl FnMut(u64)) -> bool;

    /// Unmaps `pages` of the space's own memory from `address` and frees
    /// them and the page tables left empty; only while this space is loaded
    /// on the running CPU, and false, with nothing changed, if any of the
    /// range is not its own memory.
    fn unmap_heap(&mut self, address: u64, pages: u64, free: impl FnMut(u64)) -> bool;

    /// Frees every frame of its own and every table, once no CPU has its
    /// roots loaded; borrowed and reserved pages are left alone. Answers
    /// the frames it held and those it gave to `free`.
    fn release(self, free: impl FnMut(u64)) -> (u64, u64);
}

/// How interrupts reach the kernel: the interrupts devices send, each with
/// a number the kernel hands to the process that owns it, and the
/// interrupts the kernel sends between CPUs. A claimed number is never the
/// timer's, [`InterruptController::wake_cpu`]'s, a spurious one or an
/// exception's, and has one owner at a time; a claim lasts until reboot.
pub trait InterruptController {
    /// Claims an interrupt for process `owner` and answers the message
    /// `device` writes to raise it, with the interrupt's number; `None`,
    /// with nothing claimed, if none is free or remapping cannot take it.
    /// Under interrupt remapping the message raises only the claimed
    /// interrupt, and only from `device`; without it, any device that can
    /// write the message can raise any interrupt.
    fn claim_message(device: &Pci, owner: u32) -> Option<Message>;

    /// Whether interrupt `interrupt` arrived since the last call, clearing
    /// it; false for a number never claimed. The layer acknowledges each
    /// interrupt and wakes its owner as it arrives, so one raised again
    /// before this call is seen once, and a level-triggered line still
    /// asserted arrives again. Spurious interrupts are never seen here.
    fn take_interrupt(interrupt: u32) -> bool;

    /// Interrupts `cpu` so that, if it is halted, it looks for a ready
    /// thread now instead of at its next timer tick or the end of its rest. Does nothing for a CPU
    /// the layer has not brought up or that does not exist.
    fn wake_cpu(cpu: usize);
}

/// The IOMMUs that hold each device's DMA to the memory the kernel maps for
/// it. Finding and starting the units is still a layer function
/// (`docs/debt.md`).
pub trait Iommu {
    /// One unit's translation, working on the registers and frames of the
    /// unit the kernel found.
    type Engine: DeviceIsolation;
}

/// One IOMMU unit's translation of device DMA. A device is named by a
/// requester ID (`source`), and its DMA reaches only the pages mapped for
/// it. A change is in force, with no stale translation left in the unit,
/// when the call returns `Ok`. A refused call may be retried: `Ok` on a
/// later call means the change is then in force.
pub trait DeviceIsolation {
    /// Why the unit refused a change.
    type Error: core::fmt::Debug;

    /// Gives `source` its own domain with an empty table, so that its DMA is
    /// blocked until [`DeviceIsolation::map`]; `Ok` with nothing changed if
    /// it has one already. Refused if the unit has no domain left, or if
    /// `source` is a requester ID another device's domain already holds.
    fn attach(&mut self, unit: &mut Unit, source: u16) -> Result<(), Self::Error>;

    /// Translates through the unit's own tables, which block every device not
    /// attached, and drops what the unit cached before; `Ok` once it does.
    fn enable(&mut self, unit: &mut Unit) -> Result<(), Self::Error>;

    /// Lets `source` read and write `frames`, each 4 KiB, as pages in a row
    /// from device address `address`, replacing what those addresses
    /// translated to. Refused if `source` has no domain, if any address is
    /// not page-aligned, or if the range leaves the unit's address width or
    /// a frame is past those a page entry can name. Refused for want of memory, any
    /// page of the range may translate to its old frame or its new one until
    /// [`DeviceIsolation::clear`] returns `Ok`, so neither may be reused.
    fn map(
        &mut self,
        unit: &mut Unit,
        source: u16,
        address: u64,
        frames: &[u64],
    ) -> Result<(), Self::Error>;

    /// The requester IDs that the firmware's tables say `source`'s DMA may
    /// carry, beside its own and those of the bridges above it.
    fn firmware_aliases(&self, source: u16) -> Vec<u16>;

    /// Points `alias`, another requester ID `source`'s DMA may carry, at
    /// `source`'s domain; `Ok` if it already is. Refused if `source` has no
    /// domain or if another device's domain holds `alias`.
    fn alias(&mut self, unit: &mut Unit, source: u16, alias: u16) -> Result<(), Self::Error>;

    /// Points `source`, and its aliases, at a fresh empty table, so that its
    /// DMA is blocked again, and frees every table [`DeviceIsolation::map`]
    /// added; `Ok` if it has no domain. Refused, `source` may still reach
    /// every page it was mapped, so none of them may be reused.
    fn clear(&mut self, unit: &mut Unit, source: u16) -> Result<(), Self::Error>;

    /// The requester ID, as the unit saw it, and the address of the next
    /// request the unit blocked, taken from the unit's log; `None` if there
    /// is none. A blocked interrupt may be reported at the address
    /// interrupts are written to.
    fn fault(&mut self, unit: &mut Unit) -> Option<(u16, u64)>;

    /// Whether `fault`, as [`DeviceIsolation::fault`] gave it, is the one a
    /// blocked write by `source` to `address` raises on this unit. A unit
    /// that logs no address matches on `source` alone.
    fn is_fault_at(&self, fault: Option<(u16, u64)>, source: u16, address: u64) -> bool;

    /// Whether devices behind the unit may need memory regions the firmware
    /// reserves for them, which the kernel does not map yet.
    fn needs_reserved_regions(&self) -> bool;
}

/// What the machine's chipset keeps for itself, and the paths older
/// devices still use: wired interrupt lines and I/O ports. Reading the
/// firmware's routing of those lines is still a layer function until boot
/// information reaches the layer in one form for every architecture.
pub trait Chipset {
    /// The physical space the chipset keeps for its own registers, some of
    /// them not known one by one; empty where there is none. The kernel
    /// gives out nothing there but a TPM's registers the firmware names.
    fn chipset_space() -> Vec<(u64, u64)>;

    /// Every physical range where an access could raise an interrupt: the
    /// whole window interrupt messages are written to, and the registers of
    /// every interrupt controller and of every timer that sends interrupt
    /// messages itself, those the kernel leaves out too. It holds
    /// [`Chipset::interrupt_controller_registers`]. The kernel lets no
    /// process map any of it.
    fn interrupt_ranges() -> Vec<(u64, u64)>;

    /// The registers of the interrupt controllers the kernel drives. The
    /// kernel keeps every other unit it drives, such as an IOMMU, off them.
    fn interrupt_controller_registers() -> Vec<(u64, u64)>;

    /// Routes wired interrupt line `line`, as the firmware numbers the
    /// machine's legacy lines, to an interrupt `owner` takes with
    /// [`InterruptController::take_interrupt`]. The interrupt is numbered
    /// as [`InterruptController::claim_message`]'s are, has one owner, and
    /// stays routed until reboot; under interrupt remapping only the line's
    /// controller can raise it. Its trigger and polarity are the firmware's,
    /// so a level-triggered line keeps arriving until its owner quiets the
    /// device. A line is routed once: `None`, with nothing claimed, for a
    /// line already routed, one no controller serves, or with no free
    /// interrupt. The kernel calls it only while it boots.
    fn route_legacy_line(line: u8, owner: u32) -> Option<u32>;

    /// Reads an I/O port a process's ports handle allows. The kernel grants
    /// no such handle on a machine whose firmware names no port-based
    /// device.
    fn read_port(port: GrantedPort) -> u32;

    /// Writes the low bytes of `value`, as many as the access is wide, to an
    /// I/O port a process's ports handle allows.
    fn write_port(port: GrantedPort, value: u32);
}
