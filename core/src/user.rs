//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

use adkos_kernel::{logged, say};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use adkos_elf::{Executable, Machine};
use adkos_iommu::bus::reaches;
use adkos_kernel::process::{
    CONFIG_BYTES, CallQueue, Error, GrantedPort, Image, Outcome, Pci, Stats, UserAccess,
    answer_alone,
};
use adkos_kernel::random::Pool;
use adkos_kernel::{Cause, Killed, Use, UserOutcome, UserRun};

use crate::arch::layout::KERNEL_HALF;
use crate::arch::{
    self, AddressSpace, Arch, Caching, Chipset, Context, Cpu, InterruptController, LARGE, MAX_CPUS,
    PAGE, Paging, ProcessSpace, Timer,
};
use crate::console::Serial;
use crate::scheduler::{self, UserThread};
use crate::sync::{SpinLock, SpinLocks};

const CODE_START: u64 = 1 << 32;
const STACK_START: u64 = 1 << 46;
const MAX_IMAGE: u64 = 1 << 32;
const REGION_PAGES: u64 = (STACK_START - CODE_START - MAX_IMAGE) / PAGE;
const STACK_PAGES: u64 = adkos_kernel::process::USER_STACK_PAGES;
const _: () = assert!(LARGE / PAGE == adkos_kernel::LARGE_FRAMES as u64);
const _: () = assert!(Machine::X86_64.page_size().get() == PAGE);

/// The kernel's records, each process behind a spin lock of its own.
pub type System = adkos_kernel::process::System<SpinLocks>;

pub static SYSTEM: SpinLock<System> = SpinLock::new(System::new());
pub static OUTPUT: SpinLock<()> = SpinLock::new(());
/// Whether system calls count the cycles they wait for and hold
/// [`SYSTEM`], which a `selftest` boot turns on for its report.
pub static TIME_LOCK: AtomicBool = AtomicBool::new(false);
static LOCK_TIMES: adkos_kernel::LockTimes = adkos_kernel::LockTimes::new();

/// The calls counted since the last call, and how their cycles spread;
/// `None` unless [`TIME_LOCK`] is on.
pub fn take_lock_cycles() -> Option<adkos_kernel::LockCycles> {
    TIME_LOCK.load(Ordering::Relaxed).then(|| LOCK_TIMES.take())
}

/// Adds a thread that a CPU ran `cycles` after it was woken, on the CPU
/// that woke it when `same_cpu`.
pub fn count_wake(cycles: u64, same_cpu: bool) {
    LOCK_TIMES.count_wake(cycles, same_cpu);
}

/// Where a timed call stands as it asks for [`SYSTEM`]: its CPU, the heap
/// allocations made there and the cycle counter. Interrupts stay off until
/// [`count_call`], so the call stays on its CPU and only it allocates there.
fn call_start() -> (usize, u64, u64) {
    let cpu = Arch::cpu();
    (cpu, crate::heap::allocations(cpu), Arch::timestamp())
}

/// Adds a call that started at `start`, got the lock at `got` and let it
/// go at `released`, in cycles, with the allocations made since `start`.
fn count_call((cpu, allocations, asked): (usize, u64, u64), got: u64, released: u64) {
    let allocations = crate::heap::allocations(cpu).wrapping_sub(allocations);
    LOCK_TIMES.count(
        got.wrapping_sub(asked),
        released.wrapping_sub(got),
        allocations,
    );
}

struct Access<'a> {
    space: &'a mut AddressSpace,
    device: Option<Pci>,
    events: Events,
    woke: bool,
}

impl Access<'_> {
    /// Backs `address` with one large page when the CPU and free memory allow it.
    fn map_large(&mut self, address: u64) -> bool {
        let Some(physical) = crate::allocate_large() else {
            return false;
        };
        let mapped = self
            .space
            .map_large(address, physical, crate::allocate_table);
        if !mapped {
            for page in (0..LARGE).step_by(PAGE as usize) {
                crate::free_frame(physical.saturating_add(page));
            }
        }
        mapped
    }
}

impl UserAccess for Access<'_> {
    const USER_END: u64 = crate::arch::layout::USER_END;

    fn own_calls(&self) -> Range<u64> {
        crate::arch::OWN_CALLS
    }

    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        self.space.read(address, len)
    }

    fn read_into(&mut self, address: u64, buffer: &mut [u8]) -> bool {
        self.space.read_into(address, buffer)
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        self.space.write(address, bytes)
    }

    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64> {
        crate::screen::release(physical, size, Arch::unmap_page);
        self.map_physical(physical, size, Caching::WriteCombining)
    }

    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64> {
        self.map_physical(physical, size, Caching::Uncached)
    }

    fn map_memory(
        &mut self,
        pages: u64,
        last: u64,
        device: Option<Pci>,
    ) -> Result<(u64, u64), bool> {
        let confined = device.is_some_and(|pci| !crate::iommu::unconfined(&pci));
        let reached = |first: Option<u64>| first.is_some_and(|first| reaches(first, pages, last));
        let next = device.and_then(|pci| crate::iommu::next_address(&pci, pages));
        if confined && !reached(next) {
            return Err(false);
        }
        let frames = dma_frames(pages, confined).ok_or(false)?;
        if !confined && !reached(frames.first().copied()) {
            frames.into_iter().for_each(crate::free_frame);
            return Err(false);
        }
        let align = if pages == LARGE / PAGE { LARGE } else { PAGE };
        let mapped = (0..8)
            .filter_map(|_| random_page(CODE_START))
            .map(|start| start.next_multiple_of(align))
            .find(|&address| {
                self.space
                    .map_owned(address, &frames, crate::allocate_table)
            });
        let Some(address) = mapped else {
            frames.into_iter().for_each(crate::free_frame);
            return Err(false);
        };
        let mut bus = frames.first().copied().ok_or(false)?;
        if let Some(pci) = device {
            bus = crate::iommu::map(&pci, &frames, confined).ok_or(true)?;
            if crate::iommu::allows_dma(&pci) {
                bus_master(&pci, true);
            }
        }
        Ok((address, bus))
    }

    fn map_heap(&mut self, pages: u64, place: Option<u64>) -> Option<u64> {
        let size = pages.checked_mul(PAGE)?;
        let align = if size >= LARGE { LARGE } else { PAGE };
        let free = |start: u64| {
            let end = start.checked_add(size)?;
            self.space.is_unmapped(start, end).then_some((start, end))
        };
        let (start, end) = match place {
            Some(start) => free(start)?,
            None => (0..8)
                .filter_map(|_| random_page(CODE_START))
                .map(|start| start.next_multiple_of(align))
                .find_map(free)?,
        };
        let mut address = start;
        while address < end {
            let room = end.saturating_sub(address);
            if address.is_multiple_of(LARGE) && room >= LARGE && self.map_large(address) {
                address = address.saturating_add(LARGE);
            } else if self
                .space
                .map(
                    address,
                    true,
                    false,
                    crate::allocate_table,
                    crate::allocate_frame,
                )
                .is_some()
            {
                address = address.saturating_add(PAGE);
            } else {
                let mapped = address.saturating_sub(start) / PAGE;
                self.space.unmap_heap(start, mapped, crate::free_frame);
                return None;
            }
        }
        Some(start)
    }

    fn port_in(&mut self, port: GrantedPort) -> u32 {
        Arch::read_port(port)
    }

    fn port_out(&mut self, port: GrantedPort, value: u32) {
        Arch::write_port(port, value);
    }

    fn console(&mut self, process: u32, bytes: &[u8]) {
        let output = &mut self.events.output;
        make_room(
            output,
            CONSOLE_PREFIX.saturating_add(bytes.len()).saturating_add(1),
        );
        logged(write!(output, "adkos: process {process} says "));
        output.extend(bytes.iter().map(|&byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                char::from(byte)
            } else {
                '?'
            }
        }));
        output.push('\n');
    }

    fn log(&mut self, offset: u64, len: usize) -> Vec<u8> {
        crate::log::read(offset, len)
    }

    fn audit(&mut self, event: fmt::Arguments<'_>) {
        let line = alloc::format!("adkos: audit {event}\n");
        make_room(&mut self.events.output, line.len());
        self.events.output.push_str(&line);
    }

    fn stats(&mut self) -> Stats {
        let free = crate::free_frames();
        Stats {
            free_kib: free.kib(),
            available: free.available(),
            ticks: crate::clock() / crate::pc::MILLISECONDS_PER_TICK,
            wakes: scheduler::wakes(),
            usage: Arch::usage(),
            cpus: Arch::ticking_cpus(),
        }
    }

    fn clock(&mut self) -> u64 {
        crate::clock()
    }

    fn interrupted(&mut self, interrupt: u32) -> bool {
        Arch::take_interrupt(interrupt)
    }

    fn share(&mut self, pages: u64) -> Option<Vec<u64>> {
        let frames = scattered(pages)?;
        frames.iter().copied().for_each(arch::clear_frame);
        Some(frames)
    }

    fn start(&mut self, id: u32, image: Image, argument: u64) -> bool {
        spawn(id, image, argument)
    }

    fn map_shared(&mut self, frames: &[u64], writable: bool) -> Option<u64> {
        (0..8)
            .filter_map(|_| random_page(CODE_START))
            .find(|&address| {
                self.space
                    .map_shared(address, frames, writable, crate::allocate_table)
            })
    }

    fn unmap_heap(&mut self, address: u64, pages: u64) -> bool {
        let freed = &mut self.events.freed;
        self.space
            .unmap_heap(address, pages, |frame| freed.push(frame))
    }

    fn reserve_shared(&mut self, address: u64, pages: u64) -> bool {
        self.space.reserve_shared(address, pages)
    }

    fn release_shared(&mut self, address: u64, pages: u64) -> bool {
        self.space.release_shared(address, pages, crate::free_frame)
    }

    fn write_frame(&mut self, physical: u64, offset: u64, bytes: &[u8]) {
        arch::write_frame(physical, offset, bytes);
    }

    fn held(&mut self) -> u64 {
        self.space.held()
    }

    fn tables(&mut self) -> u64 {
        let tables = self.device.map_or(0, |pci| crate::iommu::tables(&pci));
        self.space.tables().saturating_add(tables)
    }

    fn entropy(&mut self, pool: &mut Pool) {
        crate::entropy::feed(pool);
    }

    fn blocked_dma(&mut self, device: Pci) -> Result<Option<u64>, Error> {
        crate::iommu::blocked_dma(&device)
    }

    fn device_config(&mut self, device: Pci) -> [u8; CONFIG_BYTES] {
        let source = crate::iommu::source(&device);
        let mut bytes = [0; CONFIG_BYTES];
        for (offset, dword) in (0..).step_by(4).zip(bytes.as_chunks_mut::<4>().0) {
            *dword = crate::pci::read(source, offset).to_le_bytes();
        }
        bytes
    }
}

impl Access<'_> {
    fn map_physical(&mut self, physical: u64, size: u64, caching: Caching) -> Option<u64> {
        (0..8)
            .filter_map(|_| random_page(CODE_START))
            .find(|&address| {
                self.space
                    .map_physical(address, physical, size, caching, crate::allocate_table)
            })
    }
}

struct Session<'a> {
    id: u32,
    space: &'a mut AddressSpace,
    device: Option<Pci>,
    queue: CallQueue,
    outcome: Option<UserOutcome>,
}

/// `pages` frames from anywhere, not cleared, or none.
fn scattered(pages: u64) -> Option<Vec<u64>> {
    let mut frames = Vec::with_capacity(usize::try_from(pages).ok()?);
    for _ in 0..pages {
        let Some(frame) = crate::allocate_frame() else {
            frames.into_iter().for_each(crate::free_frame);
            return None;
        };
        frames.push(frame);
    }
    Some(frames)
}

/// The frames of a DMA buffer, not cleared. For a device `confined` to the
/// addresses its domain translates, which put them in a row, they lie
/// anywhere, and a debug build turns them around, so that no driver works
/// only because they lay in a row in memory. Any other device needs them so.
/// Those of a large page are one, if one is free. In a row, they cross no
/// multiple of their size rounded up to a power of two, as the addresses of a
/// domain do not either.
fn dma_frames(pages: u64, confined: bool) -> Option<Vec<u64>> {
    let run = if pages == LARGE / PAGE {
        crate::allocate_large()
    } else if confined {
        None
    } else {
        crate::allocate_contiguous(u32::try_from(pages).ok()?, Use::Program)
    };
    if run.is_none() && confined {
        let mut frames = scattered(pages)?;
        if cfg!(debug_assertions) {
            frames.reverse();
        }
        return Some(frames);
    }
    let first = run?;
    let frame = |page: u64| first.saturating_add(page.saturating_mul(PAGE));
    Some((0..pages).map(frame).collect())
}

/// A random page of the region from `start`, or `None` without randomness.
fn random_page(start: u64) -> Option<u64> {
    let page = crate::entropy::layout_word()? % REGION_PAGES;
    Some(start.saturating_add(page.saturating_mul(PAGE)))
}

/// How many words of a thread's stack are wiped once its program ended: more
/// than the program's system calls and interrupts use of it.
const RUN_STACK: usize = 4 * 1024 * crate::STACK_SCALE;

pub fn spawn(id: u32, image: Image, argument: u64) -> bool {
    scheduler::spawn(Box::new(move |_| {
        loop {
            let run = run(id, image.bytes(), argument);
            adkos_kernel::wipe_stack::<RUN_STACK>();
            if let Some((refused, free)) = crate::refusal() {
                let _guard = OUTPUT.lock();
                say!(
                    Serial::console(),
                    "adkos: memory of no program={free} KiB refused={refused}"
                );
            }
            let mut events = Events::borrow();
            let (restart, testing) = {
                let mut system = SYSTEM.lock();
                let restart = system.restart(id, run.outcome.is_none() || killed(&run));
                events.gather(&mut system);
                (restart, system.testing())
            };
            events.apply();
            if let Some((attempt, attempts)) = restart {
                report(id, &run, testing);
                let _guard = OUTPUT.lock();
                say!(
                    Serial::console(),
                    "adkos: process {id} restarted {attempt} of {attempts}"
                );
                continue;
            }
            events = Events::borrow();
            let finished = {
                let mut system = SYSTEM.lock();
                let finished = system.finish(id, run);
                events.gather(&mut system);
                finished
            };
            events.apply();
            if !finished {
                report(id, &run, testing);
            }
            return;
        }
    }))
}

fn report(id: u32, run: &UserRun, testing: bool) {
    let _guard = OUTPUT.lock();
    logged(run.report(id, testing, &mut Serial::console()));
}

fn bus_master(pci: &adkos_kernel::process::Pci, on: bool) {
    adkos_kernel::pci::bus_master(
        pci,
        on,
        |address| crate::pci::read((address >> 8) as u16, (address & 0xfc) as u16),
        |address, value| crate::pci::write((address >> 8) as u16, (address & 0xfc) as u16, value),
    );
}

#[inline(never)]
fn run(id: u32, image: &[u8], argument: u64) -> UserRun {
    let executable = Executable::parse(image, Machine::X86_64)
        .ok()
        .filter(Executable::relocatable);
    crate::entropy::refresh();
    let layout = random_page(CODE_START).zip(random_page(STACK_START));
    let Some((code, stack)) = layout else {
        let _guard = OUTPUT.lock();
        say!(
            Serial::console(),
            "adkos: process {id} no randomness for its layout"
        );
        return UserRun::default();
    };
    let size = executable.map_or(0, |executable| executable.span().1);
    let mut run = UserRun {
        code,
        size,
        stack,
        outcome: None,
        frames: 0,
        released: 0,
    };
    let Some(mut space) = AddressSpace::new(crate::allocate_table, crate::free_frame) else {
        return run;
    };
    let loaded = executable.is_some_and(|executable| load(&mut space, &executable, code))
        && (0..STACK_PAGES).all(|page| {
            space
                .map(
                    stack.saturating_add(page.saturating_mul(PAGE)),
                    true,
                    false,
                    crate::allocate_table,
                    crate::allocate_frame,
                )
                .is_some()
        });
    let device = SYSTEM.lock().device(id);
    let admitted = loaded && SYSTEM.lock().admit(id, space.held(), space.tables());
    if let (true, Some(executable)) = (admitted, executable) {
        let roots = space.roots();
        let mut session = Session {
            id,
            space: &mut space,
            device,
            queue: CallQueue::default(),
            outcome: None,
        };
        let top = stack.saturating_add(STACK_PAGES * PAGE).saturating_sub(8);
        enter(
            &mut session,
            roots,
            code.saturating_add(executable.entry()),
            top,
            argument,
        );
        run.outcome = session.outcome;
    }
    let cleared = device.is_none_or(|pci| {
        bus_master(&pci, false);
        crate::iommu::clear(&pci)
    });
    if space.large_pages() > 0 && SYSTEM.lock().testing() {
        let _guard = OUTPUT.lock();
        say!(
            Serial::console(),
            "adkos: process {id} large-pages={}",
            space.large_pages()
        );
    }
    if space.top_entries().is_none() {
        let _guard = OUTPUT.lock();
        say!(
            Serial::console(),
            "adkos: process {id} user root differs from its root"
        );
    }
    let reachable = if !cleared {
        Some("iommu could not clear its domain")
    } else if killed(&run) && device.is_some_and(|pci| crate::iommu::unconfined(&pci)) {
        Some("no iommu holds its device back")
    } else {
        None
    };
    if let Some(why) = reachable {
        (run.frames, _) = space.release(|_| {});
        let _guard = OUTPUT.lock();
        say!(
            Serial::console(),
            "adkos: process {id} keeps its frames: {why}"
        );
    } else {
        (run.frames, run.released) = space.release(crate::free_frame);
    }
    run
}

/// Whether the run may be followed by another, whose device gets bus mastering
/// back.
const fn killed(run: &UserRun) -> bool {
    matches!(run.outcome, Some(UserOutcome::Killed(_)))
}

/// Maps a page at each end of one top-level entry, 512 GiB of address space,
/// writes past the first, which must copy nothing, makes it read only, which
/// a copy must respect and a page of the kernel must refuse, and unmaps both
/// in turn, then maps a borrowed page there, copies into it, maps it uncached
/// as a device page that a copy must refuse, then reserves and releases it.
/// The entry must stay until the last page is gone, the user root must match
/// the root below the kernel half throughout, and every frame must come back.
pub fn check_page_tables() -> bool {
    const TOP: u64 = 1 << 39;
    let pages = [TOP, 2 * TOP - PAGE];
    let before = crate::free_frames();
    let Some(mut space) = AddressSpace::new(crate::allocate_table, crate::free_frame) else {
        return false;
    };
    let mapped = pages.iter().all(|&page| {
        space
            .map(
                page,
                true,
                false,
                crate::allocate_table,
                crate::allocate_frame,
            )
            .is_some()
    });
    let past_the_end = space
        .map(
            crate::arch::layout::USER_END,
            true,
            false,
            crate::allocate_table,
            crate::allocate_frame,
        )
        .is_some();
    let kernel = &raw const OUTPUT as usize as u64;
    let mut kept = [7];
    let protected = !space.write(TOP + PAGE - 1, &[1, 1])
        && space.read_into(TOP + PAGE - 1, &mut kept)
        && kept == [0]
        && space.write(TOP, &[0])
        && space.protect(TOP)
        && !space.write(TOP, &[0])
        && !space.protect(TOP + PAGE)
        && !space.protect(kernel & !(PAGE - 1));
    let top = space.top_entries();
    let interrupts = Arch::disable_interrupts();
    Arch::set_root(Some(space.roots()));
    let tops = pages.map(|page| {
        let unmapped = space.unmap_heap(page, 1, crate::free_frame);
        space.top_entries().filter(|_| unmapped)
    });
    let borrowed = crate::allocate_frame();
    let shared = borrowed.is_some_and(|frame| {
        space.map_shared(TOP, &[frame], true, crate::allocate_table)
            && space.write(TOP, &[0])
            && space.release_shared(TOP, 1, crate::free_frame)
            && space.map_physical(TOP, frame, PAGE, Caching::Uncached, crate::allocate_table)
            && !space.write(TOP, &[0])
            && space.release_shared(TOP, 1, crate::free_frame)
            && space.map_shared(TOP, &[frame], true, crate::allocate_table)
            && space.reserve_shared(TOP, 1)
            && space.top_entries() == Some(1)
            && space.release_shared(TOP, 1, crate::free_frame)
            && space.top_entries() == Some(0)
    });
    Arch::set_root(None);
    Arch::restore_interrupts(interrupts);
    if let Some(frame) = borrowed {
        crate::free_frame(frame);
    }
    let (held, released) = space.release(crate::free_frame);
    mapped
        && !past_the_end
        && protected
        && shared
        && top == Some(1)
        && tops == [Some(1), Some(0)]
        && held == released
        && crate::free_frames() == before
}

/// Pages that `image` spans once [`load`] maps it, its zeroed data included;
/// 0 if it is not a program this kernel runs.
pub fn image_pages(image: &[u8]) -> u64 {
    Executable::parse(image, Machine::X86_64)
        .ok()
        .filter(Executable::relocatable)
        .map_or(0, |executable| {
            let (start, end) = executable.span();
            end.div_ceil(PAGE).saturating_sub(start / PAGE)
        })
}

fn load(space: &mut AddressSpace, executable: &Executable<'_>, base: u64) -> bool {
    let (_, end) = executable.span();
    if end > MAX_IMAGE {
        return false;
    }
    for segment in executable.segments() {
        let start = base.saturating_add(segment.address);
        let first = start.saturating_sub(start % PAGE);
        let data_end = start.saturating_add(segment.data.len() as u64);
        for page in (first..base.saturating_add(segment.end())).step_by(PAGE as usize) {
            let Some(bytes) = space.map(
                page,
                segment.writable,
                segment.executable,
                crate::allocate_table,
                crate::allocate_frame,
            ) else {
                return false;
            };
            let (from, to) = (start.max(page), data_end.min(page.saturating_add(PAGE)));
            if from < to {
                let within = |origin: u64| {
                    from.saturating_sub(origin) as usize..to.saturating_sub(origin) as usize
                };
                let (Some(target), Some(source)) =
                    (bytes.get_mut(within(page)), segment.data.get(within(start)))
                else {
                    return false;
                };
                target.copy_from_slice(source);
            }
        }
    }
    let relocated = executable.relocations().all(|(offset, addend)| {
        base.checked_add(offset)
            .is_some_and(|at| space.write(at, &(base.wrapping_add(addend)).to_le_bytes()))
    });
    relocated && protect_relocated(space, executable, base)
}

/// Makes the pages the image wants read only once it is relocated so. A page
/// the image does not map refuses it.
fn protect_relocated(space: &mut AddressSpace, executable: &Executable<'_>, base: u64) -> bool {
    executable.read_only_pages().all(|page| {
        base.checked_add(page)
            .is_some_and(|page| space.protect(page))
    })
}

/// Runs the thread in user mode until it leaves. Leaving user mode returns
/// here past the system call's frames, so under KASAN their redzones are
/// forgotten.
fn enter(session: &mut Session<'_>, roots: arch::Roots, entry: u64, stack: u64, argument: u64) {
    let interrupts = Arch::disable_interrupts();
    scheduler::set_user(Some(UserThread {
        roots,
        kernel_stack: 0,
        session: core::ptr::from_mut(session).cast(),
    }));
    Arch::set_root(Some(roots));
    if let Some(user) = scheduler::user() {
        // SAFETY: interrupts are disabled, the process root is loaded and the thread's user state outlives user mode.
        unsafe { Arch::enter_user(&raw mut (*user).kernel_stack, entry, stack, argument) };
        #[cfg(kasan)]
        crate::kasan::forget_dead_frames();
    }
    scheduler::set_user(None);
    Arch::set_root(None);
    Arch::restore_interrupts(interrupts);
}

fn leave(user: *mut UserThread, outcome: UserOutcome) -> ! {
    // SAFETY: the session and saved kernel stack belong to the thread that entered user mode, which is the one running here.
    unsafe {
        (*(*user).session.cast::<Session<'_>>()).outcome = Some(outcome);
        Arch::leave_user((*user).kernel_stack)
    }
}

pub extern "sysv64" fn dispatch(
    number: u64,
    first: u64,
    second: u64,
    third: u64,
    fourth: u64,
) -> u64 {
    let Some(user) = scheduler::user() else {
        Arch::halt()
    };
    stop_if_killed();
    // SAFETY: the session lives on the kernel stack of this thread until it leaves user mode.
    let session = unsafe { &mut *(*user).session.cast::<Session<'_>>() };
    let mut access = Access {
        space: session.space,
        device: session.device,
        events: Events::EMPTY,
        woke: false,
    };
    let id = session.id;
    loop {
        let outcome = session.queue.enter(
            &mut access,
            number,
            [first, second, third, fourth],
            |access, number, arguments| run_call(id, access, number, arguments),
        );
        return match outcome {
            Outcome::Return(value) => {
                scheduler::returning(access.woke);
                value
            }
            Outcome::Yield => {
                scheduler::yield_now();
                0
            }
            Outcome::Block(deadline) => {
                scheduler::block(id, deadline);
                continue;
            }
            Outcome::Exit(code) => leave(user, UserOutcome::Exited(code)),
            Outcome::Killed => leave(user, KILLED),
        };
    }
}

/// Runs one call that process `id` submitted, under [`SYSTEM`] unless the
/// call needs nothing from it, no process is to be stopped and nothing that
/// expires is due or left to unmap: the calls made under it take care of
/// those. The call is answered before that check, so `clock` never gives a
/// time past a deadline that has not been applied.
fn run_call(id: u32, access: &mut Access<'_>, number: u64, arguments: [u64; 4]) -> Outcome {
    if let Some(outcome) = answer_alone(access, number, &arguments)
        && !KILLING.load(Ordering::Relaxed)
        && !unmapping_due()
    {
        return outcome;
    }
    access.events = Events::borrow();
    let start = TIME_LOCK.load(Ordering::Relaxed).then(call_start);
    let (outcome, got) = {
        let mut system = SYSTEM.lock();
        let got = if start.is_some() {
            Arch::timestamp()
        } else {
            0
        };
        let outcome = system.run(id, access, number, arguments);
        access.events.gather(&mut system);
        (outcome, got)
    };
    let released = Arch::timestamp();
    access.woke |= access.events.apply();
    if let Some(start) = start {
        count_call(start, got, released);
    }
    outcome
}

/// What a call leaves to do once [`SYSTEM`] is let go: processes to wake,
/// frames to free and console output. Each CPU keeps its own in
/// [`EVENTS`], so once warm a call reuses their room instead of allocating.
struct Events {
    wakes: Vec<u32>,
    freed: Vec<u64>,
    output: String,
}

/// How many entries, or output bytes, each of a CPU's lists keeps room for
/// between calls, so that one large exit does not hold memory until reboot.
const KEPT_EVENTS: usize = 256;
/// The longest prefix of a program's console line, `adkos: process <u32> says `.
const CONSOLE_PREFIX: usize = 31;

/// Makes room in `output` for `needed` more bytes. A string that grows by
/// itself frees its old block unwiped, which would leave a copy of the
/// lines it holds, a shown secret among them, in the kernel's heap.
fn make_room(output: &mut String, needed: usize) {
    if output.capacity().saturating_sub(output.len()) >= needed {
        return;
    }
    let room = output.len().saturating_add(needed).max(KEPT_EVENTS);
    let mut grown = String::with_capacity(room);
    grown.push_str(output);
    zeroize::Zeroize::zeroize(output);
    *output = grown;
}

static EVENTS: [SpinLock<Events>; MAX_CPUS] = [const { SpinLock::new(Events::EMPTY) }; MAX_CPUS];

impl Events {
    const EMPTY: Self = Self {
        wakes: Vec::new(),
        freed: Vec::new(),
        output: String::new(),
    };

    /// This CPU's lists, empty, taken out of [`EVENTS`] until
    /// [`Self::apply`] gives them back. The slot only ever holds empty
    /// lists, so a borrow that finds it taken, or a give-back on another
    /// CPU, only loses room, never an event.
    fn borrow() -> Self {
        EVENTS.get(Arch::cpu()).map_or(Self::EMPTY, |events| {
            core::mem::replace(&mut *events.lock(), Self::EMPTY)
        })
    }

    fn gather(&mut self, system: &mut System) {
        KILLING.store(system.killing(), Ordering::Relaxed);
        REVOKING.store(system.revoking(), Ordering::Relaxed);
        EXPIRY.store(system.expiry(), Ordering::Release);
        system.move_events(&mut self.wakes, &mut self.freed);
    }

    /// Wakes, frees and writes what [`Self::gather`] and the call left,
    /// then gives the emptied lists to the CPU it runs on, whose own are
    /// dropped if it held any; says whether it woke anyone.
    fn apply(&mut self) -> bool {
        let woke = !self.wakes.is_empty();
        for id in self.wakes.drain(..) {
            scheduler::wake(id);
        }
        for frame in self.freed.drain(..) {
            crate::free_frame(frame);
        }
        if !self.output.is_empty() {
            let guard = OUTPUT.lock();
            logged(Serial::console().write_str(&self.output));
            drop(guard);
            zeroize::Zeroize::zeroize(&mut self.output);
        }
        self.wakes.shrink_to(KEPT_EVENTS);
        self.freed.shrink_to(KEPT_EVENTS);
        self.output.shrink_to(KEPT_EVENTS);
        if let Some(events) = EVENTS.get(Arch::cpu()) {
            *events.lock() = core::mem::replace(self, Self::EMPTY);
        }
        woke
    }
}

const PAGE_PRESENT: u64 = 1;
const KILLED: UserOutcome = UserOutcome::Killed(Killed {
    cause: Cause::Stopped,
    fault: "killed",
    code: 0,
    at: None,
    address: None,
});

static KILLING: AtomicBool = AtomicBool::new(false);
static REVOKING: AtomicBool = AtomicBool::new(false);
static EXPIRY: AtomicU64 = AtomicU64::new(u64::MAX);

/// Whether a process has expired mappings to close, or a handle or mapping
/// has reached its expiry. The clock is read only when something expires.
/// Whoever reads an expiry also sees the mappings that applying the one
/// before it left to close.
fn unmapping_due() -> bool {
    let expiry = EXPIRY.load(Ordering::Acquire);
    REVOKING.load(Ordering::Relaxed) || (expiry != u64::MAX && crate::clock() >= expiry)
}

pub fn unmap_expired() {
    if !unmapping_due() {
        return;
    }
    if let Some(user) = scheduler::user() {
        // SAFETY: the session lives on the kernel stack of this thread until it leaves user mode, and the thread is interrupted in user mode, so nothing else borrows it.
        let session = unsafe { &mut *(*user).session.cast::<Session<'_>>() };
        let mut access = Access {
            space: session.space,
            device: session.device,
            events: Events::borrow(),
            woke: false,
        };
        {
            let mut system = SYSTEM.lock();
            system.tick(session.id, &mut access);
            access.events.gather(&mut system);
        }
        access.events.apply();
    }
}

pub fn stop_if_killed() {
    if !KILLING.load(Ordering::Relaxed) {
        return;
    }
    if let Some(user) = scheduler::user() {
        // SAFETY: the session lives on the kernel stack of this thread until it leaves user mode.
        let id = unsafe { (*(*user).session.cast::<Session<'_>>()).id };
        if SYSTEM.lock().doomed(id) {
            leave(user, KILLED);
        }
    }
}

/// Ends the program this thread runs, which raised an exception. The code
/// of a page fault does not tell which addresses of the kernel are in use.
pub fn kill(mut killed: Killed) {
    let kernel = killed.address.is_some_and(|address| address >= KERNEL_HALF);
    if killed.fault == "page-fault" && kernel {
        killed.code |= PAGE_PRESENT;
    }
    if let Some(user) = scheduler::user() {
        leave(user, UserOutcome::Killed(killed));
    }
}
