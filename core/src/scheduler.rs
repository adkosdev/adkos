//! Attack: none, orders threads by the kernel's own state

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr::{null_mut, with_exposed_provenance_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use adkos_kernel::Work;

use crate::arch::layout::{STACKS_END, STACKS_START};
use crate::arch::{self, Arch, Context, Cpu, InterruptController, MAX_CPUS, PAGE, Paging, Timer};
use crate::sync::SpinLock;

/// How far the stacks may slide: half their range.
const STACKS_SLIDE: u64 = (STACKS_END - STACKS_START) / 2;
const STACK_PAGES: u64 = 24 * crate::STACK_SCALE as u64;
const TABLE_RESERVE: u64 = 3;

/// Whether a wake that moves a blocked thread to the ready queue is
/// timed until a CPU runs it, which a `selftest` boot turns on for its
/// report.
pub static TIMING: AtomicBool = AtomicBool::new(false);

mod halted;
pub mod rest;

/// CPUs halted on their home thread until an interrupt, so that a CPU that
/// makes a thread ready can wake one with `kick_halted`.
static HALTED: AtomicU64 = AtomicU64::new(0);
/// How many times an interrupt woke a CPU that halted for lack of work.
static WAKES: AtomicU64 = AtomicU64::new(0);
const _: () = assert!(MAX_CPUS <= u64::BITS as usize);
/// The return, counted from that of the system call that made a thread
/// ready, at which a halted CPU is kicked to run it: a program that sends,
/// finds nothing to receive yet and waits never reaches it, so the woken
/// thread runs on this CPU with its caches warm.
const KICK_AT_RETURN: u8 = 3;

#[derive(Clone, Copy)]
pub struct UserThread {
    pub roots: arch::Roots,
    pub kernel_stack: u64,
    pub session: *mut (),
}

pub struct Thread {
    rsp: u64,
    stack: u64,
    work: Option<Work>,
    user: Option<UserThread>,
}

impl Drop for Thread {
    fn drop(&mut self) {
        if self.stack != 0 {
            STACKS.lock().free.push(self.stack);
        }
    }
}

/// Thread stacks: each slot is a guard page and `STACK_PAGES` of stack,
/// laid out from `first`, where `place_stacks` slid them, up to `next`.
struct Stacks {
    free: Vec<u64>,
    first: u64,
    next: u64,
}

static STACKS: SpinLock<Stacks> = SpinLock::new(Stacks {
    free: Vec::new(),
    first: STACKS_START,
    next: STACKS_START,
});

struct Queue {
    /// Threads ready to run, each with when a timed wake put it here and
    /// on which CPU.
    ready: VecDeque<(*mut Thread, Option<(u64, usize)>)>,
    blocked: BTreeMap<u32, (*mut Thread, u64)>,
    tokens: BTreeSet<u32>,
}

// SAFETY: the queue only holds threads that no CPU is running, and it is only used under its lock.
unsafe impl Send for Queue {}

static QUEUE: SpinLock<Queue> = SpinLock::new(Queue {
    ready: VecDeque::new(),
    blocked: BTreeMap::new(),
    tokens: BTreeSet::new(),
});

#[derive(Clone, Copy, PartialEq, Eq)]
enum After {
    Requeue,
    Exit,
    Keep,
    Block(u32, u64),
}

struct PerCpu {
    home: Thread,
    current: *mut Thread,
    previous: *mut Thread,
    after: After,
    /// System calls the running thread returned from since one of them
    /// made a thread ready, that one included; zero if none did.
    returns_since_wake: u8,
}

struct Cpus([UnsafeCell<PerCpu>; MAX_CPUS]);

// SAFETY: each CPU only touches its own entry, with interrupts disabled.
unsafe impl Sync for Cpus {}

static CPUS: Cpus = Cpus(
    [const {
        UnsafeCell::new(PerCpu {
            home: Thread {
                rsp: 0,
                stack: 0,
                work: None,
                user: None,
            },
            current: null_mut(),
            previous: null_mut(),
            after: After::Keep,
            returns_since_wake: 0,
        })
    }; MAX_CPUS],
);

/// This CPU's entry, for use while interrupts stay disabled: with them on,
/// the timer can move the thread to another CPU between finding the entry
/// and reading it, while that CPU writes it.
#[expect(
    clippy::indexing_slicing,
    reason = "`Arch::cpu` numbers CPUs below `MAX_CPUS`"
)]
fn this_cpu() -> *mut PerCpu {
    debug_assert!(
        interrupts_are_off(),
        "a CPU's scheduler entry was read with interrupts on"
    );
    CPUS.0[Arch::cpu()].get()
}

/// Whether interrupts are off, read by turning them off and back to how
/// they were.
fn interrupts_are_off() -> bool {
    let were_on = Arch::disable_interrupts();
    Arch::restore_interrupts(were_on);
    !were_on
}

pub fn spawn(work: Work) -> bool {
    let Some(stack) = allocate_stack() else {
        return false;
    };
    let thread = Box::into_raw(Box::new(Thread {
        rsp: 0,
        stack,
        work: Some(work),
        user: None,
    }));
    let (frame, rsp) = Arch::initial_frame(stack, thread.expose_provenance() as u64);
    let frame = frame.as_ref();
    // SAFETY: the stack was just mapped for this thread and nothing else uses it yet.
    unsafe {
        core::slice::from_raw_parts_mut(
            with_exposed_provenance_mut::<u64>(rsp as usize),
            frame.len(),
        )
        .copy_from_slice(frame);
        (*thread).rsp = rsp;
    }
    QUEUE.lock().ready.push_back((thread, None));
    kick_halted();
    true
}

pub fn place_stacks(random: Option<u64>) {
    let mut stacks = STACKS.lock();
    debug_assert_eq!(stacks.next, STACKS_START);
    stacks.first =
        STACKS_START.saturating_add(adkos_bootinfo::slide(random, STACKS_SLIDE, arch::LARGE));
    stacks.next = stacks.first;
}

/// The memory of every stack made so far, in use or kept for the next thread.
pub fn stacks_kib() -> u64 {
    let stacks = STACKS.lock();
    let made = stacks.next.saturating_sub(stacks.first) / ((STACK_PAGES + 1) * PAGE);
    made.saturating_mul(STACK_PAGES * PAGE / 1024)
}

fn allocate_stack() -> Option<u64> {
    let mut stacks = STACKS.lock();
    if let Some(top) = stacks.free.pop() {
        return Some(fresh(top));
    }
    let base = stacks.next.saturating_add(PAGE);
    let top = base.saturating_add(STACK_PAGES * PAGE);
    if top > STACKS_END || crate::refused() || !crate::room_for(STACK_PAGES, TABLE_RESERVE) {
        return None;
    }
    #[cfg(kasan)]
    if !crate::kasan::stack_mapped(stacks.next, top) || !crate::room_for(STACK_PAGES, TABLE_RESERVE)
    {
        return None;
    }
    (base..top)
        .step_by(PAGE as usize)
        .all(|page| {
            Arch::map_page(
                page,
                crate::allocate_kernel_table,
                crate::allocate_kernel_frame,
            )
        })
        .then(|| {
            stacks.next = top;
            fresh(top)
        })
}

/// The lowest usable address of the thread stack holding `address`.
#[cfg(kasan)]
pub fn stack_bottom(address: u64) -> Option<u64> {
    let slot = (STACK_PAGES + 1) * PAGE;
    let stacks = STACKS.lock();
    if address >= stacks.next {
        return None;
    }
    adkos_bootinfo::slot_start(stacks.first, slot, address)?.checked_add(PAGE)
}

/// Under KASAN, a stack's shadow is cleared before reuse: frames of a thread
/// that ended without returning leave their redzones behind.
fn fresh(top: u64) -> u64 {
    #[cfg(kasan)]
    crate::kasan::unpoison(top.saturating_sub(STACK_PAGES * PAGE), STACK_PAGES * PAGE);
    top
}

/// The boot CPU's idle loop once the boot is done, from which on idle CPUs rest.
pub fn run() -> ! {
    rest::allow();
    loop {
        yield_now();
    }
}

pub fn yield_now() {
    let interrupts = Arch::disable_interrupts();
    if idle() {
        wait_for_work();
    } else {
        schedule(After::Requeue);
    }
    Arch::restore_interrupts(interrupts);
}

/// Runs a ready thread, or halts until an interrupt. The CPU is marked
/// halted before it looks at the queue, so a thread made ready after the
/// look finds the mark and `kick_halted` interrupts the halt.
fn wait_for_work() {
    halted::mark(&HALTED, Arch::cpu());
    let empty = QUEUE.lock().ready.is_empty();
    if empty {
        Arch::wait_for_interrupt();
        WAKES.fetch_add(1, Ordering::Relaxed);
        halted::clear(&HALTED, Arch::cpu());
    } else {
        schedule(After::Requeue);
    }
}

/// Called as a system call returns to its thread, with whether it woke a
/// thread or left it a token. Most programs that wake a thread wait soon after, and this
/// CPU then runs the woken one, so a halted CPU is kicked only at the
/// `KICK_AT_RETURN`th return.
pub fn returning(woke: bool) {
    // SAFETY: interrupts are disabled and only this CPU touches its entry.
    let returns = unsafe { &mut (*this_cpu()).returns_since_wake };
    if woke || *returns > 0 {
        *returns = returns.saturating_add(1);
    }
    if *returns >= KICK_AT_RETURN {
        *returns = 0;
        kick_halted();
    }
}

/// Interrupts one halted CPU if a thread is ready to run and this CPU will
/// not run it soon itself, so the thread does not wait for that CPU's next
/// timer tick, or its rest. Call it without the queue's lock, after making a thread
/// ready, from a thread that goes on running.
pub fn kick_halted() {
    if !idle() && !QUEUE.lock().ready.is_empty() {
        kick_other();
    }
}

/// Interrupts one halted CPU other than this one.
fn kick_other() {
    if let Some(cpu) = halted::claim_other(&HALTED, Arch::cpu()) {
        Arch::wake_cpu(cpu);
    }
}

/// How many times idle CPUs woke since boot.
pub fn wakes() -> u64 {
    WAKES.load(Ordering::Relaxed)
}

pub fn preempt() {
    schedule(After::Requeue);
}

pub fn block(id: u32, deadline: u64) {
    let interrupts = Arch::disable_interrupts();
    if !QUEUE.lock().tokens.remove(&id) {
        schedule(After::Block(id, deadline));
    }
    Arch::restore_interrupts(interrupts);
}

pub fn wake(id: u32) {
    let mut queue = QUEUE.lock();
    match queue.blocked.remove(&id) {
        Some((thread, _)) => {
            let woken = TIMING
                .load(Ordering::Relaxed)
                .then(|| (Arch::timestamp(), Arch::cpu()));
            queue.ready.push_back((thread, woken));
        }
        None => {
            queue.tokens.insert(id);
        }
    }
}

pub fn expire(now: u64) {
    let mut queue = QUEUE.lock();
    while let Some(id) = queue
        .blocked
        .iter()
        .find(|(_, (_, deadline))| *deadline <= now)
        .map(|(&id, _)| id)
    {
        if let Some((thread, _)) = queue.blocked.remove(&id) {
            queue.ready.push_back((thread, None));
        }
    }
}

/// Whether this CPU runs its idle thread. Callable with interrupts on.
pub fn idle() -> bool {
    let interrupts = Arch::disable_interrupts();
    let (current, home) = running(this_cpu());
    Arch::restore_interrupts(interrupts);
    current == home
}

pub fn run_if_idle() {
    if idle() {
        schedule(After::Requeue);
    }
}

fn running(cpu: *mut PerCpu) -> (*mut Thread, *mut Thread) {
    // SAFETY: interrupts are disabled and only this CPU touches its entry.
    unsafe {
        let home = &raw mut (*cpu).home;
        let current = (*cpu).current;
        (if current.is_null() { home } else { current }, home)
    }
}

pub fn set_user(user: Option<UserThread>) {
    let (current, _) = running(this_cpu());
    // SAFETY: interrupts are disabled and the running thread is only touched by this CPU.
    unsafe { (*current).user = user };
}

pub fn user() -> Option<*mut UserThread> {
    let (current, _) = running(this_cpu());
    // SAFETY: interrupts are disabled and the running thread is only touched by this CPU.
    unsafe { (*current).user.as_mut().map(core::ptr::from_mut) }
}

fn schedule(after: After) {
    let cpu = this_cpu();
    let (current, home) = running(cpu);
    let (popped, more) = {
        let mut queue = QUEUE.lock();
        (queue.ready.pop_front(), !queue.ready.is_empty())
    };
    if more {
        kick_other();
    }
    let next = match popped {
        Some((next, woken)) => {
            if let Some((woken_at, woken_on)) = woken {
                let cycles = Arch::timestamp().saturating_sub(woken_at);
                crate::user::count_wake(cycles, woken_on == Arch::cpu());
            }
            next
        }
        None if matches!(after, After::Exit | After::Block(..)) => home,
        None => return,
    };
    if current == home {
        halted::clear(&HALTED, Arch::cpu());
        rest::end();
    } else if next == home {
        rest::no_work();
    }
    // SAFETY: interrupts are disabled, `current` is running here and `next` was taken off the queue, so no other CPU uses either, and `next` keeps the kernel stack top its `enter_user` saved, or zero.
    unsafe {
        (*cpu).previous = current;
        (*cpu).returns_since_wake = 0;
        (*cpu).after = if current == home { After::Keep } else { after };
        (*cpu).current = next;
        let user = (*next).user;
        Arch::set_root(user.map(|user| user.roots));
        if let Some(user) = user {
            Arch::set_kernel_stack(user.kernel_stack);
        }
        Arch::switch(&raw mut (*current).rsp, (*next).rsp);
    }
    finish();
}

fn finish() {
    let cpu = this_cpu();
    // SAFETY: interrupts are disabled and only this CPU touches its entry.
    let (previous, after) = unsafe {
        (
            core::mem::replace(&mut (*cpu).previous, null_mut()),
            (*cpu).after,
        )
    };
    let requeued = match after {
        After::Requeue => {
            QUEUE.lock().ready.push_back((previous, None));
            true
        }
        After::Block(id, deadline) => {
            let mut queue = QUEUE.lock();
            let woken = queue.tokens.remove(&id);
            if woken {
                queue.ready.push_back((previous, None));
            } else {
                queue.blocked.insert(id, (previous, deadline));
                if rest::misses(deadline) {
                    drop(queue);
                    Arch::wake_cpu(rest::TIMEKEEPER);
                }
            }
            woken
        }
        After::Exit => {
            // SAFETY: the thread finished and was switched away from, so nothing references it.
            drop(unsafe { Box::from_raw(previous) });
            false
        }
        After::Keep => false,
    };
    if requeued {
        kick_other();
    }
}

pub extern "sysv64" fn thread_main(thread: *mut Thread) -> ! {
    finish();
    // SAFETY: the thread was just started on this CPU and only it reads its work.
    let work = unsafe { (*thread).work.take() };
    Arch::enable_interrupts();
    if let Some(work) = work {
        work(Arch::cpu());
    }
    Arch::disable_interrupts();
    schedule(After::Exit);
    Arch::halt()
}
