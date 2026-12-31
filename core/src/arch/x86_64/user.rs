//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

use alloc::vec::Vec;
use core::arch::global_asm;
use core::sync::atomic::Ordering;

use adkos_kernel::Use;

use super::gdt::{KERNEL_CODE, USER_CODE, USER_DATA};
use super::isolation;
use super::layout::USER_END;
use super::trampoline::set_entry_roots;
use super::{
    ADDRESS, HUGE, KERNEL_ROOT, LOWER_HALF_ENTRIES, NO_EXECUTE, NOT_PRESENT, PRESENT, UNCACHED,
    USER, WRITABLE, WRITE_COMBINING, entry as table_entry, leaf, root_table, table, write_msr,
};
use crate::arch::Caching;

pub const PAGE: u64 = 4096;
/// One large page: 2 MiB, mapped by a page directory entry.
pub const LARGE: u64 = 1 << 21;
/// Set by the CPU in whichever root it walks, so the two roots may differ in it.
const ACCESSED: u64 = 1 << 5;
const USER_FLAGS: u64 = 0x202;
const DEVICE: u64 = 1 << 9;
/// The caching bits only a mapping of device registers or a framebuffer has.
/// The kernel never copies through those pages: the physical window may not
/// reach them, and it maps them write-back.
const DEVICE_CACHING: u64 = UNCACHED | WRITE_COMBINING;

global_asm!(
    ".section .text.user_entry, \"ax\"",
    ".global adkos_enter_user",
    "adkos_enter_user:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rdi], rsp",
    "mov [rsi], rsp",
    "and rsp, -16",
    "push rsi",
    "push 0",
    "push {data}",
    "push rcx",
    "push {flags}",
    "push {code}",
    "push rdx",
    "mov rdi, r8",
    "xor eax, eax",
    "xor ebx, ebx",
    "xor ecx, ecx",
    "xor edx, edx",
    "xor esi, esi",
    "xor ebp, ebp",
    "xor r8d, r8d",
    "xor r9d, r9d",
    "xor r10d, r10d",
    "xor r11d, r11d",
    "xor r12d, r12d",
    "xor r13d, r13d",
    "xor r14d, r14d",
    "xor r15d, r15d",
    super::trampoline::return_to_user!(),
    ".global adkos_leave_user",
    "adkos_leave_user:",
    "mov rsp, rdi",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
    ".global adkos_syscall_stubs",
    ".p2align 5",
    "adkos_syscall_stubs:",
    ".set adkos_block, 0",
    ".rept {cpus}",
    ".p2align 5",
    "mov [rip + {blocks} + {user_stack} + adkos_block], rsp",
    "lea rsp, [rip + {blocks} + {top} + adkos_block]",
    "jmp adkos_syscall_stub",
    ".set adkos_block, adkos_block + {block}",
    ".endr",
    "adkos_syscall_stub:",
    "push {data}",
    "push [rsp + 32]",
    "mov qword ptr [rsp + 40], 0",
    "push r11",
    "push {code}",
    "push rcx",
    super::trampoline::enter_from_user!("8"),
    super::speculation::entry_barrier!("8"),
    "push rcx", "push rdx", "push rsi", "push rdi",
    "push r8", "push r9", "push r10", "push r11",
    "sub rsp, 8",
    "mov r8, r10",
    "mov rcx, rdx",
    "mov rdx, rsi",
    "mov rsi, rdi",
    "mov rdi, rax",
    "call {dispatch}",
    "add rsp, 8",
    "pop r11", "pop r10", "pop r9", "pop r8",
    "pop rdi", "pop rsi", "pop rdx", "pop rcx",
    super::trampoline::return_from_syscall!(),
    ".global adkos_interrupt_call_stub",
    "adkos_interrupt_call_stub:",
    super::trampoline::enter_from_user!("8"),
    super::speculation::entry_barrier!("8"),
    "push rcx", "push rdx", "push rsi", "push rdi",
    "push r8", "push r9", "push r10", "push r11",
    "sub rsp, 8",
    "mov r8, r10",
    "mov rcx, rdx",
    "mov rdx, rsi",
    "mov rsi, rdi",
    "mov rdi, rax",
    "call {dispatch}",
    "add rsp, 8",
    "pop r11", "pop r10", "pop r9", "pop r8",
    "pop rdi", "pop rsi", "pop rdx", "pop rcx",
    super::trampoline::return_to_user!(),
    cpus = const super::MAX_CPUS,
    blocks = sym super::trampoline::BLOCKS,
    top = const super::trampoline::TOP,
    user_stack = const super::trampoline::USER_STACK,
    block = const super::trampoline::BLOCK_SIZE,
    data = const USER_DATA,
    code = const USER_CODE,
    flags = const USER_FLAGS,
    dispatch = sym crate::user::dispatch,
    clear = sym super::speculation::CLEAR_BUFFERS,
    selector = sym super::speculation::DATA_SELECTOR,
    user_spec = sym super::speculation::USER_SPEC_CTRL,
    entry = sym super::speculation::ENTRY_WORK,
    kernel_spec = sym super::speculation::KERNEL_SPEC_CTRL,
);

unsafe extern "sysv64" {
    pub(super) fn adkos_enter_user(
        saved: *mut u64,
        slot: *mut u64,
        entry: u64,
        stack: u64,
        argument: u64,
    );
    pub(super) fn adkos_leave_user(saved: u64) -> !;
    static adkos_syscall_stubs: u8;
    /// The entry by interrupt 0x80, only for test mode to time beside
    /// `syscall`.
    pub static adkos_interrupt_call_stub: u8;
}

const STAR: u32 = 0xc000_0081;
const LSTAR: u32 = 0xc000_0082;
const CSTAR: u32 = 0xc000_0083;
const FMASK: u32 = 0xc000_0084;
/// Every flag a program may set, and the interrupt flag.
const CLEARED_FLAGS: u64 = 0x0025_7fd5;
/// `sysretq` takes the stack segment 8 above this selector and the code
/// segment 16 above it.
const RETURN_SEGMENTS: u64 = USER_DATA - 8;
const _: () = assert!(USER_CODE == RETURN_SEGMENTS + 16);
const STUB_SIZE: u64 = 32;

/// Sets where `syscall` enters the kernel on this CPU, `cpu`; EFER opens it
/// ([`super::state`]). It is the only way a program calls the kernel but in a
/// `selftest` boot (`open_interrupt_calls`). The stub of a CPU finds the CPU's
/// entry stack from its own address, so no `swapgs` is needed. No program can
/// run 32-bit code, as no segment holds any, but its `syscall` would come to
/// the same stub.
pub(super) fn set_syscall_entry(cpu: usize) {
    let stubs = (&raw const adkos_syscall_stubs).addr() as u64;
    let stub = stubs.saturating_add((cpu as u64).saturating_mul(STUB_SIZE));
    write_msr(STAR, RETURN_SEGMENTS << 48 | u64::from(KERNEL_CODE) << 32);
    write_msr(LSTAR, stub);
    write_msr(CSTAR, stub);
    write_msr(FMASK, CLEARED_FLAGS);
}

/// The page tables of a process: `full` maps the whole kernel half too and
/// is loaded while the kernel runs; `user`, with the same lower half and only
/// the entry pages above, while user code runs. `user` is zero without page
/// table isolation.
#[derive(Debug, Clone, Copy)]
pub struct Roots {
    full: u64,
    user: u64,
}

/// Loads the roots of a process, or the kernel root for `None`, and clears the
/// segment registers with them: programs may load those, and no entry or exit
/// of the kernel saves them, so the next program would read what this one left.
pub(super) fn set_root(roots: Option<Roots>) {
    let roots = roots.unwrap_or(Roots {
        full: KERNEL_ROOT.load(Ordering::Relaxed),
        user: 0,
    });
    let root = roots.full;
    let entry_root = if roots.user == 0 { 0 } else { root };
    set_entry_roots(entry_root, roots.user);
    if root_table() != root {
        // SAFETY: every root shares the kernel half, so the running code stays mapped; 64-bit code ignores `ds` and `es`, and the kernel uses neither `fs` nor `gs`.
        unsafe {
            core::arch::asm!(
                "mov cr3, {root}",
                "mov ds, {null:x}",
                "mov es, {null:x}",
                "mov fs, {null:x}",
                "mov gs, {null:x}",
                root = in(reg) root,
                null = in(reg) 0_u64,
                options(nostack, preserves_flags),
            );
        }
        if root != KERNEL_ROOT.load(Ordering::Relaxed) {
            let cleared = super::speculation::barrier();
            super::speculation::note_switch(cleared);
        }
    }
}

/// A process's page tables.
///
/// Invariant: under page table isolation (`user_root` not zero), every
/// top-level entry of `user_root` below the kernel half equals the one in
/// `root` but for the accessed bit, so user code sees the same mappings.
/// `new` zeroes both lower halves, only `mirror` writes `user_root`'s after
/// that, and [`AddressSpace::top_entries`] checks it.
#[derive(Debug)]
pub struct AddressSpace {
    root: u64,
    /// The root user code runs on, or zero without page table isolation.
    user_root: u64,
    /// Every frame it owns (heap, large pages, owned physical mappings), its
    /// tables apart; borrowed device frames are not counted.
    pages: u64,
    /// Its roots and every table under `root`.
    tables: u64,
    large: u64,
}

/// The kernel's side of a copy from or to user memory.
enum KernelSide<'a> {
    Fill(&'a mut [u8]),
    Take(&'a [u8]),
}

impl AddressSpace {
    pub(super) fn new(
        mut allocate: impl FnMut() -> Option<u64>,
        free: impl FnOnce(u64),
    ) -> Option<Self> {
        let root = allocate()?;
        let user_root = if isolation::enabled() {
            let Some(user_root) = allocate() else {
                free(root);
                return None;
            };
            // SAFETY: `user_root` is a fresh frame mapped through the physical window.
            unsafe {
                *table(user_root) = [0; 512];
                isolation::share_entry_pages(user_root);
            }
            user_root
        } else {
            0
        };
        // SAFETY: `root` is a fresh frame and both tables are mapped through the physical window.
        unsafe {
            let (new, kernel) = (
                &mut *table(root),
                &*table(KERNEL_ROOT.load(Ordering::Relaxed)),
            );
            new[..LOWER_HALF_ENTRIES].fill(0);
            new[LOWER_HALF_ENTRIES..].copy_from_slice(&kernel[LOWER_HALF_ENTRIES..]);
        }
        Some(Self {
            root,
            user_root,
            pages: 0,
            tables: if user_root == 0 { 1 } else { 2 },
            large: 0,
        })
    }

    pub(super) const fn roots(&self) -> Roots {
        Roots {
            full: self.root,
            user: self.user_root,
        }
    }

    /// The entries of the root and of the user root below the kernel half;
    /// the second is empty without page table isolation.
    fn lower_halves(&mut self) -> (&mut [u64], &mut [u64]) {
        let user = if self.user_root == 0 {
            0
        } else {
            LOWER_HALF_ENTRIES
        };
        // SAFETY: both roots are distinct frames of this space, borrowed through `self` and mapped through the physical window; a missing user root is read as an empty slice.
        unsafe {
            (
                core::slice::from_raw_parts_mut(table(self.root).cast(), LOWER_HALF_ENTRIES),
                core::slice::from_raw_parts_mut(table(self.user_root).cast(), user),
            )
        }
    }

    /// Copies the top-level entry that covers `address` from the root to the
    /// user root. `grow`, the only walk that adds tables, calls it after each
    /// walk, and `prune`, the only one that removes them, after each removal
    /// and before the table is freed.
    fn mirror(&mut self, address: u64) {
        let slot = (address >> 39) as usize;
        let (root, user) = self.lower_halves();
        if let (Some(&entry), Some(copy)) = (root.get(slot), user.get_mut(slot)) {
            *copy = entry;
        }
    }

    /// The top-level entries in use below the kernel half, or `None` if the
    /// user root differs from the root there in anything but the accessed bit.
    pub(super) fn top_entries(&mut self) -> Option<usize> {
        let (root, user) = self.lower_halves();
        let same = |(full, copy): (&u64, &u64)| full & !ACCESSED == copy & !ACCESSED;
        (user.is_empty() || root.iter().zip(user.iter()).all(same))
            .then(|| root.iter().filter(|&&entry| entry != 0).count())
    }

    /// The entry at `depth` that maps `address`, creating the tables above it
    /// and copying the top-level entry to the user root.
    fn grow(
        &mut self,
        address: u64,
        depth: u32,
        mut allocate: impl FnMut() -> Option<u64>,
    ) -> Option<*mut u64> {
        let mut allocated = 0_u64;
        let entry = table_entry(self.root, address, depth, true, || {
            let table = allocate()?;
            allocated = allocated.saturating_add(1);
            Some(table)
        });
        self.tables = self.tables.saturating_add(allocated);
        self.mirror(address);
        debug_assert!(allocated == 0 || self.top_entries().is_some());
        entry
    }

    /// Pages this space owns, its page tables apart.
    pub(super) const fn held(&self) -> u64 {
        self.pages
    }

    /// Its page tables, the roots included.
    pub(super) const fn tables(&self) -> u64 {
        self.tables
    }

    pub(super) const fn large_pages(&self) -> u64 {
        self.large
    }

    pub(super) fn map(
        &mut self,
        address: u64,
        writable: bool,
        executable: bool,
        tables: impl FnMut() -> Option<u64>,
        allocate: impl FnOnce() -> Option<u64>,
    ) -> Option<&mut [u8; PAGE as usize]> {
        if address >= USER_END || !address.is_multiple_of(PAGE) {
            return None;
        }
        let entry = self.grow(address, 0, tables)?;
        // SAFETY: `grow` returns a valid entry of this space's page tables.
        if unsafe { *entry } != 0 {
            return None;
        }
        let frame = allocate()?;
        debug_assert!(crate::lies_in(frame, Use::Program));
        self.pages = self.pages.saturating_add(1);
        let writable = if writable { WRITABLE } else { 0 };
        let flags = writable | if executable { 0 } else { NO_EXECUTE };
        // SAFETY: the frame is fresh and owned by this space, mapped through the physical window.
        unsafe {
            *entry = frame | PRESENT | USER | flags;
            let page = &mut *table(frame).cast::<[u8; PAGE as usize]>();
            page.fill(0);
            Some(page)
        }
    }

    /// Makes the page at `address` read only; false if this space maps no
    /// 4 KiB page of its own there, borrowed pages apart. No CPU may have
    /// run the space yet.
    pub(super) fn protect(&mut self, address: u64) -> bool {
        let own = address < USER_END && !large_at(self.root, address);
        let mapped = translate(self.root, address)
            .filter(|entry| own && entry & (PRESENT | USER | DEVICE) == PRESENT | USER);
        if let Some(entry) = mapped {
            let end = address.saturating_add(PAGE);
            self.set_leaves(address, end, entry & !WRITABLE);
        }
        mapped.is_some()
    }

    /// Maps the frames at `physical`, aligned to `LARGE` and handed to this space, as one writable large page.
    pub(super) fn map_large(
        &mut self,
        address: u64,
        physical: u64,
        allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        let Some(end) = address.checked_add(LARGE).filter(|&end| end <= USER_END) else {
            return false;
        };
        let aligned = address.is_multiple_of(LARGE) && physical.is_multiple_of(LARGE);
        if !aligned || !self.free(address, end) {
            return false;
        }
        let Some(entry) = self.grow(address, 1, allocate) else {
            return false;
        };
        // SAFETY: `entry` belongs to this space's page tables; the frames were handed to this space and are cleared through the physical window before the entry makes them reachable.
        unsafe {
            if *entry != 0 {
                return false;
            }
            for page in (0..LARGE).step_by(PAGE as usize) {
                debug_assert!(crate::lies_in(physical.saturating_add(page), Use::Program));
                (*table(physical.saturating_add(page))).fill(0);
            }
            *entry = physical | PRESENT | USER | WRITABLE | HUGE | NO_EXECUTE;
        }
        self.pages = self.pages.saturating_add(LARGE / PAGE);
        self.large = self.large.saturating_add(1);
        true
    }

    pub(super) fn read(&self, address: u64, len: usize) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).ok()?;
        bytes.resize(len, 0);
        self.read_into(address, &mut bytes).then_some(bytes)
    }

    /// Fills `buffer` from user memory at `address`, without allocating;
    /// false if any of it is not a user page.
    pub(super) fn read_into(&self, address: u64, buffer: &mut [u8]) -> bool {
        self.copy(address, KernelSide::Fill(buffer))
    }

    pub(super) fn write(&self, address: u64, bytes: &[u8]) -> bool {
        self.copy(address, KernelSide::Take(bytes))
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "the parts add up to the length of the kernel's side"
    )]
    fn copy(&self, address: u64, mut side: KernelSide<'_>) -> bool {
        let (len, needed) = match &side {
            KernelSide::Fill(buffer) => (buffer.len(), PRESENT | USER),
            KernelSide::Take(bytes) => (bytes.len(), PRESENT | USER | WRITABLE),
        };
        let mut done = 0_usize;
        self.pages(address, len as u64, needed, |part, len| {
            let range = done..done.saturating_add(len);
            done = range.end;
            let (from, to) = match &mut side {
                KernelSide::Fill(buffer) => (part.cast_const(), buffer[range].as_mut_ptr()),
                KernelSide::Take(bytes) => (bytes[range].as_ptr(), part),
            };
            // SAFETY: `part` starts `len` bytes of a user page with the needed rights, mapped through the physical window, and the kernel's side has `len` more; no reference to the user's bytes is made, so another CPU that uses them at once, as a program may at any time, only makes the bytes copied a mix of old and new.
            unsafe { core::ptr::copy_nonoverlapping(from, to, len) };
        })
        .is_some()
    }

    /// Passes `visit` the start and length of each part of the range, one
    /// page at a time, once every page is known to be one of this space's user
    /// pages with the `needed` rights.
    fn pages(
        &self,
        address: u64,
        len: u64,
        needed: u64,
        mut visit: impl FnMut(*mut u8, usize),
    ) -> Option<()> {
        let end = address.checked_add(len).filter(|&end| end <= USER_END)?;
        let walk = |visit: &mut dyn FnMut(*mut u8, usize)| {
            let mut cursor = address;
            while cursor < end {
                let entry = translate(self.root, cursor)?;
                if entry & needed != needed || entry & DEVICE_CACHING != 0 {
                    return None;
                }
                let offset = cursor % PAGE;
                let chunk = PAGE.saturating_sub(offset).min(end.saturating_sub(cursor));
                let frame = table(entry & ADDRESS).cast::<u8>();
                visit(frame.wrapping_add(offset as usize), chunk as usize);
                cursor = cursor.saturating_add(chunk);
            }
            Some(())
        };
        walk(&mut |_, _| {})?;
        walk(&mut visit)
    }

    pub(super) fn free(&self, address: u64, end: u64) -> bool {
        end <= USER_END
            && (address..end)
                .step_by(PAGE as usize)
                .all(|page| translate(self.root, page).is_none_or(|entry| entry == 0))
    }

    pub(super) fn map_physical(
        &mut self,
        address: u64,
        physical: u64,
        size: u64,
        caching: Caching,
        allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        let pages = size.div_ceil(PAGE);
        let frames = (0..pages).map(|page| physical.saturating_add(page.saturating_mul(PAGE)));
        let access = WRITABLE
            | match caching {
                Caching::WriteCombining => WRITE_COMBINING,
                Caching::Uncached => UNCACHED,
            };
        self.map_frames(address, (frames, pages), false, access, allocate)
    }

    pub(super) fn map_owned(
        &mut self,
        address: u64,
        frames: &[u64],
        allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        let count = frames.len() as u64;
        if let Some(&first) = frames.first()
            && adkos_iommu::fills_a_large_page(address, frames)
        {
            return self.map_large(address, first, allocate);
        }
        let frames = frames.iter().copied();
        self.map_frames(address, (frames, count), true, WRITABLE, allocate)
    }

    pub(super) fn map_shared(
        &mut self,
        address: u64,
        frames: &[u64],
        writable: bool,
        allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        self.map_frames(
            address,
            (frames.iter().copied(), frames.len() as u64),
            false,
            if writable { WRITABLE } else { 0 },
            allocate,
        )
    }

    /// Unmaps borrowed pages and leaves them reserved, so that an access
    /// faults instead of reaching memory mapped there later.
    pub(super) fn reserve_shared(&mut self, address: u64, pages: u64) -> bool {
        let present = |entry| entry & (PRESENT | USER | DEVICE) == PRESENT | USER | DEVICE;
        let Some(end) = self.borrowed_range(address, pages, present) else {
            return false;
        };
        self.set_leaves(address, end, DEVICE);
        true
    }

    /// Unmaps borrowed pages, or pages `reserve_shared` left reserved, so that
    /// the range can be mapped again, and frees the page tables left empty.
    pub(super) fn release_shared(
        &mut self,
        address: u64,
        pages: u64,
        mut free: impl FnMut(u64),
    ) -> bool {
        let borrowed =
            |entry| entry == DEVICE || entry & (PRESENT | USER | DEVICE) == PRESENT | USER | DEVICE;
        let Some(end) = self.borrowed_range(address, pages, borrowed) else {
            return false;
        };
        self.set_leaves(address, end, 0);
        let mut region = address.saturating_sub(address % LARGE);
        while region < end {
            self.prune(region, &mut free);
            region = region.saturating_add(LARGE);
        }
        true
    }

    /// The end of `pages` pages from `address` in the loaded space, if
    /// `borrowed` accepts each one's entry.
    fn borrowed_range(
        &self,
        address: u64,
        pages: u64,
        borrowed: impl Fn(u64) -> bool,
    ) -> Option<u64> {
        let end = pages
            .checked_mul(PAGE)
            .and_then(|size| address.checked_add(size))
            .filter(|&end| end <= USER_END && address.is_multiple_of(PAGE))?;
        let leaves = (address..end)
            .step_by(PAGE as usize)
            .all(|page| translate(self.root, page).is_some_and(&borrowed));
        (root_table() == self.root && leaves).then_some(end)
    }

    /// Sets the entries from `address` to `end`, which `borrowed_range` or
    /// `protect` checked, to `value`.
    fn set_leaves(&mut self, address: u64, end: u64, value: u64) {
        for page in (address..end).step_by(PAGE as usize) {
            if let Some(entry) = leaf(self.root, page, false, || None) {
                // SAFETY: the entry belongs to this space and maps a borrowed frame this space never releases, or none, or `value` only takes rights from it; the space is loaded only on this CPU, if at all, whose stale translation `invlpg` drops, and every other CPU reloads its root before running it.
                unsafe {
                    *entry = value;
                    core::arch::asm!("invlpg [{}]", in(reg) page, options(nostack, preserves_flags));
                }
            }
        }
    }

    pub(super) fn unmap_heap(
        &mut self,
        address: u64,
        pages: u64,
        mut free: impl FnMut(u64),
    ) -> bool {
        let Some(end) = pages
            .checked_mul(PAGE)
            .and_then(|size| address.checked_add(size))
            .filter(|&end| end <= USER_END && address.is_multiple_of(PAGE))
        else {
            return false;
        };
        if root_table() != self.root || self.heap_steps(address, end).is_none() {
            return false;
        }
        let mut cursor = address;
        while cursor < end {
            let (depth, frames) = if large_at(self.root, cursor) {
                (1, LARGE / PAGE)
            } else {
                (0, 1)
            };
            if let Some(entry) = table_entry(self.root, cursor, depth, false, || None) {
                // SAFETY: the entry belongs to the loaded space and maps heap frames this space owns: the caller passes only heap pages, and `heap_steps` checked they are mapped and not borrowed; `invlpg` drops the only stale translation, on this CPU, and every other CPU reloads its root before running this space.
                unsafe {
                    let first = *entry & ADDRESS;
                    *entry = NOT_PRESENT;
                    core::arch::asm!("invlpg [{}]", in(reg) cursor, options(nostack, preserves_flags));
                    (0..frames)
                        .for_each(|frame| free(first.saturating_add(frame.saturating_mul(PAGE))));
                }
                self.pages = self.pages.saturating_sub(frames);
            }
            cursor = cursor.saturating_add(frames.saturating_mul(PAGE));
        }
        let mut region = address.saturating_sub(address % LARGE);
        while region < end {
            self.prune(region, &mut free);
            region = region.saturating_add(LARGE);
        }
        true
    }

    fn heap_steps(&self, address: u64, end: u64) -> Option<()> {
        let mut cursor = address;
        while cursor < end {
            if large_at(self.root, cursor) {
                if !cursor.is_multiple_of(LARGE) || end.saturating_sub(cursor) < LARGE {
                    return None;
                }
                cursor = cursor.saturating_add(LARGE);
                continue;
            }
            let entry = translate(self.root, cursor)?;
            if entry & (PRESENT | USER | DEVICE) != PRESENT | USER {
                return None;
            }
            cursor = cursor.saturating_add(PAGE);
        }
        Some(())
    }

    fn prune(&mut self, address: u64, free: &mut impl FnMut(u64)) {
        for depth in 1..4 {
            let Some(entry) = table_entry(self.root, address, depth, false, || None) else {
                return;
            };
            // SAFETY: the entry belongs to the loaded space; a table it points to is mapped through the physical window, and an empty one is unlinked and its cached walks dropped by `invlpg` before its frame is freed.
            let child = unsafe {
                if *entry == 0 {
                    continue;
                }
                if *entry & (PRESENT | HUGE) != PRESENT
                    || (*table(*entry & ADDRESS)).iter().any(|&child| child != 0)
                {
                    return;
                }
                let child = *entry & ADDRESS;
                *entry = NOT_PRESENT;
                core::arch::asm!("invlpg [{}]", in(reg) address, options(nostack, preserves_flags));
                child
            };
            self.mirror(address);
            debug_assert!(self.top_entries().is_some());
            free(child);
            self.tables = self.tables.saturating_sub(1);
        }
    }

    fn map_frames(
        &mut self,
        address: u64,
        (frames, count): (impl Iterator<Item = u64>, u64),
        owned: bool,
        access: u64,
        mut allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        let Some(end) = count
            .checked_mul(PAGE)
            .and_then(|size| address.checked_add(size))
            .filter(|&end| end <= USER_END && address.is_multiple_of(PAGE))
        else {
            return false;
        };
        let pages = (address..end).step_by(PAGE as usize);
        let tables = self.free(address, end)
            && pages
                .clone()
                .all(|page| self.grow(page, 0, &mut allocate).is_some());
        if !tables {
            return false;
        }
        let kind = if owned { 0 } else { DEVICE };
        for (page, frame) in pages.zip(frames) {
            if let Some(entry) = leaf(self.root, page, false, || None) {
                // SAFETY: the entry belongs to this space and was checked to be free; owned frames were just handed to this space and are cleared through the physical window, borrowed frames are never released by this space.
                unsafe {
                    if owned {
                        (*table(frame).cast::<[u8; PAGE as usize]>()).fill(0);
                        self.pages = self.pages.saturating_add(1);
                    }
                    *entry = frame | PRESENT | USER | access | kind | NO_EXECUTE;
                }
            }
        }
        true
    }

    pub(super) fn release(self, mut free: impl FnMut(u64)) -> (u64, u64) {
        let mut released = release(self.root, 3, &mut free);
        if self.user_root != 0 {
            free(self.user_root);
            released = released.saturating_add(1);
        }
        (self.pages.saturating_add(self.tables), released)
    }
}

fn large_at(root: u64, address: u64) -> bool {
    table_entry(root, address, 1, false, || None).is_some_and(|entry| {
        // SAFETY: `table_entry` returns a valid entry of this space's page tables.
        let entry = unsafe { *entry };
        entry & (PRESENT | HUGE) == PRESENT | HUGE
    })
}

/// The last-level entry that maps `address`, with a large page narrowed to the 4 KiB page inside it.
fn translate(root: u64, address: u64) -> Option<u64> {
    let directory = table_entry(root, address, 1, false, || None)?;
    // SAFETY: `table_entry` returns a valid entry of this space's page tables.
    let directory = unsafe { *directory };
    if directory & (PRESENT | HUGE) == PRESENT | HUGE {
        let frame = (directory & ADDRESS & !(LARGE - 1)) | ((address % LARGE) & !(PAGE - 1));
        return Some(frame | directory & (PRESENT | USER | WRITABLE | DEVICE_CACHING));
    }
    let entry = leaf(root, address, false, || None)?;
    // SAFETY: `leaf` returns a valid entry of this space's page tables.
    Some(unsafe { *entry })
}

#[expect(
    clippy::indexing_slicing,
    reason = "`entries` is at most 512, the table's length"
)]
fn release(physical: u64, level: u32, free: &mut impl FnMut(u64)) -> u64 {
    let entries = if level == 3 { LOWER_HALF_ENTRIES } else { 512 };
    // SAFETY: page tables of a space that no CPU uses any more are mapped through the physical window.
    let children = unsafe { &(&*table(physical))[..entries] };
    let mut released = 1_u64;
    for &entry in children.iter().filter(|&&entry| entry & PRESENT != 0) {
        let count = if level == 0 {
            if entry & DEVICE != 0 {
                continue;
            }
            free(entry & ADDRESS);
            1
        } else if entry & HUGE != 0 {
            let bytes = PAGE << level.saturating_mul(9);
            let first = entry & ADDRESS & !bytes.saturating_sub(1);
            for frame in (first..first.saturating_add(bytes)).step_by(PAGE as usize) {
                free(frame);
            }
            bytes / PAGE
        } else {
            release(entry & ADDRESS, level.saturating_sub(1), free)
        };
        released = released.saturating_add(count);
    }
    free(physical);
    released
}
