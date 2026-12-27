//! The entry stack of each CPU. Every interrupt from user mode lands on it
//! (`rsp0` of the task state points at its header), system calls move to it
//! first, and
//! `enter_from_user!` moves the frame to the kernel stack of the running
//! thread; `return_to_user!` moves it back before the return. Only these
//! pages, the stubs, the descriptor tables and the mitigation flags that
//! `exit_barrier!` reads need to stay mapped while user code runs.
//!
//! Attack: none, drives the processor or firmware state it set up itself

use core::mem::offset_of;

use super::MAX_CPUS;

const STACK_SIZE: usize = 4096 - size_of::<Header>();
/// Where the header of a block starts, and where in it a system call leaves
/// the program's stack pointer.
pub const TOP: usize = offset_of!(Block, header);
pub const USER_STACK: usize = TOP + offset_of!(Header, user_stack);
pub const BLOCK_SIZE: usize = size_of::<Block>();

/// Sits right above the entry stack; the interrupt frame is pushed below it.
/// Its address is also the address of `thread_top`, which the stubs read.
#[repr(C)]
struct Header {
    /// The top of the kernel stack of the thread running user code here.
    thread_top: u64,
    /// The root to load on entry from user mode, or zero to keep the loaded one.
    kernel_root: u64,
    /// The root to load before returning to user mode, or zero to keep it.
    user_root: u64,
    /// The program's stack pointer, for the first instructions of a system
    /// call: the CPU changes no stack.
    user_stack: u64,
}

const _: () = assert!(offset_of!(Header, thread_top) == 0);
const _: () = assert!(offset_of!(Header, kernel_root) == 8);
const _: () = assert!(offset_of!(Header, user_root) == 16);
const _: () = assert!(size_of::<Header>() == 32);

#[repr(C, align(4096))]
pub(super) struct Block {
    stack: [u8; STACK_SIZE],
    header: Header,
}

#[unsafe(link_section = ".bss.user_entry")]
pub(super) static mut BLOCKS: [Block; MAX_CPUS] = [const {
    Block {
        stack: [0; STACK_SIZE],
        header: Header {
            thread_top: 0,
            kernel_root: 0,
            user_root: 0,
            user_stack: 0,
        },
    }
}; MAX_CPUS];

/// Where the CPU pushes the frame of an entry from user mode: `rsp0`.
pub fn top(cpu: usize) -> u64 {
    let block = super::element(&raw mut BLOCKS, cpu);
    block.addr().saturating_add(offset_of!(Block, header)) as u64
}

/// The slot that holds the kernel stack top of the thread running user code
/// on `cpu`; its address is `top(cpu)`.
pub fn thread_top_slot(cpu: usize) -> *mut u64 {
    let block = super::element(&raw mut BLOCKS, cpu);
    let offset = offset_of!(Block, header).saturating_add(offset_of!(Header, thread_top));
    block.wrapping_byte_add(offset).cast::<u64>()
}

/// Makes the stubs of this CPU load `kernel_root` on entry from user mode
/// and `user_root` before returning there; zero for both keeps the loaded
/// root.
#[expect(
    clippy::indexing_slicing,
    reason = "CPUs are numbered below `MAX_CPUS`"
)]
pub fn set_entry_roots(kernel_root: u64, user_root: u64) {
    let cpu = super::cpu();
    // SAFETY: `cpu` is this CPU's index, below `MAX_CPUS`; only this CPU writes its header, and its stubs read it only on entry or exit, which cannot interleave with this write while the kernel runs here.
    unsafe {
        BLOCKS[cpu].header.kernel_root = kernel_root;
        BLOCKS[cpu].header.user_root = user_root;
    }
}

/// On entry from user mode, when the interrupt frame whose code segment sits
/// `$cs` bytes above `rsp` came from there: loads the kernel root if the
/// header names one (moving to CR3 serializes, so nothing runs ahead with
/// the user root), then copies every word between `rsp` and the header to
/// the thread's kernel stack, 16 bytes below its aligned top (where
/// `Arch::set_kernel_stack` keeps the header address for
/// `return_to_user!`), zeroes them, since Meltdown can read the entry stack
/// of every CPU, and switches to it. Keeps every register and changes only
/// the flags.
macro_rules! enter_from_user {
    ($cs:literal) => {
        concat!(
            "test byte ptr [rsp + ",
            $cs,
            "], 3\n",
            "jz 19f\n",
            "push rax\n",
            "push rcx\n",
            "lea rcx, [rsp + ",
            $cs,
            " + 48]\n",
            "mov rax, [rcx + 8]\n",
            "test rax, rax\n",
            "jz 18f\n",
            "mov cr3, rax\n",
            "18:\n",
            "mov rax, [rcx]\n",
            "and rax, -16\n",
            ".set adkos_copied, 0\n",
            ".rept (",
            $cs,
            " + 48) / 8\n",
            "mov rcx, [rsp + adkos_copied]\n",
            "mov qword ptr [rsp + adkos_copied], 0\n",
            "mov [rax - 16 - (",
            $cs,
            " + 48) + adkos_copied], rcx\n",
            ".set adkos_copied, adkos_copied + 8\n",
            ".endr\n",
            "lea rsp, [rax - 16 - (",
            $cs,
            " + 48)]\n",
            "pop rcx\n",
            "pop rax\n",
            "19:",
        )
    };
}
pub(super) use enter_from_user;

/// First on the fault stack, with the frame of an exception that may have
/// interrupted a stub: loads the kernel root if the header, whose address
/// sits right above the fault stack, names one, since the stub may not have.
/// The frame of one from user mode then moves to the thread's kernel stack, as
/// `enter_from_user!` does. No exception returns, so it keeps no register but
/// `rsp`.
macro_rules! leave_fault_stack {
    () => {
        concat!(
            "mov rcx, [rsp + 56]\n",
            "mov rax, [rcx + 8]\n",
            "test rax, rax\n",
            "jz 21f\n",
            "mov cr3, rax\n",
            "21:\n",
            "test byte ptr [rsp + 24], 3\n",
            "jz 22f\n",
            "mov rcx, [rcx]\n",
            "and rcx, -16\n",
            ".set adkos_copied, 0\n",
            ".rept 7\n",
            "mov rax, [rsp + adkos_copied]\n",
            "mov qword ptr [rsp + adkos_copied], 0\n",
            "mov [rcx - 72 + adkos_copied], rax\n",
            ".set adkos_copied, adkos_copied + 8\n",
            ".endr\n",
            "lea rsp, [rcx - 72]\n",
            "22:",
        )
    };
}
pub(super) use leave_fault_stack;

/// Returns from the interrupt frame at `rsp`. To user mode it first copies
/// the frame back to the entry stack whose header address sits right above
/// it, switches to that stack, loads the user root if the header names one and
/// zeroes the two registers it kept on both stacks. Then it runs `exit_barrier!`, last,
/// so no kernel stack is read after the buffer clear.
macro_rules! return_to_user {
    () => {
        concat!(super::trampoline::leave_kernel!(), "\niretq")
    };
}
pub(super) use return_to_user;

/// As `return_to_user!`, for a system call, which gave up `rcx` and `r11`.
/// `sysretq` to an address past the lower half would fault in the kernel on
/// an Intel CPU, with the stack of the program, but no program has code that
/// ends there (`USER_END`).
macro_rules! return_from_syscall {
    () => {
        concat!(
            super::trampoline::leave_kernel!(),
            "\nmov rcx, [rsp]\n",
            "mov r11, [rsp + 16]\n",
            "mov rsp, [rsp + 24]\n",
            "sysretq\n",
            "int3",
        )
    };
}
pub(super) use return_from_syscall;

/// What `return_to_user!` does before `iretq`.
macro_rules! leave_kernel {
    () => {
        concat!(
            "test byte ptr [rsp + 8], 3\n",
            "jz 17f\n",
            "push rax\n",
            "push rcx\n",
            "mov rax, [rsp + 64]\n",
            ".set adkos_copied, 0\n",
            ".rept 5\n",
            "mov rcx, [rsp + 16 + adkos_copied]\n",
            "mov [rax - 40 + adkos_copied], rcx\n",
            ".set adkos_copied, adkos_copied + 8\n",
            ".endr\n",
            "mov rcx, [rsp + 8]\n",
            "mov [rax - 48], rcx\n",
            "mov rcx, [rsp]\n",
            "mov [rax - 56], rcx\n",
            "mov rcx, [rax + 16]\n",
            "mov qword ptr [rsp], 0\n",
            "mov qword ptr [rsp + 8], 0\n",
            "lea rsp, [rax - 56]\n",
            "test rcx, rcx\n",
            "jz 16f\n",
            "mov cr3, rcx\n",
            "16:\n",
            "pop rcx\n",
            "pop rax\n",
            "mov qword ptr [rsp - 8], 0\n",
            "mov qword ptr [rsp - 16], 0\n",
            "17:\n",
            super::speculation::exit_barrier!(),
        )
    };
}
pub(super) use leave_kernel;
