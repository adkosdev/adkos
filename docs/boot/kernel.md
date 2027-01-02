# Kernel start-up and user mode

Part of [boot](../boot.md). How the kernel lays out memory, starts the other CPUs and schedules, and runs user programs.

## Address space

| Virtual range | Maps | Rights |
|---|---|---|
| `0xffff_8000_0000_0000` plus a random 1 GiB step that keeps the window inside 64 TiB (KASLR), + physical | All physical memory (at least the first 4 GiB, and nothing past the last memory, so a range that the firmware only reserves, as near 1 TiB on PCs with an AMD CPU, takes no page tables and a firmware table there is not read): 1 GiB pages for each gibibyte that RAM fills entirely, without the kernel image, when the CPU has them (CPUID `pdpe1gb`), 2 MiB pages elsewhere, so no page spans memory of two cache types, and 4 KiB pages around the image and at the ends of the framebuffer, which is left out; the loader prints how many of 1 GiB | read, write, no execute; the image's code, constants and relocated data read only |
| `0xffff_c000_0000_0000` plus a random 2 MiB step inside 16 TiB (KASLR) | Kernel heap, mapped by the kernel as it grows | read, write, no execute |
| `0xffff_e000_0000_0000` plus a random 2 MiB step inside 8 TiB (KASLR) | Kernel thread stacks, mapped by the kernel | read, write, no execute |
| `0xffff_f000_0000_0000` plus a random 2 MiB step inside 8 TiB (KASLR) | Device registers the kernel uses (I/O APIC, interrupt tables), up to 256 pages | read, write, uncached |
| 2 MiB above the device registers | The boot screen: the firmware's framebuffer, up to 64 MiB, until a program maps it | read, write, write-combining |
| `0xffff_ffff_8000_0000` plus a random 4 KiB step inside 1 GiB (KASLR) | Kernel segments, relocated by the loader, 4 KiB pages | per segment: code read and execute, rodata read, data read and write |
| One unmapped page below the kernel stack | Guard: overflow raises a page fault, which has its own stack | none |
| Lower half | The loader trampoline (read, execute) until the kernel unmaps the whole half, so null pointers fault | none after boot |

The loader takes each of its KASLR steps from `RDSEED`, `RDRAND` and 32 bytes
of the firmware's `EFI_RNG_PROTOCOL` hashed together with SHA-512, so no one
source decides it alone, and the kernel takes its own from its `ChaCha20`
pool (`RDSEED`, `RDRAND` or credited TSC jitter); without them each region
stays at its base.
The loader chooses the kernel image and the physical window and passes the
window's start in the boot information; the kernel chooses its heap, stacks and
register pages before its first allocation. The loader maps the data it
relocated (`__relro_start` to `__relro_end`, the image's `PT_GNU_RELRO`) read
only and refuses a kernel with a relocation anywhere else. Under KASAN the
linker script also puts there the compiler's descriptions of the globals it
checks, which hold addresses and are only read, and `core` is built with
`--cfg no_io_statics`, so it has no writable static that holds an address.
The destructors (`.fini_array`), which never run, are discarded. At boot
`adkos: check image read-only ok` says the running page tables map the
kernel's code, constants and relocated data read only, at the image's place and
in the physical window, with CR0.WP on so the kernel cannot write them either.
The window also leaves out the framebuffer, which the boot screen and `display`
map write-combining; one the firmware also lists as RAM is not used, so there
is no screen. No address is
printed: the scenarios read the window's place from the page tables through the
QEMU monitor. Then `adkos: check locks ok` says a kernel lock
stays with its holder: an attempt that fails to take it, such as the boot
screen's, which never waits, leaves it held.

## Current limits

- Only `x86_64` is supported.
- Only exceptions in user processes are recovered from.

## When the kernel fails

On an exception in the kernel, a panic or a machine check, the CPU that failed
stops the others with a non-maskable interrupt, so that a kernel that no longer
holds its own rules writes nothing more, and reports the failure on the serial
port and, while it lasts, on the boot screen, where the addresses of an
exception are left out. It leaves the report for 2 to 10 seconds and restarts
the machine (`core/src/stop.rs`): through the reset register of the ACPI FADT, or, when
there is none or it does nothing, by a triple fault. A failure while it does
so restarts the machine at once. The disk is left as by a power cut.

In test mode, a [run of boots](self-test.md#a-run-of-boots) included, the machine stays stopped and the screen shows the addresses too.
A non-maskable interrupt from outside, such as a button of some servers, that
finds a CPU in the kernel counts as a failure. A
machine the kernel refuses, such as one whose CPU leaves the kernel readable,
stays stopped in every mode: a restart would only refuse it again.

## Starting the other CPUs

The bootstrap CPU copies a small startup routine to four free pages below 1
MiB taken from the memory map (code and parameters, then a temporary PML4,
PDPT and page directory that identity map the first 2 MiB and share the
kernel's higher half). It starts them all at once, so that many CPUs take no
longer than two: it sends INIT to each, waits 10 to 20 ms once, sends each a
STARTUP IPI and a second one if some CPU has not arrived within two ticks,
which those that run ignore, then waits up to 1 s until all are ready.

The CPU runs the routine in real mode, loads a temporary GDT, enters protected
mode, enables PAE, long mode, no-execute, paging and write protection, clears
the cache-disable bits that INIT sets, and jumps to the kernel. There it
switches to the kernel page tables, takes the next number, which gives it its
own stack, GDT, TSS with a fault stack, and starts its local APIC timer in the
same mode as the bootstrap CPU. After 2 of its own ticks it reports ready and
takes threads from the scheduler. The kernel reports `cpus=` (enabled in the
MADT) and `online=` (CPUs that reported ready). Only the first thread of each
core is started (the SMT level of CPUID leaf 0xB, or leaf 0x8000001E on AMD
CPUs without it, says which APIC ID bits number the threads), so two processes
never run at once on siblings that share buffers. A CPU that reports neither
leaf but has hyper-threading is read from the legacy fields (logical IDs per
package in leaf 1, cores per package in leaf 4 on Intel; AMD had no SMT before
Zen); without a core count only one processor per package starts. A guest
trusts the topology its hypervisor reports. Up to 64 CPUs are started; xAPIC
mode cannot address APIC IDs above 254.

Each of those stacks sits above an unmapped guard page, so an overflow raises a
page fault, reported from that CPU's own fault stack. A CPU that is not ready
in time is left out, the rest run, and the kernel logs
`adkos: cpus that did not start=<n>`. One that comes later has a number and a
stack no other CPU has, and halts.

Each CPU also has a 4 KiB entry stack, where the task state sends every
interrupt from user mode and the stub of `syscall` moves first. The stub copies the frame to the
kernel stack of the running thread and continues there; on the way back to
user mode it copies the frame to the entry stack of the CPU it is on and
returns from there. What passes through is zeroed at once, except the frame
the return reads. The scheduler records that CPU's entry stack just above
the thread's kernel stack whenever it switches to the thread, so a thread that
moved to another CPU leaves through the right one. Only the entry stacks, the
stubs and the descriptor tables have to stay mapped while user code runs,
which page table isolation (Meltdown) needs. They sit, with the mitigation
flags the stubs read on the way out, in their own page-aligned sections
(`.text.user_entry`, `.data.user_entry`, `.bss.user_entry`; see
`core/linker.ld`), so no other kernel data shares their pages.

Exceptions, NMIs and machine checks among them, arrive on a fault stack of the
CPU instead, because one can land on the first instruction of an entry, with
the page tables and the stack of user mode still loaded. The stub loads the
kernel's page tables first. An exception from user mode then moves to the
kernel stack of its thread and ends its program; one from the kernel, and
a machine check wherever it lands, makes the [kernel fail](#when-the-kernel-fails), so none returns and they can share the stack.

## Physical memory zones

A program that hammers its own DRAM rows can flip bits in the rows beside
them (Rowhammer), and a flip in a page table can hand it the machine. So
`adkos_kernel::Zones` splits the free frames by who writes them:

- **The table zone**: one run of frames, near the top of the highest region
  of RAM that holds it. Every page table the kernel makes, for itself or a
  program, and every IOMMU table comes from it, and nothing else does; only
  the loader's first tables, which have guards of their own, and the three
  that start the other processors, below 1 MiB and before any program runs,
  lie elsewhere. It is one part in
  32 of the usable memory, from 2.5 MiB to 256 MiB, and never less than one
  in 128, four times what maps all of it once in 4 KiB pages. The allocator's
  own free maps lie right below it.
- **The guards**: the frames within the guard distance of the zone and its
  free maps, or of the memory the loader leaves the kernel (its image, its
  first page tables, the IOMMU tables of the handover, the boot information
  and the initrd, whose programs run from there). Only the kernel's own data
  goes there, its heap and thread stacks first of all, so the guards double
  as the 8 MiB the kernel keeps for itself. They are one part in 64 of the
  usable memory, from 4 MiB to 32 MiB, on each side.
- **Everything else**, for programs, shared memory and DMA buffers.

A machine whose free memory lies in small pieces gets a smaller zone, down to
an eighth, and only then a narrower guard, never below 4 MiB; with no piece
for that it stops with `adkos: no run of free memory holds the page
tables and their guards`. The boot log gives both sizes:
`adkos: table zone=<KiB> KiB guard=<KiB> KiB`. When the zone is full, a
mapping that needs a table fails; it never takes a frame from elsewhere.
Debug builds stop if a page table ever lies outside the zone.

What the guard assumes: the rows of a DRAM bank that follow each other are at
most one row stride apart (the bytes of a row times the banks, ranks and
channels interleaved over it), and a flip reaches at most two rows away. The
strides published for desktop and laptop memory controllers go up to 2 MiB,
so 32 MiB, on a machine with 2 GiB or more, is 16 rows or more; 4 MiB, the
least, is two. Where that does not hold, the guard is thinner or none:

- a server that interleaves many channels, whose stride is larger;
- a module that renumbers its rows inside: DDR4 mirrors some row address
  bits on its second rank, so a few rows may neighbour rows up to 129 away;
- a virtual machine whose host does not back its memory with one run of
  the host's.

The kernel's heap and stacks may lie beside a program's rows once the guards
are full, two programs' rows may touch, and a program can make the CPU
itself read its page tables over and over, which hammers table rows from
inside the zone (PThammer). These stay in
[Known debt](../debt.md#known-debt).

## Kernel heap

`core` owns the frame allocator behind a spin lock that also disables
interrupts, and provides the global allocator for Rust's `alloc` crate. The
heap lives in its own virtual range, at a random start (see the table above). Every
request is rounded up to a power of two (at least 16 bytes and at least its
alignment) and served from a free list per size. An empty list is refilled by
mapping fresh frames into the range with 4 KiB pages (read, write, no execute):
a whole page split into blocks for sizes below 4 KiB, or one block aligned to
its own size for larger ones. Freed blocks return to their list and are reused,
so the mapped size stops growing once a workload has been served; frames are
not yet returned to the frame allocator.

The kernel checks it at boot: it builds a large vector, boxed arrays and a
B-tree of vectors twice, verifies their contents, and fails unless the second
run reuses the memory of the first without mapping more.

## Threads and scheduling

Kernel threads run on every CPU from one global run queue. Each thread has a
96 KiB stack (ML-DSA verification alone takes about 68 KiB) in its own virtual range, at a random start,
above an unmapped guard page, and stacks of finished threads are reused. A
switch saves the callee-saved registers on the old stack and loads the new
stack pointer; the thread that was switched out is put back on the queue (or
freed, if it finished) only after the switch completed, so no other CPU can
resume it half-saved. Every local APIC timer tick (10 ms) preempts the running
thread when another one is ready. Each CPU's boot context is its home thread:
it is never queued and runs only when nothing else is ready, so it serves as
the idle loop (and, on the bootstrap CPU, as the thread that runs the kernel's
start-up code).

The kernel checks it at boot: it starts 16 threads that each record their CPU
and then spin until all 16 have started. They never yield, so the check only
finishes if the timer preempts them, and it reports how many CPUs ran them.

An idle CPU halts until an interrupt. Before it looks at the queue it marks
itself halted, and a CPU that queues a thread looks at the marks afterwards,
so the two cannot miss each other (a Loom model checks this order for one
halting CPU and one waker, and that two wakers kick a CPU once). A CPU that
leaves a thread waiting and will not run it soon takes one mark and sends
that CPU a reschedule interrupt: when a device interrupt wakes a driver on a
busy CPU, when a new thread starts, when a switch leaves threads waiting or
puts the switched-out thread back on the queue, and when a system call
returns for the third time since its thread woke another without waiting in
between. Most programs that wake another wait within two calls (send, a
receive that finds nothing yet, then wait), and the woken thread then runs
on the same CPU with its caches warm; kicking at once made an IPC round trip
on two CPUs twice as slow in QEMU. A thread woken by one that then computes
without system calls, or by the timer's deadline check, still waits for the
next tick, until each CPU has its own queue.

Once the boot is done, a CPU that was idle from one tick to the next stops its
tick and rests, and ticks again when it runs a thread, so a short wait for work
costs nothing more and an idle machine is woken by its work alone (and by
`net`, [for now](../debt/net-wakes-100-times-a-second.md)). The
bootstrap CPU, which ends the timed waits, rests until the next of them, and a
CPU that adds a sooner one interrupts it. A rest lasts a minute at most. Without
a clock that runs on its own the ticks go on, since they are the clock. `get sys
cpu` counts in `wakes` how many times idle CPUs woke, and the scenario
`rests_when_idle` refuses more than 10 a second.


## User mode

Processes run in ring 3, each in its own address space. A process root table
starts empty in the lower half and shares the kernel half with every other
root: all 256 kernel entries are created at boot, so a later kernel mapping is
visible everywhere without copying. The scheduler loads the root and the TSS
kernel stack of the next thread on every switch.

- **Programs.** User programs are position-independent ELF files (`user/`,
  built with a tiny runtime) packed into a USTAR initrd that the loader reads
  from `\adkos\initrd` and hands over in the boot information. Each segment
  gets exactly its rights (code read and execute, data never execute), so no
  two segments may share a page, and the `R_X86_64_RELATIVE` relocations are
  applied for the chosen base; any other relocation, a relocation outside
  writable data, or a table of relocations the loaders do not apply (`DT_REL`,
  `DT_JMPREL`, `DT_RELR` or relocations of code) is refused. The data they
  change is then made read only where the image asks for it
  (`PT_GNU_RELRO`), so neither the program nor a system call it makes can
  write it.
- **Layout.** The image and a 128 KiB stack (read, write, never execute) are
  placed at random pages (ASLR), drawn from the kernel's `ChaCha20` pool,
  which `RDSEED`, `RDRAND` and credited TSC jitter seed and each process start
  refreshes. A CPU with no generator and a counter that does not change starts
  no program (`adkos: process N no randomness for its layout`); a counter that
  moves by a fixed rule is not detected, a row of [Known debt](../debt.md#known-debt). Nothing else is mapped,
  so a stack overflow or a stray pointer faults.
- **Protections.** SMEP, SMAP and UMIP are turned on when the CPU reports them,
  and boot prints which ones are active (`adkos: protections ...`). Without
  UMIP a program can learn the kernel image's address, a row of
  [Known debt](../debt.md#known-debt). The kernel
  never reads user memory through user addresses: it checks each page in the
  process tables and copies it through the physical window.
- **No vector or floating-point state.** Every CPU turns x87, MMX, SSE and AVX
  off (CR0.EM set; CR4.OSFXSR, OSXMMEXCPT and OSXSAVE clear), and with them
  PKRU and the FS and GS base instructions (CR4.PKE and FSGSBASE clear), since
  the kernel neither saves nor clears that state between processes: a program
  that uses it is killed (`invalid-opcode` or `device-not-available`) instead
  of reading what another process left, as it could on the boot CPU, where
  the firmware had left SSE on. A boot scenario shows the x87 and SSE faults.
- **Segment registers.** Programs may load `ds`, `es`, `fs` and `gs`, and no
  entry or exit of the kernel saves them, so the kernel clears them whenever
  it loads a process's address space: a program reads nothing there that
  another left, nor what it left itself once its CPU ran something else. A
  boot scenario runs two programs in a row that load them all.
- **One way in.** A program calls the kernel only with `syscall`. Every CPU
  turns `sysenter` off (`IA32_SYSENTER_CS` clear), opens no interrupt to
  programs, sets EFER, CR0, CR4 and DR7 whole and has no local descriptor
  table. A boot scenario shows that a program that uses `sysenter` or the
  interrupt calls once used is killed, and reads EFER, CR0, CR4, DR7 and the
  descriptor table on every CPU.
- **One list of CPU state.** `core/src/arch/x86_64/state.rs` lists what the
  firmware could leave set, or one process to the next, and what the kernel
  does with each. Every CPU sets the registers of its table whole and reads
  them back, and once they run boot says so (`adkos: check cpu-state ok`, or `failed` with
  their names). In the images of the boot scenarios each register first gets
  another value, so one that the kernel stops setting fails there (the
  speculation control only under KVM, as emulated CPUs have none).
- **Speculation.** The boot processor reads CPUID and `IA32_ARCH_CAPABILITIES`
  and every CPU applies what they ask for (`adkos-kernel::speculation` decides,
  with host tests): enhanced IBRS (Intel) or automatic IBRS (AMD) so user
  branch predictions do not steer the kernel; on CPUs with only plain IBRS
  (for example Intel before Cascade Lake) and no IBPB on entry, IBRS set on
  every entry from user mode and cleared on every return instead, which also
  covers Retbleed on Intel. Then `BHI_DIS_S` against branch
  history injection (on Intel CPUs without it and without `BHI_NO`, Intel's
  loop of taken branches overwrites the history on every entry from user
  mode instead, in its long form of twelve rounds of seven, since a
  hypervisor may hide `BHI_CTRL` from Alder Lake or later), IBPB and a refilled return stack whenever another
  process's address space is loaded, and VERW before every return to user
  mode against MDS-class leaks and AMD TSA (Zen 3 and 4 never report
  that VERW clears buffers, so on bare metal the kernel compares the
  microcode patch level with the one AMD lists for each CPU signature).
  On AMD CPUs open to Retbleed (families 0x15 to 0x17 and Hygon 0x18) or SRSO (Zen 3 to 5, families 0x19
  and 0x1a, unless the CPU reports `SRSO_NO` or `SRSO_USER_KERNEL_NO`), IBPB
  also runs on every entry from user mode, before the kernel's first return
  (on Zen 3 and 4 it clears return predictions only with AMD's SRSO
  microcode, which the kernel reads from CPUID `SBPB` or `IBPB_BRTYPE` or
  from the patch level);
  it costs a few thousand cycles per system call and interrupt from user
  mode, because return thunks need a compiler option stable Rust lacks. On
  the Retbleed families without `LFENCE_ALWAYS_SERIALIZING` the kernel sets
  `DE_CFG` bit 1 so the barrier's LFENCE stops speculation, and leaves entry
  IBPB off if the boot processor does not keep the bit; another processor that
  does not keep it stays offline. Boot
  prints them (`adkos: speculation ibrs=... bhi=... ibpb=... verw=...
  entry-ibpb=... kpti=... returns=...`, where `returns` says
  whether user code can steer the kernel's returns: `unaffected`, `ibpb`
  when entry IBPB clears them, or `open`); what is still missing is listed in Known debt.
  Against Meltdown, Intel CPUs without `RDCL_NO` get page table isolation
  (`kpti=on`): each process has a second root with the same lower half and
  an upper half that maps only the `.user_entry` pages, and the entry stubs
  switch to the full root on entry from user mode and back before
  returning. The one walk that adds page tables to a process and the one
  that removes them copy the top-level entry they touched to the second
  root, before a removed table is freed. At boot, `adkos: check page-tables
  ok` says that a process space mapped a page at each end of one top-level
  entry (512 GiB), unmapped them in turn, kept the entry until the second
  was gone, kept both roots equal below the kernel half and gave every frame
  back; each process that ends with the roots different there prints
  `user root differs from its root`, which the scenarios reject. Without
  PCID every switch flushes the TLB. The scenario
  `isolates_kernel_page_tables_on_intel` boots a QEMU CPU with an Intel
  vendor and no `IA32_ARCH_CAPABILITIES` to run it. Against
  Spectre v1, call numbers and handle indices from user mode are masked to
  their bound without a branch before they select code or a table entry.
  The kernel is built with `-C jump-tables=no`, so a `match` on such a
  number compiles to compares and direct branches, never to an indirect
  jump through a table that a program's value indexes and that would let
  it steer the CPU's indirect branch predictor from the kernel (Training
  Solo); every xtask build of the kernel reads its machine code and fails
  if any function outside four of the precompiled `core` jumps through a
  table (`xtask/src/jump_tables.rs`).
  Against L1TF, every page table entry that maps nothing is all zeros, so it
  points at frame 0, and the frame allocator never hands out the first MiB.
- **Syscalls.** `syscall` (no gate is open to user code) takes the call
  number in `rax` and up to four arguments in `rdi`, `rsi`, `rdx` and `r10`, and
  returns in `rax`. `rcx` and `r11`, which `syscall` overwrites, are lost and
  every other register keeps its value. A program never owns the last page of
  the lower half, where `sysretq` could not return. Values from −4095 to −1 are errors (`MAX_ERROR_CODE`), and
a code the program does not know reads as `Unknown`, never as a value.
`NO_HANDLE`, −4096, stands where a handle may be absent: `send` and
`pressure` take it for none, and `receive` writes it when no handle came. Only `queue`, `submit` and
  `exit` are taken this way: every other call is an entry in the process's
  submission queue, a page it names with `queue`, and `submit` runs up to 32
  entries in order and writes their results to the completion queue (the
  kernel writes only the two indices of the page that are its own, and refuses a header whose four reserved words are
  not zero); each
  entry carries the call number and up to four arguments. Calls act on
  handles that carry rights: `write` (up to 4 KiB, to the console), `fill`
  (up to 4 KiB into shared memory at an offset), `duplicate` (rights can only shrink,
  and an optional clock deadline revokes the copy and closes the memory
  mapped through it), `narrow` (fewer rights or an earlier deadline for the handle itself, which needs no right and leaves what it mapped before as it was), `close`, `send` (up to 4 KiB and 16 handles, all or nothing; until they arrive they count in the sender's quota),
  `discard` (drops the next message and closes its handles), `seal` (makes shared memory read-only for good, which only its maker, or the parent of a maker that ended, does and only while nobody has it mapped to write; `map` can demand it), `admit` (the most handles a message to this end of a channel may bring, set by who receives there and checked when one is sent), `receive` (which also returns the protocol's half of the rights of the handle the message was sent through), `wait`, `wait_set` (makes a set of what the caller waits for), `register` and `unregister` (a handle, the signals to watch and a word of the caller's own, once each or for as long as they last), `collect` (up to 64 events of the set, at a cost that follows what is ready and not what is registered), `confirm` (says that the interrupt a wait gave was served; until then the line gives no other, and one that arrived meanwhile comes with the next wait), `map`, `describe`, `port_in`, `port_out` (1, 2 or 4
  bytes), `query`, `read` (up to 4 KiB of a boot record from an offset, on its
  handle: the boot log, or for `users` the TPM event log and the loader), `kill` and `pressure` on a process handle; `spawn` (only in test mode,
  for the test programs of the boot archive) and `load` on a launcher handle; `version`, `yield`, `clock`, `entropy`, `allocate`, `share`,
  `channel`, `pressure`, `free` and `unmap` (of the caller's own shared
  mappings) for the caller itself need none. The numbers, rights
  and errors live in `libs/abi`, versioned.
  Denied calls, bad handles and expired handles are written to the audit log.
- **Handle numbers.** A program starts with handles 0, 1, 2 and so on; no
  other number is promised. Today the low 15 bits name a slot of the
  process's table and the next 16 count how many times it was emptied, so a
  handle closed, sent away or expired is refused (`BadHandle`) even when its
  slot holds another object, until that slot has been emptied 65,536 times.
- **Heap.** `allocate` maps up to 4 MiB of fresh memory in whole pages, cleared, writable
  and never executable, at a random address, or right after a range the caller
  got from it before, which then grows, while each piece is freed on its own; a program that
  needs more than 4 MiB in one piece, as Argon2id does, asks for it in steps.
  It counts them, together with
  shared memory and DMA pages, against the process's memory budget. The
  budget also pays for its image and its stack, charged before the process
  first runs, which it does not if they do not fit. Its page tables and, for
  a driver, the IOMMU tables of its device's DMA domain come from the table
  zone ([above](#physical-memory-zones)), of which each process has a share
  of its own, so that no program can use up the tables of the rest. A call
  that maps memory needs room in that share for the tables it can add, one
  per 2 MiB, 1 GiB and 512 GiB it spans plus three, and twice that for a DMA
  buffer, whose IOMMU tables need as many. The kernel keeps 64 tables for
  itself and those its own heap can need, gives every service 64 and splits
  the rest as it does memory; a program is lent the same part of its
  parent's tables as of its budget, or, if that is more, one for every 4
  pages of its budget, up to 256 and to half of what its parent has left,
  and never less than 20. The
  kernel splits the memory free at boot, less its 8 MiB reserve and the
  kernel heap the services' quotas can take, between them by weight, so
  their budgets never add up to more than was free: 8 for the shell, which
  lends from it to the programs it runs, 4 for `files` and for `users`, and 1
  for every other service. Before that split `users`, or in test mode `selftest`, takes 64 MiB, since
  stretching a disk password takes that much. A machine where that is over four fifths of
  what there is splits it all by weight instead: it starts, says that it has no memory to
  check the password and keeps the disk closed ([the least memory](../limits.md#services-shell-and-reports)); the scenarios
  `asks_for_the_password_with_little_memory` and `rests_in_little_memory` hold the release
  build to asking with 64 MiB and to keeping at most 32 MiB once the disk is open. A
  parent grants each program it launches a budget out of its own when it
  calls `spawn` or `load`, and gets it back when the program
  ends, less what the program still has out: its shared memory stays
  charged to the parent until freed, and its queued messages count against
  the parent's message quota until received. Asking for none gives a
  quarter of what the parent has left, never more than a quarter of the
  free memory; a program too large for that ends as `not-started`. The shell
  grants one with `run <program> ... memory=<size>`. Shared memory stays
  charged to its creator until its
  frames are freed, and a restarted service keeps being charged for what
  its last run lent. No allocation may leave less than 8 MiB free for the
  kernel. Going over is audited. An allocation of 2 MiB or more starts on a
  2 MiB boundary, and each whole 2 MiB of it is one large page when the frame
  allocator has 512 free frames aligned to their size; anything else, and
  every page when no such run is free, is a 4 KiB page. A process that got
  large pages is reported as `adkos: process <id> large-pages=<n>` when it
  ends. `free` returns any whole pages of an allocation, which leave the
  budget and the address space at once, and so do the page tables they emptied; a
  large page goes back only whole, and the page holding the registered
  system call queue is never freed. The `adkos` library gives back freed blocks
  of 64 KiB or more; the smaller ones share allocations of a quarter of what
  such blocks took before, from 64 KiB to 1 MiB, or of just what they need
  when the budget has no room for that. The rest is freed with the process.
- **Memory pressure.** `pressure` returns a handle (read, duplicate,
  transfer) that tells how tight memory is for the caller, or for a child
  through its process handle: `none`, `low` when the process has used three
  quarters of its budget or of its page tables, `critical` at fifteen
  sixteenths (`libs/abi::pressure`). The free memory of the system has no
  part in it, as it would tell a program what the others use. `receive` on it
  gives the level as 8 bytes and acknowledges it; `wait` on it wakes when the
  level rises above the last one read, so a parent or supervisor learns before
  its budget runs out and decides whether to stop a child. The kernel
  stops nobody by itself. The handle names the process by its serial, so it
  never follows a reused id; when the process ends, waiters wake and
  `receive` answers "peer closed".
- **User heap.** The `adkos` library turns heap pages into a global
  allocator (`libs/heap`, tested on the host): blocks of 16 to 2048 bytes
  come from per-size free lists carved out of 64 KiB chunks, and larger
  blocks take whole page runs, first fit and split, which are reused once
  freed. Every program can use `alloc` (`Vec`, `Box`).
- **Clock and entropy.** Two calls need no handle. `clock` returns the
  milliseconds since boot, counted by the timer interrupt. `entropy` fills 1
  to 256 bytes from ChaCha20 in the kernel (the `chacha20` crate, checked
  against RFC 8439, `kernel/src/random.rs`). No single source is trusted: each call
  hashes up to four words from `RDSEED` and four from `RDRAND`, stopping at
  the first failure, into one SHA-512 pool and timing jitter into another:
  the time stamp counter ticks taken by a short walk over a stack buffer,
  1024 samples before the first output and 64 after. A pool replaces the key
  with the first 256 bits of SHA-512 over the pool and the old key. The CPU
  pool does so on the next call after a CPU generator delivered; the jitter
  pool only once it has earned 256 bits, as Fortuna batches its pools, so
  one who knows the CPU words (a CPU generator with a back door) cannot
  guess the few jitter bits of each call and follow the key. The first
  reseed takes both pools. The generator also replaces its key after each
  use, so earlier output cannot be rebuilt. A jitter sample earns 1/16 bit,
  and only if its delta and the delta's first and second changes are all
  non-zero (the stuck test of jitterentropy), so a batch needs 4096 such
  samples. Until the first reseed no byte is handed out: on a CPU without
  `RDSEED` and `RDRAND` the call blocks, retrying every millisecond, until
  jitter has earned its 256 bits, so keys never come from the time stamp
  counter alone, and on a counter that does not move it blocks for good.
  The random bytes the loader got from the TPM and the firmware go into the
  first reseed of the kernel's layout pool, and 32 bytes of that pool into the
  one behind `entropy` on each call, so when there are any, whoever knows only
  the CPU's words cannot follow either pool. They earn no credit, since a TPM of
  its own sends them over a bus that can be watched.
  `users` also mixes the TPM's `GetRandom` into every secret it draws.
- **IPC.** A channel has two ends, each a handle. `send` queues up to 4 KiB,
  refusing more as a bad address (larger data goes through shared memory),
  and moves up to 16 handles with the `transfer` right to the other side, all
  or none, where `receive` installs them. A sender keeps at most 16 messages queued in
  each direction of a channel, so a peer that reads slowly cannot take its
  sender's whole message quota from the sender's other channels, and a
  sender flooding an end it shares leaves the others their room. It queues a
  second message or more on a channel only while it may still send more than it
  has queued on all of them, so peers that read nothing take half of its quota,
  rounded up, and then one message each: a service that lends no messages, with
  no more channels than half its quota, always has one for its disk and for each
  client. A channel it closed counts until its messages are read. A sender at that
  depth, a sender out of its message quota or an empty queue answers "would block",
  and a closed peer answers "peer closed". A channel and any
  handles still in flight are freed when no handle to either end is left.
  All processes and channels live in one table behind one lock for now;
  the call queue is read and written outside it, and `yield`, `version` and
  `clock`, which need nothing from the table, are answered without it unless
  a process is to be stopped or something that expires is due or still to be unmapped;
  each process's handles and each channel also sit behind a lock of their own, taken in a fixed order (the global lock, a process's handles, a channel, never two of one kind), which debug builds check.
  Messages start with the versioned header of the IDL's
  [wire format](../wire.md) and never carry pointers or local addresses, so a
  channel can later be proxied to another machine unchanged. Every entry clears the alignment and direction flags, and every
  register is cleared before the first jump to user mode.
- **Faults.** An exception raised in ring 3 kills only that process, and its
  pages and tables are freed. The end of a process nobody waits for, such as
  a driver, is logged, in test mode with its fault address. Whoever started it
  reads on its process handle the cause, in the same words on every
  architecture, the address it touched and the instruction, counted from the
  start of the program, so the same bug gives the same place in every run
  (`idl/process.adl`). The CPU index lives in `IA32_KERNEL_GS_BASE`, which
  user code cannot change.

The kernel checks it at boot by starting seven processes from the initrd at the
same time: `hello` exercises every handle rule, launches a copy of itself,
kills it and checks that it ends as killed, launches `fault` five times and
checks that it is told why and where in the program each failed, and must exit
with 0; four `fault` runs read kernel memory, run a privileged instruction, write their
own code and read a performance counter, and must each be killed with the
right fault (the kernel clears `CR4.PCE`, which firmware may leave set, so
`rdpmc` faults in user mode; model-specific registers, which hold the
energy counters, cannot be read outside the kernel at all, and no system call
reads an energy or performance-counter register for a program); `ping` lends `pong` a
console handle over a channel and trades three messages with it, and both must
exit with 0. Every process must free as many frames as it used, no process or
channel may be left over, and all must get different code and stack
addresses.

With the `stress` boot option it then loads the entry path on every CPU at
once: six `stress` processes, more than a four-CPU machine has CPUs, so the
timer preempts them and the shared run queue moves them between CPUs. For half
a second each makes system calls in a tight loop (`clock`, `version`, a
message sent over its own channel and received back, and `yield`), and after
every round checks that the clock did not go back, that the version and the
message are right, and that a value it carries across the calls (in a register
or on its stack, as the compiler chooses) still matches a copy it wrote to
memory. Each must exit with 0 and free its frames, and no channel may be left
over (`adkos: check stress ok processes=6`). The check is an option because it
costs half a second of every CPU, and a second of sleep before it that shows
how well the clock keeps the time: the scenarios that boot the whole system set
it, among them `boots_with_512_mib_and_4_cpus` on four CPUs and the ones on
other CPU models, and they reject any panic or exception. The window is
counted by the guest clock, so a slow emulator or KASAN makes fewer rounds,
not a longer check. Nothing counts the CPUs each process ran on: the
migrations follow from the shared queue, not from a measurement.

Not done yet: user processes do not save FPU or SSE state (nothing uses it
yet), and a process that never exits keeps its thread.
