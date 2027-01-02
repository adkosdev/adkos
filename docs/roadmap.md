# Roadmap

Part of the [foundations](FOUNDATIONS.md).

The base is finished in four stages, in this order: the real technical debt,
the base complete in QEMU, the server platforms, and real hardware. A stage is
closed only when its exit criterion is met and its closing checks are done:
the full review of the debt and the documentation, a test mode report from
every [reference machine](#reference-machines), since emulators hide timing,
firmware and ACPI bugs, and a review that tries to break `main`, made by a
reviewer other than the authors of the code, with its findings fixed (see
[Quality and verification](FOUNDATIONS.md#quality-and-verification)); then the
next one starts. Each exit is written when its stage starts; what does not
block it moves to the next stage as a row of [Known debt](debt.md#known-debt).
The base work that follows them, other architectures on hardware, the rest
of `cargo adkos` and the compositor, is listed after them; what others build on top
of the base is outside the stages.

## Done

- **Boot and tooling**: workspace, `cargo xtask lint`, `test` and `run`, our UEFI loader, boot scenarios across CPU models; on `aarch64`, the signed loader boots on QEMU `virt` and the kernel reaches its log there, reading its console and virtio-mmio devices from the Devicetree.
- **Kernel core**: physical and virtual memory, frame allocator, 1 GiB pages for the physical window and 2 MiB pages for large heap allocations (with 2 MiB and 4 KiB pages as the fallback), exceptions, ACPI discovery, local APIC timer, SMP start-up, kernel heap, preemptive SMP scheduler, I/O APIC routing, MSI and MSI-X.
- **Objects and user mode**: handles with audited rights that can be narrowed and given an expiry, revoked with their objects released and the mappings made through them closed when it passes, even while queued in a message, channels that move handles, blocking waits, system calls through a per-process submission and completion queue, quotas of memory, handles, messages and programs lent by the parent, memory pressure handles that wake a process or its parent as memory tightens, file snapshots through `map` in `files`, written into memory the reader lends, lanes (two shared-memory rings per client) for block and socket traffic, shared memory with reference-counted frames and multi-producer rings, user mode, position-independent ELF programs from the initrd with ASLR.
- **Drivers in user space**: supervisor that restarts crashed drivers and stops their DMA while they are down; Intel VT-d with one DMA domain per driver across several remapping units, with endpoint and bridge scopes and requester IDs aliased by conventional PCI bridges, queued invalidation and interrupt remapping that checks each interrupt's source and turns off compatibility-format interrupts the firmware left on; AMD-Vi with one DMA domain per driver from the IVRS device ranges, the same bridge aliases and those the IVRS lists, and one interrupt table per device; PCI enumeration; display, PS/2 input and, in test mode, serial input, virtio block and net, NVMe, AHCI with MSI, xHCI with USB 2 hubs (USB 3 hubs written, run by no scenario), a USB keyboard and bulk-only mass storage probing.
- **Storage and network**: `adkfs` format 7 on blocks of 4 KiB (volumes up to 1 EiB), with every block encrypted and checked against a tree of keyed 256-bit tags, a journal that keeps each operation whole or absent and records small ones in one block, names up to 255 bytes in directories indexed by a keyed hash, atomic `rename` (`mv`) and replacing writes of any size; and the `files` service, which programs can also write at an offset; Ethernet, ARP, IPv4, ICMP, UDP, DHCP, TCP, DNS and a socket service open to any program, with outgoing connections.
- **Verification**: Kani proofs for rings, parsers, handles and shared memory release, an exhaustive test of channel collection, fuzzing of system calls (with unreachable channels freed) and of the services guided by the IDL, property tests of `adkfs` with power loss, public API checks, Miri on the host tests of the kernel, the `adkos` library and the shared libraries including the cryptography at reduced sizes, a 96 % line coverage floor and mutation testing.
- **Protocols**: the IDL in `idl/`, its stable wire format ([wire.md](wire.md)) with a 4080-byte body as an invariant, the runtime `libs/wire` and the generated `libs/protocols`, used by most system protocols.
- **Libraries**: a user library for writing programs.
- **Security**: hybrid Ed25519 + ML-DSA-65 image signatures verified at boot, key rotation and revocation, measured boot, KASLR for the kernel image, physical window, heap, stacks and register pages, TPM through the FIFO and CRB interfaces, with secrets unsealed through a salted, encrypted and authenticated session bound to the storage primary, encrypted users bound to the TPM, disk encryption, password attempt limits, a recovery key, protection classes, sessions, powerbox and trusted confirmation.

## Stage 1: real technical debt

**Closed** on 23 December 2026. The nightly run finished green on `main` at `0366f12` and again at `9b01d35`; the seven green nightly runs in a row were reached by 14 December, and from that day the project counted, instead of the last two of them on the closing `main`, a green run there and the failure rate of the random boots, as the exit below now says. The run after those, on `41b7cfd`, failed in two stages, and neither failure comes from adkos: the fuzzing coverage check counted code that a change removed on purpose as lost coverage, and one of the boots the nightly keeps by seed stopped in the firmware, before loading adkos, after a warm reset. The cause is OVMF from edk2-stable202511 to 202601: at every start it reads two pages that it hands to the system as free memory, and a warm reset keeps what the system left there (EDK II fixed it in edk2-stable202602). A loop of random warm resets under KVM showed it: with both pages cleared, 0 of 749 warm resets crashed the firmware, against 70 of 742 without. A stale first page crashes the firmware; a stale second page can name a program the firmware then runs, which was reproduced separately in QEMU and is otherwise read from OVMF's source. The loader keeps both pages out of use, so a program with no rights cannot steer the next boot of a virtual machine with that firmware. With that change in, the nightly run finished green on `9f8574e`, the `main` the stage closes on. No random boot of `cargo xtask chaos` on the project's test server failed: 0 of 688 on `9f8574e`, and 0 of 5,880 from `b10613a` on, by the evening of 23 December. Each reference machine gave a test mode report on 18 December, on `e5c9d8a`, and again on 23 December, on `b231972`, the loader change for the firmware pages that entered `main` as `9f8574e`, with the stage's other last fixes (the AMD-Vi exclusion range, the loader's USB checks, the page table zone and ACS): all seven checks pass in each of four boots, two on the laptop, one on the tower and one on the mini PC. The laptop and the tower may run `strict`; the mini PC may not, as its firmware TPM might be a chip on the bus and proves no maker, a case Known debt lists as Minor. Reviewers other than the authors of the code tried to break `main` on 11, 12, 18 and 21 December; their findings are fixed, except four that only deny service, which are not fixed but listed as Minor rows of Known debt for stage 2 or later: "TPM wait without an overall deadline", "A foreground program holds the console", "Endless listings" and "PCI bridges are believed in part". Page tables and IOMMU tables are kept apart from user pages; what Rowhammer can still reach stays a critical row of Known debt, accepted in writing. The rows this stage left open move to stage 2; the part of the TPM bus row that only the installer can close is its first work, as the exit below allows.

Critical debt is closed before anything else is built.

1. Inventory: every entry in [Known debt](debt.md#known-debt) is marked critical (it
   can break security or isolation, corrupt data on disk, let one process
   exhaust the system, or alone defeat signed boot, the security floor, the
   IOMMU or the TPM's sealed factor for someone with the machine in hand) or
   minor, with the reason and the stage that removes it; limits and shortcuts
   in the code that are not yet listed are added. (done: the table in Known
   debt, which also defines the classes.)
2. Memory quota for every process: a quota granted as a capability to every
   process, including the services started at boot, with their handle,
   message and program quotas granted the same way; the kernel's heap
   records, page tables, program images and stacks, and IOMMU tables charged
   to a budget; file mapping copies charged to the reader.
   (done: the services started at boot split the memory free at boot, less
   the reserve and the kernel heap their quotas can take, so their budgets
   add up to at most what was free; page tables, program images, stacks and
   IOMMU tables are charged to their process; messages hold at most 4 KiB;
   and readers lend `files` the memory for their copies.)
3. Flush in `block` and its drivers, and the `adkfs` journal ordered by it, so
   that a power loss with the disk's write cache on cannot corrupt a volume;
   the property tests then let writes land in any order between flushes;
   and authenticated data and metadata (a hash tree, or AEAD with a counter
   per block, whose root or counter is bound to a monotonic counter in TPM NV
   memory, since a sealed blob alone can be restored with an old disk), so any
   block changed or replayed offline is detected:
   a new on-disk format.
   (done: `flush` in `block`, `nvme` and `ahci`, and flushes around the
   `adkfs` journal, its replay and format; property tests whose disk loses any
   subset of the writes since the last flush; every `adkfs` volume with a tree
   of keyed tags, and a TPM counter, moved at every boot and checked against
   the superblock's epoch; item 8 moves it during the boot too. What a power
   loss still lets a copy of the disk take back is the disk integrity row of
   [Known debt](debt.md#known-debt).)
4. Complete isolation: transient execution mitigations chosen per CPU from
   `ARCH_CAPABILITIES` on Intel and from CPUID, family, model and microcode
   revision on AMD (eIBRS or IBRS, IBPB and VERW between domains of different
   trust, VERW before idle on CPUs with TSA, whose microcode must be current,
   no capsules of different trust on SMT siblings at once); constant-time AES
   (RustCrypto's portable fixsliced code; AES-NI waits for vector registers) and a
   constant-time check in CI for every primitive that handles a secret; bus
   mastering enabled only for a device inside a DMA domain, so a device the kernel
   cannot place or behind a unit that cannot start gets no DMA; devices that can
   reach each other without the IOMMU (no ACS on the path) put in one domain
   and given to one driver, ATS left off,
   and the frames of a domain that could not be cleared kept out of use; and
   device interrupts only through interrupt remapping.
   (done: per CPU, enhanced IBRS, AMD automatic IBRS or IBRS set on each
   entry; `BHI_DIS_S` or a software clear of branch history; IBPB on each
   address space switch, and on each entry where Retbleed or SRSO need it;
   VERW against MDS and TSA, with an AMD microcode check; system call numbers
   and handle indices masked against Spectre v1; SMT siblings kept offline;
   bus mastering off from the kernel's first step on every endpoint but the
   AMD IOMMU, OHCI and UHCI controllers and a display showing the boot framebuffer, and
   then only for a claimed device inside a DMA domain once its driver takes DMA memory; every unit blocking DMA
   from boot; ATS never enabled; frames of a domain that could not
   be cleared kept out of use; devices that may reach each other without the
   IOMMU grouped, with DMA for only one of them; interrupt remapping when
   every unit supports it, and no DMA for a driven device behind an IOMMU
   without it, nor on a machine without an IOMMU; no device falls back to the
   include-all unit when a scope lists a bridge the kernel cannot find; a
   device behind a bridge gets only ports and registers inside every upstream
   bridge's windows; no program runs on a CPU that would leave the kernel's
   indirect branches, returns or CPU buffers open to it. What is left is in [Known debt](debt.md#known-debt), all minor except Rowhammer: the DMA window at the handover, peer-to-peer DMA without ACS, the timing checks and the devices on bus 0.)

**Audited code**, also in this stage: the cryptography and the parsers of
untrusted input, and every other part marked to switch there, moved to the
crates of [audited code](dependencies.md), one part per pull request in the
order listed there, with official vectors for the
cryptography that stays ours; and every strong guarantee of the foundations
(isolation, capabilities, secrets, encryption, signed boot) tied to the test
or boot scenario that shows it, in a list that `ci-fast` keeps in step with
the tests, each guarantee without one either given a test or corrected in the
text (started: [guarantees](guarantees.md) lists them with their tests and
`cargo xtask guarantees` checks it in `ci-fast`).

**Critical debt from later items**, done in this stage ahead of the rest of those items, except what only closes on disks the installer makes: the loader signed for UEFI Secure Boot with a key of each machine's own ([Secure Boot](secure-boot.md)), and the machine secret sealed to the measured loader, PCR 7 and no boot options; the loader taking over the IOMMU at ExitBootServices, with RMRR mappings for the firmware's own devices, and the kernel adopting its AMD-Vi tables, and a boot refused when the ACPI tables list a PCI segment other than 0; the key list version and security floor kept in a TPM NV index only the loader can write, with the seal depending on them; a seal policy that needs a secret a device on a discrete TPM's bus does not have, sealing through an encrypted session and the boot counter read through an authenticated one (all from item 11); page tables and IOMMU tables in a physical zone of their own, with guard rows against user memory (from item 7); and ECAM on segment 0 with ACS read and enabled, and no DMA for a device that shares a group with another whose ports lack it (from item 19).

**Test mode on as many machines as possible**, also in this stage: the
`selftest` boot option reaches the keyboard, the screen and a USB stick for its
report on as many physical and virtual machines as it can (every xHCI
controller, USB 2 hubs (USB 3 hubs are written but no scenario runs them), a PS/2 keyboard found through ACPI; framebuffers in
any pixel format move to stage 2, see Known debt), and every rule relaxed to reach more hardware is relaxed only
in test mode, as the [security model](FOUNDATIONS.md#security-model) says.

**Exit**: items 1 to 4, the critical debt from later items, test mode and the audited code done; the findings of the outside reviews of `main` fixed; every entry in Known debt carries its class,
reason and stage; no critical entry is open, except the parts of the TPM bus row (with its release index gaps)
that only the installer can close, which become the
first work of stage 2 and part of its exit, and what the Rowhammer row says
is left once the page tables and IOMMU tables have a guarded zone of their
own, an accepted risk with no fix planned, which no later stage's exit counts
as open; `ci-fast` and `ci-full` pass, seven nightly runs in a
row have finished green (a cancelled run does not count), and the nightly run is green on
the `main` the stage closes on, with the failure rate of the random boots of
`cargo xtask chaos` on it reported.

## Stage 2: the base complete in QEMU

The whole base on `x86_64`, checked in QEMU, with `aarch64` following it in
QEMU from this stage on, so that no part of the base is written for one
architecture and rewritten for the next.

**Before the rewrites.** The stage opens with what of the stage 1 critical
debt only closes on disks the installer makes (the first part of item 10, as
[installer](installer.md) designs it), then with work that the rewrites below
would otherwise have to do twice:

- An audit for hidden doors: connections nobody asked for, keys fixed in the
  code, debug or test paths that skip a security check outside test mode, and
  any path through which the base, a service or the machine's owner could read
  a user's data. Each finding is fixed with a regression test, or becomes a row
  of [Known debt](debt.md#known-debt).
- Reproducible builds, offline, from crates checked against `Cargo.lock` and
  archived outside git: two builds of the same commit
  give the same bytes, and the build takes a stored profile as an input, so
  profile-guided optimisation (PGO) stays reproducible.
- On machines without an ACPI PM timer, the TSC rate the hardware reports
  checked against the HPET instead of the loader's measure across UEFI `Stall`,
  whose accuracy is the firmware's.
- Every architecture prepared: [architecture](architecture.md) updated (the
  kernel's memory map and the drivers' DMA barrier already live in each
  architecture's layer, and the portable lint builds for `riscv64` beside
  `aarch64`). The layer
  becomes a trait set, written into
  [architecture](architecture.md#hardware-model-generic-parts) (`Cpu`, `Paging`, `InterruptController`, `Timer`, `Context`,
  `Iommu`, `Entropy`, `EarlyConsole`), with port I/O, legacy interrupt
  routing and chipset registers behind the `x86_64` layer alone; the
  kernel's `Platform` names devices by bus (PCI by segment and address, a
  firmware node for platform and virtio-mmio devices); it already reads
  configuration space only through ECAM. Part A closes only when `aarch64`
  builds and reaches the kernel log on QEMU `virt` with one virtio-mmio
  device, so the trait set is known to be neutral before the ABI freezes.
- The shell rebuilt to the design of [shell](shell.md).

**Formats first.** The rest of the stage runs in two parts. Part A fixes what
cannot be changed once data or programs depend on it: the boundary study
below, the stable IDL of item 6, the final on-disk format of item 8 with its
header and key slots ([the final volume](volume.md)), and the
formats of the signed profile, key slots and updates of items 10 and 11, and
the driver interfaces described below, with the capsule manifest of item 14
that the driver manifest extends. Each
format is reviewed by a reviewer other than its authors before it is frozen,
and part A closes when all of them are frozen and `aarch64` reaches the
kernel log on QEMU `virt` (above). A protocol that no driver in
QEMU serves yet (the full `display` and `compute`, `i2c`, `spi`, `gpio`) is
written and reviewed in part A but stays at level 0 ([naming](naming.md))
until its first driver has run it, so a flaw that only a driver reveals costs
no new version. Part B then builds on them:
items 5, 7, 9, 12, 13 and 14 and the rest of items 10 and 11. A format changed
in part B is a new format version, never an edit of a frozen one.

**The stable ABI.** The system calls freeze in part A with the IDL, and
some of today's choices would otherwise be carried forever. Before the
freeze: calls 10 and 11 are retired for good and port I/O is two calls only
`x86_64` has, on a ports handle, each architecture having a range of numbers
for its own (done: `call::own`); call 4 (`VERSION`) is
retired too, instead of changing its meaning, and the ABI level is read
through the final `hello`; calls 28 and 29 are reserved for the direct
`call` and `reply_receive` of item 12, which enter the kernel directly, not
through the queue, and pass up to six registers each way; the entry
instruction (`syscall` on `x86_64`, `svc #0` on `aarch64`, `ecall` on
`riscv64`), the number register, the six argument and result registers and
the registers the hardware clobbers are fixed per architecture; quotas,
`Launch`, `ALLOCATE`, `FREE`, `MAP` and `SHARE` count bytes in multiples of a
page size the CPU query reports, since `aarch64` may use 16 or 64 KiB pages
(done, but for the report: `PAGE`); the system call queue
gets its final header of eight words, each index written by one side only (done:
`queue`);
errors take the range −4095 to −1 (done: `MAX_ERROR_CODE`, with
`NO_HANDLE` just below it); reserved fields must be zero (done for the
argument words a call does not read: `call::arguments`, and those `MAP` and
`READ` do not read for the object they are given) and every
structure passed by pointer carries its size and is little-endian, as the
wire format is (done for `Launch`: its first word is its size, up to
`MAX_OPTIONS`, missing fields read as zero and unknown ones must be zero);
the rights of the handle a message came through are delivered with it, in the completion of `RECEIVE` and in the
result registers of call 29; a lane keeps the
rights of the handle it was opened through, and narrowing means opening a
new lane through a narrower handle; the thread pointer register and the stack
alignment at entry are fixed for every architecture before threads come
(item 5); and the CPU query and the final `hello` are added; once 28 and 29
are built, the [native interface](architecture.md#native-interface) lists them
beside `queue`, `submit` and `exit`. Each is a pull
request of its own, reviewed with the format.

**`aarch64` in QEMU.** By the end of the stage, the kernel boots on QEMU
`virt` through UEFI, with the GIC, the generic timer, PSCI and a PL011 UART
found through the firmware's tables, reaches the shell and runs in `ci-full`
the boot scenarios that need no device DMA. The SMMUv3 driver, with one DMA
domain per driver as on `x86_64`, and the virtio drivers on `aarch64` follow
in stage 3. Where the firmware enters the kernel at EL2 and the CPU has the
virtualization host extensions (VHE, Armv8.1), the kernel stays at EL2, so
that it can host the virtual machines of stage 3 without moving; on a CPU
without VHE, or when it boots at EL1 as a guest, the same image runs at EL1
and hosts no virtual machines. Common code names only the `*_EL1` system
registers, which VHE redirects to EL2, chooses its timer at boot (the EL2
virtual timer where there is one) and drives the GIC through its version 3
system registers. On `riscv64` (item 26) the kernel runs in HS mode, where
the CPU has the hypervisor extension, for the same reason.

**Designed for Rust's `std` and async crates.** The interfaces of the base
that programs use (the system call queue and waits, events, files, sockets,
time and the terminal) are designed so that Rust's `std`, `mio` and
`crossterm` map onto them directly in stage 3, with no translation layer:

- Waits: `mio` registers each source once in its `Registry` with a `Token`
  and an interest (readable, writable), its `Poll` returns the events of every
  ready source in one call, and its `Waker` lets another thread end a wait.
  A wait set (`WAIT_SET`, `REGISTER`, `UNREGISTER`, `COLLECT`) keeps the
  registrations and returns every ready token, by readiness and not by
  completion: a completion would only save looking the handle up again, since
  the call that receives can share an entry with the next `COLLECT` through
  the call queue. `WAIT`, which takes the whole list of handles on each call,
  still serves the programs of the base, and a socket's room to send is a
  `WRITABLE` request on its channel. The `Waker` and the call queue as a
  source come with threads (item 5), and the slack, the clock and the wake-up
  alarm of a deadline take the reserved half of `COLLECT`'s third argument.
- Files and sockets with the operations and the errors that
  `std::io::ErrorKind` names. They are defined and not served yet
  ([files](files.md), [the network](network.md)).
- Time: a monotonic clock that never goes back, for `Instant`, and the time of
  day of the `time` protocol, which may jump, for `SystemTime`. The protocol is
  served to `files` alone so far ([time](time.md)).
- The terminal: today `screen` and `input` carry the text console one way,
  keys as bytes and output with the VT sequences that `libs/console` lists,
  with no size and no resize. Item 6 gives it a versioned protocol,
  [`terminal`](terminal.md), defined and not served yet: keys and
  resizes as events, the size on request, keys passed one by one (what
  `crossterm` calls raw mode) or as edited lines, and output with the cursor,
  colour and erase sequences `crossterm` writes. A program reaches only the
  terminal its launcher lent it as a handle, never the machine's screen or
  keyboard, as [Native applications](FOUNDATIONS.md#native-applications)
  requires.

Where one of these interfaces is chosen in part A, this is part of its review.

**Ready for AI on CPU and GPU.** No driver for a vendor's GPU is written in
the base (virtio-gpu, a standard, is its only one, item 16), but
items 5, 7 and 12 and the `compute` class of item 6 are to be designed so that
a vendor's driver capsule, AMD's or NVIDIA's among them, fits later without
changing the base, and so that the same paths speed up the rest of the system.
None of it loosens the IOMMU rules of the
[security model](FOUNDATIONS.md#security-model):

- Disk to device memory without copies: the driver of a device (a GPU, say)
  can grant whole pages of its memory to the NVMe driver as a capability, and
  the disk then writes into them by DMA, as GPUDirect Storage does. The pages
  are mapped in the NVMe driver's domain only while the capability lasts, the
  traffic always goes through the IOMMU, and two devices that can reach each
  other without it stay in one group, as today.
- Device queues as capabilities: a capsule can be given a queue of a device and
  its doorbell, on a page that holds nothing else, and submit work without a
  system call, only when the device isolates that queue in a DMA domain of its
  own (PASID or a virtual function, with ATS still off); otherwise its work
  goes through the driver.
- 1 GiB pages for capsules, and queues and interrupts placed by the PCIe
  topology, so a buffer can live on the node next to the device that uses it
  once item 17 brings NUMA.
- One device shared between capsules in isolation, through SR-IOV virtual
  functions or partitions such as MIG, only when each part has a DMA domain of
  its own and is granted as a capability; otherwise the whole device goes to
  one driver.
- AVX-512 and AMX on `x86_64`, and SVE on `aarch64`, usable by capsules, with
  their state saved per process (item 12); AMX's large tile state only for a
  process that asks for it.

**A base for every driver.** A driver should hold only what is particular to
its chip; what every driver repeats is done once in the base. The interfaces
are fixed in part A, before any driver outside the project depends on them:

- A driver manifest, the capsule manifest of [capsules](capsules.md) for
  drivers: match rules on standard identifiers (PCI class and IDs, USB class,
  ACPI `_HID`, Devicetree `compatible`, virtio ID), the resources it needs by
  name instead of fixed slots, the class protocols it serves and its limits,
  and any firmware it loads, named by hash and shipped in its signed package
  (item 11) and given to it as read-only memory, never by a path (item 15).
  Which identifier wins when several drivers match is fixed by the base,
  never by a driver, and a profile may narrow the devices a driver may
  claim. A source's catalog lists the match keys of every driver, so a
  machine downloads them whole and finds its driver without naming its
  devices ([capsules](capsules.md#how-a-machine-gets-its-drivers)).
- DMA through bus addresses of the driver's own domain, never physical
  addresses, with the device's limits (alignment, address width, boundaries),
  a field for a sub-domain (PASID) that is zero until it is used (ATS stays
  off), and explicit hand-over of a buffer between CPU and device, which does nothing on
  `x86_64` and keeps caches coherent where DMA is not.
- A kernel timeline object, a 64-bit counter that only grows, with signalling
  and waiting as separate rights and waits through the wait set of item 5, so
  one driver hands work to another (GPU to screen, camera to encoder) without
  waking the program that submitted it.
- `Device` with a generation that each restart raises, bus resets (function
  level, port or secondary bus) that only the base performs (a driver may reset
  its chip through its own registers, never at the bus), power
  states with dependencies, leases and wake sources. (started: defined in
  `idl/` at level 0, with the health and the firmware of a device, and served
  by nothing yet)
- What a driver and the base say to each other to recover: `health`, the
  heartbeat a program answers, and `firmware`, which lends a driver what it
  loads after each reset. (started: defined in `idl/` at level 0, served by
  nothing yet)
- Buses as protocols: `usb_device`, `i2c`, `spi` and `gpio`, each limited to
  the devices granted, so class and vendor drivers run as processes apart from
  the bus driver, with no registers or DMA of their own: the bus driver maps
  their buffers in its domain. (started: defined in `idl/` at level 0, served by
  no driver yet)
- The device classes complete before they are frozen: `block` with its
  `block_queue` (atomic write unit, placement hints, several queues, discard,
  zeroes, and a read of a chosen copy; the disk drivers serve it, one request
  at a time and with no discard yet), `network` (queues, RSS, flow rules,
  offloads, header split, registered regions, a MAC address the system sets, random per network by default),
  `wireless` (scan, join, keys, country and power, and 802.11 frames for chips
  that leave the MAC layer to the system), `display`
  (planes, atomic commit, timelines), `compute` (address spaces with explicit
  binding and timelines, beside the AI work above), `audio` (a ring with the
  hardware's position and time stamp), `sensor` (batched samples) and `video`
  (pictures coded and decoded, one by one or as a stream); `camera` is reserved. The `wireless` protocol is in the base; the 802.11
  layer and the WPA supplicant are one capsule on top of it, shared
  by every Wi-Fi driver, while the driver serves `network` to the stack. That capsule
  applies a signed regulatory database, scans and joins with a random MAC
  address per network by default and sends no probes naming saved networks.

Part B then builds the common pieces in QEMU: those bus addresses per domain,
mapped once for rings and per request for clients' buffers, with large IOMMU
pages where aligned (items 5 and 7); the cache hand-over and barriers in each
architecture's layer; a driver library, `libs/driver`, with typed registers
of explicit byte order, DMA buffers, descriptor queues and an event loop per
core, so a driver needs no `unsafe`, with virtio-net, virtio-blk and NVMe moved
to it first, and the library adding no `unsafe` outside the places item 13
allows; one interrupt handle per queue, an MSI-X vector on the core that serves
the queue once items 16, 17 and 19 bring them; the xHCI driver split into the
bus driver and its HID and mass storage drivers over `usb_device`, so
`usb_device` has a user in QEMU; and a simulated, hostile device and the same
tests for every driver of a class (item 13).

**Ready for virtual machines.** In stage 3 the kernel is to host virtual
machines, so that software built for other systems can run unchanged, with
its own system, inside one. Part A designs what would otherwise have to change
then:

- One memory object can be mapped into a process, into a device's DMA domain
  and into a guest's address space, with the same rights and charged to the
  same quota (items 5 and 7).
- The signed profile (item 10) can grant a capsule the right to create
  virtual machines, and route a device to such a capsule for its guest.
- The `display` class and the surfaces of a program take buffers from another
  capsule (a range of a memory object) with their pixel format and layout
  modifier, timelines (above) that say when a buffer is ready and when it is free again,
  and child surfaces placed relative to their parent, such as menus. Both are
  defined and not served yet ([windows](surfaces.md)).
- The vector state saved per process (item 12) is the state a virtual CPU
  saves too.
- The test mode report lists what the CPU offers for virtualization (VMX with
  EPT, SVM with NPT, APIC virtualization; VHE and the GIC version on
  `aarch64`).

Part A starts with a study of the boundary between a capsule and the system, followed by a security review that tries to break it: what a compromised capsule (an app, a driver, a desktop or a service) can do through its handles, IPC, the IDL and wire format, and the system calls; how the failures of similar boundaries elsewhere (Android's Binder, Mach messages and XPC on Apple's systems, D-Bus) apply to it; where post-quantum cryptography belongs on it (a channel inside one machine is guarded by the kernel, a channel that leaves it by items 9 and 18); and how to make it easier still for a developer to use correctly. Each finding, with a reproducer that fails, becomes a pull request that keeps it as a regression test, or a row of [Known debt](debt.md#known-debt), before work on items 5 to 14 goes on.

5. Bulk driver traffic: lanes already carry block and socket traffic, disk requests move up to a page, and `files` caches whole pages; batched system calls in the `adkos` library, a wait set for many handles (as the `std` section above describes), several requests in flight per client and multiple queues per device remain. DMA mappings stay strict, each one removed from the IOMMU when its request ends, with addresses reserved per request and the invalidations kept to the entries removed, so that strict mode costs little ([Fast & Safe IO Memory Protection](https://www.cs.cornell.edu/~ragarwal/pubs/fands.pdf)) and isolation is never loosened for speed; and the threshold between copying a message and sharing its pages in a lane is chosen by measurement. Threads in user space come with this item: several threads per process, each scheduled on any CPU, sharing the process's address space, handles and quotas, designed together with the wait set so that one thread can wait while another submits. Their design keeps isolation as it is: SMT siblings stay offline until the core scheduling of item 17; unmapping a page reaches every core that runs the process before its frame is reused, since the lazy TLB invalidation of [Clusters, HPC and large models](architecture.md#clusters-hpc-and-large-models) assumes one thread per process; each thread's vector state is saved at each switch, never lazily; quotas stay charged per process, not per thread; and killing a process or revoking a handle reaches all of its threads. NVMe queues per CPU and multi-threaded drivers then follow.
6. IDL for every system protocol, with a stable binary encoding and API levels; the base for native apps and for other languages later. (started: the format in [wire.md](wire.md), its runtime `libs/wire`, and `cargo xtask idl`, which generates `libs/protocols` and is checked by `ci-fast`; `echo`, `directory`, `open_file`, `program`, `sealed`, `account`, `volume`, `install`, `screen`, `input`, `socket`, `block`, `lane` and `process` run on it, each channel keeps the level its `hello` chose (`screen` and `input` have no `hello` yet), and `device`, the unserved device classes, `health`, `firmware`, `terminal`, `launch`, `byte_stream`, `internet` with its sockets, `time`, `surfaces`, `surface`, `window_input`, `pointer`, `accessibility`, `transfer`, `offer`, `log`, `log_reader`, `metrics` and `metrics_reader` are defined; the rest move to it one at a time.) The item is done with every device class of `idl/device.adl` (`block`, `network`, `wireless`, `display`, `input`, `audio`, `serial`, `clock`, `power_source`, `sensor` and `compute`, and the bus protocols `usb_device`, `i2c`, `spi` and `gpio`, with USB devices reaching them through HID, mass storage and CDC) as a versioned protocol in the IDL, and with a terminal protocol for the text console in place of the one-way `screen` and `input`, as the `std` section above describes, so any profile builds on them without touching the kernel, and with the classes that have a base driver in QEMU (`block`, `network`, `display`, `input` and `serial`) served by it. The other classes are served later: `clock` and `power_source` by the UEFI and AML services of item 19, `audio` and `sensor` by the standard drivers of item 20, `compute` by virtio-gpu (item 16) and drivers on top of the base, and `wireless` by Wi-Fi drivers on top of the base.
7. Memory: file mappings backed by the page cache itself rather than a copy, freed heap memory returned whatever its size, fewer fragments, zero-copy transfer of large messages, and handle expiry by a timer per deadline rather than a sweep inside the timer interrupt, with mappings closed at the deadline and the expiry visible to `Shared`; user stacks sized by the program instead of fixed; memory encryption (TME, SME) turned on where the firmware offers it.
8. `adkfs` on top of the page cache, with read-ahead on sequential access, and its limits in [Known debt](debt.md#known-debt) closed: one final on-disk format, as [the final volume](volume.md) designs it, with 4 KiB blocks, 32-byte keyed tags, a cipher suite named in the header and key slots without a fixed count on sealed volumes and a hybrid logical journal, which records small changes such as an `fsync` of a few blocks as compact entries instead of whole blocks (as ext4's fast commits do), made before any volume holds real data, anchored in the TPM as often as its NV memory bears (done) and a first setup that a power loss leaves unmountable.
9. TLS in the base, as security rather than an application: links between nodes, updates and device sync.
10. Signed, declarative configuration, the same on a headless server and a laptop (the profile of [capsules](capsules.md)); logs and metrics always on and kept on the machine, and a remote console as an optional app; [scripts](shell/scripts.md#scripts), lists of shell commands run by hand or scheduled under `svc`; the device phrase and owners of [authority](authority.md), a manufacturer's machine left for its first boot with no key ([authority](authority.md#machines-from-a-manufacturer)), with the phrase replacing the disk's recovery code; removing a user and resetting the machine destroy a key held in the TPM, as Apple and Android erase, so that neither the phrase nor any other secret opens what they erased, but for a removed user's own [recovery key](authority.md#a-users-recovery-key); each user's recovery key printable and replaceable; disk slots for every user, rewritten when a password changes, and no fixed limit of unlocked users; a slot for an organization opens the volume and never an account, and every user sees that it exists; a network slot unlocks a machine only through its owner's own server. An installer first asks for a normal or an advanced installation. The normal one is short and needs no technical knowledge: it checks the machine and, when the IOMMU or the TPM is off, explains on the screen how to turn it on in the firmware setup; when either is missing, it says the machine is below the [hardware minimums](FOUNDATIONS.md#hardware-target) and stops; then it picks the disk, shows the device phrase and asks for three of its words at random, and offers to create the first user, who becomes the owner, or to go on without users, the phrase then acting as owner. The advanced one adds fine settings (slot and volume sizes, network, keyboard layout) for those who need them, but never goes below the security minimums: the disk is always encrypted (`files` never mounts a plain volume), and the installer refuses a machine without a TPM and an IOMMU, as item 11 then makes every boot do. A server installs from a profile signed by an administrator's key, with no screens: its phrase is encrypted to a key the profile names (X25519 with ML-KEM-768) and written where the profile says (the install medium or the output of an image build), never shown on the serial port, and its disk unlocks at boot through a network slot: a key from the owner's own server combined with the TPM secret.
11. Atomic system updates with A/B images and rollback, packages as blobs addressed by hash, TUF roles with threshold keys, a transparency log and staged rollout, as designed in [updates](updates.md); firmware PCRs sealed through signed policies, encrypted TPM sessions and remote attestation; keys as kernel objects behind a key service; the loader signed for UEFI Secure Boot; the loader taking over the IOMMU before ExitBootServices, with the RMRR mappings the boot display and USB controllers need, and passing its randomness to the kernel in the boot information; a machine without a TPM 2.0, a [hardware minimum](FOUNDATIONS.md#hardware-target), refused, after AMD firmware TPMs are driven and with a message on the screen that says why a boot is refused or limited and how to turn the IOMMU or the TPM on. (started: images are signed with a base version and a security floor that the loader enforces, and the loader boots A/B slots with tries and a confirmation from the running system. The loader's signature, its IOMMU takeover, the TPM binding of the floor and the TPM bus are critical debt, done in stage 1, except what only closes on disks the installer makes, which opens part A of stage 2.)
12. Measurement first: steps 1 and 2 of the [performance path](architecture.md#performance-path), the benchmark suite with the energy counter and a warning in CI when a result gets worse, then the CPU features of step 2, each with a generic fallback, among them AES-XTS for the disk through the vector AES instructions (VAES) where the CPU has them, AES-NI otherwise and the portable constant-time code as the fallback, and hardware control-flow protection (CET shadow stacks and indirect branch tracking) where the CPU has it, with vector state saved per process. IPC is measured on one of the [reference machines](#reference-machines), with the system started on one CPU (a boot option this item adds), against a numeric target: the median round trip of a call and its reply between two processes within twice the round trip (call plus reply-receive, about twice the per-message figure of step 1) of seL4's own IPC benchmark on the same CPU, and below the median round trip of a pipe ping-pong between two Linux processes pinned to one core on the same machine. The item is done when the target is met, with the direct switch from caller to server without the scheduler (step 4) through combined `call` and `reply_receive` system calls that this item adds to the ABI; adaptive polling per CPU (step 7) in item 17 then brings it within 1.25 times seL4's round trip, which stage 3 needs. Efficiency is measured too: a scenario that boots in 64 MiB, and in the least memory the firmware allows, reports the memory in use and sets the memory target of the smallest server profile, and the wakeups per second of an idle system are counted and kept at ten or fewer, which needs the kernel to stop its periodic tick on an idle CPU. (started: the `one-cpu` option, the scenarios that hold the base to 64 MiB at the password and 32 MiB at rest, and an idle CPU without a tick.)
13. Deeper verification: the `unsafe` blocks outside the three allowed places moved into them, and the coverage gaps of [Known debt](debt.md#known-debt) closed (Kani bounds, the Loom pair, leak detection, the KASAN quarantine, coverage of the `adkos` library and timing checks for every primitive that handles a secret and is meant to run in constant time); a symbolic proof of channel collection, which needs a smaller model than CBMC gets today or another tool. Drivers fuzzed from the device side: a model of a hostile device returns corrupt completions, descriptors and events (NVMe, virtio, xHCI) to each driver, and the oracle is that no client ever gets another client's buffer or data, as [PeriScope](https://ndss-symposium.org/ndss-paper/periscope-an-effective-probing-and-fuzzing-framework-for-the-hardware-os-boundary) does for Linux drivers. Refinement types with Flux on the code as it stands (handle rights, page table and ring invariants), as [TickTock](https://doi.org/10.1145/3731569.3764856) did for Tock's isolation, since they need no frozen design. Once the kernel design stops changing, Verus for the frame allocator, page tables and IOMMU mappings, as Atmosphere and Asterinas do, and Aeneas with Lean for cryptography and parsers that need full proofs. Creusot and Prusti are not used, being less mature for kernel code. The whole kernel is out of reach (seL4 took about 20 person-years for 9,000 lines designed for the proof); drivers, hardware and configuration stay outside the proofs.
14. Steps 1 to 3 of the capsule work ([capsules](capsules.md#order-of-work): the manifest, the session applying a profile's routes and quotas, and the `launch` protocol) and a minimal `cargo adkos` on cargo: `new` with the `service` template, `build`, `test` and `run` in QEMU, with errors that name the manifest line to change, as designed in [developing](developers.md). Each template is a working example, and CI builds, tests and runs all of them, so they never drift from the base. The `driver` template comes with the device manager of item 15, the `cli` template with the terminal protocol of item 6, the `app` and `kiosk` templates, which draw through the surface protocol, with the compositor of item 25, and the host simulator, `sign` and the rest of `cargo adkos` with item 24.

**Exit**: the work before the rewrites done; part A's formats frozen after their review, the driver interfaces, the `compute` class and the device memory and queue capabilities of the AI work above and the interfaces the virtual machines above need among them; the boundary study and review done; items 5 to 12 and 14 done and the symbolic proof and device-side driver fuzzing of item 13 in CI; every
boot scenario passes across the CPU matrix of [Real hardware
first](architecture.md#real-hardware-first); seven nightly runs in a row finish green (a
cancelled run does not count), the last two on the `main` the stage closes on; the IPC and
idle wakeup targets of item 12 are met and the benchmark baseline is recorded; `aarch64`
boots on QEMU `virt` and passes its scenarios in `ci-full`;
no critical debt is open.

## Reference machines

From stage 1 on, a set of physical machines (today a laptop, a tower and a
mini PC, all `x86_64`, and an `aarch64` machine once one is available) boots
`main` from USB in test mode, and every stage closes with a test mode report
from each of them. From stage 2 on, one of them with UEFI, an IOMMU and a TPM
also boots `main` every week and runs the scenarios that fit it. What
fails there is recorded in Known debt, as critical when it meets the
definition in [Known debt](debt.md#known-debt).

## Stage 3: servers and virtual machines

The platforms of [Servers and virtual machines](architecture.md#servers-and-virtual-machines).

15. Device manager with class interfaces: it builds the device tree, binds drivers by the match rules of their manifests, with no fixed count of devices of a class (today four disks), and hands each one only its resources; and the [supervisor](architecture.md#kernel-model-safe-microkernel-with-isolated-drivers) in user space, which watches every driver and service (crash, timeout, heartbeat, memory limit), restarts them with backoff after a device reset and with fresh handles, and disables one that keeps failing; resets done by the base, PCIe errors (AER and DPC) turned into a recovery the driver and its clients see, and a watchdog per queue for classes with long work (GPU, network, block); and the firmware service, which gives a driver its firmware as read-only memory and again after each reset, and never lets it read a path; and base drivers as signed packages of the release, the installer keeping those the machine needs plus a reserve set, and a new device's driver found in the release's driver index, downloaded whole and matched on the machine, after the person agrees the first time ([capsules](capsules.md#how-a-machine-gets-its-drivers)).
16. Server platforms, as complete as possible: modern virtio with multiqueue, virtio-mmio for `aarch64` on QEMU `virt`, virtio-iommu, guests of AMD SEV-SNP and Intel TDX confidential VMs, vsock, rng, balloon and paravirtual clocks, then ENA, MANA, gVNIC, VMBus and the VMware devices; and the network stack's missing parts: an interrupt-driven card, a TCP receive window and round-trip estimate, a fast resend and the data that arrives ahead of a gap kept, DHCP lease renewal, and the stack's fixed limits granted as capabilities; and virtio-gpu as the first driver of `display` and `compute`.
17. Throughput, measured at every step: steps 3 to 7 of the [performance path](architecture.md#performance-path), and items 1 to 4 of [Clusters, HPC and large models](architecture.md#clusters-hpc-and-large-models) (lazy TLB invalidation, NUMA, huge pages reserved at boot and isolated cores); core scheduling, so SMT siblings come online running threads of only one process at a time; time protection between domains of different trust, through Intel CAT where the CPU has it, measured against the huge pages it can conflict with; CAT splits only where lines are allocated, and channels through shared cache directories survive it, so domains that must not time each other also avoid running at once on cores that share a last-level cache.
18. A node service whose encrypted channels serve both a server cluster and syncing a phone with a desktop.

**Two ways to bring programs, and whole systems in virtual machines.** adkos
emulates the interfaces of no other system, and the project ships no POSIX
layer, no Linux or Windows ABI and no `libc` underneath. A program comes
either as Rust built for adkos or as WebAssembly built for WASI. Software
built for another system is not translated either: it runs unchanged, on
that system's own kernel, inside a virtual machine (below and item 28).
The two ways start once the stable IDL of item 6 and the capsule work of item 14 are
done, Rust's standard library first, since the WebAssembly runtime builds on
it.

**Rust's standard library.** A Rust target for adkos whose `std` is written on
the base's protocols, so that a crate using `std::fs`, `std::net`, `std::time`,
`std::io`, `std::env` or `std::thread` builds with `cargo` unchanged. It keeps the capability model: paths
resolve only inside the directories the capsule was granted, as there is no
global namespace; sockets open only through a network the capsule was
granted; `std::env` reads only the arguments and variables its launcher passed
to this program, never a global configuration; `std::process` starts programs
through `launch`, passing handles explicitly; and what has no meaning on adkos
returns an `Unsupported` error instead of being emulated. The target is
proposed upstream to Rust, so that it can come with the toolchain, and the
templates of `cargo adkos new` move to it from the `no_std` runtime of
[writing programs](programs.md).

**Reference adaptations.** Beside `std`, the project writes and maintains the
adkos backends of two crates that much of the Rust ecosystem builds on, and
offers them upstream: `mio`, so that `tokio` and the asynchronous crates on top
of it run unchanged (its single-threaded and multi-threaded runtimes,
the latter on the threads of item 5), and `crossterm`, so that terminal programs do. Both keep the
capability model of `std`: `mio` waits only on handles the program holds, and
`crossterm` drives only the terminal lent to it. Each is checked in CI by the
parts of its crate's own tests that apply.

**WebAssembly runtime.** The project ships and maintains one reference
runtime, outside the base, that runs WebAssembly programs built for WASI 0.2
(Preview 2, the component model) unchanged, so a program written in Rust, C or
any language that targets WASI runs on adkos, and on every architecture it
supports, without a port. It aims to be as fast and as compatible as the best
WASI runtimes elsewhere:

- The runtime is [Wasmtime](https://wasmtime.dev), written in Rust and fuzzed
  continuously, taken at its latest stable version through `cargo vet`, and
  built on adkos's `std` with Wasmtime's own platform layer for systems other
  than Unix and Windows.
- A WASI program is an ordinary capsule whose manifest says `runtime: wasm`,
  not a kind of its own ([capsules](capsules.md#capsules)): it runs in its own
  process, with its own manifest, grants and quotas, so a program that
  escaped Wasmtime's sandbox would hold only its own handles, never another's.
- Every WASI interface is served by an adkos capability the capsule holds:
  files and directories by handles that the manifest or the powerbox grants,
  sockets by the socket service, clocks and randomness by the kernel. A
  program reaches nothing it was not granted, and the runtime adds no ambient
  authority of its own.
- Ahead of time only, never just in time: no process ever turns pages it
  wrote into code. A module is compiled to native code by Cranelift,
  Wasmtime's optimising compiler, when its package is installed, in a base
  service of its own that holds no handle but the module it reads and the
  code it writes, treats the module as untrusted input and is charged to a
  quota of its own, since one module can ask for far more memory to compile
  than to run. A package never carries compiled code: only what this service
  compiled on the machine runs. The service tags the whole compiled file with
  HMAC-SHA512 under a 256-bit key of the machine that the TPM never guards
  alone (derived, as the disk key is, from what the TPM seals and a factor it
  does not hold), over the hashes of the module and the code, the package and
  capsule it was compiled for, the compiler's version, the CPU features it
  used and the key's epoch, so a new epoch voids everything a faulty
  compiler produced. The kernel knows only "tagged code ahead of time", a
  right of the profile: it maps such code executable only into the process of
  the package and capsule the tag names, never as a program image, and
  refuses code from a compiler version below a floor that a fix of Cranelift
  raises, so the affected modules are compiled again.
- This adds to the trusted base: Cranelift is trusted to compile safe code,
  since a miscompiled module could leave Wasmtime's sandbox, though only into
  its own process and grants; and a compromised service could tag any code,
  which still runs only as a WASI program with that program's grants. Both
  get a review that tries to break them, as the boundary of stage 2 does, and
  their own tests in [guarantees](guarantees.md).
- A module that arrives while a program runs goes to the same service. Where
  it cannot be compiled and tagged, as in test mode, which opens no key, it
  runs in Pulley, Wasmtime's interpreter, which needs no executable pages.
- Bulk reads and writes go through the same lanes as native programs, so a
  WASI program's I/O takes the same path as a native one's.

**Virtual machines.** The kernel is to host virtual machines with as little
code as the hardware allows, counted in its
[size budget](FOUNDATIONS.md#principles), and everything else runs in
capsules:

- The kernel has two kinds of object for it. A `vm` is a guest address space
  (EPT on Intel, NPT on AMD, stage 2 on `aarch64`, the G-stage on `riscv64`)
  into which memory objects are mapped with rights; it and its page tables are
  charged to the quota of the capsule that made it. A `vcpu` runs the guest
  and returns each exit (an access to unmapped MMIO or ports, a halt, a guest
  page fault) as a packet. A region the guest writes, such as a virtio
  doorbell, can be bound to an event that wakes the capsule serving it, and an
  event to a virtual interrupt, so a device talks to its guest without going
  through the monitor. The virtual CPU's interrupt controller and timer (APIC
  virtualization or AVIC, the virtual GIC, AIA) and its vector state stay in
  the kernel; no device is emulated there. Each architecture keeps its part
  in its own layer, and exit packets carry that architecture's data
  unchanged.
- Guests add mitigations to those of stage 1: an L1 data cache flush and
  VERW on entry where the CPU needs them, and IBPB before returning to the
  monitor after a guest ran
  ([VMSCAPE](https://docs.kernel.org/admin-guide/hw-vuln/vmscape.html)). A
  virtual CPU never shares a core with another domain (item 17).
- The monitor is a capsule of kind `vm` ([capsules](capsules.md#capsules))
  holding only the `vm`, its `vcpu`s, the guest's memory and channels to its
  devices. Each virtual device (virtio block, net, fs, gpu, sound, vsock,
  console, rng and balloon) is a capsule of its own holding only what it
  serves, as crosvm runs each device in a process of its own, so a guest
  that breaks a device holds only that device's handles. The project writes
  and maintains a reference monitor outside the base, built on the rust-vmm
  crates checked by `cargo vet`. Its design follows Firecracker and Cloud
  Hypervisor, which run only on Linux and so cannot be used as they are. It
  boots a Linux kernel directly, without firmware: through PVH on `x86_64`
  and through the Linux boot protocol on `aarch64`.
- No memory is merged between guests by scanning for equal pages (as KSM
  does), since merged pages leak across guests through timing and Rowhammer
  ([Flip Feng Shui](https://vusec.net/projects/flip-feng-shui)). Pages are
  shared only explicitly, as read-only images copied on write, and only
  between guests of one user and one level of trust.
- A device, or an SR-IOV virtual function or partition with a DMA domain of
  its own, can be granted to a guest as a capability, as to a driver: only
  where the IOMMU isolates it, together with every device of its group, with
  ATS off, a function reset before and after, and its interrupts through
  interrupt remapping. These rules are never relaxed: test mode, which
  relaxes them for drivers, starts no guest.
- Virtualization is not a [hardware minimum](FOUNDATIONS.md#hardware-target):
  a machine without it runs everything else and no guests.

**Exit**: items 15 to 18 done; the `std` target passes the parts of Rust's own
library tests that apply to it in CI, and the `mio` and `crossterm` backends
the parts of theirs; the WebAssembly runtime passes the
official WASI test suite in CI; the signed image boots on every platform of the table and passes
the server scenarios (disk, network, vsock where the platform offers it, an update with rollback, and a
clock that does not drift over a day); `aarch64` on QEMU `virt` passes the same
server scenarios, with its drivers' DMA through SMMUv3; KVM and Cloud Hypervisor
run in CI, and Hyper-V, VMware, AWS Nitro, Google Cloud and the SEV-SNP and TDX guests are checked by hand to close the stage;
a Linux guest and adkos itself boot in the reference monitor and pass their scenarios in CI, on `x86_64` under KVM with nested virtualization and on `aarch64` in QEMU with EL2 emulated;
no benchmark median is more than 5 % worse than the stage 2 baseline; IPC is within 1.25 times seL4's round trip (item 12); no critical debt is open.

## Stage 4: real hardware

19. Platform: the AML interpreter as an isolated user-space service, so interrupts are routed as the firmware describes and devices that only ACPI lists (such as I2C touchpads) are found; generic PCI Express with MSI-X for every driver, through ECAM, with ACS read and enabled where the ports offer it, so devices behind ports that isolate them get domains of their own; UEFI runtime services; physical memory above 64 TiB, and AMD-Vi tables sized to the units the firmware lists; AMD-Vi interrupt tables freed when their driver exits; corrected ECC errors reported, and a warning on machines without ECC; periodic self-tests of each core on idle time (integer, vector, cryptography and CRC units against known answers), and a core that fails taken out of the scheduler and reported, since a defective core corrupts data silently ([silent data corruption at scale](https://arxiv.org/abs/2102.11245)).
20. Every class driver of the [standards table](architecture.md#drivers-by-standard-not-by-product), proved on real machines, each with its class added to `idl/device.adl` first, including xHCI SuperSpeed hubs, I2C and SPI over their bus protocols, USB mass storage over bulk-only and UAS mounted as a volume, CDC-NCM, CDC-ECM, RNDIS and MBIM networking, USB HID beyond the keyboard (mice, touchpads, consumer keys), I2C-HID, HID over SPI and HID sensors, CCID smart cards and FIDO2 keys, USB Audio, UVC, Bluetooth HCI, SDHCI, UFS, EDID, USB4 behind the IOMMU, Intel HD Audio, the ACPI embedded controller, CPPC and signed UEFI capsule updates. Each standard that QEMU emulates (SDHCI, UAS, USB network, CCID, HD Audio, UFS) is also tested there in CI.
21. Power in the scheduler: deep idle states and frequency that follows load (step 9 of the [performance path](architecture.md#performance-path)), work gathered on few CPUs so the rest sleep and are woken on demand, and thermal limits; timer slack on waits with a deadline, so wakeups gather, and background capsules frozen by the session until a message or one of their deadlines arrives (the [mobile lifecycle](FOUNDATIONS.md#native-applications)); on hybrid CPUs, background work placed on the efficient cores from the capacities and hints of [Using all available hardware](architecture.md#using-all-available-hardware); and suspend to RAM (S3) where the firmware offers it, otherwise suspend to idle, reaching S0ix where the platform supports it, with every driver reaching its low-power state through the power states and leases of `Device`. Each is kept only if no benchmark median gets worse.

**Virtual machines on hardware.** The stage adds interrupts posted to
running guests (APIC virtualization or AVIC, GICv4, and posted interrupts
through the IOMMU for granted devices), large pages in guest address spaces,
and idle guests that never wake their host core.

**Exit**: items 19 to 21 done; three distinct physical machines (at least
one Intel, one AMD and one laptop) boot from USB and pass the boot scenarios
that fit them plus the server scenarios of stage 3 that need no hypervisor
(all but vsock) on their own disks, and on the network through a USB adapter
of a standard class (CDC-ECM/NCM or RNDIS), since their Ethernet chips have no
base driver; one of them hosts a Linux guest with a device granted to it;
cycle counts and energy are measured on them and recorded; no critical debt
is open.

## The base after stage 4

The base is complete only with these items, which follow the four stages.

24. The rest of the `cargo adkos` tool, on top of the minimal version of item 14: the host simulator, `sign`, the other commands designed in [developing](developers.md) and a template for every kind of capsule (a graphical app, a program for the shell, a service, a driver and a kiosk), each a working example that CI builds and runs; the capsule lifecycle ([capsules](capsules.md)) and system-scheduled background tasks; capsules ship as the packages of item 11, with atomic install and per-app storage.
25. The compositor and input services that isolate windows and input, and the protocols for surfaces, input, accessibility and localization that any UI toolkit built on top uses; they join the base as small services when the first screen-based profile needs them ([capsules](capsules.md#compositor-and-input)).
26. Second and third architectures on hardware: `aarch64`, already in QEMU from stages 2 and 3, with Devicetree beside ACPI, on Arm SystemReady machines that meet the [hardware minimums](FOUNDATIONS.md#hardware-target) (UEFI firmware, GIC, generic timer, PL011 serial, PSCI, SMMUv3), with pointer authentication and branch target identification; then `riscv64` (SBI, PLIC and AIA, the RISC-V IOMMU).

## On top of the base

Outside the stages of the base. The base includes no apps, desktops or stores and installs none by default; it gives everyone the stable interfaces, `cargo adkos` and its templates (item 24). Apps, desktops, stores, editions and the drivers for one vendor's chips come from their vendors, the community or projects of their own, each in its own repository; an app the project itself publishes, because it is useful or because companies ask for it, is such a project too, never part of the base. The items below are what the base must make possible for them.

22. Chip-specific drivers for documented hardware, as driver capsules outside the base, built by their vendors or the community: the wired Ethernet families (Intel e1000e and igc, Realtek RTL8111/8168), Wi-Fi for a few common chips over the `wireless` protocol, with one shared 802.11 and WPA capsule, and USB networking until then, and GPU acceleration for one documented family.
23. Clusters and HPC: items 5 to 7 of [Clusters, HPC and large models](architecture.md#clusters-hpc-and-large-models) (RDMA, CXL memory tiers and open accelerators).

**Stores and software from other systems.**

27. Sources and stores, used from the shell: the base shell searches, installs, updates, rolls back and removes apps with the actions of `pkg` ([shell](shell/scripts.md#packages-and-cargo-adkos)), with no other tool and no desktop; a machine fetches a source's catalog whole, page by page, never a package by name, and a capsule's screenshots and long text only when someone opens its page, so a source never learns what a machine looks at. A store is not part of the base: the server that keeps a source is a program of its own, in Rust and in a repository of its own, that anyone runs at home, on a rented server or on another system, and a graphical store is a capsule others build, without privileges over the protocol that `pkg` uses. The official source below runs that same program, as a project of its own. The official source is the one the default profile names, run by the project on its own servers, where anyone who passes publisher verification (below) may publish. It is never the only one allowed: the owner may add other sources, by a command or by opening a source file, each a list of mirrors and a root key that the trusted path shows before the owner confirms it, since every capsule is isolated whatever its source; anyone builds one by publishing a signed index with `cargo adkos` to an OCI registry; and a profile may fix the list, as a managed device or a parental control does ([profiles](capsules.md#profiles)). One app has one listing: publishers pass a verification, designed with this item, that at least proves their domain or code host account, as Flathub does, and they pay nothing; short names are unique, generic words belong to no one, a person decides on a name close to an existing one, and an installed app follows its identifier and key, never its name again. The store runs the automatic checks and a person reviews what they cannot catch, as [updates](updates.md#for-developers) says. Closed source apps are allowed and labelled as the publisher's binary.
28. Software from other systems, unchanged, in virtual machines on the monitor of stage 3, so that existing apps and services can run on the finished base, each guest confined to what its capsule was granted. Server images (OCI) come first, since they need no compositor; the rest follows item 25. The focus is Linux, Windows programs through Wine and Proton inside it, and Android.
    - **What the project builds**: the monitor of stage 3, the protocol of the agent that runs inside a guest, and a `cargo adkos` template to build a signed guest image. Guest kernels and images (a minimal Linux, AOSP) are projects of their own outside the base, built and signed like any capsule.
    - **One guest per app**: each app, or each group of apps from the same signer, runs in a micro virtual machine of its own, started from a shared read-only template and kept in the user's encrypted volume; each OCI image in a guest of its own, its signature checked first.
    - **Windows programs**: a `.exe` or `.msi` opens by default in a Linux guest with Wine, or Proton for games, from that guest's distribution, never shipped by the project, which needs no Windows licence and no company's service; Proton already runs most Windows games ([ProtonDB data, 2025](https://www.tomshardware.com/software/linux/nearly-90-percent-of-windows-games-now-run-on-linux-latest-data-shows-as-windows-10-dies-gaming-on-linux-is-more-viable-than-ever)), though not those whose anti-cheat refuses it. Windows itself, from the user's own licence and image, is an option the user installs, not a goal of this item.
    - **Android**: an AOSP image built as a project of its own, under the same one-guest-per-app rule; apps installed from `.apk` files or open stores, without Google's services, which need a certified device.
    - **Install with a double click**: opening a `.deb`, `.rpm`, Flatpak, OCI image, `.exe`, `.msi` or `.apk` shows, on the trusted path, what the program will be given, then installs it into a guest of the right kind and gives it a launcher entry, an icon and a manifest of its own, like any capsule; removing it removes its guest's data.
    - **Windows as windows**: each guest window is a surface of the compositor beside native ones, marked with its origin, never a guest desktop: Wayland through virtio-gpu's cross-domain context for Linux and the programs Wine runs in it, and one virtual display per task for Android. Buffers are lent, never copied, wherever the guest renders into its own memory.
    - **Resumed, not booted**, with a target of a second or two to open: a guest is paused, shrunk by free page reporting or saved to the user's volume after its first boot, and resumed rather than booted, its saved working set read ahead before it runs ([REAP](https://arxiv.org/abs/2101.09355v3)); the session picks the state from free memory and battery. Guests start from shared read-only templates.
    - **Through the system, by the user's own action**: files by the powerbox and by drag and drop, each a grant of what was dropped; paste only on a real key press the compositor saw; "open with" both ways; printing to one virtual IPP Everywhere printer whose jobs reach a print service; notifications into the system's own; camera, microphone, screen capture and USB devices only with a grant on the trusted path and an indicator while in use; and the network only through the sockets the capsule may open, with no identifier of the machine.
    - **Graphics in four levels**: software rendering in the guest everywhere; zero-copy windows; virtio-gpu native context, where a vendor's GPU capsule of item 22 serves the `compute` class, which Proton's Vulkan needs to run games well; and a whole GPU, or an SR-IOV virtual function or partition, granted to one guest under the rules of stage 3, its frames reaching the compositor through shared memory, or shown on the whole screen until a key on the trusted path takes the screen back.
    - **Other architectures**: only the program is translated, inside a guest of the machine's own architecture, by tools of the guest's own system (FEX or Box64 for `x86_64` programs on `aarch64`, user-mode QEMU the other way); never the whole machine, and never in the base or in a capsule.
    - **Later**: guests confidential even to adkos (SEV-SNP, TDX, Arm CCA), and a saved guest resumed on another machine of the same user through the node service of item 18.
