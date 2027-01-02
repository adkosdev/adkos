# adkos — Foundations

Status: the reference for every design decision, together with [architecture.md](architecture.md), [debt.md](debt.md) and [roadmap.md](roadmap.md). Changes to any of them go through a reviewed pull request.

## Vision

adkos is a base, not a finished product. The project builds a minimal
operating system designed from scratch in Rust: the kernel, its stable
interfaces, a driver for every open, documented hardware standard, and the
tools and documentation to build on it. It is not designed around any app,
desktop or device. Apps, services, desktops, systems for phones or devices and
the drivers for one vendor's chips are built on top, as ordinary isolated
programs, and the base assumes nothing about them. The base holds the
mechanisms every use shares, from a laptop to a board for one task, a car, a
server, a cluster or AI work, and the drivers and small services that several
uses need, which a profile starts only when it needs them; what serves a
single use is built on top. Every subsystem is our own design. Its code is
ours, or a crate that is audited, or widely used and maintained by a recognized organization, where one does the same work
([audited code](dependencies.md)); we do not graft in other systems' kernels
or drivers. We study the history of operating systems to keep what proved
right and discard what proved wrong.

adkos has four pillars: **security, privacy, stability and performance**.
They are our goals, the direction every decision takes, and no decision
lowers one of them. They are not a description of what adkos already is:
what holds today, with its tests, is in [guarantees](guarantees.md), and
every gap is a row of [Known debt](debt.md#known-debt) with the stage that
closes it.

1. **Security.** We aim for a base that is minimal, robust and secure by
   default, whose security does not depend on the user or on what is built
   on top. In everyday use, on a laptop or a phone, nobody should have to
   know how anything works or take a security decision to stay safe. On a
   server, an administrator should be able to harden it further, starting
   from a base that is already safe.
2. **Privacy.** We aim for real privacy for anyone, without being an expert.
   A person's data belongs to them alone: it should be encrypted under their
   own password, and nobody else should read it, not other users and not the
   owner or administrator of the machine. The base should send no telemetry,
   make no connection that nobody asked for beyond joining the local network
   (DHCP and ARP, once a program uses the network) and fetching signed
   updates from mirrors anyone can run, and
   depend on no company's service, with nothing to configure. Every
   connection the base can make is listed, with what starts it, in
   [connections the base makes](architecture.md#connections-the-base-makes);
   logs and metrics stay on the machine. Every secret
   should be protected by post-quantum cryptography; where hardware such as a
   TPM 2.0 cannot do that yet, the gap is recorded as known debt.
3. **Stability.** We aim for a base that keeps running whatever runs on it: a
   fault in a driver, a service or a program stays contained and is
   recovered from, and nothing built on top can bring the base down or
   weaken it.
4. **Performance.** We aim to use the modern techniques that make a system
   fast and efficient (shared-memory queues, no copies, per-core data and
   queues, and the hardware's own features such as NVMe multiqueue and
   AES-NI) without inheriting the bottlenecks and problems of older systems.
   Whatever the old PC carries that can be avoided is left out rather than
   kept as code that could later hold a vulnerability
   ([using all available hardware](architecture.md#using-all-available-hardware)).

**Easy to build on, in service of the pillars.** Building on adkos should be
easy for any developer, from someone who writes their own system by hand in
Rust to a team that makes a desktop or a system for phones or devices. That
is why the base is to offer stable interfaces (the IDL and the ABI, at the
unstable level 0 until the first release), the `cargo adkos` tool (not built
yet: roadmap items 14 and 24), a clear API, documentation and examples. This serves the four pillars
and never ranks above them.

**Design for the finished base.** Every decision is taken for the base as it
will be when complete, not for what exists today. No tool, library or code is
added that will have to be removed later. When a stage truly cannot avoid a
temporary piece, it is recorded in [Known debt](debt.md#known-debt) with the
reason and the stage that removes it.

adkos is a personal project: the operating system its author wanted to build
since childhood, with no commercial goal. The design, the code and the
documentation are developed with LLMs, and along the way the project records
what works and where they fall short.

## Goals

What we work towards; the [vision](#vision) says why.

1. **Security**: memory safety by construction, least privilege by default, a small audited trusted core.
2. **Privacy**: each person's data readable only by them, no telemetry, no connections nobody asked for beyond the local network and signed updates, and no dependence on any company, with nothing to configure.
3. **Stability**: a solid base before new features; faults stay contained; no known fragility is carried forward.
4. **Performance**: no unnecessary copies or context switches on hot paths, per-core queues, every core, memory node, CPU extension, queue and accelerator present used and nothing wasted when idle; measurable performance budgets.
5. **Ease of building on top**: stable IDL and ABI, the `cargo adkos` tool, a clear API, documentation and examples, in service of the four pillars above.
6. **Maintainability**: small crates with clear boundaries, consistent style, automated checks.
7. **Scalability**: multi-core from the first boot, several architectures through a thin hardware layer.

## Principles

- **Solidity before features.** No stage of the [roadmap](roadmap.md#roadmap) after the first starts while the base has a critical fragility; the two exceptions, written into stage 1's exit, are critical debt that only closes on disks the installer makes, which is the first work of stage 2, and what is left of Rowhammer, a fault of the RAM that software cannot stop. Every shortcut or fixed limit is recorded in [Known debt](debt.md#known-debt); critical entries are closed before new features are added, and the rest carry the reason and the stage that removes them. Work counts as done only with tests, boot scenarios and the review; otherwise it is started.
- **Maximum result with minimum code, well organized.** Every part must earn its place; one general mechanism beats many special cases.
- **Small, maintainable and scalable code.** The code stays as small as it can while staying clear:
  - *Size budget.* `cargo xtask size` in `ci-fast` refuses any source file of `boot`, `core`, `kernel`, `libs`, `user` and `fuzz` past 1,500 code lines (without tests, proofs or comments), and a pull request that grows one past 1,480, which leaves room for others that grow the same file at once: each passes alone, and the merge queue refuses the one that goes past the limit. It also checks the kernel's lines (`core`, `kernel`, `libs/iommu` and `libs/pci`, without tests, proofs or comments), the programs' lines (`user/src/bin`, which has no host tests, so its logic moves into libraries with tests instead of growing there) and the `unsafe` sites in `boot`, `core`, `kernel`, `libs`, `user` and `fuzz`, counted together. None may grow without a reason: on every pull request and merge queue entry `ci-fast` counts all three against what it lands on (`cargo xtask size --since <rev>`), and a pull request that grows one says why in a commit message body, in a line `Size: <why>` for the kernel's lines, `Programs: <why>` for the programs' lines or `Unsafe: <why>` for the `unsafe` sites. Each crate's `unsafe` blocks only go down: every form that asserts something is sound (`unsafe { }`, `unsafe impl`, `#[unsafe(..)]`, `unsafe extern` blocks, `global_asm!`) outside tests, as written, so a macro that expands one block many times counts once. A pull request that adds one names the queue row that approved it in a line `Unsafe-row: UNS-<n> <why>`, beside the `Unsafe:` line its new sites need; declaring an `unsafe fn` or `unsafe trait` needs only the `Unsafe:` line. The growth limits live in no file, so no two pull requests edit the same number. No source file states a line limit of its own; a test refuses a `//! Size:` line.
  - *Fail closed on missing evidence.* Production code in `boot`, `core`, `kernel`, `libs` and `user` that turns an absent value into `true` (`is_none_or`, `map_or(true, ..)`, `unwrap_or(true)`, `None => true`, `Err(_) => true`, an `else` that gives `true` after a `let Some` or `let Ok`, and the other forms `xtask/src/fail_open/syntax.rs` lists) must be listed in `xtask/src/fail_open.rs` with why `true` is right there; `cargo xtask fail-open` in `ci-fast` fails on a new site and on a listed site that is gone. Without evidence, nothing is trusted.
  - *No fixed waits.* A step of the boot or of a driver goes on as soon as what it waits for happens, and a time only limits how long it waits. A pause that nothing ends sooner is listed in `xtask/src/waits.rs` with why nothing tells its end; a test of `xtask` fails on a new one and on a listed one that is gone. The programs that only test mode and the boot scenarios start pause freely.
  - *Unsafe ledger.* Every production file with `unsafe` (counting `global_asm!` and `unsafe trait`) is listed in `xtask/src/unsafe_ledger.rs` with its exact number of sites and a test that runs that code (a boot scenario, or a host test); `cargo xtask unsafe` in `ci-fast` fails when a count differs, a new file has `unsafe`, a named test does not exist, or a workspace crate other than `boot`, `core`, `libs/adkos`, `libs/heap` and `user` does not `#![forbid(unsafe_code)]`. It also enforces three rules on the `adkos` library, so a program that forbids `unsafe` cannot hand its `unsafe` blocks a length or address they trust: a public struct holding a raw pointer has no public field, no safe public function takes raw system call arguments (`raw_call` is an `unsafe fn`), and every program not in the ledger forbids `unsafe`. The heap's page source is an `unsafe trait`, and `MAP` names the kind of object it expects. What the rules do not cover is in [Known debt](debt.md#known-debt). A pull request that adds `unsafe` raises the count there and says why.
  - *Out of the kernel.* Whatever can run outside the kernel does, as a capsule, never in the core.
  - *Few dependencies,* pinned in `Cargo.lock`, checked by `cargo xtask deny` and by `cargo xtask vet`, which wants an audit, a trusted publisher or a listed exemption ([what it covers](#what-each-tool-covers)). The crates and nearly all of their audits are the work of others, whom we do not control, and an exempted one may have no public audit; each new dependency needs a stated reason.
  - *Scale by composition.* New features come as capsules and IDL protocols, not as code added to the base.
  - *Sweep at each phase end.* Dead and duplicated code is removed when a phase closes.
- **Efficiency per watt, behind security.** Every profile, from a server to a laptop or a phone, gets the most work out of each joule and each byte: idle hardware sleeps, background work waits or runs on efficient cores, and unused memory is given back. An efficiency measure is accepted only when it weakens no security property and, under the performance policy, leaves no benchmark median worse; otherwise it is left out.
- **Own design, proven code.** The design is ours; the code is audited, or widely used and maintained by a recognized organization, wherever such code exists, in every part of the base but its small trusted core. Such a `no_std` crate replaces our code for the same work when it meets the rules of [audited code](dependencies.md), which also lists every part and whether it is switched. Our code stays where no such crate exists, for our own formats, and in the small trusted core of the kernel. No third-party drivers in the base. Every external crate goes through `cargo xtask deny` and `cargo xtask vet`; host tooling may also use crates that do not ship, such as libfuzzer-sys, proptest and Loom.
- **Every standard in the base, every product outside it.** The base has a driver for every open, documented hardware standard, a cloud's own paravirtual device included, listed in the [standards table](architecture.md#drivers-by-standard-not-by-product), so one driver serves every compliant device from every vendor, and it has no other driver. A driver for one vendor's chip or family, or for closed or undocumented hardware, is never part of the base: it is a [driver capsule](capsules.md#drivers-as-capsules). Every driver, those of the base included, runs isolated in user space; the kernel holds none. Base drivers are written under the base's Apache-2.0 licence from published specifications and datasheets, or, for a platform documented only that way, from its BSD- or MIT-licensed reference drivers and headers; no code is copied or ported from other systems' drivers, such as Linux's GPL ones. A driver under the GPL or another licence can only be an optional third-party capsule.
- **Capabilities, not ambient authority.** A process can only touch what it was explicitly handed.
- **Small trusted core.** All `unsafe` lives in one kernel crate, the loader's firmware boundary and the system call instruction of `adkos`, the library for programs; everything else is safe Rust. The heap allocator and the DMA, shared-memory and allocator code are still exceptions, listed in [Known debt](debt.md#known-debt).
- **Faults stay contained.** Drivers and services run isolated and are restarted on failure; one crash never takes down the system.
- **Asynchronous by default.** Kernel interfaces are queue-based and non-blocking; blocking is a userspace convenience.
- **One uniform model.** Every resource is a typed object reached through a handle and a per-process namespace.
- **IPC is network-transparent by design.** Nothing in a message assumes the peer shares the machine: payloads are plain bytes with a versioned, little-endian header (`libs/wire`), handles travel as capabilities rather than numbers or addresses, and no pointer, local address or node-specific identifier enters the protocol. A future network service can proxy channels to other nodes (a cluster of PCs or Raspberry Pis) and expose them as `net <node>`; shared memory will only be an optimisation between local peers, with copying as the fallback.
- **A base, not a product.** adkos is a profile-neutral base: the same system runs a headless server today and carries a desktop, or any other environment, tomorrow as ordinary programs on top. It targets no niche: a server, a desktop, a phone, an embedded device or an HPC node are all profiles of the same base. The base assumes no profile, and the parts only some profiles need stay optional; it exposes stable, generic, versioned interfaces (display, input, audio, network, storage, time, power, and USB devices through those classes) that upper layers build on without kernel changes.
- **Post-quantum is the only way; classical public-key cryptography is treated as broken.** Every secret, signature and key exchange must stay safe against an attacker with a quantum computer, today and for data recorded today and decrypted later. RSA, elliptic curves (Ed25519, X25519, ECDSA, ECDH) and finite-field Diffie-Hellman may only appear combined with a post-quantum scheme, so that breaking them gains nothing; they never protect anything alone. Symmetric primitives use 256-bit keys and hashes of at least 384 bits, except where external hardware fixes a smaller one (a TPM bank), which is then never the only protection.
- **Measure before optimizing, verify before trusting.**

## Hardware target

When the base is finished, its four stages and the
[base work after them](roadmap.md#the-base-after-stage-4) done, adkos is a
documented standard base that runs on all hardware meeting its minimums, on
`x86_64`, `aarch64` and `riscv64`, with drivers written for the standards
([drivers by standard](architecture.md#drivers-by-standard-not-by-product))
and never ported from other systems. Other hardware is built on top of the
finished base.

The minimums, because the security model rests on each of them:

- **64-bit UEFI.** On `aarch64`, machines that follow Arm SystemReady (UEFI
  with ACPI, or with a standard Devicetree). No legacy BIOS.
- **An IOMMU**: Intel VT-d, AMD-Vi, an Arm SMMU or the RISC-V IOMMU, or
  virtio-iommu in a virtual machine. Without one a device can reach any memory, so a driver could not be isolated.
- **A TPM 2.0** built into the processor (a firmware TPM), for sealed keys
  and measured boot; a TPM chip of its own only in the `unproven-tpm` and
  `no-iommu` modes, since a device on its bus can block its writes.
- **Current CPU microcode.** A CPU whose microcode leaves the kernel open to
  transient execution attacks runs no program until it is updated, or until
  its hypervisor exposes the branch controls; a few CPUs that no microcode
  fixes, listed in [Known debt](debt.md#known-debt), run none until stable
  Rust has retpolines and return thunks.

Order: `x86_64` first; then `aarch64`, in QEMU from stage 2 of the roadmap and
on SystemReady machines with item 26; then `riscv64` (item 26). Systems on a chip without a standard description
or public documentation, such as Apple Silicon, and boards below the
minimums, such as the Raspberry Pi 4 and 5 (no SMMU and no TPM), are outside
the base for now.

On a machine without an IOMMU the base runs, but no driver gets DMA, so its
disks, network and USB do not work; only test mode, which opens no disk or
account, gives DMA there, to diagnose the machine ([boot](boot/self-test.md#self-test)),
and the `no-iommu` install mode, chosen at install and shown as not secure
([modes](installer.md#modes)). The `unproven-tpm` install mode keeps the
IOMMU and every DMA rule, and takes a TPM that may be a chip but cannot
prove it is genuine or built into the processor.
A machine without a TPM still runs today and its disk opens with its password
alone, an entry of
[Known debt](debt.md#known-debt), until roadmap item 11 refuses it. A CPU
without no-execute pages (NX, or Execute Disable turned off in the firmware)
does not boot: W^X rests on them. Nor does a machine whose firmware runs with
5-level paging, until it is turned off there (an entry of
[Known debt](debt.md#known-debt)).

## Lessons from history

| System | Keep | Discard |
|---|---|---|
| Multics | Security as a design goal, protection rings, hierarchical file system, dynamic linking | Size and complexity that made it late and slow |
| Unix | Small composable programs, simple process model, text streams and pipes | Root as all-powerful user, ambient authority, `ioctl` as an untyped escape hatch, signals |
| Plan 9 | Per-process namespaces, every resource behind one uniform protocol, union directories | Its file-only interface for everything, including things that need typed calls |
| Mach | Message passing and the idea of moving services out of the kernel | Heavy, slow IPC and the hybrid design that gave up its benefits |
| L4 / seL4 | Minimal fast IPC, capability-based access control, formal verification of the core | Pushing every service into user space when it costs performance for little gain |
| QNX | Real-time scheduling, message-passing services that can restart without a reboot | Proprietary, closed ecosystem |
| MINIX 3 | Drivers as isolated processes, a reincarnation server that restarts them | Synchronous copying IPC that limits performance |
| VMS / Windows NT | Object manager with handles and access control lists, layered drivers, asynchronous I/O | Huge kernel surface, registry as a global mutable store, drivers running with full privilege |
| BeOS | Pervasive threading, responsiveness, a file system with indexed metadata | Single user model and weak security |
| Fuchsia | Capability handles everywhere, no global root, components with declared dependencies, updatable system | Complexity of the component framework and early churn |
| Rust OS research (Redox, Theseus, Tock, Asterinas) | Type system as an isolation mechanism, confining `unsafe` to a small core | Nothing copied; only ideas, which we rethink |

## Architecture decisions

In [architecture.md](architecture.md).

## Code conventions

- **Language**: identifiers, crates, files, commits and docs in English.
- **No comments**: code explains itself through names, types and small functions. The exceptions are documentation comments (`///` and `//!`) and a `// SAFETY:` comment, required on every `unsafe` block and `unsafe impl` in `core`, `boot` and the `adkos` library, stating the invariants that make it sound; `clippy::undocumented_unsafe_blocks` enforces it.
- **Formatting**: `rustfmt` with the repository config, enforced by `cargo xtask lint`.
- **Lints**: `clippy::pedantic` denied by default, with explicit reviewed exceptions. `clippy::indexing_slicing` and `clippy::arithmetic_side_effects` are denied too, so a hostile length or offset cannot panic or wrap: code uses `get`, slice splitting and checked, saturating or wrapping arithmetic, which states what happens at the edge. Tests may index. `libs/crypto` and `libs/sign` are exempt for good, since their fixed-size block and limb arithmetic reads as its specification and known-answer tests and debug overflow checks guard it, and so is `xtask`, a host tool. Where an invariant bounds an index or a sum, a narrow `#[expect]` names it. In the workspace, numbers are read from bytes only through `libs/bytes` (`adkos_bytes::Fields`, whose reads check their range, or `le` and `be` for an array already cut to its width), which names the byte order: `clippy.toml` refuses the raw `from_le_bytes`, `from_be_bytes` and `from_ne_bytes` conversions elsewhere, and `xtask lint` refuses any attribute that turns that lint off outside the reader. Secrets are held in `adkos_crypto::Secret`, wiped when dropped and with neither `Debug` nor `Display`, so no log, report or panic message can print one by mistake: `clippy.toml` refuses `zeroize::Zeroizing`, which can be printed, and `xtask lint` refuses turning that off anywhere but for the kernel's message copies, which it never reads as secrets. `xtask lint` also checks that the fuzz targets compile, in the workspace's `target/` and against `fuzz/Cargo.lock`, so a library change that breaks a target fails in `ci-fast`, before the fuzz job (which alone builds them with sanitizers); like the fuzz job, this needs a C++ compiler for `libfuzzer-sys`. A result marked `#[must_use]` is dropped with `let _ =` only under `#[expect(clippy::let_underscore_must_use, reason = "...")]`, so each dropped error says why it may be ignored; `xtask lint` refuses an `expect` without a reason or away from its `let _ =`, any `allow` of the lint or of a group holding it, `_ = value;`, and a crate-wide `expect` outside `xtask`, a host tool.
- **Documentation**: `cargo xtask lint` builds every crate's documentation, private items included, and fails on any rustdoc warning, such as a link to an item that does not exist.
- **Unsafe**: `#![forbid(unsafe_code)]` in every crate except `core`, `boot` (UEFI calls cannot be made safely) and `adkos`, the library for programs (`libs/adkos`, whose `arch` layer issues the system call instruction); user programs themselves forbid it, except the `hello` test program, whose raw system calls check how the kernel answers calls the runtime never makes. The exceptions still left are in [Known debt](debt.md#known-debt).
- **Errors**: no `unwrap`, `expect` or `panic!` outside boot invariants; typed errors in every interface.
- **Dependencies**: `no_std`; the kernel's trusted core written in-house, other parts on the crates of [audited code](dependencies.md); toolchain pinned in `rust-toolchain.toml`.
- **Size**: small modules and functions, one responsibility per crate.
- **Register fields**: a field the kernel or a driver reads from a device register is decoded by a named `const fn` in a library, tested over every value the specification allows, maxima included (exhaustively when the field is narrow), so that a value no test machine reports is still handled; the values a driver keeps are the ones it checked. The model is `libs/iommu/src/registers.rs`. A field left decoded inline or tested at a few points goes in [Known debt](debt.md).

## Repository layout

```
adkos/
├── boot/     UEFI loader
├── core/     unsafe core: arch, memory, interrupts, iommu; builds the kernel image
├── kernel/   safe kernel: objects, handles, scheduler, ipc, supervisor
├── user/     the base's user-space programs (drivers, services, shell) and their shared code
├── libs/     shared no_std crates (adkos, abi, acpi, fs, crypto, wire, protocols, serve, ...)
├── idl/      every system protocol in the IDL, and the registry of protocol identifiers
├── xtask/    build, image creation, run in QEMU, test, boot scenarios, IDL generator
├── fuzz/     fuzz targets, their seeds and the regressions they found
├── pgo/      profiles of the base that release builds are optimised with
├── loom/     Loom models of the code shared between threads and CPUs
├── supply-chain/ cargo vet audits and imports; build-time, cooldown and held-back lists
└── docs/
```

## Security model

- W^X everywhere: no page is writable and executable at once, in the kernel and in user space; a CPU without the no-execute bit does not boot. [Tests](guarantees/no-page-writable-and-executable.md).
- ASLR for user space; KASLR for the kernel: the loader places the image at a random 4 KiB step inside 1 GiB and the physical window at a random 1 GiB step using RDSEED, RDRAND and the firmware's `EFI_RNG_PROTOCOL` hashed together, applies the image's relocations and maps them read-only; the kernel places its heap, stacks and register pages at random 2 MiB steps on CPUs with RDRAND (without it they stay in place, a row of [Known debt](debt.md#known-debt)); without UMIP a program can read the image's address, another row. [Tests](guarantees/address-space-layout-randomization.md).
- Process isolation by address space, capabilities and the IOMMU; no ambient authority. The IOMMU is only a boundary when nothing goes around it: every IOTLB invalidation completes before a frame is reused, devices get no address translation service (ATS), and devices that can reach each other without the IOMMU (no PCIe access control services, ACS, on the path between them) share one domain and one driver ([Thunderclap](https://www.ndss-symposium.org/ndss-paper/thunderclap/)). (started: bus mastering is off from the kernel's first step on every PCI endpoint but the few that need it and every unit blocks all DMA from early boot until a device is isolated, except one that serves only the boot display; invalidations are waited for and checked, VT-d units flush their write buffer first and drain DMA when they can, and ATS is never enabled; a domain that cannot be cleared keeps its frames out of use; ACS is turned on in every port and function that offers it, up to a limit of capabilities read below each root port, with translation blocking and without egress control or direct translated peer-to-peer, devices are grouped at least as coarsely as Linux groups them (a port also needs every other function of its device, and every port beside it in its switch, to isolate), and in a group the hardware cannot split only the first isolated gets DMA while the others are turned off.) [Tests](guarantees/process-and-device-isolation.md).
- Transient execution mitigations are chosen per CPU from its identification and microcode (IBRS, IBPB, VERW, branch history clearing, page table isolation, system call numbers and handle indices masked against Spectre v1, SMT siblings offline), and no program runs on a CPU that would leave the kernel's indirect branches, returns or CPU buffers open to it ([boot](boot/kernel.md#user-mode)). [Tests](guarantees/transient-execution-mitigations.md).
- Control flow protected in hardware where the CPU has it: CET shadow stacks and indirect branch tracking on `x86_64`, pointer authentication and branch target identification on `aarch64`, in the kernel and in user space, for the `unsafe` core and the assembly that Rust does not cover (planned: roadmap items 12 and 26). [Tests](guarantees/hardware-control-flow-protection.md).
- Time protection between domains of different trust: besides the transient execution mitigations, the last-level cache is partitioned (Intel CAT or page colours) and core state is flushed on a switch between them, so one cannot time the other through shared caches ([time protection](https://arxiv.org/abs/1810.05345)) (planned: roadmap item 17). [Tests](guarantees/time-protection.md).
- No single source of randomness is trusted: the kernel hashes RDSEED and RDRAND into one pool and timing jitter into another, which keys its generator only in batches credited with 256 bits, and hands out nothing until a CPU generator has delivered or jitter alone is credited with 256 bits; `users` mixes in the TPM's `GetRandom`. [Tests](guarantees/randomness.md).
- Secrets and keys are kernel objects reached only through handles with explicit rights, never stored in plain files; a key service arrives with the drivers that need it (planned: today the keys live in `users` and `files`, a row of [Known debt](debt.md#known-debt)). [Tests](guarantees/secrets-as-kernel-objects.md).
- Signed boot first: the loader verifies every image before running it, with a hybrid signature (ML-DSA-65 + Ed25519, plus SLH-DSA for the root of trust), and measures each stage into the TPM. (started: a root key, which adds SLH-DSA-SHAKE-192s to the hybrid pair, signs a versioned list of boot and program keys with revocations, checked by the loader against a version kept in a boot-only UEFI variable and in a TPM index written only with the machine's writer key (another system booted on the machine can still define or delete it, which stops the boot or asks for the recovery code but opens nothing, a row of [Known debt](debt.md#known-debt)); the images are signed with a release record, a base version and a security floor, and the loader refuses any version below the highest floor seen.) [Tests](guarantees/signed-and-measured-boot.md).
- Users are encrypted by default: each user key combines Argon2id over the password with a key sealed in the TPM to the measured boot, so a stolen disk or an offline brute force gets nothing. Each file has its own key wrapped by the user key, with protection classes such as "only while the session is open". As on Apple and Android, data is erased by destroying a small key, since flash storage cannot reliably overwrite data. Removing a user or resetting the machine will destroy a key held in the TPM, leaving their data unreadable, except that a removed user's may still open with their [recovery key](authority.md#a-users-recovery-key), which works without the TPM (planned, item 10; see the erasure row of [Known debt](debt.md#known-debt)). Erasing one file only frees its blocks, which stay encrypted. Disks use AES-256-XTS (Adiantum, for CPUs without AES instructions, is planned; see [Known debt](debt.md#known-debt)). (started: the loader measures its root key into PCR 12; `users` seals a machine secret to the loader the firmware measured (PCR 4), the Secure Boot state (PCR 7), the boot options and install mode (PCR 13), PCRs 12 and 15 and the TPM's release index of key list version and security floor (PCR 14 and `PolicyNV`) and to a revocation index that sealing the disk again replaces, through the TPM FIFO or CRB interface (also CRBs started through ACPI, as AMD firmware TPMs are, not yet confirmed on a real machine), after proving with `TPM2_CertifyCreation` that the storage primary lives beside the TPM's endorsement key (whose certificate is not checked yet) and caps PCR 15 after unsealing it; the file system is encrypted with AES-256-XTS under a random key that opens only with the TPM and a disk password, a server's generated secret or a printed recovery code, typed at boot; user keys combine it with Argon2id, passwords can change, attempts are rate-limited and every file has its own sealed key; files are sealed in the "only while unlocked" class with `set` or the "after first unlock" class with `set --keep`, whose key stays until the user is removed or the system restarts; a recovery key shown once on the console resets the password and binds the account to a new machine secret after the TPM changed, when the disk recovery code has sealed the disk to it again; FIDO2 pending). [Tests](guarantees/encrypted-users-and-disks.md).
- Cryptography follows the post-quantum principle: key exchange is X25519 + ML-KEM-768 (FIPS 203), signatures are ML-DSA (FIPS 204) alongside Ed25519, both must verify, and the root of trust adds SLH-DSA (FIPS 205), which rests on hashes alone. Symmetric primitives use 256-bit keys (AES-256, ChaCha20, SHA-384/512, HMAC-SHA512). The TPM 2.0 offers only RSA and elliptic curves, so it is one factor among others and never the only guard of a key: what it seals is combined with a factor it does not hold, so an ECDH-salted session against it is only an extra layer against a probe on the bus. (started: boot images and programs carry hybrid signatures, the key list adds SLH-DSA, and users, files and disks use only 256-bit symmetric primitives; the disk key is random and its slots need a secret typed at boot or the recovery code besides the TPM, the TPM primary wraps with AES-256 and its PCRs, policy and sessions use SHA-384 when the TPM has them, falling back to AES-128 or the SHA-256 bank, which many PC TPMs are limited to, with the choice recorded in the sealed blob; and every block of an `adkfs` volume has a 256-bit keyed tag.) [Tests](guarantees/cryptography.md).
- Test mode is apart from the system: the `selftest` boot option is for diagnosing a machine and the kernel, not for using it. It warns at boot that it is not secure, starts no `files` or `users` and serves no disk, so no disk, account or key is opened (`selftest` only times unlocking a throwaway record it wraps itself, stretching a random password as a disk's is, and reading the TPM's boot counter; an NVMe, AHCI or virtio disk driver starts only to show the IOMMU blocking its device's DMA, and reads nothing), and its shell waits until every check has run and the report is saved. Any rule relaxed to reach more hardware is relaxed only in test mode, apart from DMA without an IOMMU in the `no-iommu` install mode below and on an install image, both only on a machine without an IOMMU and with the same warning: in test mode a driven device gets DMA without an IOMMU or without interrupt remapping, and every device of a group the hardware cannot split is isolated, each in a domain of its own, though they may reach each other. A normal boot keeps every rule above with no exception, even if some hardware then stays unused: a chipset's USB controller that shares a group with its SATA controller, for example, stays without DMA and so does not work, and the CPU's own controller serves USB if the IOMMU can isolate it ([boot](boot/self-test.md#self-test)). [Tests](guarantees/test-mode.md).
- The `no-iommu` install mode is for machines without an IOMMU, chosen at install and kept for good: it drops the IOMMU requirement and takes a TPM that cannot prove it is genuine (a TPM stays required, and the disk is still sealed to it), is always shown as not secure against a device or its driver, and is measured into PCR 13, so the secret of a disk installed in the default `strict` mode is never released to it. The kernel warns of it on every boot and gives devices DMA without an IOMMU only on a machine that has none, while one with an IOMMU keeps every rule; an install image does the same, so it can install there, and opens no secret ([modes](installer.md#modes)). The `unproven-tpm` install mode is for machines with an IOMMU whose TPM may be a chip of its own and cannot prove it is genuine: it keeps every other rule of `strict`, seals the disk to that TPM, has a mark of its own in PCR 13 and is shown as not fully secure at install and on every boot. [Tests](guarantees/install-modes.md).
- No formal proof of the whole kernel, unlike seL4: Rust rules out memory errors but not logic errors, so the pieces that guard isolation are checked with Kani and fuzzing. [Tests](guarantees/proofs-and-fuzzing.md).

### Users

- Identity is separate from authority: a user is a random ID with a key pair and grants nothing by itself. Logging in starts a session service that hands the user's processes only their handles, so system services and guests are principals of the same kind (planned: the random ID, the key pair and the session service, see the identity row of [Known debt](debt.md#known-debt); today a user is a name in `users` and the shell acts as the session). [Tests](guarantees/identity-and-sessions.md).
- Apps start with an empty sandbox. Access is granted through a powerbox, as in Genode, Capsicum and Fuchsia: the user picks a file in a system picker and the app receives a handle to that file only, never a broad category such as "storage". Sharing between users is passing handles, with no groups. (started: the shell acts as the session, programs get only the console and a channel back to it, `run <program> with <path>` grants one file through the shell, and `users` creates an account only for the disk password or the disk recovery code, and removes one also for its own password; a new account waits for its first unlock, where its user types the one-use code the owner was shown and sets their own password; an account's files are reached only through the session `users` answers when it is unlocked.) [Tests](guarantees/powerbox.md).
- There is no sudo. Administration is a capability requested through a trusted path, a system screen no app can draw or imitate, with re-authentication; it is time-limited and audited. Authority over the machine belongs to owners holding that capability, and a device phrase written down at setup recovers it, without opening any user's files ([authority](authority.md)) (planned: roadmap item 10; today there is no root and no way to administer the running machine). [Tests](guarantees/administration-without-root.md).
- Each user's data is an encrypted, portable volume (keys and status in the security model above; planned: the portable volume, see the identity row of [Known debt](debt.md#known-debt), while today each file has a key that its user's opens). Files belong to protection classes, as in iOS: "only while unlocked" keys are wiped on lock, "after first unlock" keys stay for background work such as sync. [Tests](guarantees/protection-classes.md).
- The TPM rate-limits password attempts, as the Secure Enclave does, and talks to the system over encrypted sessions. Each user's recovery key and FIDO2 keys, with the password, are alternative unlock factors, and the device phrase is the disk's ([authority](authority.md)); passkeys authenticate to remote services (planned: FIDO2 keys and passkeys, see their row of [Known debt](debt.md#known-debt)). [Tests](guarantees/password-attempts-and-unlock-factors.md).
- Keys never leave the key service (planned: see the key row of [Known debt](debt.md#known-debt)). For the cluster, a user's root key (Ed25519 + ML-DSA) signs one key per device, revocable when a device is lost (planned: roadmap item 18). [Tests](guarantees/key-service.md).

## Native applications

adkos is a minimal, solid base in Rust; building native software on it must be easy and safe, for desktop and mobile alike.

- **The app-system boundary is IPC, not libraries.** Rust has no stable ABI, so apps link their dependencies statically and talk to the system only through protocols defined in an IDL, versioned by API level as on Android ([names and versions](naming.md)). An app built today keeps running years later, and there are no shared system libraries to break.
- **Other languages come from the wire format, not a runtime.** Every protocol has a documented, stable binary encoding; any language that reads and writes it can talk to the system. Rust is the only official SDK; SDKs for other languages can be generated later from the same IDL, and WebAssembly programs built for WASI will run unchanged on an official reference runtime, outside the base, each program an ordinary capsule (`runtime: wasm`) confined like any other app and compiled ahead of time by a service of the base, never just in time (planned: roadmap stage 3).
- **Apps declare what they need** in a manifest, and the user grants it through the powerbox, never by category. Apps, desktops, services and drivers are all capsules, and a signed profile decides which system capsules run, which sources may be added and what each capsule may reach; a kiosk is a profile with one capsule ([capsules](capsules.md)).
- **Mobile lifecycle from day one.** The system can suspend or stop an app at any time and the app restores its state. Background work runs only as tasks the system schedules, so battery and memory stay under control. Actions between apps, such as share or open with, go through the system.
- **Surfaces and input, not a toolkit.** The base defines the protocols for surfaces, input, touch, accessibility and localization, and the compositor isolates windows: no app sees another's screen contents or input. UI toolkits are built on top of those protocols by others, as capsules or libraries an app links; the base ships none.
- **Signed, self-contained packages** installed atomically with rollback and delta updates (blobs addressed by hash), each with its own storage; an update never gains a capability without asking the user ([updates](updates.md)). Several signed sources and sideloading with a warning, not one mandatory store.
- **One minimal tool, `cargo adkos`**, built on cargo rather than replacing it: `new` with templates, `build`, `test`, `run` (in a host simulator or QEMU) and `sign`, with errors that name the manifest line to change ([developing](developers.md)).
- **Left out on purpose**: a POSIX layer, a C ABI or emulation of another system, none of which the project ships, in the base or as a capsule (programs come as Rust built with adkos's own `std` or as WebAssembly for WASI, stage 3 of the [roadmap](roadmap.md#roadmap), and software built for another system runs unchanged on that system's own kernel in a virtual machine, [item 28](roadmap.md#on-top-of-the-base); anything others build on top stays a capsule confined to what it is granted), `fork` and signals, environment variables as global configuration, root and setuid, shared global libraries, a global registry, global screen and input access, unbounded background work, and `unsafe` in apps without justification.

## Quality and verification

- Unit tests on the host for pure logic; integration tests inside QEMU, both run locally with `cargo xtask test`.
- Fuzzing, Kani proofs, Miri, property tests, an exhaustive test of channel collection, a 96 % line coverage floor, mutation testing and the other tools in [What each tool covers](#what-each-tool-covers), run in the CI tiers of the README. The plan for deeper proofs is roadmap item 13.
- Benchmarks for syscall latency, context switch and I/O, tracked over time, are planned as step 1 of the [performance path](architecture.md#performance-path).
- Every pull request is small, has one goal and brings its own documentation.
  Before it merges it is reviewed in the same pull request, which says what
  the review found. The review looks for bugs, design flaws and bad practices
  and fixes them; checks that a person can follow the code (clear names, short
  functions, a simple structure, no needless tricks); looks for ways to make
  the code smaller, faster or safer; asks of every change whether it will have
  to be removed later (then it is not added, unless it is recorded in Known
  debt with the reason and the stage that removes it) and whether it makes
  building on the base easier or harder (an interface that is hard to use, or
  a missing document or example, is fixed before the merge); and keeps only
  documentation comments (`///` and `//!`) and the short `// SAFETY:` comments
  that `unsafe` code needs. Debt the pull request adds (a shortcut, a fixed
  limit or a missing test) is fixed in it or recorded in
  [Known debt](debt.md#known-debt) with the reason, and the pull request does
  not merge without that entry; debt already recorded in code it touches is
  fixed on the way when that is cheap.
  The review rejects any classical public-key algorithm (RSA, elliptic curves,
  finite-field Diffie-Hellman) that protects something alone, any key under
  256 bits that guards secrecy or integrity and any new hash under 384 bits,
  unless external hardware fixes it and another factor covers it.
- New code that reads outside input or writes to disk lands with an automatic
  attack: a fuzz target, mutants or a proof, named in the file's own
  `//! Attack:` line, or for a format in `xtask/src/attack_map.rs`. Only
  the files and formats listed there as pending when the map began may wait
  for theirs; that list only shrinks,
  and review refuses any addition to it.
- Changes to the trusted core, the services, a parser of untrusted input or
  code that guards a secret also get a security review that tries to break isolation, capabilities,
  quotas, parsers and the chain of trust. A finding counts only with a
  reproducer that fails, which stays as a regression test once it is fixed.
- A pull request merges only when `ci-fast` and `ci-full` pass and its review
  is clean.
- Every stage of the [roadmap](roadmap.md#roadmap) ends with a full review of the known debt and the
  documentation, a test mode report from every [reference
  machine](roadmap.md#reference-machines) and a review that tries to break
  `main`, made by a reviewer other than the authors of the code; pull requests
  in between do not sweep the whole list.

### What each tool covers

| Tool | Runs in | Covers | Does not cover |
|------|---------|--------|----------------|
| `cargo xtask guarantees` | `ci-fast` | every bullet of the security model links to its entry in [guarantees](guarantees.md), every test named there exists, and every claim names a test or says why it has none | whether those tests check the claim well |
| `cargo xtask attack-map` | `ci-fast`; the nightly keeps its `--report`, with the files and lines each queued row still owes | every production source file names the fuzz targets, mutants, power-cut, Loom or Kani tests that attack it, why no outside input reaches it, or the queued row that will attack it; a file that uses the wire format, a service, a disk format or device registers cannot claim no outside input; every format in [naming](naming.md#on-disk-and-signed-formats) names its fuzz target, why the system never reads it, or its queued row; a pending file that gets its attack must leave the pending list | whether the named attack reaches every path of the file; a row added to the pending list, which only review refuses |
| `cargo xtask limits` | `ci-fast` | every constant named as a limit is listed in [limits](limits.md), and each listed test exists, uses its limit and, among a limit's tests, reaches a type's `MAX` or millions; with `--since`, on pull requests and in the merge queue, no limit joins the ones without such tests | whether the tests reach ten times the limit and check that it fails cleanly |
| `cargo xtask idl-unused` | `ci-fast` | on pull requests and in the merge queue, no protocol of `idl/` joins the ones that no program uses unless its file names the queue row it unblocks; an unused protocol never passes level 0 | whether that row is being built, and whether a program calls a library that wraps the protocol |
| Conflict marker check | `ci-fast` | no text file the repository tracks keeps a line git writes for a merge conflict (`<<<<<<< `, `=======`, `>>>>>>> `) | binary files, and a conflict resolved wrongly once its markers are gone |
| Hidden character check | `ci-fast` | no tracked file or path holds a bidirectional control (CVE-2021-42574), a format or other invisible character, or a control character other than tab and line ending; every tracked file is UTF-8 text unless it is raw data (fuzz seeds and regressions, `.bin`), so one stray byte cannot hide a file from the checks; Rust identifiers are ASCII only (`non_ascii_idents`, forbidden in every workspace), so no name can imitate another with a look-alike letter | look-alike letters inside strings and comments, and the contents of raw data |
| Code from other files | `ci-fast`, and every image build | every file an image is compiled from, as the compiler lists them, is a `.rs` file of the workspace or known data (`xtask/src/compiled_files.rs`), and no Rust file, assembly, linker script or Cargo configuration holds a form known to ask for another file (`xtask/src/included_code.rs`) | the crates from a registry, which `cargo vet` covers, the code blocks of docs, which no image holds, and an assembler directive or linker request that a macro puts together from pieces, left to the review of the architecture layers |
| Documentation size | `ci-fast` | no Markdown file the repository tracks passes 800 lines, unless its first line caps it (`<!-- line-limit: N -->`) above 800 and at no more than 50 lines above its size, a cap the file drops once back at 800 lines or fewer, and that a pull request or the merge queue may not add or raise against its base (a renamed capped file counts as adding one), so a file past the limit cannot grow; a file at 90 % of its limit or more gets a warning on the pull request | a cap raised by a direct push outside a pull request; whether a file under the limit is well organized |
| `cargo xtask size` | `ci-fast` | no source file of `boot`, `core`, `kernel`, `libs`, `user` and `fuzz` passes 1,500 code lines; a pull request grows none past 1,480; it grows the kernel's code lines only with a `Size:` line, the programs' code lines (`user/src/bin`) only with a `Programs:` line, and the `unsafe` sites only with an `Unsafe:` line, in a commit message saying why, printing by how much; a crate's `unsafe` blocks grow only with an `Unsafe-row:` line naming a queue row | whether the code is clear or needed, whether code moved out of a program into a library gets its tests, how much growth a reason covers and whether the reason is good; whether the named row exists and was approved (the queue lives outside the repository); `unsafe` a macro expands, and code in a file named like a test module (`tests`, `fuzz`, `proofs`) |
| `cargo xtask fail-open` | `ci-fast` | every place that turns a missing value into `true`, in the forms it knows, is listed with its reason, once per site | whether the reason is right (the review checks it), and forms written another way (see Known debt) |
| `cargo xtask unsafe` | `ci-fast` | each file's `unsafe` sites match the ledger, each entry names a real test that runs the file, only the four crates that need `unsafe` allow it, the `adkos` library's public structs with a raw pointer have no public field, its safe public functions take no raw system call arguments, and every program outside the ledger forbids `unsafe` | whether the named test reaches every block of the file or checks its invariant (the review does), and forms written another way, such as a signature rustfmt wraps |
| Clippy, rustfmt | `ci-fast` | lints on the whole workspace, on each package with features both with all of them and with none, and on the kernel again as KASAN builds it so code behind `cfg(kasan)` is linted too; a unit test fails when a `cfg` in `check-cfg` has no entry naming its pass, or a package with features is missing from the packages linted both ways; every `unsafe` block carries a `// SAFETY:` comment | whether that comment is true; code behind `cfg(kani)`, which only `cargo xtask verify` compiles |
| Clippy for `aarch64-unknown-none` and `riscv64gc-unknown-none-elf` | `ci-fast` | the kernel logic and the libraries build for the other architectures, so code that only `x86_64` can build stays in its own layer | the loader, the hardware layer and the `adkos` library, which have no `aarch64` or `riscv64` port yet; nothing runs |
| Rustdoc | `ci-fast` | every documentation comment of the workspace, private items included, builds without warnings and its links resolve | whether the text is true |
| Host unit tests | `ci-fast` | the pure logic of the kernel, libraries and services, with a seeded fuzzer of 200,000 system calls | anything that needs the hardware |
| `cargo deny` | `ci-fast` | licenses, advisories, duplicate versions and crate sources | the crates' own code |
| `cargo machete` | `ci-fast` | no crate of the workspace, `fuzz/` or `loom/` declares a dependency it never names | a dependency named but not needed |
| `cargo vet` | `ci-fast` | every external crate version has a recorded audit, imported from Mozilla, Google, the Bytecode Alliance, ISRG, Zcash, Actix, Ariel OS, Embark Studios or Fermyon (the organizations listed in `cargo vet`'s registry) or ours, which an agent makes for the changes since an audited version, a trusted publisher, or a listed exemption; a crate that ships needs `safe-to-deploy`, host tooling `safe-to-run`; it runs a second time from an empty crate cache, so a check that needs a warm cache fails on the pull request rather than in the merge queue | exempted crates, what an auditor missed, and `hax-lib`, `core-models` and `crabgrind`, which libcrux brings in to be proved and tested, with what only they bring in: `supply-chain/config.toml` asks nothing of them ([debt](debt/supply-chain.md)) |
| `cargo xtask build-time` | `ci-fast` | every external crate whose code runs on the build host (a build script, a procedural macro, a build dependency, or what those depend on) is listed at its exact version in `supply-chain/build-time.txt`, so a new one needs a reviewed change to that list; git sources are refused by `cargo deny` | what that code does once listed (a `cargo vet` audit covers it only where there is one) |
| `cargo xtask semver` | `ci-fast` | the public API of the app library and the protocols does not break without a new version | wire compatibility, kept by [wire.md](wire.md) and API levels |
| `cargo xtask age` | `ci-fast`, on pull requests and in the merge queue | every crates.io version a pull request adds to a lock file has been published for seven days, the wait Cargo's `global-min-publish-age` applies when it resolves, unless `supply-chain/cooldown-exceptions.txt` lets it in early for the RustSec advisory it fixes, or because it is the release just after a version crates.io yanked | whether the advisory's fix is the version taken |
| QEMU scenarios | `ci-full` | boot, drivers, services and isolation end to end on several emulated CPU models, and that a file mapped into a program and a directory made and removed, repeated, give back their handles and memory; files written through each disk driver, against a power cut at every flush | real device timing, firmware bugs and real cycle counts; leaks under 1 KiB per round, network programs, and failure paths |
| Coverage | `ci-full` | a 96 % line floor for the host tests | whether the covered lines are checked well (mutation testing does) |
| Miri | `ci-full` | undefined behaviour in the host tests of the kernel, the shared libraries and the library for programs | inline assembly, MMIO and live page tables; slow tests run shrunk (see [Known debt](debt.md)) |
| Kani | `ci-full` | bounded proofs of rings, parsers, the kernel's PCI capability walk, USB descriptors, the size a TPM answer declares, the handle table, every protocol message without text, large lists or a list beside an optional value, and shared memory release; each harness has 600 s, and `cargo xtask verify` warns about one that takes over a fifth of that, since runners differ in speed by twice or more | unbounded state; channel collection is beyond CBMC, so an exhaustive test covers three channels |
| Fuzzing | `ci-full` short, `nightly` ten minutes per target | message headers, parsers, the firmware memory map the loader hands the kernel, a hostile PCI configuration space against the kernel, what a hostile USB device answers, what a hostile NVMe controller or SATA disk reports, the encrypted disk's header area and volume header, TPM answers and the TPM event log, the wire decoder, any bytes as a request, an event or a reply of every protocol the IDL generates, rings against a queue model, and the block, file and socket services (`libs/serve`) fed any valid IDL message, against a model of the disk and files; every run first replays the seeds in `fuzz/seeds/` and each saved crash in `fuzz/regressions/`, and an input that runs over 10 seconds fails as a hang | code reached only on hardware |
| Property tests (proptest) | host tests, a few cases; `nightly`, 10,000 for `adkfs` and 200,000 for the encrypted disk's header | `adkfs` operations, against a model of the tree, cut by a power loss at any write or flush, whole or torn, on a disk whose write cache lands any subset of the writes since the last flush; a second cut during the recovering mount, and cuts while making the volume; replacements of the encrypted disk's header area, any of their sectors landing before a power loss and one torn | a cache that lands a write the disk said was flushed |
| Loom | `ci-full` | every interleaving of the shared-memory ring's producers and consumer in the C11 memory model | code outside the ring; the kernel's own locks |
| Secret flow (MemorySanitizer) | `ci-full`, when a change touches the primitives or what they are built from | no branch and no memory address in AES (key schedule, blocks, XTS sectors), the sealing AEAD, tag comparison, HMAC, SHA-256, SHA-512, BLAKE2b and Ed25519 signing depends on a secret, on any CPU: the secret is marked uninitialised and the sanitizer stops at its first use in a condition or an address (the method of ctgrind); the check itself sees a branch and a table lookup on a secret | variable-time instructions and branches the code generator adds after the sanitizer runs, which only the clock sees; it runs the host build, not the bare-metal target the primitives ship for; P-256, whose library branches on the public validity of the secret; Argon2id and ML-DSA signing, variable by design |
| Timing (dudect) | `ci-full` at night and by hand | every primitive that handles a secret takes the same time for a fixed and for random inputs (Welch's t-test; a result past the limit is measured again on other inputs and fails only if it repeats; each repeat leaves a `retried` warning on the run, so repeats can be counted): AES (key schedule, blocks, XTS sectors), the sealing AEAD, tag comparison, HMAC, SHA-256, SHA-512, BLAKE2b, P-256 keys and ECDH, and Ed25519 signing; the check itself sees a data-dependent loop | Argon2id and ML-DSA signing, variable by design, and SLH-DSA signing (see [Known debt](debt.md)); leaks smaller than the runner's noise; caches and speculation shared with other processes. A failure is an alarm to look into, not proof of a leak: on some runners one fixed input times apart from random ones with no branch in the code (see [Known debt](debt.md)) |
| `cargo xtask limits-long` | `nightly` | each limit of [limits](limits.md) that has `extreme_*` tests, pushed millions of times far over it: the piece refuses cleanly, stays bounded and works again once drained | limits without such tests yet |
| `cargo xtask limits-mutants` | `nightly`; `ci-fast` on pull requests and in the merge queue, for the limits a change touches | each limit of [limits](limits.md) that has tests: the code that uses it is changed to use twice the limit, and its tests (or a compile-time check) must then fail, after passing on the code as it is | limits without tests; uses found by name, so one reached under an alias (`use … as`) is missed, and a constant of the same name in another crate is told apart only by its package, its imports and paths through its crate |
| ASan, TSan | `nightly` | memory errors and data races in the host tests | `no_std` code as it runs on the target |
| `cargo xtask reproduce` | `nightly` | the release payload (loader, kernel, initrd, release record) built in two checkouts of one commit at different paths, with a toy profile to optimise with and without, is the same bytes, and the nightly's `second-machine` job builds it again on another system image and compares; on a mismatch the second payload stays in `target/reproduce`, and the nightly uploads a diffoscope report | another toolchain, or a machine outside GitHub (see [Known debt](debt.md#known-debt)) |
| `cargo mutants` | `nightly`; `ci-full` on pull requests and in the merge queue, on the lines a change touches | tests that miss a change: at night in the files of `.cargo/mutants.toml`, in the queue in every changed file of the kernel, the libraries and the services' logic in `user/src`; the kernel's host fuzzer fails when a step of 1000 rounds takes over 2 s and 20 times its fastest step, well within the four minutes a mutant's test run may take, so a mutant that makes it loop or slow down as state piles up counts as caught instead of timing out, while a build that is slow throughout only makes it slower; on Linux each process gets at most 4 GiB of heap, so a mutant that allocates without end fails alone instead of taking the runner down; every crate of the kernel, the libraries and the services that takes `alloc` brings `vec!` into scope, so a function that returns a `Vec` is mutated too (the `xtask` test `mutated_crates_bring_vec_into_scope`) | files the nightly does not list, until a change touches them; the boot loader, `core`, the programs, the system calls and device registers that only the boot scenarios run (`exclude_globs` and `exclude_re`), and `xtask`; Kani proofs and fuzz-only code |
| KASAN | `ci-full`, `nightly` | out-of-bounds and use-after-free in the kernel's heap, stacks, globals and freed frames, on the boot scenarios in QEMU | device registers, the boot function's own frame, and reuse of a freed heap block (no quarantine) |

Code that touches the hardware (assembly, MMIO, interrupts, live page tables
and DMA through the IOMMU) is beyond every host tool. QEMU checks it today,
physical machines next (the [reference machines](roadmap.md#reference-machines) and stage 4), and Verus proofs later (roadmap item 13).

## Known debt

In [debt.md](debt.md).

## Roadmap

In [roadmap.md](roadmap.md).
