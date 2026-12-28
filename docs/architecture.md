# Architecture decisions

Part of the [foundations](FOUNDATIONS.md).

## Kernel model: safe microkernel with isolated drivers

Stability rule: **a failing driver or service must never bring the system down.**
If a USB controller, a disk driver or the network stack crashes, it is restarted
and the rest of the system keeps running.

Rust alone does not guarantee this. Inside a shared kernel address space, safe
Rust prevents memory corruption, but a driver can still panic, loop forever,
deadlock, leak memory, or program a device to write anywhere with DMA. The only
real fault boundary is a separate address space. So the kernel is split in two:

- **Kernel (privileged, minimal)**: memory management, scheduler, IPC, handles
  and capabilities, interrupt routing, IOMMU control, timers. All `unsafe` lives
  in its `core` crate; the rest of the kernel is safe Rust.
  `core` owns the entry point and the hardware, and drives the safe `kernel`
  crate, which only sees the interfaces it defines. This keeps the kernel logic
  testable on the host.
- **Everything else in user space, one process per component**: device drivers,
  bus managers, file systems, network stack. Each
  one is safe Rust with `#![forbid(unsafe_code)]`, apart from the shared user
  runtime it links (see Known debt), and holds handles only to the
  resources it was given.

Pieces that make this safe and fast:

- **IOMMU**: each driver gets its own DMA domain, so a faulty driver or device
  can only touch the buffers it was granted. An IOMMU is one of the
  [hardware minimums](FOUNDATIONS.md#hardware-target): a machine without one
  gives no driver DMA. A device handed to a driver
  keeps bus mastering off when it cannot be isolated or while interrupts are
  not remapped, and otherwise until its driver takes DMA memory. The kernel's first step turns off
  the bus mastering the firmware left on every PCI endpoint, and every unit then
  blocks DMA until a device is isolated, except the few kinds listed in
  [boot](boot/drivers.md#dma-at-the-handover).
- **Shared-memory queues**: drivers and clients talk through submission
  and completion rings in shared memory, with batching; nobody waits on a ring
  (producers take a try-lock word and fail instead of waiting). The kernel
  is only involved to send notifications, not to copy data. This is the same
  pattern as virtio and io_uring, and it keeps throughput close to an in-kernel
  driver.
- **Interrupts as messages**: the kernel turns a device interrupt into a
  notification on a handle owned by that driver.
- **Supervisor**: a user-space service starts every driver and service, watches
  them (crash, timeout, watchdog heartbeat, memory limit) and restarts them with
  backoff and fresh handles. The heartbeat is a question of `health`
  (`idl/health.adl`), which every driver and service offers. The manifest says
  how often it is asked, how long an answer and the start may take and how
  many failures in a row end the program, within limits the base sets and the
  profile may narrow. A component that keeps failing is disabled and reported
  instead of looping (planned: roadmap item 15). Today the kernel does a simpler job: when a driver or
  service is killed, it turns off its device's bus mastering, drops its DMA
  mappings and restarts it up to three times with the same handles, with no
  timeout, heartbeat or backoff ([boot](boot/drivers.md#pci-and-disks)); `users` is
  never restarted, since a restart would forget the wrong attempts it counts.
- **State recovery** (planned: roadmap item 15): on restart the supervisor resets the device (PCIe function
  level reset, USB port reset), revokes the old handles and DMA mappings, and
  starts a clean driver, which asks the firmware service (`idl/firmware.adl`)
  for the firmware the reset made the device forget. The class layer
  re-submits requests that were in flight (block reads and writes are idempotent; network packets may be retransmitted
  by TCP). Long-lived state, such as open files or USB device lists, lives in the
  client or the class layer, not in the driver, so a new driver instance can
  rebuild it.
- **Generations** (planned: roadmap item 15): whatever can be reset by itself
  has a generation, a number that only goes up: a device, a part of it given
  out as a device of its own, and one client's context on a GPU. The base
  counts those of devices (`idl/device.adl`), and a driver those of the
  contexts it gives out, which it tells their clients. All of them fail in the
  same way. When the number goes up, whoever waits for something of the old
  generation wakes with an error, and its channels, queues, timelines and
  device memory are revoked, those lent to others too; only a lease on the
  device lasts. A client then opens them again. Resetting one context leaves
  the others, and the device's own generation, as they were. Still to be
  built, before `compute`, `audio_stream` and the display class are frozen: a
  program that touches a mapping after it was revoked ends today, and one reset
  of a GPU must not end every program that draws, so `compute_context` promises
  that the mapping stays and reads as zeros or what its owner wrote.

What still cannot be survived: a bug in the kernel itself, which is why it stays
small, in Rust and verified where possible; faults in the CPU, RAM or interrupt
controller, including a core that silently computes wrong results (periodic
self-tests catch some of these and take the core out of service, roadmap item
19, but not what it corrupted before); and devices that hang the bus or have
no way to reset. Losing the driver that holds the root file
system pauses the system until it restarts, instead of crashing it.

## Native interface

- Every resource is a kernel object (process, memory region, channel, device and its registers, ports, DMA and interrupts) or is served over a channel by a process (files, sockets); threads in user space come with roadmap item 5.
- Access is through handles that carry rights, can be narrowed, or duplicated with fewer rights and an expiry, and passed over channels; a copy never outlives the handle it comes from. Half of the rights belong to the protocol spoken over a channel: the kernel narrows them like its own and gives the receiver, with each message, those of the handle it was sent through. No server reads them yet.
- Each process has its own namespace built from the handles it was granted; there is no global root user.
- System calls go through a per-process submission and completion queue in a page the process names with `queue`; `submit` runs up to 32 entries in order, and only `queue`, `submit` and `exit` enter the kernel directly. The `adkos` library sends each call through the queue one at a time (see Known debt).
- A protocol message is at most 4096 bytes: a 16-byte header and a body of up to 4080 bytes ([wire format](wire.md)). This is a deliberate invariant, not a debt: every container in the IDL has a maximum and the generator refuses a message that could exceed it or hold more than 16 handles, so a decoder never allocates on a peer's word and every message fits one page. The kernel refuses larger messages. Bulk data moves through lanes or lent shared memory, and a protocol that does so also offers copying in pieces of at most 4080 bytes, so it keeps working when the peer is not local.

## Three levels with minimal interfaces

- **core** (privileged, unsafe), **kernel** (privileged, safe) and **user space** (isolated processes) are the only three levels.
- Each boundary is a small, typed and verifiable interface: `core` exposes the `Platform` trait to `kernel`, `kernel` exposes versioned system calls on handles to user space. Nothing crosses a level except through these interfaces.
- Operations that commute are specified so they can be served without shared state: an interface never promises an order or a choice nobody needs, such as the lowest free handle or a global counter, because any operations that commute have an implementation that scales across cores ([the scalable commutativity rule](https://people.csail.mit.edu/nickolai/papers/clements-sc.pdf)). New system calls and IDL protocols are reviewed against it.
- Interfaces between services are versioned: every IPC protocol carries a version, and a service states which versions it speaks, so components can be updated independently.
- Every handle operation checks the rights carried by the handle, and grants, transfers and denials can be audited per process.

## Architectures and boot

- Our own UEFI loader, written in Rust.
- The loader is designed for A/B system images with automatic rollback: it boots the image marked good, tries a new one a limited number of times, and falls back when it does not confirm a healthy boot. Images are verified by signature before they run. (started: slots are GPT partitions whose attribute bits keep priority, tries and success, `files` confirms the slot it booted from, and the security floor rises only with a confirmed slot; see [boot](boot/loader.md#base-slots-ab).) The full update design, for the base and for packages, is in [updates](updates.md).
- Secure Boot, a chain of trust from firmware to every component, signed transactional updates and automatic recovery build on the signed, measured boot already in place.
- `x86_64` first; then `aarch64`, on QEMU `virt` from stage 2 of the roadmap (today the signed loader boots there and the kernel reaches its log, in the scenarios `boots_the_signed_loader_on_aarch64` and `boots_the_kernel_on_aarch64`) and then, with roadmap item 26, on Arm SystemReady machines that meet the [hardware minimums](FOUNDATIONS.md#hardware-target), and `riscv64` after the four stages (item 26).
- Architecture-specific code is meant to live only under `core/src/arch/<arch>` in the kernel, `boot/src/<arch>.rs` in the loader (`x86_64.rs` and `aarch64.rs`, reached as `crate::arch`, with how a page may be reached said once in `boot/src/paging.rs`) and `libs/adkos/src/arch/<arch>` in the `adkos` library (the system call instruction and what orders a driver's memory against its device's DMA when a buffer changes hands). On `x86_64`, the kernel's memory map (kernel half, KASAN shadow, heap, thread stacks and device registers) is in `core/src/arch/x86_64/layout.rs`, which the `aarch64` layer does not have yet; the window where the loader maps physical memory, and where a KASAN loader keeps it below the shadow, is chosen by the loader and handed over in `libs/bootinfo`, and `layout.rs` checks at build time that the two agree. The kernel logic takes the end of the user half from the layer through `UserAccess::USER_END`. The kernel's start is per architecture: `core/src/pc.rs` on `x86_64` PCs, and `core/src/board.rs` on machines a Devicetree describes, which so far on `aarch64` reads the console UART and the virtio devices (`kernel/src/devicetree.rs`), logs them and stops (scenario `boots_the_kernel_on_aarch64`). Today the PCI code in `core`, `libs/iommu` and `kernel/src/speculation.rs` are still `x86_64`-only, the loader boots on `aarch64` but takes over only `x86_64`'s IOMMUs, the `aarch64` layer of the kernel implements none of the traits below yet, part of the layer is still a set of `x86_64` functions rather than the traits below, and two system calls read and write `x86_64` ports ([Known debt](debt.md#known-debt)). `cargo xtask lint` builds the kernel for `aarch64`, and the kernel logic and the libraries for `aarch64` and `riscv64` too, so new code of that kind cannot assume `x86_64`.

## Real hardware first

QEMU is a test bench, not the target. Every stage is designed for real
machines from the first boot, across as many of them as possible, checked on
the [reference machines](roadmap.md#reference-machines) at the close of every stage and on several machines in stage 4:

- **Assume nothing optional exists** (the aim: the PS/2 controller is still
  used, see
  [Known debt](debt.md#known-debt)). No legacy PIT, no COM1, no PS/2, no
  memory below 4 GiB, no specific interrupt controller mode. Each one is probed
  and has a fallback. The CMOS real-time clock is never read: the loader
  takes the time from the firmware's UEFI `GetTime` ([boot](boot.md)). In
  the kernel, the loader and the libraries, the `in` and `out` instructions
  live only in `core/src/arch/x86_64/port.rs` and the loader's
  `boot/src/x86_64/port.rs` (its one read, of the PM timer the FADT names),
  and every other file that
  opens a port gives the count and the reason in a `//! Ports (<count>):`
  line, which `cargo xtask ci-fast` checks, so a new fixed port shows up in
  review. Ports granted to programs, such as the PS/2 controller's, are
  reviewed with the grants.
- **Ask the CPU.** Features such as x2APIC, invariant TSC or large pages are
  checked with CPUID before use; the system degrades instead of faulting. NX is
  required: W^X rests on it, so the loader refuses a CPU without it.
- **Distrust firmware.** ACPI tables and memory maps are parsed defensively,
  checksums are verified, and a missing or broken table leaves a working system
  with safe defaults (one CPU, the TSC at the rate the CPU reports, checked
  against the loader's measure, when there is no
  ACPI PM timer) and a clear message; with no clock at all the kernel stops.
- **Prefer modern, keep a path for old.** x2APIC before xAPIC, UEFI GOP
  framebuffer as the console when there is no serial port.
- **Map device memory as device memory.** MMIO is never cached and is only
  mapped where the firmware or a bus says a device lives.
- **Test a matrix, not a machine.** Boot scenarios cover several CPU models
  (with and without x2APIC), memory sizes above and below 4 GiB, several CPU
  counts and machines without ACPI. Real machines are tested from USB, on the
  [reference machines](roadmap.md#reference-machines) from stage 1 of the roadmap.

## Hardware model: generic parts

The kernel never knows which machine it runs on. It sees a tree of generic
parts (processors, memory, buses, storage, displays, input, network, USB) and
talks to each one through a class interface. Four layers, each depending only
on the one below:

1. **Architecture layer** (`core/src/arch/<arch>`): the only place with
   CPU-specific code. It exposes one trait set for every architecture: `Cpu`
   (bring-up, per-CPU state, features, idle), `Paging`, `InterruptController`,
   `Timer`, `Context` (context switch, user entry and exit, vector state),
   `Iommu`, `Entropy` and `EarlyConsole`; atomics and barriers are still to
   be added to it. The aim
   is that adding an architecture means implementing these traits and
   nothing else; that is not shown yet, since only `x86_64` implements them,
   and the `aarch64` kernel so far starts, logs its devices and stops
   without them ([Known debt](debt.md#known-debt)). The traits
   live in `core/src/arch/traits.rs`, and an architecture implements them
   on its own `Arch` type (today only `x86_64`'s); `Entropy`, `Timer`, `Cpu`, `EarlyConsole`,
   `Context` and `Paging` (the kernel's own mappings, which every process
   shares, and each process's page tables through `ProcessSpace`) and
   `InterruptController` (device interrupts claimed for a process, and
   waking another CPU) and `Iommu` (each IOMMU unit's translation of
   device DMA, through `DeviceIsolation`) and `Chipset` (the space the
   chipset keeps, the interrupt controllers' registers, legacy interrupt
   lines and I/O ports) are there today, and the others replace the
   layer's `x86_64` functions one by one. Reading the firmware's routing
   of legacy lines, and finding and starting the IOMMUs, stay layer
   functions until boot information reaches the layer. Starting the timer and the clock still takes `x86_64`
   inputs (the ACPI power management timer, the counter's reported rate),
   so those stay layer functions until boot information reaches the layer in one form for
   every architecture. `Cpu` covers starting the boot CPU, its number,
   its interrupt mask, waiting and halting; starting the other CPUs, the
   most CPUs the kernel runs on, the CPU's features, brand, protections
   and mitigations, and its kernel stack are still layer functions.
2. **Platform discovery** (a device manager in user space; the kernel only
   reads what it needs to boot, such as CPUs and interrupt controllers): turns
   firmware descriptions into
   one device tree. Sources are ACPI tables on PCs and servers, Devicetree on
   ARM and RISC-V boards, and bus enumeration (PCI Express, USB, virtio).
   The rest of the system only sees the resulting tree, never the source.
3. **Bus drivers**: PCI Express, USB (xHCI), virtio and platform MMIO. They
   enumerate children and assign resources (MMIO ranges, interrupts, DMA
   windows); the device manager matches devices to drivers by the standard
   identifiers (class codes, vendor and device IDs, compatible strings) in
   each driver's manifest (roadmap item 15).
4. **Device classes**: versioned protocols, defined in the IDL (roadmap item 6),
   that state what a kind of device can do, independent of who made it:
   - `BlockDevice`: read, write, flush, discard, zeroes, several queues and copies.
   - `NetworkDevice`: send and receive queues, offloads, link state.
   - `WirelessDevice`: scan, join, keys, country and power, and 802.11 frames.
   - `Display`: modes, planes, atomic commit and timelines; acceleration through `ComputeDevice`.
   - `InputDevice`: keys, pointers, touch, as normalized events.
   - `AudioDevice`, `SerialPort`, `Clock`, `PowerSource`, `Sensor`.
   - `VideoDevice`: pictures coded into video and back, with the stream read by the client where the device allows it.
   - `ComputeDevice`: buffers, address spaces, command queues and timelines for GPUs and accelerators.

The base serves `Device` (`idl/device.adl`) for every device: what it is, which
protocols its driver speaks at which levels, a channel to each, and a
generation that every reset or restart raises. A class added
later, such as `camera`, adds a protocol there without changing the others.
To the base alone, a driver also serves the power states of its device
(`device_power`) and the firmware it keeps (`device_firmware`), and to who may
diagnose the machine its wear (`device_health`). Drivers serve a class protocol. File systems, the network stack, the window
system and the apps only speak class protocols, so they work on any hardware
that has a driver. Every class is defined in the base before any driver
serves it, so later drivers fit without redesign (roadmap item 6: `block` with
its `block_queue`, `input_device`, `audio` with its `audio_stream`, `serial`, `clock`,
`power_source` and `sensor` are defined in `idl/`, `compute` with its `compute_context`, `network` with its `network_queue`, `wireless`, `display` with its `display_frames` and the `output_aid` that another driver gives it, `video` with its `video_session` and `video_stream`, and `usb_c`; `camera`, `biometric`, `midi`, `usb_function` and `bluetooth` only have
their number in `idl/device.adl`). So are the buses that a class driver
reaches its device through: `usb_device` with its `usb_endpoint`, `i2c`, `spi`
and `gpio`.

Every driver is a user-space process in safe Rust with its own resource handles
(its MMIO ranges, interrupts and DMA buffers only), guarded by the IOMMU, so a
faulty driver cannot reach memory or devices it was not given, and the
supervisor restarts it without a reboot.

## Drivers by standard, not by product

Hardware support favours robustness over breadth. Every driver is our own safe
Rust, isolated as above. Foreign drivers are never run: not in a driver VM with
Linux, not through a compatibility layer such as DDE or LinuxKPI, and not as
binary modules. Each would bring millions of unaudited lines of C, a hypervisor
or emulation layer on hot paths, and a dependency on another project's
internals. Fewer machines are supported, but each one fully under our control.
A virtual machine that runs another system's apps on its own kernel
(planned, [roadmap](roadmap.md#stage-3-servers-and-virtual-machines)) is not
a driver VM: its guest drives only the virtual devices of its monitor, or a device the
owner granted to it alone behind the IOMMU, and never a device of the base.

The base has a driver for every open, documented hardware standard, because
one driver then covers every compliant device from every vendor. A standard
here is an interface published for any vendor to implement, by a standards
body (USB-IF, NVM Express, JEDEC, the UEFI Forum, PCI-SIG) or by one company
for everyone (RNDIS, HID over SPI, the paravirtual devices of each
hypervisor), and documented for every vendor, free or for a fee. A cloud's
own paravirtual device (ENA on AWS, MANA on Azure, gVNIC on Google Cloud)
counts as that hypervisor's device: every guest on that cloud needs it, and
its vendor documents it for every guest. A standard found missing is added to this table and to the
[roadmap](roadmap.md#roadmap):

| Area | Standard | Covers |
|---|---|---|
| Virtual machines | virtio (block, net, console, rng, gpu, input, vsock, balloon; PCI and MMIO), VMBus (netvsc, storvsc), ENA, MANA, gVNIC, vmxnet3 and PVSCSI, paravirtual clocks | QEMU, KVM, Hyper-V, AWS, VMware and most clouds |
| Storage | NVMe, AHCI (SATA), SD host controller (SDHCI, also eMMC), UFS host controller | Practically every SSD and disk sold in the last 15 years, SD card readers, eMMC and UFS in laptops and ARM boards |
| USB | xHCI host (also DWC3 and other SoC controllers in host mode) plus USB classes: HID, mass storage (bulk-only and UAS), CDC (ACM, ECM, NCM, MBIM), RNDIS (Microsoft, documented), audio, video (UVC), CCID, Bluetooth HCI | Keyboards, mice, pen drives and USB 3 disks, serial consoles, network adapters and phone tethering, LTE and 5G modems, headsets, webcams, smart cards, Bluetooth adapters (many load vendor firmware) |
| Security devices | FIDO2 (CTAP over USB HID), CCID smart cards, TPM through TIS (LPC, SPI) and CRB | Security keys, smart cards, discrete and firmware TPMs |
| Input and sensors | USB HID, I2C-HID on the platform I2C controllers, HID over SPI, HID sensor usages | Keyboards, mice, laptop touchpads and touchscreens, accelerometers and light sensors |
| Display | UEFI GOP framebuffer, and simple-framebuffer on Devicetree (VESA VBE needs a BIOS, which adkos never uses); EDID read for the modes a screen supports | Any GPU at its boot resolution, without acceleration; enough for a 2D desktop rendered by the CPU |
| Network | virtio-net, ENA, MANA, gVNIC, netvsc, vmxnet3, USB CDC-ECM/NCM/MBIM and RNDIS | Servers, VMs, USB network adapters and phone tethering |
| Audio | Intel HD Audio, USB Audio | Most PCs |
| Power and platform | ACPI with our own AML interpreter and the embedded controller interface (power off, sleep, lid, buttons, fans, thermal, battery), ACPI CPPC and idle states, UEFI runtime services (reset, variables, clock, signed firmware updates through capsules), PSCI on ARM | Shutdown, reboot, firmware settings and updates, time, CPU frequency and power management on laptops and desktops |
| Docks | USB4 host interface, only behind the IOMMU | USB4 and Thunderbolt docks |
| Other architectures | `aarch64`: GICv3, generic timer, PSCI, PL011, SMMUv3, PCIe ECAM, SBSA watchdog; `riscv64`: SBI, PLIC and AIA, the RISC-V IOMMU, 16550 | Interrupts, timers, serial, power and the IOMMU on SystemReady boards and on Devicetree boards that use these blocks; the class drivers above then work unchanged |

When the roadmap is done, the base has a driver for every row
of the table. Today it has those needed to boot, store, connect and test it:
virtio, NVMe, AHCI, xHCI with HID and mass storage, the GOP framebuffer, ACPI,
the IOMMU and the TPM. Drivers for one vendor's chips (the wired Ethernet
families such as Intel e1000e and igc or Realtek RTL8111/8168, Wi-Fi,
accelerated GPUs, MIPI cameras, and the display, clock and audio blocks of each
ARM SoC, none of which has a standard) and any closed or undocumented device
are never part of the base: they are driver capsules, isolated processes
behind the same class protocols, so nothing in the base or above them changes.
Base drivers are written from published specifications under the Apache-2.0
licence, never ported from other systems' drivers
([principle](FOUNDATIONS.md#principles)). "Foreign drivers are never run"
means code from other systems in any form (a driver VM, a compatibility layer
or a binary module). A native adkos driver from a third party, under any
licence (GPL included), may run as a
capsule, under strict conditions: never in the kernel or the base, only on
machines with an IOMMU, only through IDL device classes with quotas and
restarts, signed, in the transparency log and rolled out in waves, and
installed explicitly by the device owner
([capsules](capsules.md#drivers-as-capsules)). The order of this work is in
the [roadmap](roadmap.md#roadmap), from item 15 in stage 3.

## Servers and virtual machines

Servers come first, and most of them are virtual. Coverage aims to be as
complete as possible, with our own drivers under the same rules. Every
platform boots through UEFI with a TPM, real or virtual, as the
[hardware minimums](FOUNDATIONS.md#hardware-target) require; a platform that
offers neither, such as Firecracker, is left out rather than given a boot
path outside the signed and measured chain:

| Platform | Needs |
|---|---|
| KVM (QEMU, Proxmox, OpenStack, Google Cloud, most hosting providers) | OVMF and a virtual TPM; modern virtio 1.x on PCI, multiqueue block and net with one MSI-X vector per queue, virtio-vsock, virtio-rng, virtio-balloon |
| Cloud Hypervisor | Its UEFI firmware, so the signed loader starts as on any machine, and its virtual TPM; virtio on PCI as above |
| AWS Nitro | ENA for the network; NVMe for storage, already supported; NitroTPM |
| Hyper-V, Azure | VMBus with netvsc and storvsc, MANA on newer machines; the virtual TPM of Trusted Launch |
| Google Cloud | gVNIC beside virtio; the virtual TPM of Shielded VMs |
| VMware ESXi | vmxnet3 and PVSCSI; its emulated AHCI works with the drivers above; its virtual TPM |
| Confidential VMs | AMD SEV-SNP and Intel TDX guests, so the host cannot read the guest's memory |
| All | virtio-iommu where the platform offers it, so the strict mode isolates drivers in a VM; the large clouds mostly offer none, so they install in the [no-iommu mode](FOUNDATIONS.md#hardware-target) until they do |
| All | Paravirtual clocks (kvmclock, Hyper-V reference TSC) and stable TSC detection, so time does not drift |

## Connections the base makes

The base is designed to talk to the network only in the cases below, each
started by the person using the machine or by a setting they chose; only the
rows marked built exist today, and a connection outside the table is a
defect. Beyond what each row reveals, nothing sends an identifier of the
machine, the user or what is installed: every download is a file that is the
same for everyone who asks for it. Logs and metrics are kept on the machine and leave
it only when its owner exports them by hand.

| Connection | Started by | What it reveals | State |
|---|---|---|---|
| DHCP and ARP on the local network | The first program that uses the network | The network card's address, to the local network only | Built |
| Name lookups (DNS) | A program that asks for a name; none at boot | The name asked for, to the server the DHCP lease names or the one set with `set net dns` | Built |
| Signed base and package updates | The update setting, on by default, as a background task | That the machine fetches the current release; the release index, proofs of the transparency log and blobs are the same files for everyone | Planned (item 11) |
| Store catalog | Opening the store or installing a capsule | That the catalog is read; the catalog is fetched whole, page by page, never by name, and a capsule's screenshots and long text only when someone opens its page | Planned (item 27) |
| Driver for a new device | The first time, the person agrees on screen; after that, the setting they chose | That a driver index or catalog is read; it is fetched whole and the device is matched on the machine | Planned (item 15) |
| Network unlock of a disk | Only on a machine whose owner added a network slot, to the owner's own server | That this machine boots, to that server | Planned (item 10) |

Staged rollout ([updates](updates.md#supply-chain)) is
decided on the machine: each one draws its own wave at random and keeps it,
so no server assigns or learns it.

## Honest limits

The approach is sound and is the same idea every serious OS uses (NT,
Fuchsia). It cannot make all hardware work by itself:

- **GPUs**: there is no common standard for acceleration. Every vendor
  (AMD, Intel, NVIDIA, Apple, ARM Mali, Qualcomm) needs its own large driver.
  Without one, we get a GOP framebuffer: a working screen without 3D or video
  decoding. Accelerated graphics start with virtio-gpu in VMs; each vendor's
  GPU then needs a driver capsule outside the base.
- **Wi-Fi and Bluetooth**: chip-specific, often closed, and many need binary
  firmware blobs. The base defines `wireless` and one shared capsule brings
  802.11 and WPA for every Wi-Fi driver, but each chip still needs its own
  driver capsule.
- **Firmware bugs**: ACPI tables and Devicetrees are often wrong. We need a
  quirks table per machine and defensive parsing.
- **ARM and RISC-V boards**: many have non-standard peripherals with poor
  documentation.
- **Laptop features**: fine-grained power saving, suspend, fingerprint readers,
  special keys and webcams vary per model.
- **Effort**: each standard driver (xHCI, NVMe, HD Audio) is weeks to months of
  work. Real-hardware coverage grows slowly; VMs and servers come first.

## Using all available hardware

These three sections are mostly design for later stages; what is already
built is in the roadmap's [Done](roadmap.md#done) list.

The system discovers what the machine has at boot and adapts to it:

- **Topology-aware SMP scheduler**: per-CPU run queues that know the topology
  (sockets, NUMA nodes, shared caches, SMT siblings). Threads stay near their
  memory and caches; work stealing balances load without bouncing threads
  across nodes.
- **Heterogeneous cores**: performance and efficiency cores (Intel P/E, ARM
  big.LITTLE) are described per core. Latency-sensitive and heavy threads go to
  fast cores, background work to efficient ones, using hardware hints where
  available (Intel Thread Director, ACPI and Devicetree capacity values).
- **NUMA memory**: physical memory is allocated per node, first on the node of
  the requesting core, with per-CPU caches in the kernel allocator.
- **CPU extensions at runtime**: features are detected at boot (AVX2, AVX-512,
  AES-NI and SHA on x86_64; NEON, SVE and crypto extensions on aarch64; the
  vector extension RVV on riscv64). Hot routines (copying, checksums, crypto,
  compression) pick the best implementation once, at startup. Vector state is
  saved at each switch, and only for threads that use it,
  never lazily, since lazy saving leaks registers between processes (LazyFP).
- **Power and frequency**: idle cores enter deep sleep states, frequency follows
  load (ACPI CPPC, HWP, ARM SCMI), and a tickless kernel avoids waking idle cores
  (roadmap item 12).
  Policy can favour performance or battery.
- **Huge pages**: 2 MiB and 1 GiB pages (and their aarch64 and riscv64
  equivalents) for the kernel, large allocations and DMA buffers, to reduce TLB
  misses.
- **Per-core device queues**: drivers create one queue pair per core where the
  hardware allows it, such as NVMe multiqueue and network RSS with MSI-X
  interrupts steered to the core that owns the queue, so I/O scales without
  shared locks.
- **Compute class**: GPUs and accelerators (NPUs, DSPs, crypto engines) are
  exposed through a generic `ComputeDevice` class: a context for each program, with its memory, its own
  space of addresses, command queues and timelines. The class carries the
  commands of each vendor without reading them; vendor drivers serve it.

- **Priorities**: the scheduler runs threads by priority classes (real time,
  interactive, normal, background, idle) with time slices per class, and the
  policy can be tuned without changing the mechanism.
- **Energy, temperature and accelerators**: an energy policy weighs CPU and
  memory load, GPU and accelerator use, power draw and temperature, once there
  are drivers to measure them.

Kernel concurrency rules: lock ordering enforced by types where possible, per-CPU
data instead of shared data, non-blocking rings on hot paths, and zero-copy between
queues, drivers and user memory.

## Performance path

Stability and security come before performance. Each step is measured before and
after, and the simple path stays as the reference it must match.

1. **Measure**: a benchmark suite in `xtask` (IPC round trip, null system call,
   page fault, rings, disk and network) reporting median and p99, and PMU
   counters exposed through a capability, with the CPU's energy counter (RAPL
   on x86_64) beside it so every change is seen in watts as well as time. A
   benchmark in CI warns when a result gets worse. QEMU TCG only catches
   regressions; cycle counts come from real hardware. The reference is seL4,
   about 600 to 750 cycles for a call or reply on x86_64.
2. **CPU features with a generic fallback**: the CPU is identified at boot
   (`cpuid` on x86_64, ID registers on aarch64), a routine uses the fast
   instruction when it exists and always keeps a generic path, and CI tests
   both. The kernel uses no SIMD. In order: `rep movsb`/`stosb` (ERMS) to
   copy and clear memory in the kernel (page cache, IPC copies, cleared
   pages); accelerated cryptography (AES-NI or ARMv8 Crypto, SHA,
   AVX2 for ML-DSA, and for Argon2 once `argon2` can detect it without an
   operating system) in user-space services, always in constant
   time; bit operations (`trailing_zeros`) in the frame allocator and bitmaps;
   time from a calibrated TSC with multiply and shift instead of division.
3. **PCID**: each address space keeps its TLB entries across switches, with
   generations to recycle tags and a Kani proof of the allocator. Page table
   isolation only on CPUs without `RDCL_NO`; IBPB only between domains of
   different trust.
4. **IPC fast path** (roadmap item 12): combined call and reply-receive, a direct switch to the
   server that donates the time slice, and short messages in registers. Any
   unusual case falls back to the slow path, and differential fuzzing checks
   that both agree.
5. **Zero copy**: multi-producer rings and memory regions registered once and
   granted as capabilities, with disk and NIC DMA into them through the IOMMU.
   A server copies a header before validating it, so the client cannot change
   it after the check. A region granted for DMA covers whole pages that hold
   nothing else, since the IOMMU protects pages, not bytes.
6. **Scheduler affinity**: the server runs on the client's core for synchronous
   IPC, cross-core rings carry asynchronous work, and preemption avoids IPIs
   where it can.
7. **Adaptive polling** (roadmap item 17): an interrupt switches a queue to polling with a budget
   until it drains, as NAPI does; a dedicated core only under sustained load,
   within the energy policy.
8. **Page cache**: read-only cache pages mapped to clients by capability, with
   read-ahead on sequential access (roadmap items 7 and 8).
9. **Performance per watt for servers and AI**: deep idle
   states through `MWAIT` and ACPI `_CST`, and frequency that follows load
   through HWP or ACPI CPPC; work gathered on few CPUs so the rest sleep (roadmap
   item 21); memory from the node near the CPU that uses it, from the ACPI SRAT;
   NVMe and network queues per CPU that switch between interrupts and polling
   with load (step 7); isolated CPUs, with no interrupts or system work, for
   loads that need steady latency; and memory pinned for DMA straight to
   accelerators under the IOMMU. Vendor GPU drivers stay outside the base;
   virtio-gpu, a standard, is the base's (roadmap item 16).

Techniques that need a hypervisor (VMFUNC) or move services into ring 0 (MPK
based IPC) are rejected, because they weaken isolation.

## Clusters, HPC and large models

The same base serves clusters, HPC and large models, building on
[Using all available hardware](#using-all-available-hardware):

1. **Lazy TLB invalidation**: a process has one thread today, so when it
   unmaps a page (freed heap, an expired mapping) its own CPU drops the
   translation and any other CPU reloads the root before running that space;
   no shootdown is needed. When processes run threads on several cores at once (roadmap item 5),
   cores drop stale translations at their next switch, as LATR does,
   instead of an IPI to every core; with PCID only cores that ran the address
   space take part, and a freed frame is reused only after all of them have.
2. **NUMA**: memory per node and node-aware scheduling with per-core kernel
   state, without replicating the kernel per core as Barrelfish does.
3. **Huge pages** reserved at boot for large working sets such as model
   weights, where they gain about 5 to 20 %.
4. **Isolated cores**: a capability grants a process cores with no ticks and no
   device interrupts, as mOS and McKernel do for HPC.
5. **RDMA**: every registered region is a revocable capability with random
   keys; Ultra Ethernet first, InfiniBand later.
6. **CXL memory tiers** on top of NUMA.
7. **Accelerators** through `ComputeDevice`: Tenstorrent first, being open and
   documented. Closed firmware for AMD and Intel accelerators is loaded on the
   device as signed data and never runs on the CPU. NVIDIA is left out for its
   maintenance cost, but a vendor's own driver capsule can serve the class
   like any other, under the same IOMMU rules (roadmap stage 2 prepares the
   base for it).

Items 1 to 4 build on the SMP base and go with the throughput work of stage 3
(roadmap item 17); items 5 to 7 come on top of the base (roadmap item 23).
