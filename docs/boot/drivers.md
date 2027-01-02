# Drivers, DMA, PCI and USB

Part of [boot](../boot.md). User-space drivers, the DMA guard at the handover, PCI and disks, and USB.

## Drivers in user space

Drivers are ordinary processes that hold device handles, so a driver only
reaches the hardware it was given and a bug in it cannot touch the kernel.

- **Display.** Before printing, the loader switches the graphics output to
  the screen's native resolution, from the first detailed timing of its
  EDID, when exactly one output has an EDID and a 32-bit RGB or BGR mode of
  that size exists whose framebuffer is at most 64 MiB; otherwise it keeps
  the firmware's mode. The loader reads the UEFI graphics output mode (32-bit RGB or
  BGR framebuffers; anything else is reported as no display) and passes base,
  size, width, height and stride in the boot information. The kernel wraps it
  in a display object: `describe` returns the geometry and `map` maps the
  framebuffer into the caller at a random address, writable, never
  executable and write-combining: every CPU loads a page attribute table whose
  entry 1 is write-combining, as Linux does, since the firmware leaves a
  framebuffer uncached and drawing a full screen one write at a time is slow.
  Device pages are marked so that tearing a process down never frees them.
  A system call never copies to or from a page mapped write-combining or
  uncached, the framebuffer or a driver's registers: it fails with a bad
  address, since the kernel would reach that page through the physical
  window, which maps it write-back or, for registers past the end of the
  memory map, not at all.
  The `display` program checks the mapping by painting the background once
  and reading a sample of it back, so nothing but the background shows
  before the text. The kernel logs `adkos: driver display process=<id>` when it
  starts it. In test mode, where its argument carries the test flag, it
  then times drawing in milliseconds of the system clock: the paint
  above, every cell of the empty grid drawn once, and 16 lines of digits
  written on a full grid, each scrolling every row (what a line costs once
  the console has filled, its own glyphs and cursor included), then clears
  the screen and starts the grid again, and logs `display timing
  paint-ms=<n> redraw-ms=<n> scroll-16-ms=<n>`. A scroll draws only the
  cells that change and never reads the framebuffer back.
- **Ports.** A ports object grants a range of I/O ports; `port_in` needs the
  read right and `port_out` the write right, and the kernel performs the
  access, so no process gets I/O privilege, and only that check makes the
  `GrantedPort` a port access takes. `input` gets the PS/2 controller's data
  and status ports (`0x60` and `0x64`, never those between them) and its
  interrupt line when the ACPI FADT says the machine has one: its 8042 flag is
  set, or the FADT predates ACPI 2.0 or is too short to hold the flag, or
  there is no FADT; a hardware-reduced FADT has no legacy devices. Without
  one, the kernel logs `adkos: no ps/2 controller` and `input` gets empty
  ranges of ports in its place. The handles that write to the controller,
  whose commands can reset the machine, are apart from those that read it:
  `input` closes them before it reads a key, once it has turned the keyboard's
  interrupt on or failed to (`adkos_user::keyboard_controller`, which turns
  both PS/2 devices off meanwhile and leaves the mouse off). A restart does
  not give them back, and the new run's tries to use them are audited as a bad
  handle. Only where the serial port is a full console (see
  [Serial console](self-test.md#serial-console)) does `input` also get the
  serial port (read only, the kernel still writes logs there) and its line.
  `input` sleeps until one of them interrupts, polling every 10 ms only when
  it did not get a port's line, could not turn the keyboard's interrupt on or
  was restarted, tells the shell of each key of a PS/2 keyboard
  (scancode set 1), and of whether shift, Ctrl or the right alt is held, as a
  `press` event of the `input` protocol (`idl/input.adl`), and of each byte of
  the serial port as a `key` event. `xhci` tells of its keys the same way, and
  only the shell knows what a key writes, from one table for both
  (`libs/hid`), in the US layout or, after `set dev input layout=es`, in the
  Spanish one, where the right alt gives a third sign and an accent waits
  for its letter; the shell starts in the layout that last typed the disk's
  secret, which [the header of the disk](../volume.md#slots-and-records)
  keeps, or in the US one, and wherever it asks
  for a secret the screen shows the layout, which Tab changes. The keypad
  always sends its digits, and the key that European keyboards add next to the left shift, `<` and `>`. The
  arrows, home, end and delete become the VT sequences a serial terminal
  sends for them, so a line reads the keyboard and the serial port the same
  way.

- **Text on screen.** After its self-test, which leaves the framebuffer in
  the terminal's background color, `display` becomes the text terminal: it
  receives text over a one-way channel (the `screen` protocol,
  `idl/screen.adl`) and draws it with the adkos terminal font
  (`libs/console`: 10x22 pixels from IBM Plex Mono, with 16 levels of
  antialiasing), inside a margin of 24 pixels (97x32 cells at 1024x768 and
  187x46 at 1920x1080; everything is scaled 2x when the screen would hold
  more than 192x64 cells), wrapping long lines and scrolling. The text is
  UTF-8 and may carry the small set of VT escape sequences that
  `libs/console` documents: ink and paper colors, cursor moves along the
  line, erasing the rest of a row and clearing the screen. A character the font lacks is drawn as `?`. The
  shell sends only its own prompt and echo with escape sequences: text it
  prints from files, network peers or services passes through
  `adkos_console::printable`, which turns every control character into
  `?`, so that text cannot move the cursor, change colors, erase what is
  shown or draw the amber prompt. The only other writer, `selftest`, shows
  the names of the kernel's checks.
  Scrolling moves the pixels of the text area up one row in a single copy
  and paints the last row, instead of redrawing glyphs.

  The look is the terminal's only theme, dark and drawn from the project's
  site, with square shapes and no rounded corners: text `#E6EBF0` on
  `#10151D`, the cursor a thin teal bar (`#4DB6A2`), amber `#E0A548` for
  the prompt and red `#EE7A70` for errors. The sixteen colors are listed
  in `adkos_console::PALETTE`; the dark entries 9 to 14 are meant as
  paper, the background of a highlighted block. The shell sends every
  line it prints to the screen as well as to the console, which reaches the
  serial port only where it is a full console. It echoes
  what is typed as it is typed, with the line editor of `libs/console`:
  backspace, delete, the arrows to move and to go through the last 32 lines,
  home and end. A line can have printable ASCII, the letters and signs of
  Latin-1, such as `ñ` and `é`, and `€`, so it is always in Unicode normalization
  form C, as the names of new files are. One that reached the shell with a tab,
  another character or one after Escape, or that went past 256 bytes, does nothing
  and is not kept, and the shell says why: what is left of it could name another
  file. The keys typed after it with no pause are dropped, since they may be
  a password that it would have asked for. Secrets typed at a prompt are not
  echoed and not kept, and one that lost something, or that has a character
  that is not ASCII, is asked for again: not every keyboard has the others. A tab in one changes
  the layout of the keyboard and starts it again. The log is
  ASCII, so the shell writes `ñ` there as `\u{f1}`.

The boot scenarios take a QEMU screen dump after the shell session and compare
every pixel of the lines it printed that are still on screen with the font:
a pixel the font covers must differ from the background, and the others not.

**Legacy interrupts.** The kernel keeps the MADT's I/O APICs, but none whose
registers the table places where no firmware registers may lie (see "DMA at
the handover"), and its ISA overrides (the line's global interrupt and its polarity and trigger). It
routes ISA line 1 (PS/2 keyboard) and the console UART's line from the SPCR
table (4 on a PC; the kernel enables its receive interrupt) to two vectors owned by `input`, aimed at the boot CPU, and hands
them over as interrupt handles. `input` turns on the controller's keyboard
interrupt, drains both devices, checks that nothing is left, and only then
blocks on both handles. Without ACPI (or an I/O APIC) it falls back to polling
every 10 ms.

PCI devices without MSI-X but with plain MSI (AHCI on q35) get one vector
programmed into the capability, with INTx turned off. `ahci` enables the
port's completion and task-file-error interrupts and sleeps on its handle
between checks.

## PCI bridges

The kernel reads every bridge once at boot to find which devices can reach
each other without the IOMMU and which requester IDs their DMA may carry. Any
device can answer its configuration reads as a bridge, so the kernel does not
take its word: it walks down from the root buses the loader got from the
firmware, and leaves out a bridge that claims a bus which the bridges above it
do not forward. A device behind a port therefore cannot take the bus behind
another root port, nor a second root bus. A function on a root bus itself is
the chipset's own and trusted. A bus two remaining bridges claim, or one that
none leads to and is not a root bus, is in no group, and its devices get no
DMA.

## DMA at the handover

Until ExitBootServices the firmware alone guards memory from DMA. The loader
then keeps every IOMMU unit blocking until the kernel takes it over, as the
list below says. It reads PCI configuration space, to find display and USB
controllers and the bridges in front of devices, only through the ECAM regions
that the MCFG table lists for segment 0 below the CPU's physical limit, at their
own address as the firmware maps them, and prints `pci config=ecam`. A region
is kept only where its buses' registers lie above the first MiB and outside
every range of the UEFI memory map other than device registers and the
firmware's reserved space, and share no bus and no address with another
region; without a memory map no region is kept. The legacy
`0xcf8`/`0xcfc` ports are never used. Without such a region it prints
`pci config=none` and sees no PCI function, so every step that needs one fails
closed: no unit is left to the display, no reserved region is mapped for a
device behind a bridge, and no USB controller is taken from the firmware.


- **Before ExitBootServices**, with the kernel and initrd already read, it
  builds tables for each VT-d unit of segment 0 in pages it marks as the
  kernel's, which the kernel never reuses: a root table that lists no
  device, so every device faults, except each device a reserved memory region
  (RMRR) of the DMAR table lists, which is mapped to that region at the
  region's own address, as the firmware needs for an integrated GPU's stolen
  memory or its USB keyboard emulation. A region is mapped only when it
  covers whole pages that the UEFI memory map reports as kept by the
  firmware, so no device reaches memory the loader or the kernel uses. It
  prints `iommu units=N ready to block`. While the boot framebuffer is shown, a unit whose whole scope is
  display controllers is left as the firmware set it, as the kernel leaves it.
  For each AMD-Vi unit of segment 0 it builds a device table whose entries
  are all valid with reads and writes refused, with its command buffer and
  event log; the unity ranges of the IVRS table (IVMD) are not mapped.
- **Right after ExitBootServices**, it first takes every xHCI and EHCI
  controller from the firmware's USB legacy support (the `USBLEGSUP`
  handover Linux and Windows make at boot), waiting about a second for the
  firmware to let go and then clearing its ownership regardless, and turns
  the firmware's USB SMIs off: firmware code in system management mode that
  still drives a USB keyboard would otherwise wait forever for DMA the
  blocked unit refuses, and the machine would stop. It reads and writes a
  controller's registers only below the CPU's physical limit, where the
  firmware's memory map lists nothing but device registers and inside a
  window of every bridge between bus 0 and the controller (`libs/pci`, the
  check the kernel makes before it gives a driver a device's registers), so
  a device that declares its registers on memory, the kernel's image among
  it, or one behind a PCI Express root port that declares them on an IOMMU
  unit or behind another port, cannot make the loader write there. Where no
  bridge on bus 0 leads to the controller, such as on another root bus, no
  window is checked ([Known debt](../debt.md#known-debt)). A controller with
  a refused register is left to the firmware.
- **Then**, before it enters the kernel, it points
  each unit at those tables and turns translation on, or swaps them in under
  translation the firmware left on. An AMD-Vi unit gets its device table in
  one write, then its exclusion range is cleared (memory a device would reach
  without translation, which the firmware can leave on) and, once the unit
  says it no longer uses the firmware's command buffer and event log, those
  are replaced; it is then told to drop every device table entry it cached (one
  `INVALIDATE_IOMMU_ALL` where the unit offers it, else one command per
  device ID), since an entry the firmware left could otherwise keep translating into memory
  the kernel reuses; the kernel does the same when it swaps in its own
  table. An invalidation queue the firmware left
  on is first emptied and turned off, since the driver invalidates through
  registers until the kernel starts its own queue. Doing it after the call
  means no firmware code can turn the unit off again on its way out, and
  between the call and this step only the loader's own code runs.

Neither the loader nor the kernel drives a unit whose registers the DMAR or
IVRS table places off a page boundary, in the first MiB or on any range of the memory map but the
firmware's reserved space (and, for the loader, device registers, which the
kernel's map counts as reserved): a table that lies cannot aim the unit's
register writes at the kernel's memory. A unit whose registers overlap those of
a unit already taken is refused too, and so, by the kernel, is one on the local
APIC, an I/O APIC it keeps or the PCI configuration space, since driving one
would write to the other. The devices behind a refused unit
get no DMA from the kernel, and since not every unit started, interrupts count
as not remapped, which leaves every driver without DMA.

The kernel's VT-d and AMD-Vi drivers are the ones the loader uses
(`libs/iommu`). The
kernel then closes the rest of the window in two steps. Before either, it stops the boot when
the ACPI tables list a PCI segment other than 0 (in any MCFG, DMAR or IVRS
table), or cannot be read to tell: it reaches only segment 0, so a device on
another segment would keep its DMA. It prints `stopped: devices on a PCI segment other
than 0 could reach memory` with the segment or the table error. A machine
without ACPI tables has segment 0 alone.

1. **Bus mastering off.** The first thing `core` does once it has its
   descriptor tables, before it has a frame allocator, is find the ECAM
   region in the MCFG table (see "PCI and disks"), walk PCI and clear bus
   mastering on every endpoint (header type 0) that has it, and print
   `bus mastering stopped functions=N`. Without an ECAM region it sees no
   function, so a machine without ACPI stops none. Bridges keep forwarding for the
   endpoints below them. Three kinds keep it: the AMD-Vi function (class
   `0x0806`), which reads its own tables; OHCI and UHCI controllers, which the
   loader does not take, because the firmware may still emulate through one
   the PS/2 keyboard that `input` reads; and, while the boot
   framebuffer is shown, display controllers, which may scan it out of
   memory. A driver's device gets bus mastering back only once an IOMMU
   isolates it and its driver takes DMA memory (see "PCI and disks"), and
   the isolation probe turns it on only for its own check. The probe runs
   only in an image built for the boot scenarios, never in one that ships,
   when QEMU's `edu` device (1234:11e8) is present, before any driver gets
   DMA and before any device is put in a domain, on registers claimed before
   any driver's as a driver's are, so never on memory or another device's
   registers: it copies a page through a mapping, then sends a stray DMA,
   and prints `iommu mapped dma=yes|no stray dma blocked=yes|no`. It then
   gives its place in its IOMMU group back, so a device beside it can still
   be isolated. If the stray DMA is not seen blocked, or the probe cannot
   run on a machine with an IOMMU (`iommu probe unavailable: no registers`
   or `no domain`), the kernel no longer trusts the IOMMU:
   no driven device gets DMA or counts as isolated, outside test mode.
2. **Units block.** Once the kernel has read the DMAR and IVRS tables and
   started interrupt remapping, it turns every unit it started on with its
   own tables, which hold no device yet, so every device faults until it is
   isolated for a driver: an empty VT-d root table, or an AMD-Vi device table
   whose entries are valid with reads and writes refused. It prints
   `iommu units=N active=yes blocking=N pre-boot=yes|no translating=N`,
   where `translating` counts the units that already translated when the
   kernel took them (through the loader's tables, or the firmware's). A VT-d
   unit whose whole scope resolves to display controllers is left as the
   loader or firmware set it while the boot framebuffer is shown, since the
   kernel's own tables do not map the reserved memory regions an integrated
   GPU scans out of. For the same reason a USB controller behind a blocking
   unit no longer serves the firmware's keyboard emulation.

The kernel never turns firmware protection off before its own blocking tables
are in place. On VT-d, translation the firmware left on stays on: the kernel's
root table is swapped in under it, and only once the unit translates through
it are the protected memory regions (PLMR, PHMR) released, which would also
block the DMA the kernel maps into them. `pre-boot` reports whether the
firmware announced DMA protection before the handover (the DMAR flag
`DMA_CTRL_PLATFORM_OPT_IN`, or the IVRS `IVinfo` bit for DMA remapping); the
order above already keeps it, so nothing else depends on it. An AMD-Vi unit
that runs the loader's tables is adopted as it is: the kernel checks that its
device table, command buffer and event log have the driver's sizes and lie in
kernel memory, takes them as its own and makes the unit drop its cached
entries again. Any other AMD-Vi unit the firmware
left on gets the kernel's tables as the loader would give them to it, without
being turned off. What stays open is in
[Known debt](../debt.md#known-debt).

## PCI and disks

At boot the kernel walks PCI configuration space (every bus, function 0 and
the others of multi-function devices) and lists each function under `/dev`
as `pci-BB:DD.F` with its vendor, id and class. It reaches configuration
space only through the ECAM regions that the ACPI MCFG table lists for segment
0 inside the first 4 GiB (up to 8, which share no bus and no address, each
above the first MiB and outside every range of the memory map that is not
reserved, so a table that lies cannot aim configuration writes at the
kernel's memory or at another bus), in the physical window, as it reaches the IOMMU
registers, and prints `pci config=ecam` before its first walk. The legacy
`0xcf8`/`0xcfc` ports are never used: without an ECAM region the kernel prints
`pci config=none`, sees no PCI device and starts no driver (a machine without
ACPI, which adkos does not support, boots that way). Nothing reads past the
first 256 bytes yet. One lock serializes every access. The region is one of the kernel's own registers, so no driver can
claim it as a BAR.

- **Supervisor.** Every driver and service is supervised. When one is
  killed, the kernel first clears bus mastering on the PCI device it was
  given, so the device can no longer write into memory that is about to be
  freed, and has the IOMMU drop the driver's mappings. If the IOMMU cannot,
  the kernel keeps every frame of that process until reboot instead of
  reusing memory the device may still reach, and leaves bus mastering off
  outside test mode.
  Then it starts the same program again, up to three times (thirteen in test
  mode for `xhci` and the service that `selftest` crashes), with the handles
  it was granted at boot: the ends of those channels never close, so its peers keep
  theirs and wait as for a slow answer. Those it got since are closed, which tells whoever is at
  the other end that what it held there is gone: an open file, or the session of
  an account, which then locks
  (`kernel/src/process/tests.rs::a_restart_closes_what_was_got_since_boot_and_tells_the_other_end`).
  A request that a peer meets while it waits for an answer comes from a new
  instance, and is refused rather than left without one. Bus mastering comes back once the new instance
  takes DMA memory, which every driver does only after it has reset or
  stopped its device. If one did not, the device could still finish what the dead driver
  asked of it. Behind an IOMMU such a
  late write reaches no memory, since the new instance gets none of the dead
  one's bus addresses (`keeps_late_dma_out_of_new_memory_behind_an_iommu`). Where
  no IOMMU holds the device back (`no-iommu` or test mode) the kernel keeps
  every frame of a killed driver until reboot too, and says
  `keeps its frames`, so at most the memory of four instances of each driver,
  fourteen of an `xhci` in test mode
  (`keeps_late_dma_out_of_new_memory_without_an_iommu`). The kernel
  leaves bus mastering off for a driver it does not start again. A program that could
  not start is tried again as one that was killed, and so is one that panicked, as it
  also does when its memory runs out: it exits with the code `GAVE_UP`
  (`kernel/src/supervisor.rs::a_program_that_gave_up_crashed_and_one_that_ended_did_not`).
  A clean exit is never restarted,
  and neither is `users`, whose count of wrong disk secrets lives in its memory.
  The boot check supervises the code-writing fault program with two restarts
  and expects `restarted 1 of 2`, `2 of 2` and then the final kill.
- **Start-up failures.** A device driver that cannot bring its device up
  says which step failed before it exits, for example `nvme failed at
  enable: WouldBlock` (the controller never reported ready) or `xhci failed
  at firmware handoff: TimedOut` (the firmware kept the controller). Each
  driver tags its calls with `adkos_user::driver::Step` (`registers`,
  `capabilities`, `memory`, `reset`, `enable`, `firmware handoff`, `queues`
  and the like), so a boot log from real hardware tells why a device was
  left unused.
- **Virtio devices.** A virtio disk (`1af4:1001` or `1af4:1042`, up to
  four) or network card (`1af4:1000` or `1af4:1041`, the first one) is
  driven only through the modern transport (Virtio 1.2, 4.1): the kernel
  finds the vendor capability that locates its common configuration and
  claims that capability's BAR as device registers (below), which the
  common configuration must fit in. A legacy-only device, which lists no
  such capability, gets no driver, and its BARs are reserved like those of
  any function no driver takes. The kernel then reads the device's second
  feature word: a device that does not offer `VIRTIO_F_ACCESS_PLATFORM`
  (feature bit 33) is one whose DMA a hypervisor such as QEMU sends around
  the IOMMU (see bus mastering below). The driver gets its registers, a
  record of its own device's first 256 bytes of configuration space, from
  which it reads where the notification area and the device's own
  configuration lie (each in the same BAR and inside it), a DMA handle and
  the console. The record shows the driver its device's BAR addresses and
  MSI message, which tell it no more than its DMA handle's physical
  addresses do. A device behind a bridge must keep its BARs inside the
  memory or prefetchable window of every bridge up to bus 0, so a pluggable
  device cannot reach the chipset's registers; a device on bus 0 is part of
  the chipset and trusted to report its BARs, and one on a bus no bridge
  leads to gets no driver. No driver gets I/O ports of a device.
- **Device registers.** A memory BAR (virtio, NVMe, AHCI, xHCI) is handed to a
  driver only if it starts on a page, ends below 2^52 (page table entries
  ignore the bits above, so a higher address would alias RAM), and its pages
  reach no region of the firmware's memory map (reserved regions included,
  such as the PCIe configuration window or the firmware's flash), none of the
  kernel's own registers (local APIC, I/O APICs, every IOMMU unit the
  firmware lists, TPM, the chipset range from `0xfec00000` to 4 GiB), not
  the boot framebuffer, no BAR already claimed and no BAR of a function no
  driver takes. Before any claim the kernel sizes every BAR of each such
  endpoint, those past a gap in a device's functions included, with its
  decoding off and restores it; bridges, host bridges and IOMMU functions
  are not sized. The device's decoding is
  off while it is sized and is turned on only once its BAR is claimed.
  Otherwise its decoding and bus mastering stay off, the kernel prints
  `registers refused` with its address, and the device gets no driver.
- **Drivers.** Each device given a driver is logged as `adkos: driver
  <name> for <bus>:<device>.<function> process=<id> isolated=yes|no`, where
  `isolated` says whether the IOMMU gave it a domain of its own that holds
  its DMA back (never for a virtio device whose DMA bypasses it, see
  below), and each
  disk that test mode or a closed boot leaves off as `adkos: driver <name>
  for <address> off`.
- **Bus mastering.** A claimed device gets bus mastering, and so DMA, only
  once an IOMMU has isolated it and interrupts are remapped, and only when
  its driver first maps DMA memory. A driver resets or stops its device
  before that, so a device the firmware left active never writes to the
  addresses the firmware gave it, which the kernel has given out again
  (`stops_a_device_the_firmware_left_active`). A machine
  without an IOMMU gives no driver DMA. Otherwise the kernel turns its bus
  mastering, memory and I/O decoding off, prints
  `dma refused` with its address, and the driver gets no DMA. A DMAR or IVRS
  table the kernel cannot read still counts as an IOMMU, and then no device
  falls back to an include-all unit; neither does any device once a unit's
  scope lists a bridge, or a device behind one, that the kernel cannot find at boot, so only
  explicitly scoped devices get DMA. A virtio device that does not offer
  `VIRTIO_F_ACCESS_PLATFORM` has its DMA sent around the IOMMU by a
  hypervisor such as QEMU, so no domain holds it back: the kernel never
  counts it as isolated and gives it DMA only where a device the IOMMU
  cannot isolate would get it, in test mode, or on a machine without an
  IOMMU in an install or `no-iommu` boot
  (`refuses_dma_to_virtio_that_bypasses_the_iommu`). One that offers it is
  isolated like any other device (`drives_modern_virtio_behind_an_iommu`):
  the kernel counts it as isolated from the feature word it offers at boot,
  and trusts the hypervisor to keep its DMA behind the IOMMU whatever its
  driver then accepts, as QEMU does ([Known debt](../debt.md#known-debt)).
- **DMA memory.** `map` on a DMA handle allocates up to 64 KiB of frames, clears
  them, maps them writable and never executable at a random address, and
  returns the address the device uses for them too: one of the device's own
  domain, below 4 GiB on a machine with 64 MiB of memory in a row there, that
  says nothing of where the frames lie and is given to no other buffer of
  that device until reboot. The frames may lie anywhere, since the domain
  puts them in a row for the device. `map` fails with `NoMemory` once a
  device has had as many addresses as the machine's longest range of memory
  there holds, which stops no other device. Only where no IOMMU holds the
  device back (`no-iommu` or test mode) is it their physical address, and
  the frames lie in a row in memory. Either way the buffer crosses no
  multiple of its size rounded up to a power of two, so one of up to 64 KiB
  never crosses a 64 KiB boundary, which many devices cannot. The frames are
  freed with the process.
- **What a device reaches.** A driver asks for DMA memory with `DmaOptions`
  (`libs/abi`), passed by pointer as `Launch` is: the size in bytes, how many
  bits of address the device takes, and a sub-domain (PASID), which must be 0,
  for none. When any byte of the buffer would lie past those bits, `map` fails
  with `NoMemory` and keeps nothing. `ahci` and `xhci` ask for 32 bits when
  their controller says it takes no more.
- **Large DMA buffers.** `map` also takes 2 MiB, for a pool that a
  driver keeps for its life. While the kernel has a free run of memory that
  size, aligned to it, the pool takes one large page in the program's tables
  and one in the domain's, on every AMD-Vi unit and on a VT-d unit that says
  it takes them, so neither the CPU nor the IOMMU looks up 512 entries.
  Otherwise it takes small pages, or fails with `NoMemory` for a device no
  IOMMU holds back. `keeps_late_dma_out_of_new_memory_behind_an_iommu` and its
  AMD-Vi twin, `…_behind_an_amd_iommu`, have a card write into one. No driver of the base asks for one yet.
- **Driver.** `block` sets up one virtqueue and sends each request as one
  descriptor chain, polling the used ring. It reads the first page, reports the
  size, the start of sector 0, the disk's model, whether it keeps writes in a cache
  that the power takes with it (`cache=volatile|none|unknown`), and the last four characters
  of its serial number (`block ok sectors=… first=… serial=… cache=… model=…`, the model last so text in it cannot stand for another field; the
  whole serial never goes to the log), then serves the `block` protocol of
  `idl/block.adl` (`adkos_user::block`): `size`, `read`, `write` and
  `flush` travel on a lane (`user::lane`, the `lane` protocol of
  `idl/lane.adl`: two 8 KiB shared-memory rings per client with `kick` on the
  channel as the doorbell). Sectors travel inside the messages, up to 7 per call, so the
  protocol works with copies alone; a local client such as `install` lends one
  shared page with `buffer` on the channel, and then up to 8 sectors per call
  move through that page instead. The driver answers `hello` too. A client that sends what does not
  decode gets an error, and one that stops reading its answers only loses
  them: the driver keeps serving. On the same channel it also serves `block_queue`
  (`idl/block_queue.adl`), which `files` uses for the volume: sectors move to
  and from any place of up to two regions of memory the client lent, and a
  `flush` that the disk refuses is told apart from one that failed. `nvme` and
  `ahci` serve the same protocols
  and move each request in one command. Through `block_queue` the three move
  up to 32 KiB at once, less if an `nvme` controller (`MDTS`) or a virtio disk
  (`size_max`) takes less, and USB sticks 4 KiB. What their controllers and disks
  report is read in `libs/disk`, tested and fuzzed on the host: `nvme`
  takes a namespace only in an LBA format it lists with 512-byte sectors
  and no metadata (formats past 16 included), and `ahci` a disk only with
  48-bit addresses, since it sends only 48-bit commands, 512-byte logical
  sectors and no more sectors than ATA allows, so every sector number fits
  the 48 bits a command carries.
  `identity`, asked on the channel
  and never on the lane, answers the model and serial number each driver
  read once at start: `nvme` from the Identify Controller data, `ahci` from
  `IDENTIFY DEVICE` on the first port whose link is up and whose device
  signs as an ATA disk once FIS receive is on (some controllers, QEMU's
  among them, take the signature only then, so a disk the firmware never
  touched is still found), and `block` from a `VIRTIO_BLK_T_GET_ID` request, which
  gives a serial number and no model (none if the device refuses it); the
  scenarios give every scratch disk the serial number `adkos`. `flush` answers once the disk's
  write cache is on stable storage: a virtio flush request when the device
  offers `VIRTIO_BLK_F_FLUSH` (without it the device writes through and
  nothing is sent), the NVMe flush command, or ATA `FLUSH CACHE EXT`, each
  given up to 60 s. A request that times out may still own the driver's
  buffers, so the driver then refuses every later request. The device is reset
  before the driver exits, so it can no longer reach the DMA memory that is
  freed with the process.
- **Who holds a buffer.** The drivers say when a DMA
  buffer changes hands: `Dma::hand_over` before the index or the doorbell
  that makes the device look, `Dma::take_back` before they read a status in
  memory and again before what it covers. The order this needs is in each
  architecture's layer of the `adkos` library, which gets the range; on
  `x86_64`, whose DMA is cache coherent and which keeps loads in order among
  themselves and stores too, it costs no instruction.

Each driver's DMA is confined to its own IOMMU domain (Intel VT-d or AMD-Vi,
with interrupt remapping where every unit supports it). While interrupts are
not remapped, a driver's device behind an IOMMU gets no DMA and no memory or
I/O decoding, since its writes could otherwise inject any interrupt; the limits are
in [Known debt](../debt.md#known-debt). In xAPIC mode the kernel turns off the
compatibility-format interrupts a VT-d unit's firmware left on, which would
skip the remapping table; if a unit keeps them on, interrupts count as not
remapped on the whole machine. Without an IOMMU a device with bus
mastering could reach any memory, so such a machine gives no driver DMA: the
kernel and user mode run, and its disk, network and USB drivers start but
cannot reach their devices. Every QEMU scenario therefore boots with an IOMMU
(Intel unless it picks AMD), except `refuses_dma_without_an_iommu` and
`boots_without_acpi`, which check that the drivers start without DMA, and
those of test mode and the install image that check a machine without one.
Their scratch disk is an NVMe one unless a scenario picks another, and their
ESP and network card are legacy-only virtio devices, which no driver takes;
a scenario that needs the network or a virtio disk picks modern ones whose
DMA goes through the IOMMU, or modern ones whose DMA bypasses it, which get
DMA only in test mode or without an IOMMU.
Without KVM, QEMU may leave the Intel IOMMU's extended interrupt mode off;
the kernel then remaps no interrupts for an x2APIC CPU (`-cpu max`), and
such a machine gives no driver DMA.

Not done yet: virtio-mmio (`aarch64`), virtio-iommu and more than one queue
per direction (roadmap item 16).

## USB (xHCI)

The kernel starts one `xhci` per xHCI controller (class 0x0c03, interface
0x30, BAR 0), as process 17 and then 26 upward, so up to 75, the ids
below the first program the shell launches (100): every controller
that gets DMA once the disks and the network device are isolated, or else
only the first whose registers it can claim, which then logs why it cannot
work. Functions past a gap in a device's functions count here, because the
CPU's own USB controller often follows a missing function. Such a function
shares its device's group unless every function of the device has ACS;
sharing it, it gets DMA in a normal boot only when no other function of its
device was isolated before it. A chipset often
puts its USB and SATA controllers in one group that cannot be split: the
disk controller is isolated first, so a normal boot gives that USB
controller no DMA, while test mode, which relaxes that rule and starts no
disk driver, drives it (see [Self-test](self-test.md#self-test)). EHCI,
OHCI and UHCI controllers get no driver, so their registers are reserved like
those of any function no driver takes. The controller
comes as an uncached register handle, with DMA, its MSI-X vector and the same
write end of the key channel that `input` uses, so the shell reads keys from
every keyboard without knowing where they come from. The driver:

- takes the controller from the firmware (USB legacy support capability),
  resets it, sets up to eight device slots, the device context array (with the
  scratchpad pages the controller asks for in HCSPARAMS2, 4 KiB each, listed
  in a one-page array and so at most 512; a controller that asks for more, or
  that asks for any without taking 4 KiB pages, is refused), a 64-entry
  command ring and one event ring segment on interrupter 0, and starts it
  with interrupts on;
- powers every root port the reset left off (controllers with port power
  control) and waits 200 ms for devices to show up;
- resets every connected port, but a USB 3 one already enabled, waits the
  10 ms reset recovery of USB 2.0, then enables a slot, addresses the device
  with its port speed and gives it 2 ms to take the address; for a full-speed device it reads the first 8 bytes of
  the device descriptor and, when the control endpoint takes larger packets
  (16, 32 or 64 bytes), tells the controller with Evaluate Context, since a
  longer reply would otherwise end as babble; any other size, which USB 2.0
  does not allow, leaves the device unused (`libs/hid`, tested on the host);
- tries a device that fails before its descriptors are read twice more, from
  the port's reset on, with 50 and then 200 ms of recovery: some keyboards miss
  the first request after a reset that finds them already configured, as when
  the driver starts again after a crash. In between it frees the device's slot
  (Disable Slot). A device is not tried again when the controller does not
  free its slot or stop a command it does not answer, nor 10 seconds after
  the ports got power (`adkos_hid::xhci::identify`, tested on the host);
- reads the configuration descriptor, asking for 255 bytes as Windows does,
  since some devices fail other lengths, and looks for a HID boot keyboard
  interface with an interrupt IN endpoint (`libs/hid`, tested on the host),
  sets the configuration, the boot protocol and idle rate 0, and configures
  that endpoint;
- keeps one 8-byte report request queued for each keyboard, and for each
  report tells of every key that was not down in the previous one (as `input` tells
  them); a device that is both a keyboard and a stick is used as a stick once
  another keyboard was found;
- gives a command, a control transfer or a bulk transfer one second. A
  command that takes longer, as one to address a device that never answers
  can, is aborted before the next one (xHCI specification, 4.6.1.2): the
  driver waits up to another second for the command ring to stop, reads the
  answers still due, for a second at most, and starts the ring anew. While
  the ring does not stop it sends no command, and asks again before the next.
  In test mode a driver that found a device proves it on a command it does not
  tell the controller of, and logs `xhci aborted-command=yes`, or `no` when
  the controller did not tell of the stop or the next command failed. A device whose control or bulk
  transfer takes longer gets no more of that kind until the next boot, unless
  it is tried again from its port's reset on. Each
  device has its own buffers, so one that answers late changes nothing of
  another's.

It sleeps on its interrupt between events, or polls every 10 ms when it
was given none. It logs, so a test mode report can say what each controller found:
`xhci ok ports=<n> version=<x.yy> scratchpad=<pages> interrupts=yes|no`
once the controller runs; for every device it addresses, `xhci device
port=<port> speed=low|full|high|super|super-plus id=<vendor>:<product>
class=<class> interfaces=<class>.<subclass>.<protocol>` for up to three
interfaces (each one's first alternate setting, as many as fit the line), the port being the root port and each hub port below it, as
`5.2`; then what it made of it, `xhci hub`, `xhci keyboard`, `xhci storage`
or `xhci unused port=<port>`; and for a device it could not set up, `xhci
port=<port> skipped at <stage>: <error> code=<completion code>`, the stage
being `reset`, `address`, `packet size`, `identity` (its device
descriptor), `configuration`, `hub`, `keyboard`,
`storage` or, for a hub's port, `hub port`, and the code that of the last
transfer or command the controller failed for that device (0 for none). Each
attempt after which the device could be tried again is logged the same way,
with `attempt failed` for `skipped`. The `types_on_a_usb_keyboard`
scenario adds two `qemu-xhci` controllers and two `usb-kbd` on the second,
expects both driven, waits for both keyboards' `xhci keyboard port=` from the
second, types `get sys mem free` through the QEMU monitor, which reaches only
the last one, and expects its `xhci first key slot=2` and the shell's echo of
the line. `drives_more_than_four_usb_controllers`
adds six controllers, the keyboard on the fifth, and two at function 2 of
a device whose function 1 is missing: one beside the sixth controller, which
gets no driver, and one beside a device no driver takes, which gets one; it
expects seven driven, each by its own process, `xhci first key` from the
fifth, the boot log lines of both and the driver of the second.

Hubs are enumerated (five tiers, eight devices): USB 2 hubs, and USB 3 hubs,
which the driver reads through their USB 3 hub descriptor and tells their depth (SET_HUB_DEPTH), the place their
port takes in the route string of the devices below them, and whose ports
get a warm reset, which also brings back a link left inactive. A device below a
USB 3 hub is addressed with the SuperSpeed speed id even when it runs
faster, since such a hub reports a faster port only in its extended port
status. No scenario runs a USB 3 hub, because QEMU's hub is USB 1.1; the
descriptor is tested on the host (`libs/hid`). Bulk-only
mass storage is probed: the driver reads its capacity and first sector, but
nothing mounts it yet. With `selftest` the driver also serves the stick's
reports zone ([Self-test](self-test.md#self-test)), reading and writing it with SCSI
READ (10), WRITE (10) and SYNCHRONIZE CACHE (10) between keyboard events.
The `reads_usb_storage_behind_a_hub` scenario puts a keyboard and a disk
behind a hub and expects both.

Not done yet: mounting mass storage, other HID devices,
key repeat, and keyboards that only speak the report protocol.
