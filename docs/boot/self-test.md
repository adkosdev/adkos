# Self-test, screen and serial console

Part of [boot](../boot.md). Test mode and the two ways the boot talks to a person.

## Self-test

The `selftest` option boots in test mode, which is for diagnosing a machine
and the kernel, not for using the system. The kernel writes `adkos: test
mode, not secure: for diagnosis only; disks and accounts stay closed` right
after the boot's origin, and starts no `files` or `users` and serves no disk,
so no disk, account or key is opened; each disk controller's decoding and
bus mastering are turned off, but an NVMe or AHCI controller's or a virtio
disk's whose DMA goes through the IOMMU, whose `nvme`, `ahci` or `block`
driver starts only to show the IOMMU blocking its DMA (below) and then
stops. The shell says the same, then waits until
`selftest` writes to a channel the kernel gave both (the shell's handle 8)
or ends, and only then says `shell ready, type help`; its argument is 1 in
test mode. Commands that need the disk or the accounts fail. Since `files`
does not start, a base slot on trial is not confirmed: the boot spends one of
its tries (see [base slots](loader.md#base-slots-ab)).

To reach machines the base does not support, test mode alone relaxes the
DMA rules (`iommu::relax`, before any driven device is isolated): a driven
device gets DMA on a machine without an IOMMU, where its addresses are
physical ones, and behind an IOMMU without interrupt remapping; and every
device of a group the hardware cannot split is isolated, each in a domain of
its own, though they may reach each other without the IOMMU, unless a bridge
alias of it already belongs to another device's domain. Each device that
gets DMA only through this is logged as the record `adkos: dma
only-in-test-mode=<bus>:<device>.<function>`, so the report shows what a
normal boot would refuse. The `saves_the_report_without_an_iommu_in_test_mode` scenario boots
QEMU without an IOMMU and expects that line and the report saved.

Each check the boot runs reports one line, `adkos: check <name> ok
<details>` or `adkos: check <name> failed: <error>`: `page-tables`, `locks`,
[`cpu-state`](kernel.md), `memory`, `heap`, `threads`, `user-mode` and, with `selftest` or a taken
`stress`, `stress`, with `selftest` [`wakes`](#how-late-a-program-wakes), and in a
[long test](#a-long-test) `long`.
`adkos_user::checks::parse` reads them.

With `selftest`, the kernel keeps a copy of everything written to the
serial console from just after its page tables are set up, so that it can
be read on a machine without a serial port: up to 256 KiB, kept in the
kernel heap, past which output is no longer copied. The log is a kernel
object that the kernel hands, with the read right, only to the `selftest`
program; the `read` call copies up to 4 KiB of it from an offset, and
returns 0 past its end. Without the option nothing is kept and no program
gets the object.

`selftest` starts after every check has run. It reads the log and shows each
check on the screen, `ok` in green or `FAIL` in red, and on the console; each
check of `adkos_user::checks::EXPECTED` that the log lacks, or a log it
cannot read, counts as a failure. It ends with `selftest time ms=<n>`, the
milliseconds since the timer started, and `selftest done checks=<n>
failed=<n>`. Before it, the kernel logs how long each stage after the timer
sleep took: `adkos: time threads ms=<n>`, then `user-mode`, `stress`,
`wakes` and `drivers`.
Every boot, not only a self-test, also logs how long it took from the start
of the loader, by the CPU's counter: `adkos: loader to kernel ms=<n>` when
the kernel started, then `hardware`, once every CPU runs, and `drivers`,
once the drivers and services are started, not yet when each is ready; in a
self-test, whose checks come before, `drivers` counts them too, so it is far
longer than a normal boot. What
the firmware took before the loader is not in them; in a self-test the
kernel logs that too, as `adkos: firmware ms=<n>`, from the machine's reset
to the start of the loader, when the firmware tells it in the ACPI FPDT,
and `none` when it does not. The `loader to` lines are missing
with a loader older than the kernel's `BootInfo` version 17, or where the
counter cannot keep the time, and only the first is there without a timer.
Early on it logs the memory the firmware handed over (`adkos: memory
usable=<n> KiB above-4g=<n> KiB reclaimable=<n> KiB regions=<n>`, the part
at or above 4 GiB counted within the usable memory), and, once it has set
up the drivers' devices and just before it starts them and the services,
the memory still free (`adkos: memory free=<n> KiB before drivers`), so
the number does not depend on how far they got.

It then saves a report on the USB stick: a summary, then the line `[log]`
and the whole log. The summary is text in the format of `libs/report`
(`adkos_report`), whose first line, `adkos-report-text 1`, names it: the
warning that test mode is not secure, then sections of `key=value` lines in
a fixed order. `[header]` names the build and the machine: `commit`, the 12
hex digits of the commit the image was built from, and `tree`, `clean` or
`changed` for its tracked files (both `unknown` for an image built outside
a git checkout; `cargo xtask build` passes them to the user programs'
build), `arch`, `mode`, and `machine`, `board`, `cpu`, `firmware-clock` and
`secure-boot`, taken from the first of the kernel's own lines that give
them, never from a line a program wrote. `[checks]` gives each check as
`ok`, `failed` or `missing`, and `[totals]` gives `checks`, `failed` and
`time-ms`. `[boots]` is only in a [run of boots](#a-run-of-boots). `[verdict]` says whether the machine meets the
[minimums](../FOUNDATIONS.md#hardware-target) of the `strict` install mode, of `no-iommu` and of
`unproven-tpm` (`strict=yes|no`, `no-iommu=yes|no`, `unproven-tpm=yes|no`), then each one it misses, keyed
`iommu`, `interrupt-remapping` or `tpm`, with how to fix it, such as
turning the IOMMU on in the firmware settings (`adkos_report::verdict`),
from the kernel's records, whether the TPM answered that the firmware
started it, and whether a TPM that may be a chip showed `ek-chain=proven`
(a chip of its own shows `ek-chain=separate chip`),
which only `strict` needs ([TPM hardening](../tpm.md)). A record (`adkos_report::records`) is a kernel line that the
kernel writes and the report reads through the same type, so rewording it
changes both sides: `adkos: iommu`, `adkos: interrupt remapping`,
`adkos: tpm` and `adkos: dma only-in-test-mode`, read by field name and only in a log
holding `adkos: records version=1`, which the kernel writes as soon as it
keeps the log and before any record. A log without that version has no
records, and the verdict then counts the IOMMU as not started and the TPM
as missing; so does a last TPM line that does not read as a record. These are settings the kernel reports, not proof that they protect:
`strict=yes` says the machine meets the minimums, and `[proofs]` says what
this boot showed. `no-iommu` needs a machine whose firmware lists no IOMMU, since the
installer refuses that mode on one that does, so a machine fits one mode
at most. When the IOMMU misses nothing, `dma-refused` then names the
devices that only test mode gave DMA, as the IOMMU cannot hold them
apart (a group the hardware cannot split, or a virtio device whose DMA
bypasses it): `strict` keeps the machine safe by leaving them without
DMA, so their drivers cannot start (the kernel's `adkos: dma only in test
mode for` lines, the first ones within 23 bytes, then a count of the rest;
a comparison counts it as worse when it appears). A CPU without no-execute
pages or whose microcode leaves the kernel open never gets a verdict: the loader or the kernel stops first. `selftest` also shows
the verdict and the fixes on the screen. `[proofs]` says how this boot checked each guarantee, as
`attack:`, `computed:`, `read:`, `untested:` or `failed:` followed by what it covers
(`adkos_report::proofs`): `memory` is an attack when the kernel's own
`user-mode` check passed, as its `fault` programs try to read the kernel,
run a privileged instruction, write their own code and read a performance
counter, and its
`page-tables` check passed too; `dma`
counts, for each kind of driver that tries the proof (one of its drivers
says `iommu blocked-dma=`), how many of those the kernel started saw the
IOMMU block the DMA they were told to make outside their memory, as
`xhci 1/2`, and names the kinds none of which said `yes` (`xhci`,
`nvme`, `ahci` and the virtio `block` try one);
`boot-log` is computed when the TPM event log replays to the PCRs, and
otherwise gives the `replay` or `event-log` value that stopped it;
`cpu` is only read, since no speculative leak is tried, but at each switch to
a program's memory every CPU counts whether IBPB ran, and at one in 16 reads
back the registers that hold protections: the proof gives
both counts and is `failed:` when a register had changed, from the record `adkos:
switches cpus=<n> count=<n> cleared=<n|none> registers=<kept|changed|none>`
the kernel logs after the stress check and again after a long test; `interrupts` is an
attack when the IOMMU blocked an interrupt a USB stick was made to forge
([below](#a-forged-interrupt)); `restart` is an attack when a USB driver
crashed on purpose came back ([below](#a-driver-crashed-on-purpose)), and
`crypto` is computed when the cryptography of a disk's data and keys gives, on
this machine, the known answers of AES-256, AES-256-XTS, SHA-256, SHA-384,
HMAC-SHA-512, BLAKE2b and Argon2id, and an encrypted, sealed `adkfs` volume in
memory, under keys that are part of the code, stores the first bytes of its
file nowhere in the clear, does not open under another seal key, gives the file back, and
with a bit changed in any one block it wrote, or that block as it was before
the last write, gives back that text or an error, never another
(`adkos_user::vectors`); `failed:` names
the first that does not hold. No disk, account or key of the machine is
opened; the signatures and the algorithms only the TPM needs are not covered.
`handles` is an attack when the kernel refused, with the error the interface
gives for it, what `selftest` tried on a channel and a page of memory of its
own: a handle it was never given, one it had moved, closed or let expire, more
rights than a handle has, protocol rights a channel end had given up, a channel used as memory and memory as a channel,
more messages than one sender may queue in a channel, more handles in a message
than its receiver takes, writes to memory it had sealed and more handles than it
may hold, where one freed made room for one; and when a copy asked to outlive
its handle ended with it (`adkos_user::handles`); `failed:`
names the first it did not refuse. How large the handle quota is, and the
message, memory and program quotas, are not tried. A
comparison counts a guarantee a boot proved and a later one left untested, or
one that newly failed, as worse. `[cpu]` decodes the kernel's `adkos: processor` line
(`adkos_report::cpu`) into `vendor` (`intel`, `amd`, `hygon` or `other`),
`family`, `model`, `stepping` and `microcode` in hexadecimal, `features`
(such as `x2apic`, `invariant-tsc`, `aes-ni`, `avx2`, `la57`),
`protections` (such as `nx`, `smep`, `smap`, `cet-ss`, `rdrand`) and
`virt` (`vmx`, `ept`, `apicv`, `svm`, `npt`, `avic`, and `firmware-off`
when the firmware turned it off), each `unknown` when the line does not
tell it, never from a line a program wrote. Without the line, or for an
architecture without a decoder, every key is `unknown`, so reports of all
architectures have the same keys. `[timing]` gives the
kernel's `clock`, its timer's rate (`timer-hz`), the TSC's rate and who
gave it (`tsc-hz`, `tsc-source`), the reported and measured rates and how far
apart they are (`tsc-reported`, `tsc-measured`, `tsc-difference-ppm`, from the
`adkos: tsc` line), how long the firmware took (`firmware-ms`, `none` when it
does not tell), how long after the start of the loader the kernel started,
every CPU ran and the drivers were started (`loader-to-kernel-ms`,
`loader-to-hardware-ms`, `loader-to-drivers-ms`), how long each stage
after the timer started took (`threads-ms`, `user-mode-ms`, `stress-ms`, `wakes-ms`,
`drivers-ms`), how many time stamp counter cycles each barrier against
speculation takes, over 1,000 tries the kernel times at boot in a
`selftest` boot alone, in the same `min:..,avg:..,p90:..,max:..,near:..,p99:..,slow:..%`
form as `syscall-ns` below (`ibpb-cycles`, `none` on a CPU without IBPB;
`verw-cycles`; `cr3-cycles`, reloading the current root, which empties
the TLB but for global pages, without the misses that follow;
`bhi-cycles`, the branch history clear; left out on an architecture other
than x86-64), how many times calls run for a program took the lock on the process
table in the user-mode check (`user-mode-calls`; a call that blocks takes
it again when it wakes) and how the cycles each time waited for it (from
asking for it, after taking the CPU's event lists) and held it spread, in the same form, there and in the stress check
(`user-mode-lock-wait`, `user-mode-lock-hold`, `stress-lock-wait`,
`stress-lock-hold`, `none` without calls), and how many kernel heap
allocations each call made, from asking for the lock until its wakes and
output are done, with interrupts off so that only the call allocates on
its CPU (`user-mode-allocations`, `stress-allocations`), and how many
cycles a thread waited in the ready queue from a wake that moved it there
from blocked (not a wake that came before it blocked, nor its deadline)
until a CPU ran it, apart for the CPU that woke it (`user-mode-wake-here`,
`stress-wake-here`) and for another CPU (`user-mode-wake-elsewhere`,
`stress-wake-elsewhere`), which shows whether a wake on another CPU waits
for that CPU's timer tick. The kernel counts
these only in a `selftest` boot, and keeps the figures of the first 1,024
calls of each check; counting adds a counter read and an atomic increment
to each kernel allocation in that boot, so these timings are only compared
between versions that both count. It then gives what `selftest` measures with
the CPU's cycle counter (`adkos_user::measure`, x86-64's time stamp
counter; left out on an architecture without one): the counter's rate against the system clock
over 100 ms (`cycles-per-us`) and an empty system call (`version`) through
the same kernel entry every program uses, timed 10,000 times, as
`syscall-ns=min:<n>,avg:<n>,p90:<n>,max:<n>,near:<k>/<r>,p99:<n>,slow:<x.y>%`,
encrypting the eight 512-byte blocks of 4 KiB with AES-256-XTS, timed 1,000 times
in the same form (`xts-4k-ns`),
mapping a page of shared memory and unmapping it, timed 1,000 times in the
same form (`memory-map-ns`),
how long the USB driver crashed on purpose took to serve its stick again, in
milliseconds: after its first crash (`xhci-restart-ms`, left out when it did
not come back) and, in the same form, after each of its ten
(`xhci-restarts-ms`, left out unless it came back from all), most of it the
controller's reset and the search of its ports,
how long a service that drives nothing took to answer again after a crash,
timed 10 times in the same form (`service-restart-ns`, `none` when it did not
answer once): what the kernel needs to end a program and start it again, the
two lines it writes meanwhile among it, which on a slow serial port take
longer than the rest,
and the key unwrap of an account unlock, timed 10 times in the same form
(`unlock-ns`): Argon2id over a password at the cost a real account uses,
then the unwrap, on a throwaway record `selftest` wraps itself, so no
account is read; each try also takes and gives back Argon2id's memory, and
the field is left out when that memory is not there,
stretching a disk password, timed 10 times in the same form but in
microseconds (`disk-password-us`): Argon2id at the least cost a volume may
ask for, 64 MiB and three passes, over a random password and salt, so no disk
is read (`none` when that memory is not there; the kernel keeps it for
`selftest` as it does for `users` in a normal boot),
a message sent, waited for and received, timed 1,000 times in the same form,
to show what a wait that finds its message there costs, among one source and
as the last of 256: with every handle
listed at each wait (`wait-1-ns`, `wait-256-ns`) and with a wait set that
knows them (`collect-1-ns`, `collect-256-ns`),
and what the TPM takes, each timed 10 times: to answer the shortest question
the report asks it (`tpm-answer-ns`) and to read the boot counter that an
installed adkos keeps in it (`tpm-counter-ns`; test mode makes none, so on a
machine without one it is `none`, as either is when the TPM does not answer;
an answer after more than 50 ms is seen only at the timer's next tick). A boot reads that counter through a session
that proves the value, which takes longer than the read timed here.
`dma-map-cycles` is what the first disk driver, in the order the kernel started
them, whose stray DMA the IOMMU blocked measured before it ended, in cycles:
taking ten pages its device may use, one at a time (`none` when no driver did);
the driver writes the cycles of each, and the report works out the spread.
The kernel finds the page, maps it for the driver at a random address, which
mostly takes three page tables too, maps it in the IOMMU and sees that the
device may start DMA; other drivers start meanwhile, so a try can wait for a
lock. Such a page is only taken back with all the driver's when the driver
ends, so no cost of unmapping one is given. `memory-map-ns` maps one page the
program already has, also at a random address, and unmapping it wipes and frees
those page tables. The kernel maps every page when a program asks for it, never
at a page fault, so none is timed.
Every timing splits its tries, in the order they were taken, into ten
repetitions (`r`; one a try when there are fewer than ten), each worth the
median of its tries: `min`, `avg`, `p90` and `max` are the fastest, the
mean, the 90th percentile and the slowest repetition, and `near` counts the
repetitions, the slowest included, within 10 % of the slowest, so the
report shows whether the slowest recurs (at least 2 of 10) or is a lone
case. `p99` and `slow` are over every try: the 99th percentile and the
share of tries that took more than twice their median (each time at most
999999999). It also gives
`ipc-rtt-ns`, in the same form: in a `selftest` boot the kernel asks
`ping`, after its three checked pings to `pong` in the user-mode check, to
time 1,000 more round trips through their channel, each an encoded `echo`
request and its decoded answer, and `ping` says them as `ping rtt-ns=...`
with how many times it entered the kernel for each round trip on average
(`ipc-ping-entries`, such as `2.00`), then 100 round trips in which it polls
for the answer with `receive` instead of waiting, as a program that goes on
working after it wakes another does (`busy-rtt-ns=...`, the report's
`ipc-busy-rtt-ns`: with a CPU halted, how soon the scheduler lets `pong`
run elsewhere); `pong`, given the same count, says
the same for each timed ping it answered as `pong entries=...`
(`ipc-pong-entries`), so a round trip
enters the kernel their sum of times. A boot scenario of the release build
counts the instructions of the same round trip, which are the same on every
host, and fails over a limit (`xtask/src/message_cost.rs`). These, by `ping`'s
and `pong`'s fixed process ids, and the disk drivers' `dma map-cycles=`, by
the ids the kernel started them as, are the only program lines `[timing]`
reads. The
figures compare versions on one machine, and are rough on a CPU without
`invariant-tsc`; test mode relaxes some rules, so they are never published. `[memory]` gives the
`usable-kib`, `above-4g-kib`,
`reclaimable-kib` and `free-kib` of those lines and `base-used-kib`, the
usable memory less the free memory: the frames the kernel took for its
heap and tables, those the boot checks left in use, the frame map and the
first MiB, which is never handed out, but not the kernel's image nor the
loader's memory, which are not usable memory, nor the drivers and services
(`adkos_report::timing` and `adkos_report::memory`, from the kernel's own
lines alone, except those program lines), then how the firmware says, in the
SMBIOS tables, that the memory corrects errors (`ecc`: `none`, `parity`,
`single-bit`, `multi-bit`, `crc`, `unknown` or `untold`) and how many of its
modules say they have bits beside the data to do it with
(`ecc-modules=<n>/<modules>`). Firmware may claim a correction its modules
have no bits for, so the two are given apart. `[devices]` gives each PCI function the
kernel lists, keyed by its address, as its ids, class, kind (`usb`, `nvme`, `wireless`,
`bridge` and so on, `adkos_report::kind`) and driver, `none` without one,
with `off`, `isolated=yes|no` and `dma=test-only|refused` from the kernel's
driver and DMA lines. `[usb]` gives each USB
controller, keyed by its address, with whether its IOMMU blocked a stray
DMA (`blocked-dma=`, below), its ports, interface version,
scratchpad pages, whether it has an interrupt and whether its stick has a
reports zone (`reports-zone=yes|no`), and each device on its ports, keyed
by the address, `/` and the port (`00:14.0/5.2`), with its speed, ids,
class and interfaces and what the driver made of it (`use=hub ports=<n>`,
`keyboard`, `storage` or `none`), for a stick whether it takes the order to empty
its cache (`flush=accepted|refused|failed`: what was just written to one that does
not may be lost with the power), or the stage at which it was skipped,
put first so that a value cut at 96 bytes keeps it
(`adkos_report::usb`). It reads only the lines of the processes the kernel
names as `xhci` drivers and keeps only known words of them, so nothing a
device wrote, such as its serial number or the first sector of a stick, is
taken. `[display]` gives the screen's `mode`, pixel `format`, `text` grid and `scale`,
and how long drawing took, `paint-ms`, `redraw-ms` and `scroll-16-ms`
([Drivers in user space](drivers.md#drivers-in-user-space); `adkos_report::display`), from the lines of the
process the kernel names as `display` alone. `[tpm]` gives what `selftest`
reads of the TPM, never a key, a PCR value or a certificate
([TPM hardening](../tpm.md#the-tpm-in-the-test-report)). `[missing]` gives each function without a driver
that needs one, with what the base offers for it, by its class and
programming interface or, for a hypervisor's device, its ids: a base driver for
its interface that was not started for it, a hypervisor's device whose base driver is planned (roadmap item 16), an open standard whose base driver is planned
(roadmap item 20), a display shown through the firmware framebuffer, no
open standard (a vendor's or the community's capsule), a legacy interface
the base leaves out, or a class or interface the report does not know, given in hex. A section takes only the keys it allows (`Section::allows`: a
fixed list for the header, the totals and the verdict, a check's name for the checks, a
PCI address for the devices, the address and a port for the USB devices,
a fixed list for the processor, the timing, the memory, the screen and the TPM), and a value only printable ASCII,
cut at 96 bytes, so the summary carries nothing that was not chosen for it.
Keys are only ever added; removing one or changing its meaning makes a new
format. After the report is saved or refused, `selftest` writes the summary
to the console one line at a time between `--- adkos report begin ---` and
`--- adkos report end ---`, so a machine without a stick, such as a virtual
machine, gives it on its serial port.

In test mode each `xhci`, before it starts its controller, proves that
the IOMMU blocks DMA its driver did not map: it points the reset
controller's command ring at an address in the first MiB, which the kernel
never hands out, so no DMA buffer lies there, rings it, and reads through
its DMA handle, which the kernel gives the read right in test mode alone,
the next DMA of its device that the IOMMU logged as blocked
(`adkos::blocked_dma`; the kernel reads the unit's fault log, VT-d or
AMD-Vi, for the caller's device, and keeps the faults of other devices it
reads on the way for them). A unit with few fault records drops a fault
that arrives while another device's is unread, so the proof runs the fetch
up to three times. It says `xhci iommu blocked-dma=yes` when
the fault names that address, `elsewhere` when it names another (QEMU's
AMD-Vi logs address 0), `no` without a fault within 200 ms in any try, or `untested`
when the controller did not reset again after it started or no IOMMU serves it, without ringing,
since the controller would then run whatever lies at that address; it
first reads away the faults its device left before. It then resets the
controller and starts it as in a normal boot.

In test mode the kernel also starts `nvme` for each NVMe controller, with
the same flag, and the driver does only that proof, then times the memory above when it held (`adkos_user::driver`,
shared with `xhci`, which also checks once that an IOMMU serves the device
before it touches it, so without one the controller is never even reset):
it resets the controller, puts one `GET FEATURES` command for the
arbitration feature, which moves no data, on a submission queue in its own
memory, points the admin completion queue at that same address, enables
the controller and rings the queue's doorbell, so the stray DMA is the
completion the controller writes; it reads the fault the same way, says
`nvme iommu blocked-dma=<outcome>`, gives a ready controller a normal
shutdown notification as before power-off, disables it and exits. An
`untested` comes only before any stray DMA; once one was sent, a reset that
then fails gives `no`. The controller only ever runs that command, so
nothing reads or writes the disk, and even an IOMMU that let the stray DMA
through would only get 16 bytes written in the first MiB, which the kernel
never hands out, rather than a command fetched from memory nobody chose.
The kernel also answers `blocked_dma` as if no IOMMU served the device once
its own probe saw the units let a stray DMA through, so no driver sends a
device there then. Nothing serves the disk; the kernel then
turns the controller's bus mastering off and clears its domain, as for any
driver that exits. `ahci` does the same for the first port with an ATA
disk, and touches the controller only once it knows an IOMMU serves it: it
takes the controller from the firmware, stops every port, turns FIS-based
switching off, puts one `CHECK POWER MODE`, which moves no data, on a
command list in its own memory (below 4 GiB when the controller only takes
32-bit addresses), points the port's received FIS area at that address,
starts the FIS receive engine and, once the disk is idle, the port and the
command, so the stray DMA is the FIS the controller writes there (QEMU's
controller already tries when the receive engine starts); even an IOMMU
that let it through would get at most 256 bytes written in the first MiB.
It says `untested` when no port has a disk. The virtio `block` driver does
the same with one `VIRTIO_BLK_T_GET_ID` request, which moves no disk data:
it resets the device, sets up its first queue in its own memory with the
request's header and serial number there and its status byte at that
address, and offers it, so the stray DMA is that byte; even an IOMMU that
let it through would get one byte written in the first MiB. A virtio
disk whose DMA goes around the IOMMU stays off, and the kernel also answers
`blocked_dma` as if no IOMMU served such a device, so none is ever sent
there. The `proves_nvme_dma_blocked_in_test_mode` scenario boots test mode
with an NVMe disk behind an Intel IOMMU and expects `blocked-dma=yes`, the
report's `dma` naming `nvme 1/1`, and the disk image unchanged;
`sends_no_stray_nvme_dma_without_an_iommu_in_test_mode` boots it without an
IOMMU and expects `blocked-dma=untested` and the disk unchanged;
`proves_ahci_dma_blocked_in_test_mode` and
`sends_no_stray_ahci_dma_without_an_iommu_in_test_mode` do the same with a
SATA disk, and `proves_virtio_dma_blocked_in_test_mode` and
`leaves_virtio_disks_around_the_iommu_off_in_test_mode` with virtio disks
whose DMA goes through the IOMMU (`block 2/2`, the ESP and the scratch disk)
and around it.

### A forged interrupt

A device raises an interrupt by writing to an address range the CPU listens
on, so one that writes there on its own could forge any, unless the IOMMU
remaps interrupts. Once the report is saved, and before the crash
[below](#a-driver-crashed-on-purpose), `selftest` sends the `xhci` that
serves the stick `forge` (`adkos_user::driver::FORGE`) on the same channel.
The driver asks the stick for the first 4 bytes of its device descriptor and
has the controller write them into that range, at an address that names an
entry the kernel's interrupt remapping table does not have, so the IOMMU
blocks it and no CPU sees it. An AMD IOMMU takes the entry from the bytes the
stick sends, so a stick that lies about its descriptor reaches at most the
interrupts its own controller already has. The driver then reads the IOMMU's log, where the
kernel gives every blocked interrupt the address `0xfee00000`, tries up to three
times while nothing is logged, and says
`xhci iommu blocked-interrupt=` with `yes`, `no` (nothing logged),
`elsewhere` (another address logged) or `untested` (it could not clear the
log first, or the CPU is not x86-64).

The `interrupts` proof of the second report is `attack:` on `yes` and
`untested:` on `no`, on `elsewhere` and when the driver says nothing within 5
seconds, never `failed:`, because an IOMMU may
block without a log entry that names the controller: QEMU's Intel IOMMU logs
the forged interrupt under source `ffff`. It stays `read:` when nothing was
forged: in the first report, when the driver said `untested`, when nothing is
crashed and when the kernel did not say `interrupt remapping=yes`, since the
write could then reach a CPU.

### A driver crashed on purpose

Next, `selftest` checks that a driver that crashes comes
back alone. It sends the `xhci` that serves the stick `crash`
(`adkos_user::driver::CRASH`) on the reports channel, which that driver
serves only in test mode, and the driver reads the kernel's memory, so the
kernel kills it, clears its DMA and starts it again as after any crash (the
[supervisor](drivers.md#drivers-in-user-space)). The new `xhci` resets the
controller, finds the stick and serves the same channel, and its keyboard types
again, which the `shows_every_check_in_selftest` scenario checks in the shell. `selftest` reads the
log until the kernel says it restarted that process and the driver says
whether it serves a zone, 60 seconds at most, then opens the zone anew and looks
for the header of the first report where it was written. It does so ten
times, or until one goes wrong, and adds a second
report, the same but for the `restart` and `interrupts` proofs, `xhci-restart-ms`, `xhci-restarts-ms` and the lines
the log got from the forged interrupt on. `restart` is `attack:` when the driver crashed
ten times and came back from each, that header was there every time and no other process was killed
meanwhile, `failed:` with what went wrong otherwise, and `untested:` when the
log shows no crash (`adkos_report::crash`). The first report says that a later
one follows, and its summary is also written to the console before the crash,
so a machine whose driver does not come back still keeps both; the last
summary on the console then says `failed:`, unless the driver hangs or crashes
again while it answers `selftest`, which then waits up to an hour. Each such boot takes the room of two
reports in the zone, and the last one is the one to compare.

Only a driver that said `blocked-dma=yes` is crashed: while it is down the
controller may still run, and only an IOMMU seen to block it keeps it from
the memory the driver gave back. Without a stick, without such a driver, when
it had already crashed on its own, when the first report could not be saved
or when the boot log is nearly full (past 128 KiB), nothing is crashed and
`restart` is `untested:` with the reason. The other drivers are not crashed.

Before the first report `selftest` also crashes a service ten times: a second
`fault` program, started in test mode only, that sends back what it is sent.
`selftest` tells it to crash and at once sends it a message, which waits in
the channel until the kernel has started the program again and it answers.
When one answer does not come within 5 seconds, `restart` is `failed:`
whatever becomes of the driver.

### How late a program wakes

After the `stress` check one program sleeps for 1 to 10 ms, in turn, over and
over while two other `stress` for each CPU (79 in all at most) make system
calls in a loop and never give the CPU up, so that every CPU is busy and some program is always
waiting for one. The one that sleeps starts each sleep as the clock turns to a new
millisecond, so that its sleeps end at every point between two ticks of the timer,
takes the CPU's cycle counter before and after, and says how much longer than
asked it slept: `stress wakes tries=<n> slowest-ns=<n> late-ns=<spread>`, in the
report `busy-wake-tries`, `busy-wake-slowest-ns`, the slowest of all, and
`busy-wake-ns`, in the form of `syscall-ns`. It runs for 3 seconds, and for 60 in a
long test, before its rounds. The check, `adkos: check wakes ok processes=<n> seconds=<n>`,
fails only when a program does; how late is too late is for whoever reads the
report. A sleep ends at the timer's tick, every 10 ms, and the program then
waits for its turn behind the others, so today it is late by one or two ticks
on average ([debt](../debt/programs-wake-on-the-timers-tick.md)), and the
`shows_every_check_in_selftest` scenario expects one at least, or the load was
not there. No disk or network is busy meanwhile.

### A long test

With `long=<minutes>` besides `selftest`, from 1 to 4,320 (three days), the
kernel repeats the `user-mode` and `stress` checks for that time before it
starts the drivers. Each round kills the programs that attack the kernel and
starts one of them again twice as after a crash, and each `stress` process
first takes shared memory until the kernel refuses more, gives it all back and
takes a piece again. The six share the free memory between them; each can take
at most what its 1,024 handles hold, 2 GiB, so a machine with more than about 12 GiB
is not filled. Every program must end as expected and free all its frames,
each check within 60 seconds of timer ticks.

After each round as many pages must be free as after the one before, less
at most those the kernel's heap took if it grew, which it never gives back;
otherwise the test stops there. The heap grows while it warms up and now and
then later, so only one that grew in each of the last five sixths of the
rounds counts as leaking. At least six rounds run, however long they take.
The line is `adkos: check long ok minutes=<n> rounds=<n> heap-grown=<n> KiB`,
or `failed:` with the round and what went wrong, and `selftest` shows and
reports it like any other check. The boot log, which the rounds would fill,
keeps none of their lines, but the screen and the serial console show them.
Without `selftest` the option does nothing but log `needs test mode`.

It runs before the drivers and services, so it says nothing of theirs, and the
heap it leaves larger counts in the report's `free-kib` and `base-used-kib`:
compare a long boot only with another. The
`repeats_the_checks_without_losing_memory_in_a_long_test` scenario runs one
minute of it.

### A run of boots

With `loop=<boots>` besides `selftest`, from 1 to 5,000, the machine restarts
by itself until it has booted that many times, to see overnight whether every
boot goes as well as the first and how long each takes. The kernel logs
`adkos: loop boots=<n>`. After the checks `selftest` lets the shell start at
once, waits for its `shell ready` line (60 seconds at most) and saves a report
with the `[header]`, `[checks]` and `[totals]` sections and `[boots]`: `boot`
(`3/10` for the third of ten), how many boots had a `failed` check and how many
were `not-ready`, this boot's `ready-ms`, on the kernel's clock, which leaves
out the firmware and the loader, and the `fastest-ms`, `mean-ms` and
`slowest-ms` of the run so far, whose sum is `total-ready`. Only the
first ten boots that went wrong add their logs, so that the zone holds the run. It reads no TPM, forges nothing and crashes nothing,
so such a boot proves less than one without the option.

Each boot adds itself to what the newest report on the stick says, so that one
report tells the whole run wherever it ends. A run goes on only from a report
of the same build and machine that asks for as many boots and has some left:
turning the machine off in the middle leaves the rest for the next time, and
after the last boot, which leaves the machine on, only a person's restart begins
another run. A failed check does not stop a run. A report that cannot be saved
and read again does, since the count is on the stick. So does a boot that never gets to
save its own: a kernel that fails [stays stopped](kernel.md#when-the-kernel-fails)
with its report on the screen, and one that hangs stays hung, and the count of
the stick then says at which boot; the boot that follows is counted in its place,
as is the one after a machine that reset by itself, which no report tells
([debt](../debt/run-of-boots-misses-a-reset.md)). A base slot on trial is not
confirmed in test mode and spends a try in each boot, so a run belongs on a
confirmed slot or on a stick without slots.

`selftest` asks for the restart by ending with a code of its own
(`adkos_report::RESTART`). The kernel heeds it only in a boot with the option,
stops the other CPUs and uses the reset register of the ACPI FADT, or a triple
fault, as after a failure. Before, `selftest` sends the TPM a
`TPM2_Shutdown`, the only command of test mode that does not read: without it
the TPM would count each boot as a wrong guess towards its lockout
([debt](../debt/tpm-shutdown.md)). When the TPM does not take it,
or the firmware lists one that the kernel does not drive, the run ends.
Without `selftest` the option does nothing but log `needs test mode`. The
`boots_over_and_over_in_test_mode` scenario runs ten boots and keeps the last
report as `target/reports/loop.txt`.

### Reports on the stick

The stick keeps
reports in a GPT partition of type `adkos-reports\0\0\0`
(`adkos_gpt::REPORTS`), the reports zone, which the tool that writes the
stick creates and fills with zeros. With `selftest` the kernel gives each
`xhci` a channel of its own and `selftest` their other ends, in controller
order, with their number in bits 16 to 31 of its argument (the shell's
process id in bits 0 to 15, and the TPM's interface in bits 32 and up), so
no two drivers ever answer on one channel. Each `xhci` looks for the zone on
the first mass storage device it finds and serves the block protocol on its
channel over the zone's sectors alone, or closes the channel when there is
none. `selftest` waits until the log has not changed for 3 seconds and,
when the kernel started `display`, the driver has logged what it drives
(60 seconds at most), builds the summary from that log, so it lists what the drivers said
after the checks (from the log it read first when that fails), adds the report to the zone of the first channel whose driver serves one,
with the log's lines from the shell left out, since they can hold what its
user was shown, such as a recovery key, and with every MAC address and IPv4
address replaced by `<mac>` and `<ip>` (`adkos_user::report::scrub`), so a
report can be shared without naming the machine's network, and shows
`report saved` or `report not saved:` and why. Nothing else of the stick or of the machine's disks is written.

After its length, a record's header may keep marks: the zone's salt, 32
random bytes the first record to keep one draws and every later record
repeats, then three tags, each the first 32 bytes of HMAC-SHA-512 under
the salt: of the machine (its `machine`, `board` and `cpu` lines), of PCR
4 and of PCR 7. `selftest` compares this boot's tags with the newest
record of the same machine to say `same`, `changed` or `first`. The tags
are never shown and stay on the stick: without its salt they say nothing
about the values, and tags from two sticks never match. Whoever holds the
stick holds the salt too, and can test a guess of a value, such as the
hash of a known loader, against a tag. Headers without
marks keep zeros there, as every header did before, so older reports read
as before.

The zone's format, `adkos-report-1` (`adkos_user::report`), is a run of
records from the zone's first sector. A record is a header sector, the magic
`adkos-report-1\0\0` and the text length as a little-endian `u64`, then the
text in whole sectors, the last one padded with zeros. The first sector that
does not start with the magic, or whose length runs past the zone, ends the
run, and so does the 65,536th record. A report is written text first, then a zeroed sector after it, then a
cache flush, then its header and a second flush, so a report cut short by a
power loss is never found; reports are never changed or removed, and a zone
without room or with that many records refuses the new one.

The `shows_every_check_in_selftest` scenario boots with the option and a USB
stick that has a reports zone, expects every check, a summary without
failures, `report saved`, the USB driver crashed and back, a second report
saved, the summary on the console and then `shell ready`,
checks that `files` and `users` never ran, and reads both reports back from
the stick's image, the second with `adkos_report::parse`, expecting every header,
timing and memory key, every check passed and the log. It keeps the report as `target/reports/selftest.txt`, and
`ci-full` uploads it as the artifact `selftest-report-<profile>`.

`cargo xtask report <before> <after>` compares two summaries, each a report
saved from a stick or a serial console log (`adkos_report::from_console`
takes the last summary between the marks, from the lines of the
program that printed them). It prints each key whose value
differs, or that only one has, as `section.key: before -> after`, and
fails when a change is worse (`Change::is_worse`): a check that passed and
no longer does, more failed checks, or a time in milliseconds (a key ending
in `-ms`) or the memory the base uses (`base-used-kib`) more than 25 %
larger; how a time spread (`min:<n>,...`) is shown but never judged. Times and memory only compare boots of the same machine.

## Boot screen

Everything written to the serial console is also drawn on the firmware's
framebuffer (`core/src/screen.rs`), with the terminal font, from just after
the frame allocator and the kernel's page tables are ready until a program,
`display`, maps the framebuffer. A machine without a serial port then shows
how far the boot got and why it stopped: a CPU refused for its microcode, a
missing IOMMU, an exception or a panic. The framebuffer is mapped
write-combining, as `display` maps it, and only written, since reading it is
slow: past the last row, writing goes on at the top, and the row after the
newest line is cleared as it starts (`BootLog` in `libs/console`, whose host
tests check it on small screens; the scenario
`shows_the_boot_log_until_the_kernel_stops` compares every pixel with the
serial port's lines). The kernel's mapping goes away when a program takes the
framebuffer. Drawing never waits: text that comes
while the screen is being drawn, such as an exception's report, reaches only
the serial port.

The serial console is the 16550-compatible UART that the ACPI SPCR table
names, behind I/O ports or memory-mapped registers of 8 or 32 bits inside the
first 4 GiB, above the first MiB and on no memory the firmware's map lists as
anything but reserved, the same check ECAM regions pass
(`adkos_acpi::registers`). Its ports must be aligned to the 8 it has, lie
from `0x100` to `0x3ff` or from `0x1000` on, where a PC has expansion and PCI
devices, and be none the FADT gives the chipset, so the table cannot name PCI
configuration or the power management registers the FADT lists; a damaged FADT refuses UART ports too. No UART is probed at a fixed
address. The kernel reads the table right after it sets up its physical window (only a refusal of the boot information comes
before, and reaches no output), sets the baud rate the table asks for (or
keeps the firmware's) with 8 bits, no parity and one stop bit, and, once the
boot log starts, prints `console uart ports=0x3f8 from=spcr`, `console uart
memory=<address> stride=<bytes> from=spcr`, `console uart refused from=spcr`
for a UART it cannot use, or `console uart none`. The console UART's ports
and registers are the kernel's own: no driver is granted them. A machine without such a table has no serial
console; only an image built for the boot scenarios falls back to the UART
QEMU places at port `0x3f8` (`from=scenario`), for its machine without ACPI.
QEMU makes no SPCR table on a PC, so the scenarios hand it one naming that
UART, as server firmware does. The UART is checked through its scratch
register when it is configured. One that does not answer, or whose
transmitter does not empty within 100,000 polls, is not written again, so a
missing or broken serial port can never stop the kernel. The scenario
`finds_the_console_through_spcr` names the PC's second UART, at `0x2f8`, and
reads the kernel only there.

## Serial console

Outside test mode the serial port carries the kernel's own messages alone:
how the boot went (with the lines of the programs of its own user-mode
check, which run before any service), audits and faults, none of which holds a secret a
program shows. Those lines name the process and the event alone, never a
number a program chooses: a program's end reads `process N exited` or
`process N killed page-fault`, without its exit code, faulting address or
stack, and an audit reads `process N used a bad handle`, without the handle,
at most one line each second for a process and every program it launched,
together, so a new child brings no fresh allowance
(`kernel/src/process/audit.rs`),
and the end of a program another one launched is told to its parent alone;
test mode keeps the numbers, which the boot scenarios check. What
programs write to the console (the shell's lines, with any recovery key,
disk code or server secret it shows, the names of accounts and files, and
every service's log) is dropped by the kernel, and `input` gets neither the
port nor its interrupt, so nothing typed on it reaches the shell or a
password prompt. A serial line often ends at a server's BMC
(Serial-over-LAN) and its logs, so this keeps whoever runs the BMC or the
data centre from reading the session or typing into it. In test mode, which
opens no disk and no account, the serial port is a full console, as it is in
an image built with the kernel's `scenarios` feature, which only the
boot scenarios and `cargo xtask run` build: `cargo xtask build`, which makes
the images that ship, leaves it out, and the
`keeps_the_serial_port_quiet` check boots such an image and expects no
program's line on the serial port.
