# Loader, images and boot options

Part of [boot](../boot.md). What the UEFI loader does, how images and programs are signed and slotted, what it tells the kernel and which options it reads.

## Flow

1. The firmware starts `\EFI\BOOT\BOOTX64.EFI` (crate `boot`). The loader
   first reserves and clears two pages, at `0x812000` and `0x813000`. OVMF,
   the firmware of virtual machines, reads from them at every start the
   memory map, CPU count and images to boot of an IGVM file (its
   `PcdOvmfIgvmParamBase` and `PcdOvmfIgvmHobBase`), whether or not one is in
   use; from edk2-stable202511 to 202601 it leaves them to the OS as free
   memory, and a warm reset keeps RAM, so whatever the OS wrote there would
   steer or crash the next boot in the firmware (edk2-stable202602 reserves
   them, as this does). A page the firmware does not hand over as free is
   left untouched, so a real machine whose RAM there is in use never fails for
   it; the reservation costs 8 KiB.
2. The loader enables no-execute pages, which W^X needs, and stops with an
   error when CPUID does not report them (the CPU lacks them or the firmware
   turned off Execute Disable). It also stops when the firmware runs with
   5-level paging, as it may on some servers, until that is turned off in the
   firmware settings (a row of [Known debt](../debt.md#known-debt)). Both
   checks come before any boot try is spent. It reads `\adkos\kernel`, `\adkos\initrd` and
   `\adkos\signature` and refuses to go on unless the signature verifies (see
   "Signed images" below). It then checks the kernel with `libs/elf` (W^X: no
   segment may be writable and executable; at most 64 program headers) and
   copies it to physical pages the firmware picks. Kernel pages are ordinary
   loader data, as some firmware hangs in ExitBootServices on the memory types UEFI leaves to the
   OS; the loader notes them and marks them as the kernel's in the map it
   hands over.
   When any step of the loader before ExitBootServices fails, it prints `adkos-boot: error: ...` and
   keeps it on the screen for 60 seconds before it returns to the firmware,
   since many firmwares clear the screen at once with a message of their own
   (`Boot Failed`).
   When a step hangs instead, on a disk that stops answering for example, the
   firmware's watchdog timer restarts the machine: the loader gives 60 seconds to
   the enrolment of keys, to what comes before the first base slot, to each slot
   it tries and to what follows the verified images, in place of the five minutes
   the firmware gives. It turns the timer off while an error is on the screen, and
   before ExitBootServices, since some firmware leaves it running under the OS, so
   a hang there restarts nothing ([Known debt](../debt/restarts-without-end.md)).
3. It reads the optional `\adkos\cmdline` boot options and the firmware
   clock (UEFI `GetTime`, turned to UTC if the firmware says its time zone,
   which most do not), and finds the SMBIOS
   entry point. The kernel names the machine from the manufacturer, product
   and version of the SMBIOS System Information structure
   (`adkos_acpi::smbios`, which checks the entry point's checksum and never
   logs serial numbers, asset tags or UUIDs, even through a name field that
   shares their string), and writes the name and the clock at the
   top of its log (`adkos: machine ...`, `adkos: firmware clock ...`), so a
   log says where and when it was taken. It also names the main board, from
   the Baseboard Information structure, and the processor, from its CPUID
   brand string (`adkos: board ...`, `adkos: cpu ...`). Each architecture's
   layer then logs the processor's raw registers after the architecture's
   name, as `<name>=<number>,...` words in hexadecimal
   (`adkos: processor x86_64 <leaf>=<registers> ... msr=...`): on `x86_64`
   the CPUID leaves that say who made it, its family, model and stepping
   and what it offers, and on bare metal with an Intel, AMD or Hygon processor
   the microcode revision, whether the firmware turned hardware
   virtualization off and which VMX controls may be set (`msr=none` under a
   hypervisor, whose values would not be the hardware's). No register that
   differs between two units of one model is logged. It also lists every PCI
   function it finds, those past a gap in a device's functions included,
   with its vendor and device ids and its class, subclass and programming
   interface (`adkos: pci
   <bus>:<device>.<function> <vendor>:<device> class=<class>`). It also says
   whether the firmware enforced Secure Boot (`adkos: secure-boot
   on|off|unknown`, from the state the loader hands over),
   which TPM it hands to `users` (`adkos: tpm interface=fifo|crb|crb-acpi
   control=<address>`, with `command=<page> response=<page>` for a CRB), or
   `adkos: tpm interface=none` with why: `table=no` when the firmware lists no
   TPM, as when its firmware TPM is turned off, `start-method=<n>
   control=<address>` for a TPM the kernel cannot drive,
   `refused=control|command|response` for a TPM whose registers or
   buffers it does not hand out (see [the TPM](encrypted-users.md#encrypted-users-and-the-tpm)),
   or `table=unreadable`; the PCI root buses the firmware lists
   (`adkos: pci roots=<bus>,...`, or `unknown`); and how many groups ACS splits
   the PCI devices into (`adkos: pci groups=<n>`). When it starts the drivers it drops a TPM whose
   registers or buffers reach its own registers or the framebuffer (`refused=registers`).
   The shell shows the same TPM line as `get sys tpm` (`name=tpm interface=...`),
   so it can be read on a machine whose boot lines go by too fast.
4. It builds the kernel address space (below), reserves
   the boot information and builds blocking tables for each VT-d unit (see
   "DMA at the handover" below). It exits boot services, turns those units
   on and translates the firmware memory map into adkos memory kinds, on
   whole pages, sorted, merged and without overlaps: usable memory shrinks to
   the pages it covers whole and any other kind grows to every page it
   touches, and where two descriptors overlap, the shared pages take the kind
   that is not free (reserved over loader memory over ACPI reclaimable over
   usable), so a faulty map never frees memory the firmware reserves. A
   group of more than 8 descriptors that overlap one another becomes one
   region of the least free kind among them, which wastes memory but keeps
   the work small.
5. It enables write protection, loads the new page tables and jumps to the
   kernel entry with a pointer to `BootInfo` (System V calling convention).
6. `core` disables interrupts, switches to its own stack, checks the
   `BootInfo` magic and version, loads its GDT, TSS and IDT, unmaps the lower
   half, turns bus mastering off on PCI endpoints (see "DMA at the handover"
   below) and reads the ACPI MADT (CPUs, I/O APICs) and FADT (PM timer and
   power management ports). Without
   usable ACPI it assumes one CPU. It masks the legacy PIC, switches the local
   APIC to x2APIC mode when the CPU has it (xAPIC through `IA32_APIC_BASE`
   otherwise), calibrates its timer against the ACPI PM timer or, failing that,
   the TSC at the rate the kernel chose (below), when the CPU says its TSC is
   invariant or runs under a hypervisor, and prints which as `clock=acpi-pm` or
   `clock=tsc`. Both rates come from readings of the two clocks taken in
   pairs (`adkos_bootinfo::rate`): a pause of a virtual CPU while it measures
   lets both run on and cancels out, of 16 pairs the narrowest counts, so a
   pause inside one is dropped, and the span grows with that pair's width.
   The loader measures the TSC before ExitBootServices the same way against
   the ACPI PM timer for at least a hundredth of a second, or, without one, across three
   5 ms waits of the firmware's `Stall` service, keeping the shortest, since
   `Stall` may wait longer but never shorter; it prints `counter hz=N
   against=pm-timer` or `against=stall`. A pause at either end of every wait
   still makes the `Stall` measure too high (a row of
   [Known debt](../debt.md#known-debt)). The kernel also reads the rate the
   hardware reports: the hypervisor's timing leaf (0x40000010, read only from
   VMware and KVM, which define it), Intel's CPUID leaf 0x15 (or 0x16 when
   0x15 names no crystal) or, on bare AMD and Hygon families 17h to 1Ah, the
   P0 state's definition when `TscFreqSel` says the TSC runs at it
   (`kernel/src/clock/tsc.rs`). It drops a rate outside 1 MHz to 20 GHz,
   keeps the report when the loader's measure agrees within 1 % and the
   measure otherwise or without a report, and prints `adkos: tsc hz=<rate>
   source=<who> reported=<who>:<hz> measured=loader:<hz> difference-ppm=<n>`,
   with `none` for what is missing and `source=unsteady` for a TSC without one
   rate; the test-mode report gives them under `[timing]`. The legacy PIT is
   never used. The kernel rejects implausible results and starts the timer at 100 Hz,
   or, with neither source, prints `no timer` and stops. It then starts
   every other enabled CPU listed in the MADT (see below), then hands memory, boot options and hardware to the safe `kernel`
   crate, which goes on at once. A boot with `selftest` or `stress`
   (see [boot options](#boot-options)) first sleeps one second of the clock
   and prints `sleeping 1000 ms` and `woke after <n> ms`, so that a scenario
   compares it with the host's; every boot shows that timer interrupts work,
   since each CPU but the first counts as ready only after two of its own, the
   first counts its own to wait for the others, and with a single CPU only they
   take the spinning threads of the threads check off it.
   The kernel's clock, in milliseconds, reads the TSC at the rate the kernel
   chose, so it counts the time a CPU does not run, such as while a
   hypervisor runs other work; timer interrupts missed then are not replayed,
   so counting them would make every wait last longer than asked. Without a
   plausible rate (1 MHz to 20 GHz) or on a CPU whose TSC is neither invariant
   nor under a hypervisor it counts 10 ms timer ticks instead and prints
   `clock counts timer ticks and loses time a cpu does not run: <reason>`.
   Each timer tick adds the time since the CPU's last tick to its busy or
   idle time, as the tick finds it, and the time a CPU rests without ticks
   ([threads and scheduling](kernel.md#threads-and-scheduling)) is idle; under KVM, which reports the time it ran
   other work while a CPU was ready to run (its steal time), the busy part
   leaves that out and the kernel prints `stolen time left
   out of the cpu time`. `/sys` reports the sums, in milliseconds, as `cpu`
   (`busy`, `idle`, the CPUs that tick and, in `wakes`, how many times idle
   CPUs woke).

## Signed images

`libs/sign` holds SLH-DSA-SHAKE-192s (FIPS 205) from RustCrypto's `slh-dsa`,
Ed25519 (RFC 8032) from the audited `ed25519-dalek`, ML-DSA-65 (FIPS 204)
from the proved `libcrux-ml-dsa`, and SHA-512
and SHA-384 from the proved `libcrux-sha2`
([audited code](../dependencies.md)), checked
against the RFC vectors, keys and signatures made by OpenSSL and NIST's ACVP
vectors. Every key is hybrid (32 bytes
of Ed25519 and 1952 of ML-DSA-65), and the kernel, initrd and loader are
signed by a boot key from the key list below. The signed message is
`adkos-boot-3`, a zero byte, the release record, and the SHA-512 of the
kernel, of the initrd and of the loader the release was built with; `\adkos\signature` holds the Ed25519 signature followed by the
ML-DSA-65 signature (context `adkos`, 3373 bytes in all). Both must verify, so
the images stay protected if either algorithm is broken. Any change to the
kernel, the initrd, the loader or the signature stops the boot with `release
signature is invalid`. Booting from the ESP files, the loader hashes its own
file at the removable-media path (`\EFI\BOOT\BOOTX64.EFI`, or
`\EFI\BOOT\BOOTAA64.EFI` on AArch64), so a loader started from another path, or changed, does not
boot them; from a slot, the
copy of the loader the slot holds, which `users` will sign for Secure Boot
([installer](../installer.md#a-loader-in-every-base-slot)).

The loader embeds one root public key, which signs nothing but the key list
`\adkos\keys`. The root adds SLH-DSA-SHAKE-192s, whose security rests on
SHAKE256 alone, to the hybrid pair: its public key is 2,032 bytes and its
signature 19,597, and all three signatures must verify, so the chain of trust
holds even if lattices and curves both fall. SLH-DSA signs slowly (about three
seconds on the build host) but verifies in milliseconds, and the root signs
only a new list. The list is `adkos-keys-2`, a zero byte, a version, the listed keys, each
with its purposes (boot images, programs or both), the SHA-512 of every
revoked key, and the root's signature over all of it (`libs/keys`,
tested on the host). The loader refuses a list that the root did not sign,
then compares its version with the highest one it has seen, kept in the
`AdkosKeyVersion` UEFI variable (non-volatile, boot services only, so the
running system cannot lower it): an older list stops the boot with `key list
version N is older than version M seen before`, and a newer one raises the
stored version. The kernel and initrd must then be signed by a boot key in
the list that is not revoked. The verified list goes to the kernel in the boot
information, and programs must be signed by one of its program keys.

The loader's checks, the signature and version of the key list and the
signature and release floor of the image, are hardened against a glitch, a
voltage or clock fault that skips a branch or flips a bit
(`adkos_keys::Verdict`): once a check has answered, the answer becomes a
64-bit value built by two branches and compared twice, and a tally of the
verdicts is checked again before the loader reports the image verified, so
a check skipped whole stops the boot with `release signature is invalid`.
A fault before the answer, inside a verification or on the boolean it
gives, is not covered (see [debt](../debt.md)).

`\adkos\release` is the release record: the version of the base and its
security floor, two little-endian `u64`, signed with the images. The loader
refuses a record whose floor is above its version, and a version below the
highest floor it has recorded, kept in the `AdkosBaseFloor` UEFI variable
(boot services only, like the key list version), with `base version N is below
the security floor M`; a higher floor raises it. The floor is not the version:
a release that fixes nothing urgent keeps the old floor, so the previous
release can still boot, and one that closes a vulnerability raises it so no
earlier release ever runs again ([updates](../updates.md)). Both variables live
under a vendor GUID of their root key's own, the first 16 bytes of the
SHA-384 of `adkos rollback variables v1`, a zero byte and the root key
(`adkos_keys::rollback_namespace`), so an unaltered loader with another
root key, such as a stick of another build, never reads or raises them and
does not stop the installed system from booting. A hostile program the
firmware runs can still compute the GUID and raise them (see Known debt).
Variables kept under the single GUID of loaders before this change are left
in place and never read: a machine without a TPM starts again from version
0 and floor 0 on the first boot of a loader that keeps them per root, which
is accepted because no release came before it. Both variables are
trusted only with exactly the boot-only attributes and their size; a variable
of the same name created from the running system with other attributes is
deleted and treated as absent, so it cannot block the loader from recording
the real value. When the firmware refuses to raise either variable the loader
stops with `cannot record the key list version` or `cannot record the
security floor` rather than boot with the old value in force. A variable store
that is cleared still reads as a first boot; binding both values to the TPM
closes that, as [TPM hardening](../tpm.md#rollback) describes. The first part is
built: before it reads the key list, the loader reads the TPM's release
index (`0x0180ad01`, the key list version and floor as two big-endian
`u64`) through TCG2 with the owner hierarchy's empty password, and enforces
the higher of each value and its UEFI variable. It extends PCR 14 with the
16 bytes it read, or with `none` when it finds no index (no TPM, no index,
or an answer that is not a successful read), and stops with `cannot measure
the release index` when the firmware refuses. That read is not
authenticated; the seal checks the index inside the TPM. The key list
version and the floor in force go to the kernel in the boot information
(version 8), which shows them as `/sys/release` (`name=release keys=1
floor=0`). `users` defines the index when it seals the disk, so only a
machine without a TPM, whose disk is not yet sealed, or whose index another
system deleted, measures `none`. `cargo xtask` writes version 1 with floor 0, and the
`enforces_the_base_security_floor` scenario boots version 3 with floor 2,
version 2 (allowed by the floor), version 1 (refused), a record whose floor is
above its version (refused) and a record edited after signing (refused).

The boot information (version 9) also carries the firmware's Secure Boot
state and the TPM event log. The loader reads the `SecureBoot` and
`SetupMode` UEFI variables (a missing one reads as off) and, after its own
measurements, copies the crypto-agile event log out of boot services memory
into loader data the kernel keeps. The log is the one TCG2 returns: events
the firmware measures after that call go to its final events table, which the
loader does not copy yet. A log the firmware reports as truncated, one over
1 MiB, or one whose last entry uses a digest algorithm other than SHA-1,
SHA-256, SHA-384, SHA-512 or SM3-256 is left out (`log=0`), and the kernel
ignores a span over 1 MiB. The kernel shows both as `/sys/secureboot`
(`name=secureboot enabled=0 setup=1 log=<bytes>`); a loader that read
neither leaves the record out. Version 10 adds the loader the release
signature covers: the copy in the base slot, or the file at the
removable-media path on the ESP. A loader over 2 MiB, the largest staged
payload, is not passed (today's is about 0.3 MiB). The kernel gives
`users`, and no one else, a handle to read each of the log and the loader.
Once its Secure Boot key is ready, `users` checks that the loader's
Authenticode hash is the last application the firmware measured into PCR 4
before it signs it, so it signs only the loader that is running
([secure-boot.md](../secure-boot.md)).
All of it is plain UEFI and works the same on AArch64 firmware: the
`boots_the_signed_loader_on_aarch64` scenario builds the loader for AArch64
and boots it on QEMU's `virt` board with edk2's firmware. Since the kernel
has no AArch64 build yet (ARQ-9), xtask signs a stand-in kernel of four
instructions that ends QEMU with its own exit code through semihosting: the
loader checks the release's signature, maps the stand-in with KASLR,
switches tables and enters it, and QEMU exits with that code. With one byte of the stand-in changed
it stops at the signature.

Rotating a signing key is publishing a new list, with a higher version, that
adds the new key and revokes the old one; the root key stays offline.
`cargo xtask` keeps a development root seed of 136 bytes (the hybrid seed,
then the SLH-DSA secret seed, message seed and public seed) in
`target/keys/boot.seed` (`ADKOS_ROOT_SEED` points elsewhere; a 64-byte seed
from before SLH-DSA is refused and must be replaced) and a signing seed in
`target/keys/signing.seed` (`ADKOS_SIGNING_SEED`), writes list version 1 with
the signing key for both purposes, and signs every image with it. The
`rotates_and_revokes_signing_keys` scenario boots a version 2 list that
revokes that key with images signed by a new key (the system starts and a
program signed by the old key is refused), the same list with images signed
by the revoked key (refused), the version 1 list again (refused as a
rollback), and a forged list (refused). Signing is deterministic and runs only
on the build host; it is not hardened against timing attacks.

Each machine with a TPM signs the loader for UEFI Secure Boot with a key of
its own, kept in that TPM, and the loader enrols the key in setup mode
([Secure Boot](../secure-boot.md)); only the `x86_64` loader is built. The TPM seal already holds only for this loader, with
no boot options: the firmware measures the loader into PCR 4 and the loader
measures its root key and the boot options in `\adkos\cmdline`
([below](encrypted-users.md#encrypted-users-and-the-tpm)).

## Base slots (A/B)

The base can live in two or more slots: GPT partitions of type
`adkos-base-slot` (the 16 bytes of that name) on one disk, read through the
firmware's block I/O with our own GPT code (`libs/gpt`, tested on the host and
with Kani). The loader checks the header and entry checksums of both copies of
the table, uses the primary and falls back to the backup. A change goes to
one copy at a time, only the block of entries it touches and then the header,
with a flush after each copy, so a power cut leaves at least one copy whole;
a copy found invalid is first rebuilt from the valid one, with the change,
its entries before its header, and flushed. The host tests cut power at every write and flush of a whole
A/B update under a disk whose unflushed writes land in any subset
(`libs/gpt/src/power_cuts.rs`). A copy counts only where the standard puts it (the
primary at block 1 pointing to the last block, the backup at the last block
pointing to block 1) with its entries inside its own metadata area (before the usable blocks for the primary, after them for the backup), and a
backup whose layout or entries differ from the primary's is treated as
invalid, so a write never lands outside the table. The usable blocks must also leave room for the protective
MBR and both copies' tables, so a partition never covers a table even when
only one copy was read. A slot holds `adkos-slot-2` padded to 16 bytes,
the kernel and initrd lengths, the release record, the loader length (byte
48), the boot signature at byte 512, the kernel at byte 4096, then the initrd
and the loader, each from a block; lengths beyond the partition are
refused.

Each slot keeps its boot state in the type-specific attribute bits of its
entry, as ChromeOS does: priority (bits 48 to 51), tries left (52 to 55),
successful (56) and trying (57). The loader picks the bootable slot with the
highest priority (successful, or with tries left); a slot that is not yet
successful spends one try and is marked trying, and that change, with the
clearing of any stale trying mark, is written before the slot is read (if it
cannot be written the boot stops), so a release that never confirms runs out of tries
and the previous slot boots again. A slot whose image, signature, release or
kernel ELF is refused prints `slot N refused: <reason>` and loses its priority, unless it
was successful, in which case it is only skipped for this boot so a passing
read error cannot disable a good slot; if that refusal cannot be written the
boot stops, so `files` never confirms a refused trial. Each slot image is read into
pages of its own, and a refused one's go back to the firmware before the next slot is
read, so a boot holds one image at a time. The security floor is raised only by a
successful slot, so a release on trial cannot lock out the one before it.

The running system confirms the slot. The loader hands the kernel a token of
the slot it booted (`base_slot` in the boot information: the unique partition
GUID folded to 56 bits, 0 when it booted the ESP files), and the kernel passes
it to `files`, or to `install`, which finds its own disk by it, above the block
device count. `files` reads the table of every disk
when it starts and marks successful only the slot whose token matches, when it
is the only slot with that token and is on trial (`Table::confirmation`),
flushing the disk before it reports it (`files confirmed base slot N`), so a
trying mark left by an earlier boot, for example by a trial that crashed before
a boot from the ESP files, is never confirmed. Nothing else changes the table, and the loader trusts it only to
choose among signed releases at or above the floor. The loader looks for
slots only on the disk it was started from: the whole disk whose UEFI device
path begins the path of the partition holding the loader, so another disk
with slots, such as an install stick or a second system, never changes what
boots. Without slots on that disk (no whole disk of 512-byte blocks found,
no valid table, or no slot partitions) the loader says why (`adkos-boot: no
base slots on the boot disk (...)`) and boots the files on the ESP, which
meet the same signature and floor checks. The device path rules live in
`libs/gpt` (`device_path`), where host tests reach them.

QEMU boots from a 64 MiB FAT32 image of the ESP directory, which `cargo
xtask` writes itself (`xtask/src/fat.rs`: 8.3 names where they fit, long
names on every entry and fixed timestamps, so the same tree gives the same
image), as the installer will copy it to a disk's EFI system partition.
`cargo xtask` also builds slot images from the ESP and writes them into the
slots of an installed disk. The `boots_the_base_from_ab_slots` scenario boots
an installed disk with an old release in slot A (GPT entry 1) and a new one
with a flipped byte in slot B (entry 2): slot B is refused and disabled, and
slot A boots. It then gives slot B a valid new release with one try (it boots
on trial, `files` confirms it, the floor stays at 0), boots again (slot B
confirmed, floor raised to 2), and finally gives the old release the highest
priority (refused below the floor, slot B boots). Its first boot also attaches a second disk whose slot holds
a newer valid release at a higher priority, and expects it to be ignored.

Not covered yet: a healthy boot means only that `files` started; the update client that writes a new slot; and `files` confirms only disks the kernel hands it (virtio, NVMe, AHCI),
so a trial on USB storage falls back once its tries run out.

## Signed programs

This is how the project's own programs start. One of a third party starts with
`ENDORSE`, from sealed memory and by the hash that a service which checked its
package vouches for ([`libs/abi`](../../libs/abi/src/lib.rs)); that service is
not built yet.

Programs on disk run only when signed with a program key of the verified key list. The shell
reads a file and its `.sig` companion through the `files` service and hands
both to the kernel in one `LOAD` call (handle with the launcher's WRITE right,
at most 1 MiB of ELF plus the 3373-byte signature). The kernel copies the
bytes into its own memory first, then checks the signature over
`adkos-program-1`, a zero byte and the SHA-512 of the ELF, so the program
that runs is the one that was checked and a boot signature can never pass as
a program signature. A bad signature, or a kernel built without a key,
answers `AccessDenied` and writes `adkos: audit process N loaded an unsigned
program`.

`cargo xtask` builds each QEMU scratch disk as an encrypted adkfs volume, as
`files` and `users` set one up without a TPM, holding `/bin/hello`, its
signature, and `/bin/bad`, a copy with one flipped byte that reuses hello's
signature. The scenarios type the disk password at boot and run both: the
first prints its greeting and exits, the second is refused and audited.

Not covered yet: per-user keys. On a machine with a TPM, the list version is
also kept in the TPM's release index ([above](#signed-images)).

## Boot information (`libs/bootinfo`)

All addresses are virtual, inside the physical memory window, except `acpi_rsdp` and `smbios`, which are physical.

| Field | Meaning |
|---|---|
| `magic`, `version` | Protocol identity; the kernel refuses another magic or a version below 6 |
| `memory_map` | Sorted, merged `MemoryRegion` table |
| `command_line` | UTF-8 boot options |
| `initrd` | The signed boot archive of programs (`\adkos\initrd`) |
| `keys` | The key list the loader verified |
| `display` | The boot framebuffer, or none |
| `physical_offset` | Base of the physical memory window |
| `acpi_rsdp` | Physical address of the ACPI RSDP, or 0 |
| `base_slot` | Token of the base slot booted, or 0 (see [base slots](#base-slots-ab)) |
| `smbios` | From version 7: physical address of the SMBIOS entry point, or 0 |
| `clock` | From version 7: the firmware clock when the loader ran, in UTC if the firmware says its time zone, or all zero when it gave none or a value out of range |
| `release` | From version 8: the key list version and security floor the loader enforced |
| `secure_boot`, `event_log` | From version 9: the firmware's Secure Boot state and a copy of the TPM event log |
| `loader` | From version 10: the loader the release signature covers |
| `install_image` | From version 11: 1 when the slot booted lies on a disk without a data partition, which starts install mode (see [boot options](#boot-options)); any other value, or an older version, means no |
| `mode` | From version 12: 0 when the disk booted was installed in the `strict` mode, 1 in the `no-iommu` one, 2 in the `unproven-tpm` one ([modes](../installer.md#modes)); any other value is a mode the kernel does not know, with which it starts neither `files` nor `users`; an older version means `strict` |
| `counter_hz` | From version 13: ticks per second of the TSC the loader measured across `Stall`, or 0 when it could not; 0 or an older version means unknown |
| `root_buses` | From version 14: the root buses of PCI segment 0, a bit each, from the bus range of each root bridge's `EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL`; none, as when a root bridge gives no range or none gives bus 0, or an older version means unknown |
| `random` | From version 15: 32 bytes of SHA-512 over the TPM's `GetRandom` and the firmware's `EFI_RNG_PROTOCOL`, 32 bytes each; zeros when neither gave any, and an older version means none. The kernel hashes them into its [pool](kernel.md#user-mode) and erases this copy |
| `devicetree` | From version 16: the loader's copy of the flattened Devicetree blob the firmware lists in its UEFI configuration table, when it starts with the blob's magic and its size is between a header's and `MAX_DEVICETREE` (2 MiB); empty otherwise, and an older version means none. A kernel that reads the machine's description takes the ACPI tables where the firmware lists them, and the blob only where it does not; adkos keeps no Devicetree of its own for any machine |
| `loader_started` | From version 17: what the CPU's counter read when the loader started, from which the kernel [times the boot](self-test.md); an older version means unknown |

From version 6 the structure only grows at its end: a kernel accepts any
version from 6 on and reads only the fields that version has (the loader
reserves whole pages, so the later fields of an older loader are never
read, and stay inside its page), so the loader on the ESP,
which slots do not replace, boots every slot built since. A version 5 kernel is
refused; slots with one existed only in tests, since no update client has
installed a slot yet. A slot from version 13 on, on a machine without the ACPI
PM timer, needs a loader of version 13 or later to time itself: an older one
does not measure the TSC, and such a slot stops with `no timer`. A slot from
version 14 on boots with an older loader, but without the root buses it cannot
tell a [forged PCI bridge](drivers.md#pci-bridges) from a true one.

Memory kinds: `Usable`, `Kernel` (its image, its first page tables and the
IOMMU tables of the handover; [the guards](kernel.md#physical-memory-zones)
keep programs away from these and from the next kind), `Bootloader` (reclaimable once the kernel no
longer needs the boot information), `AcpiReclaimable`, `AcpiNonVolatile`,
`FirmwareRuntime`, `Reserved`, `Defective`.

## Boot options

Space separated; an empty `\adkos\cmdline` is the same as none. Unknown options
are reported and ignored. `fault=`,
`stress`, `one-cpu` and `echo` are test options. All but `echo` are taken only
in test mode, or in an image built with the kernel's `scenarios` feature, which only the boot
scenarios and `cargo xtask run` build. Anywhere else the kernel ignores them
(`fault=` and `one-cpu` with a line such as `adkos: one-cpu needs test mode`), so whoever can
write the ESP cannot use them to stop a normal boot or open a network port in
it; writing `selftest` with them still can stop a boot that opens no disk or
account. `echo` is taken only in the `scenarios` image, whose boot archive
alone carries the `echo` program, so the image that ships opens no network
port, test mode included.

| Option | Effect |
|---|---|
| `fault=null-deref`, `fault=code-write`, `fault=data-execute`, `fault=stack-overflow`, `fault=nmi-in-entry` | Raise that fault after boot, to check memory protection, exception reporting and, in the `scenarios` image, the restart that follows |
| `stress` | Sleep a second to check the clock, and run six `stress` processes for half a second after the user-mode check, to load the entry path from user mode on every CPU |
| `echo` | Start `echo` on TCP and UDP port 7 when there is a network card, in the `scenarios` image only, for the boot scenarios and `cargo xtask bench net` to test the network (see [Network](services.md#network)); without it no service listens on the network |
| `selftest` | Test mode, for diagnosis only: run every check, `stress` among them, keep the boot log and start `selftest`, which shows each check as `ok` or `FAIL` and saves the boot log to a USB stick's reports zone; no `files` or `users` starts and no disk is served (see [Self-test](self-test.md#self-test)) |
| `one-cpu` | Leave every other CPU stopped, as if the machine had one, to measure what a message or a program takes without the others |
| `long=<minutes>` | With `selftest`, repeat its checks for that long (see [A long test](self-test.md#a-long-test)) |
| `loop=<boots>` | With `selftest`, restart the machine until it has booted that many times (see [A run of boots](self-test.md#a-run-of-boots)) |

Install mode is not a boot option: the loader reports in the boot information
that the disk it booted a slot from has no data partition, the install image
([installer](../installer.md#the-installer)). `install` then runs as process 14
in place of `files`, with its grants but none of the channels to `users`,
which does not start, so no volume is opened, no account exists and a base
slot on trial is not confirmed; the DMA rules stay those of a normal boot; the
shell's argument is 2 and it is ready without the disk. The loader measures
the install image into PCR 13, so the TPM keeps the machine secret from it
(see [Encrypted users and the TPM](encrypted-users.md#encrypted-users-and-the-tpm)). `selftest` wins over it.
