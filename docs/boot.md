<!-- line-limit: 2538 -->
# Boot

adkos boots through its own UEFI loader. Nothing from other boot loaders is used.

## Flow

1. The firmware starts `\EFI\BOOT\BOOTX64.EFI` (crate `boot`).
2. The loader reads `\adkos\kernel`, `\adkos\initrd` and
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
3. It reads the optional `\adkos\cmdline` boot options and the firmware
   clock (UEFI `GetTime`, local time on most PCs), and finds the SMBIOS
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
   with its vendor and device ids and class (`adkos: pci
   <bus>:<device>.<function> <vendor>:<device> class=<class>`). It also says
   whether the firmware enforced Secure Boot (`adkos: secure-boot
   on|off|unknown`, from the state the loader hands over),
   which TPM it hands to `users` (`adkos: tpm interface=fifo|crb|crb-acpi
   control=<address>`, with `command=<page> response=<page>` for a CRB), or
   `adkos: tpm interface=none` with why: `table=no` when the firmware lists no
   TPM, as when its firmware TPM is turned off, `start-method=<n>
   control=<address>` for a TPM the kernel cannot drive,
   `refused=control|command|response` for a CRB whose control area or
   buffers it does not hand out (see [the TPM](#encrypted-users-and-the-tpm)),
   or `table=unreadable`; and how many groups ACS splits the PCI devices into
   (`adkos: pci groups=<n>`). When it starts the drivers it drops a TPM whose
   buffers reach its own registers or the framebuffer (`refused=registers`).
   The shell shows the same TPM line as `get sys tpm` (`name=tpm interface=...`),
   so it can be read on a machine whose boot lines go by too fast.
4. It enables no-execute pages, which W^X needs, and stops with an error
   when CPUID does not report them (the CPU lacks them or the firmware turned
   off Execute Disable). It builds the kernel address space (below), reserves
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
   the TSC at the rate the loader measured, when the CPU says its TSC is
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
   [Known debt](debt.md#known-debt)). The legacy PIT is never used. The kernel rejects implausible results and starts the timer at 100 Hz,
   or, with neither source, prints `no timer` and stops. It then starts
   every other enabled CPU listed in the MADT (see below), then hands memory, boot options and hardware to the safe `kernel`
   crate, which sleeps one second of its clock to prove interrupts work and
   prints `sleeping 1000 ms` and `woke after <n> ms`.
   The kernel's clock, in milliseconds, reads the TSC at the rate the loader
   measured, so it counts the time a CPU does not run, such as while a
   hypervisor runs other work; timer interrupts missed then are not replayed,
   so counting them would make every wait last longer than asked. Without a
   plausible rate (1 MHz to 20 GHz) or on a CPU whose TSC is neither invariant
   nor under a hypervisor it counts 10 ms timer ticks instead and prints
   `clock counts timer ticks and loses time a cpu does not run: <reason>`.
   Each timer tick adds the time since the CPU's last tick to its busy or
   idle time, as the tick finds it; under KVM, which reports the time it ran
   other work while a CPU was ready to run (its steal time), the busy part
   leaves that out and the kernel prints `cpu time leaves out what the
   hypervisor steals`. `/sys` reports the sums, in milliseconds, as `cpu`
   (`busy`, `idle` and the CPUs that tick).

## Signed images

`libs/sign` holds SLH-DSA-SHAKE-192s (FIPS 205) of our own,
Ed25519 (RFC 8032) from the audited `ed25519-dalek`, ML-DSA-65 (FIPS 204)
and SHAKE256 from the proved `libcrux-ml-dsa` and `libcrux-sha3`, and SHA-512
and SHA-384 from the proved `libcrux-sha2`
([audited code](dependencies.md)), checked
against the RFC vectors, keys and signatures made by OpenSSL and a NIST ACVP
vector. Every key is hybrid (32 bytes
of Ed25519 and 1952 of ML-DSA-65), and the kernel, initrd and loader are
signed by a boot key from the key list below. The signed message is
`adkos-boot-3`, a zero byte, the release record, and the SHA-512 of the
kernel, of the initrd and of the loader the release was built with; `\adkos\signature` holds the Ed25519 signature followed by the
ML-DSA-65 signature (context `adkos`, 3373 bytes in all). Both must verify, so
the images stay protected if either algorithm is broken. Any change to the
kernel, the initrd, the loader or the signature stops the boot with `release
signature is invalid`. Booting from the ESP files, the loader hashes its own
file at the removable-media path (`\EFI\BOOT\BOOTX64.EFI`; the AArch64
loader, `BOOTAA64.EFI`, is not built yet), so a loader started from another path, or changed, does not
boot them; from a slot, the
copy of the loader the slot holds, which `users` will sign for Secure Boot
([installer](installer.md#a-loader-in-every-base-slot)).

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
gives, is not covered (see [debt](debt.md)).

`\adkos\release` is the release record: the version of the base and its
security floor, two little-endian `u64`, signed with the images. The loader
refuses a record whose floor is above its version, and a version below the
highest floor it has recorded, kept in the `AdkosBaseFloor` UEFI variable
(boot services only, like the key list version), with `base version N is below
the security floor M`; a higher floor raises it. The floor is not the version:
a release that fixes nothing urgent keeps the old floor, so the previous
release can still boot, and one that closes a vulnerability raises it so no
earlier release ever runs again ([updates](updates.md)). Both variables live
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
closes that, as [TPM hardening](tpm.md#rollback) describes. The first part is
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
([secure-boot.md](secure-boot.md)).
All of it is plain UEFI, meant to work the same on AArch64 firmware once that
loader exists (roadmap item 26); only x86-64 is built and tested.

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
([Secure Boot](secure-boot.md)); only the `x86_64` loader is built. The TPM seal already holds only for this loader, with
no boot options: the firmware measures the loader into PCR 4 and the loader
measures its root key and the boot options in `\adkos\cmdline`
([below](#encrypted-users-and-the-tpm)).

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

## Address space

| Virtual range | Maps | Rights |
|---|---|---|
| `0xffff_8000_0000_0000` plus a random 1 GiB step that keeps the window inside 64 TiB (KASLR), + physical | All physical memory (at least 4 GiB): 1 GiB pages for each gibibyte that RAM fills entirely when the CPU has them (CPUID `pdpe1gb`), 2 MiB pages elsewhere, so no page spans memory of two cache types; the loader prints how many | read, write, no execute |
| `0xffff_c000_0000_0000` plus a random 2 MiB step inside 16 TiB (KASLR) | Kernel heap, mapped by the kernel as it grows | read, write, no execute |
| `0xffff_e000_0000_0000` plus a random 2 MiB step inside 8 TiB (KASLR) | Kernel thread stacks, mapped by the kernel | read, write, no execute |
| `0xffff_f000_0000_0000` plus a random 2 MiB step inside 8 TiB (KASLR) | Device registers the kernel uses (I/O APIC, interrupt tables), up to 256 pages | read, write, uncached |
| 2 MiB above the device registers | The boot screen: the firmware's framebuffer, up to 64 MiB, until a program maps it | read, write, write-combining |
| `0xffff_ffff_8000_0000` plus a random 4 KiB step inside 1 GiB (KASLR) | Kernel segments, relocated by the loader, 4 KiB pages | per segment: code read and execute, rodata read, data read and write |
| One unmapped page below the kernel stack | Guard: overflow raises a double fault on its own stack | none |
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
`adkos: check relocations read-only ok` says the running page tables still
map it read only through the image, with CR0.WP on so the kernel cannot write
it there either; the physical window still maps the same frames writable, a
row of [Known debt](debt.md#known-debt). No address is printed: the scenarios read the window's place from the page
tables through the QEMU monitor. Then `adkos: check locks ok` says a kernel lock
stays with its holder: an attempt that fails to take it, such as the boot
screen's, which never waits, leaves it held.

## Boot information (`libs/bootinfo`)

All addresses are virtual, inside the physical memory window.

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
| `clock` | From version 7: the firmware clock when the loader ran, or all zero when it gave none or a value out of range |
| `release` | From version 8: the key list version and security floor the loader enforced |
| `secure_boot`, `event_log` | From version 9: the firmware's Secure Boot state and a copy of the TPM event log |
| `loader` | From version 10: the loader the release signature covers |
| `install_image` | From version 11: 1 when the slot booted lies on a disk without a data partition, which starts install mode (see [boot options](#boot-options)); any other value, or an older version, means no |
| `mode` | From version 12: 0 when the disk booted was installed in the `strict` mode, 1 in the `no-iommu` one, 2 in the `unproven-tpm` one ([modes](installer.md#modes)); any other value is a mode the kernel does not know, with which it starts neither `files` nor `users`; an older version means `strict` |
| `counter_hz` | From version 13: ticks per second of the TSC the loader measured across `Stall`, or 0 when it could not; 0 or an older version means unknown |

From version 6 the structure only grows at its end: a kernel accepts any
version from 6 on and reads only the fields that version has (the loader
reserves whole pages, so the later fields of an older loader are never
read, and stay inside its page), so the loader on the ESP,
which slots do not replace, boots every slot built since. A version 5 kernel is
refused; slots with one existed only in tests, since no update client has
installed a slot yet. A slot from version 13 on, on a machine without the ACPI
PM timer, needs a loader of version 13 or later to time itself: an older one
does not measure the TSC, and such a slot stops with `no timer`.

Memory kinds: `Usable`, `Kernel`, `Bootloader` (reclaimable once the kernel no
longer needs the boot information), `AcpiReclaimable`, `AcpiNonVolatile`,
`FirmwareRuntime`, `Reserved`, `Defective`.

## Boot options

Space separated. Unknown options are reported and ignored. `fault=`,
`stress` and `echo` are test options: they are taken only in test mode, or
in an image built with the kernel's `scenarios` feature, which only the boot
scenarios and `cargo xtask run` build. Anywhere else the kernel ignores them
(`fault=` with `adkos: fault=<kind> needs test mode`), so whoever can
write the ESP cannot use them to stop a normal boot or open a network port in
it; writing `selftest` with them still can, in a boot that opens no disk or
account.

| Option | Effect |
|---|---|
| `fault=null-deref`, `fault=code-write`, `fault=data-execute`, `fault=stack-overflow` | Raise that fault after boot, to check memory protection and exception reporting |
| `stress` | Run six `stress` processes for half a second after the user-mode check, to load the entry path from user mode on every CPU |
| `echo` | Start `echo` on TCP and UDP port 7 when there is a network card, for the boot scenarios to test the network (see [Network](#network)); without it no service listens on the network |
| `selftest` | Test mode, for diagnosis only: run every check, `stress` among them, keep the boot log and start `selftest`, which shows each check as `ok` or `FAIL` and saves the boot log to a USB stick's reports zone; no `files` or `users` starts and no disk is served (see [Self-test](#self-test)) |

Install mode is not a boot option: the loader reports in the boot information
that the disk it booted a slot from has no data partition, the install image
([installer](installer.md#the-installer)). `install` then runs as process 14
in place of `files`, with its grants but none of the channels to `users`,
which does not start, so no volume is opened, no account exists and a base
slot on trial is not confirmed; the DMA rules stay those of a normal boot; the
shell's argument is 2 and it is ready without the disk. The loader measures
the install image into PCR 13, so the TPM keeps the machine secret from it
(see [Encrypted users and the TPM](#encrypted-users-and-the-tpm)). `selftest` wins over it.

## Self-test

The `selftest` option boots in test mode, which is for diagnosing a machine
and the kernel, not for using the system. The kernel writes `adkos: test
mode, not secure: for diagnosis only; disks and accounts stay closed` right
after the boot's origin, and starts no `files` or `users` and serves no disk,
so no disk, account or key is opened; each disk controller's decoding and
bus mastering are turned off, but an NVMe or AHCI controller's, whose
`nvme` or `ahci` driver starts only to show the IOMMU blocking its DMA
(below) and then stops. The shell says the same, then waits until
`selftest` writes to a channel the kernel gave both (the shell's handle 7)
or ends, and only then says `shell ready, type help`; its argument is 1 in
test mode. Commands that need the disk or the accounts fail. Since `files`
does not start, a base slot on trial is not confirmed: the boot spends one of
its tries (see [base slots](#base-slots-ab)).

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
`memory`, `heap`, `threads`, `user-mode` and, with `selftest` or a taken
`stress`, `stress`. `adkos_user::checks::parse` reads them.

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
sleep took: `adkos: time threads ms=<n>`, then `user-mode`, `stress` and `drivers`.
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
`time-ms`. `[verdict]` says whether the machine meets the
[minimums](FOUNDATIONS.md#hardware-target) of the `strict` install mode, of `no-iommu` and of
`unproven-tpm` (`strict=yes|no`, `no-iommu=yes|no`, `unproven-tpm=yes|no`), then each one it misses, keyed
`iommu`, `interrupt-remapping` or `tpm`, with how to fix it, such as
turning the IOMMU on in the firmware settings (`adkos_report::verdict`),
from the kernel's records, whether the TPM answered that the firmware
started it, and whether a TPM that may be a chip of its own showed
`ek-chain=proven`: one that did not fails `strict` only, under `tpm`, as
`no-iommu` and `unproven-tpm` seal with it and say so ([TPM hardening](tpm.md)). A record (`adkos_report::records`) is a kernel line that the
kernel writes and the report reads through the same type, so rewording it
changes both sides: `adkos: iommu`, `adkos: interrupt remapping`,
`adkos: tpm` and `adkos: dma only-in-test-mode`, read by field name and only in a log
holding `adkos: records version=1`, which the kernel writes as soon as it
keeps the log and before any record. A log without that version has no
records, and the verdict then counts the IOMMU as not started and the TPM
as missing; so does a last TPM line that does not read as a record. These are settings the kernel reports, not proof that they protect:
`strict=yes` says the machine meets the minimums, and `[proofs]` says what
this boot showed. `no-iommu` needs a machine whose firmware lists no IOMMU, since the
installer refuses that mode on one that does, and `unproven-tpm` needs
what `strict` needs of the IOMMU, so a machine that fits `strict` also
fits `unproven-tpm`, which it never needs, and never fits `no-iommu`. When the IOMMU misses nothing, `dma-refused` then names the
devices that only test mode gave DMA, as the IOMMU cannot hold them
apart (a group the hardware cannot split, or a legacy virtio device that
bypasses it): `strict` keeps the machine safe by leaving them without
DMA, so their drivers cannot start (the kernel's `adkos: dma only in test
mode for` lines, the first ones within 23 bytes, then a count of the rest;
a comparison counts it as worse when it appears). A CPU without no-execute
pages or whose microcode leaves the kernel open never gets a verdict: the loader or the kernel stops first. `selftest` also shows
the verdict and the fixes on the screen. `[proofs]` says how this boot checked each guarantee, as
`attack:`, `computed:`, `read:` or `untested:` followed by what it covers
(`adkos_report::proofs`): `memory` is an attack when the kernel's own
`user-mode` check passed, as its `fault` programs try to read the kernel,
run a privileged instruction, write their own code and read a performance
counter, and its
`page-tables` check passed too; `dma`
counts, for each kind of driver that tries the proof (one of its drivers
says `iommu blocked-dma=`), how many of those the kernel started saw the
IOMMU block the DMA they were told to make outside their memory, as
`xhci 1/2`, and names the kinds none of which said `yes` (only `xhci`,
`nvme` and `ahci` try one yet);
`boot-log` is computed when the TPM event log replays to the PCRs, and
otherwise gives the `replay` or `event-log` value that stopped it;
`interrupts` and `cpu` are only read, since no forged interrupt is sent and
no speculative leak is tried. A comparison counts a guarantee a boot proved
and a later one left untested as worse. `[cpu]` decodes the kernel's `adkos: processor` line
(`adkos_report::cpu`) into `vendor` (`intel`, `amd`, `hygon` or `other`),
`family`, `model`, `stepping` and `microcode` in hexadecimal, `features`
(such as `x2apic`, `invariant-tsc`, `aes-ni`, `avx2`, `la57`),
`protections` (such as `nx`, `smep`, `smap`, `cet-ss`, `rdrand`) and
`virt` (`vmx`, `ept`, `apicv`, `svm`, `npt`, `avic`, and `firmware-off`
when the firmware turned it off), each `unknown` when the line does not
tell it, never from a line a program wrote. Without the line, or for an
architecture without a decoder, every key is `unknown`, so reports of all
architectures have the same keys. `[timing]` gives the
kernel's `clock`, its timer's rate (`timer-hz`) and how long each stage
after the timer started took (`threads-ms`, `user-mode-ms`, `stress-ms`,
`drivers-ms`), how many time stamp counter cycles each barrier against
speculation takes, over 1,000 tries the kernel times at boot in a
`selftest` boot alone, in the same `min:..,avg:..,p90:..,max:..,near:..,p99:..,slow:..%`
form as `syscall-ns` below (`ibpb-cycles`, `none` on a CPU without IBPB;
`verw-cycles`; `cr3-cycles`, reloading the current root, which empties
the TLB but for global pages, without the misses that follow;
`bhi-cycles`, the branch history clear; left out on an architecture other
than x86-64), how many times system calls took the lock on the process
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
and the key unwrap of an account unlock, timed 10 times in the same form
(`unlock-ns`): Argon2id over a password at the cost a real account uses,
then the unwrap, on a throwaway record `selftest` wraps itself, so no
account is read; each try also takes and gives back Argon2id's memory, and
the field is left out when that memory is not there.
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
(`ipc-ping-entries`, such as `2.00`); `pong`, given the same count, says
the same for each timed ping it answered as `pong entries=...`
(`ipc-pong-entries`), so a round trip
enters the kernel their sum of times. These are the only program lines
`[timing]` reads, by `ping`'s and `pong`'s fixed process ids. The
figures compare versions on one machine, and are rough on a CPU without
`invariant-tsc`; test mode relaxes some rules, so they are never published. `[memory]` gives the
`usable-kib`, `above-4g-kib`,
`reclaimable-kib` and `free-kib` of those lines and `base-used-kib`, the
usable memory less the free memory: the frames the kernel took for its
heap and tables, those the boot checks left in use, the frame map and the
first MiB, which is never handed out, but not the kernel's image nor the
loader's memory, which are not usable memory, nor the drivers and services
(`adkos_report::timing` and `adkos_report::memory`, from the kernel's own
lines alone, except `ping`'s round trips). `[devices]` gives each PCI function the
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
`keyboard`, `storage` or `none`), or the stage at which it was skipped,
put first so that a value cut at 96 bytes keeps it
(`adkos_report::usb`). It reads only the lines of the processes the kernel
names as `xhci` drivers and keeps only known words of them, so nothing a
device wrote, such as its serial number or the first sector of a stick, is
taken. `[display]` gives the screen's `mode`, pixel `format`, `text` grid and `scale`,
and how long drawing took, `paint-ms`, `redraw-ms` and `scroll-16-ms`
([Drivers in user space](#drivers-in-user-space); `adkos_report::display`), from the lines of the
process the kernel names as `display` alone. `[tpm]` gives the
`interface` from the kernel's `adkos: tpm interface=` line and, when the
kernel kept a TPM, `unreachable` with the step at which `selftest` failed
to open it or got no answer to any question (such as `locality`, `buffer`,
`not ready` or `no answer`), or else what `selftest` asks it: whether the firmware started it
(`started=yes|no`), its `vendor` and `firmware` version (as `3.87 build 0.5`,
which the address filter does not take for an IPv4 address), its dictionary
attack `lockout` count and maximum with `lockout-interval-s` and
`lockout-recovery-s`, the PCR `banks` it allocates, and for each NV
index where a manufacturer may store the endorsement key certificate
(`ek-cert-rsa`, `ek-cert-p256`, `ek-cert-p384`) `no` or the size it holds,
rounded down to 64 bytes so that it tells the model and not the chip, from
its public area alone (`adkos_tpm::probe`), then whether the ECC P-256
certificate chains to the manufacturers' CAs, checked as `users` checks
it but against the key the certificate names, since test mode makes no
EK, so it shows the chain, not that this TPM holds the key
(`ek-chain=proven` when `strict` takes it, `unproven` when only
`no-iommu` and `unproven-tpm` do, or why neither does, such as `no certificate`,
`certificate unreadable` or `certificate untrusted`, and `unread` when
the TPM did not answer; `adkos_user::tpm::chain_report`), with the name
of the CA that issued it (`ek-issuer`) when it is not proven, so a CA the
store lacks can be added: as nothing vouches for that name, only its
printable ASCII is kept, at most 64 characters, with every digit shown as
`#`; the certificate itself is never reported, then whether the loader handed over a TPM event log
(`event-log=yes|no|unreadable`), how many of its entries extend a
register (`events`), and whether replaying their SHA-256 digests gives
the values the TPM holds in PCRs 0 to 7 (`replay=matches`, `differs:`
and the PCRs that do not, or `unchecked` when the TPM did not answer;
`adkos_secure_boot::replay`). PCR 5 also matches with the two
`ExitBootServices` actions the firmware measures after the loader copied
the log. With a stick, `pcr4` and `pcr7` say whether PCR 4 (the loader
the firmware ran) and PCR 7 (the Secure Boot state) are the `same` as on
this machine's previous report on that stick, `changed`, or `first`,
compared by keyed tags the record's header keeps and never by their
values (`adkos_user::report::Marks`, below). In test mode the kernel
hands the TPM and the event log to `selftest` instead of `users`, and
`selftest` sends it only `GetCapability`, `PCR_Read` and `NV_ReadPublic`
of those three indices, without sessions, the commands that change
nothing in it: any other command is refused before it reaches the TPM
(`adkos_user::tpm::ReadOnly`), so a test boot never seals, unseals,
extends nor clears anything, and the report never carries a PCR value or
a key. `[missing]` gives each function without a driver
that needs one, with what the base offers for its kind: a base driver for
the standard interface of its class that was not started for it, an open standard whose base driver is planned
(roadmap item 20), a display shown through the firmware framebuffer, no
open standard (a vendor's or the community's capsule), a legacy interface
the base leaves out, or a class the report does not know. A section takes only the keys it allows (`Section::allows`: a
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
(`adkos_user::blocked_dma`; the kernel reads the unit's fault log, VT-d or
AMD-Vi, for the caller's device, and keeps the faults of other devices it
reads on the way for them). A unit with few fault records drops a fault
that arrives while another device's is unread, so the proof runs the fetch
up to three times. It says `xhci iommu blocked-dma=yes` when
the fault names that address, `elsewhere` when it names another (QEMU's
AMD-Vi logs address 0), `no` without a fault within 200 ms in any try, or `untested`
when the controller did not reset or no IOMMU serves it, without ringing,
since the controller would then run whatever lies at that address; it
first reads away the faults its device left before. It then resets the
controller and starts it as in a normal boot.

In test mode the kernel also starts `nvme` for each NVMe controller, with
the same flag, and the driver does only that proof (`adkos_user::driver`,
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
takes the controller from the firmware, stops the port, turns FIS-based
switching off, puts one `CHECK POWER MODE`, which moves no data, on a
command list in its own memory (below 4 GiB when the controller only takes
32-bit addresses), points the port's received FIS area at that address,
starts the FIS receive engine and, once the disk is idle, the port and the
command, so the stray DMA is the FIS the controller writes there (QEMU's
controller already tries when the receive engine starts); even an IOMMU
that let it through would get at most 256 bytes written in the first MiB.
It says `untested` when no port has a disk. virtio disks stay off in test
mode. The `proves_nvme_dma_blocked_in_test_mode` scenario boots test mode
with an NVMe disk behind an Intel IOMMU and expects `blocked-dma=yes`, the
report's `dma` naming `nvme 1/1`, and the disk image unchanged;
`sends_no_stray_nvme_dma_without_an_iommu_in_test_mode` boots it without an
IOMMU and expects `blocked-dma=untested` and the disk unchanged;
`proves_ahci_dma_blocked_in_test_mode` and
`sends_no_stray_ahci_dma_without_an_iommu_in_test_mode` do the same with a
SATA disk.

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
run. A report is written text first, then a zeroed sector after it, then a
cache flush, then its header and a second flush, so a report cut short by a
power loss is never found; reports are never changed or removed, and a full
zone refuses the new one.

The `shows_every_check_in_selftest` scenario boots with the option and a USB
stick that has a reports zone, expects every check, a summary without
failures, `report saved`, the summary on the console and then `shell ready`,
checks that `files` and `users` never ran, and reads the report back from
the stick's image with `adkos_report::parse`, expecting the header, every
check passed and the log. It keeps the report as `target/reports/selftest.txt`, and
`ci-full` uploads it as the artifact `selftest-report-<profile>`.

`cargo xtask report <before> <after>` compares two summaries, each a report
saved from a stick or a serial console log (`adkos_report::from_console`
takes the last summary between the marks, from the lines of the
program that printed them). It prints each key whose value
differs, or that only one has, as `section.key: before -> after`, and
fails when a change is worse (`Change::is_worse`): a check that passed and
no longer does, more failed checks, or a time in milliseconds (a key ending
in `-ms`) or the memory the base uses (`base-used-kib`) more than 25 %
larger. Times and memory only compare boots of the same machine.

## Boot screen

Everything written to the serial console is also drawn on the firmware's
framebuffer (`core/src/screen.rs`), with the terminal font, from just after
the frame allocator and the kernel's page tables are ready until a program,
`display`, maps the framebuffer. A machine without a serial port then shows
how far the boot got and why it stopped: a CPU refused for its microcode, a
missing IOMMU, an exception or a panic. The framebuffer is mapped
write-combining, as `display` maps it, and only written, since reading it is
slow: past the last row, writing goes on at the top, and the row after the
newest line is cleared as it starts. Drawing never waits: text that comes
while the screen is being drawn, such as an exception's report, reaches only
the serial port.

The serial console is the 16550-compatible UART that the ACPI SPCR table
names, behind I/O ports or memory-mapped registers of 8 or 32 bits inside the
first 4 GiB, above the first MiB and on no memory the firmware's map lists as
anything but reserved, the same check ECAM regions pass
(`adkos_acpi::registers`); no UART is probed at a fixed address. The kernel reads the table right after
it sets up its physical window (only a refusal of the boot information comes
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

## Current limits

- Only `x86_64` is supported.
- An exception in the kernel is reported on the serial port, and on the boot
  screen while it lasts, and stops that CPU;
  only exceptions in user processes are recovered from.

## Starting the other CPUs

The bootstrap CPU copies a small startup routine to four free pages below
1 MiB taken from the memory map (code and parameters, then a temporary PML4,
PDPT and page directory that identity map the first 2 MiB and share the
kernel's higher half). For each CPU it sends INIT, waits 20 ms, sends a
STARTUP IPI and a second one if the CPU has not arrived after 20 ms, then
waits up to 0.5 s.

The CPU runs the routine in real mode, loads a temporary GDT, enters protected
mode, enables PAE, long mode, no-execute, paging and write protection, clears
the cache-disable bits that INIT sets, and jumps to the kernel. There it switches to the kernel page tables and its own
stack, GDT, TSS with a double fault stack, and starts its local APIC timer in
the same mode as the bootstrap CPU. After 10 of its own ticks it reports ready,
stops its timer and halts. The kernel reports `cpus=` (enabled in the MADT)
and `online=` (CPUs that reported ready). Only the first thread of each core
is started (the SMT level of CPUID leaf 0xB, or leaf 0x8000001E on AMD CPUs
without it, says which APIC ID bits number the threads), so two processes never
run at once on siblings that share buffers. A CPU that reports neither leaf
but has hyper-threading is read from the legacy fields (logical IDs per
package in leaf 1, cores per package in leaf 4 on Intel; AMD had no SMT
before Zen); without a core count only one processor per package starts. A guest trusts the topology its
hypervisor reports. Up to 64 CPUs are
started; xAPIC mode cannot address APIC IDs above 255.

Each of those stacks sits above an unmapped guard page, so an overflow raises a
double fault on that CPU's own fault stack. If a CPU does not arrive, no
further CPUs are started, so a late arrival can never share a stack. The other
CPUs halt until the scheduler exists.

Each CPU also has a 4 KiB entry stack, where the task state sends every
interrupt and system call from user mode. The stub copies the frame to the
kernel stack of the running thread and continues there; on the way back to
user mode it copies the frame to the entry stack of the CPU it is on and
returns from there. The scheduler records that CPU's entry stack just above
the thread's kernel stack whenever it switches to the thread, so a thread that
moved to another CPU leaves through the right one. Only the entry stacks, the
stubs and the descriptor tables have to stay mapped while user code runs,
which page table isolation (Meltdown) needs. They sit, with the mitigation
flags the stubs read on the way out, in their own page-aligned sections
(`.text.user_entry`, `.data.user_entry`, `.bss.user_entry`; see
`core/linker.ld`), so no other kernel data shares their pages. A double
fault keeps its own stack and is never moved.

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
  `DT_JMPREL`, `DT_RELR` or relocations of code) is refused.
- **Layout.** The image and a 128 KiB stack (read, write, never execute) are
  placed at random pages (ASLR), drawn from the kernel's `ChaCha20` pool,
  which `RDSEED`, `RDRAND` and credited TSC jitter seed and each process start
  refreshes. A CPU with no generator and a counter that does not change starts
  no program (`adkos: process N no randomness for its layout`); a counter that
  moves by a fixed rule is not detected, a row of [Known debt](debt.md#known-debt). Nothing else is mapped,
  so a stack overflow or a stray pointer faults.
- **Protections.** SMEP, SMAP and UMIP are turned on when the CPU reports them,
  and boot prints which ones are active (`adkos: protections ...`). The kernel
  never reads user memory through user addresses: it checks each page in the
  process tables and copies it through the physical window.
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
- **Syscalls.** `int 0x80` (the only gate user code may raise) takes the call
  number in `rax` and up to three arguments in `rdi`, `rsi` and `rdx`, and
  returns in `rax`; values from −4095 to −1 are errors (`MAX_ERROR_CODE`), and
a code the program does not know reads as `Unknown`, never as a value.
`NO_HANDLE`, −4096, stands where a handle may be absent: `send` and
`pressure` take it for none, and `receive` writes it when no handle came. Only `queue`, `submit` and
  `exit` are taken this way: every other call is an entry in the process's
  submission queue, a page it names with `queue`, and `submit` runs up to 32
  entries in order and writes their results to the completion queue; each
  entry carries the call number and up to four arguments. Calls act on
  handles that carry rights: `write` (up to 4 KiB, to the console), `fill`
  (up to 4 KiB into shared memory at an offset), `duplicate` (rights can only shrink,
  and an optional clock deadline revokes the copy and closes the memory
  mapped through it), `close`, `send`,
  `receive`, `wait`, `map`, `describe`, `port_in`, `port_out` (1, 2 or 4
  bytes), `query`, `read` (up to 4 KiB of a boot record from an offset, on its
  handle: the boot log, or for `users` the TPM event log and the loader), `kill` and `pressure` on a process handle; `spawn` (only in test mode,
  for the test programs of the boot archive) and `load` on a launcher handle; `version`, `yield`, `clock`, `entropy`, `allocate`, `share`,
  `channel`, `pressure`, `free` and `unmap` (of the caller's own shared
  mappings) for the caller itself need none. The numbers, rights
  and errors live in `libs/abi`, versioned.
  Denied calls, bad handles and expired handles are written to the audit log.
- **Heap.** `allocate` maps 1 to 1024 fresh pages (4 MiB), cleared, writable
  and never executable, at a random address, and counts them, together with
  shared memory and DMA pages, against the process's memory budget. The
  budget also pays for the frames the kernel maps for the process on its
  own: its image, its stack, every page table and, for a driver, the IOMMU
  tables of its device's DMA domain. They are charged before
  the process first runs, which it does not if they do not fit, and after
  each call; a call that maps memory needs room for the page tables it can
  add, one per 2 MiB, 1 GiB and 512 GiB it spans plus three, and twice
  that for a DMA buffer, whose IOMMU tables need as many. The
  kernel splits the memory free at boot, less its 8 MiB reserve and the
  kernel heap the services' quotas can take, between them by weight, so
  their budgets never add up to more than was free: 8 for the shell, which lends from it to the programs it
  runs, 4 for `files` and for `users`, whose Argon2id unlock of the disk
  must fit on a machine of 128 MiB, and 1 for every other service. A
  parent grants each program it launches a budget out of its own when it
  calls `spawn` or `load`, and gets it back when the program
  ends, less what the program still has out: its shared memory stays
  charged to the parent until freed, and its queued messages count against
  the parent's message quota until received. Asking for none gives a
  quarter of the free memory, never more than the parent has left. The shell grants one with `run <program> ...
  memory <MiB>`. Shared memory stays charged to its creator until its
  frames are freed, and a restarted service keeps being charged for what
  its last run lent. No allocation may leave less than 8 MiB free for the
  kernel. Going over is audited. An allocation of 2 MiB or more starts on a
  2 MiB boundary, and each whole 2 MiB of it is one large page when the frame
  allocator has 512 free frames aligned to their size; anything else, and
  every page when no such run is free, is a 4 KiB page. A process that got
  large pages is reported as `adkos: process <id> large-pages=<n>` when it
  ends. `free` returns any whole pages of an allocation, which leave the
  budget and the address space at once, with the page tables they emptied; a
  large page goes back only whole, and the page holding the registered
  system call queue is never freed. The user runtime gives back freed blocks
  of 64 KiB or more. The rest is freed with the process.
- **Memory pressure.** `pressure` returns a handle (read, duplicate,
  transfer) that tells how tight memory is for the caller, or for a child
  through its process handle: `none`, `low` when the process has used three
  quarters of its budget or less than 32 MiB is free, `critical` at fifteen
  sixteenths or under 16 MiB free (`libs/abi::pressure`). `receive` on it
  gives the level as 8 bytes and acknowledges it; `wait` on it wakes when the
  level rises above the last one read, so a parent or supervisor learns before
  allocations start failing and decides whether to stop a child. The kernel
  stops nobody by itself. The handle names the process by its serial, so it
  never follows a reused id; when the process ends, waiters wake and
  `receive` answers "peer closed".
- **User heap.** The user runtime turns heap pages into a global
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
  `users` also mixes the TPM's `GetRandom` into every secret it draws.
- **IPC.** A channel has two ends, each a handle. `send` queues up to 4 KiB,
  refusing more as a bad address (larger data goes through shared memory),
  and can move one handle with the `transfer` right to the other side, where
  `receive` installs it. A sender keeps at most 16 messages queued in
  each direction of a channel, so a peer that reads slowly cannot take its
  sender's whole message quota from the sender's other channels, and a
  sender flooding an end it shares leaves the others their room; a sender
  at that depth, a
  sender out of its message quota or an empty queue answers "would block",
  and a closed peer answers "peer closed". A channel and any
  handles still in flight are freed when no handle to either end is left.
  All processes and channels live in one table behind one lock for now;
  each process's handles also sit behind a lock of their own.
  Messages start with the versioned header of the IDL's
  [wire format](wire.md) and never carry pointers or local addresses, so a
  channel can later be proxied to another machine unchanged. Every entry clears the alignment and direction flags, and every
  register is cleared before the first jump to user mode.
- **Faults.** An exception raised in ring 3 kills only that process, and its
  pages and tables are freed. The end of a process nobody waits for, such as
  a driver, is logged with its fault address. The CPU index lives in `IA32_KERNEL_GS_BASE`,
  which user code cannot change.

The kernel checks it at boot by starting seven processes from the initrd at the
same time: `hello` exercises every handle rule and must exit with 0; four
`fault` runs read kernel memory, run a privileged instruction, write their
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
costs half a second of every CPU: the scenarios that boot the whole system set
it, among them `boots_with_512_mib_and_4_cpus` on four CPUs and the ones on
other CPU models, and they reject any panic or exception. The window is
counted by the guest clock, so a slow emulator or KASAN makes fewer rounds,
not a longer check. Nothing counts the CPUs each process ran on: the
migrations follow from the shared queue, not from a measurement.

Not done yet: user processes do not save FPU or SSE state (nothing uses it
yet), a process that never exits keeps its thread, and a program's read-only
data after relocation stays writable.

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
  access, so no process gets I/O privilege. `input` gets the PS/2
  controller (read and write) and its interrupt line when the ACPI FADT
  says the machine has one: its 8042 flag is set, or the FADT predates
  ACPI 2.0 or is too short to hold the flag, or there is no FADT; a
  hardware-reduced FADT has no legacy devices. Without one, the kernel logs
  `adkos: no ps/2 controller` and `input` gets an empty range of ports in
  its place. Only where the serial port is a full console (see
  [Serial console](#serial-console)) does `input` also get the serial port
  (read only, the kernel still writes logs there) and its line. `input`
  sleeps until one of them interrupts, polling every 10 ms only for a port
  whose line it did not get, translates PS/2 scancodes (set 1, US layout
  with shift) and sends each key to the shell as `key` events of the
  `input` protocol (`idl/input.adl`). The arrows, home, end and delete
  become the VT sequences a serial terminal sends for them, so the shell
  reads the keyboard and the serial port the same way.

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
  home and end. Secrets typed at a prompt are not echoed and not kept.

The boot scenarios take a QEMU screen dump after the shell session and compare
every pixel of the lines it printed that are still on screen with the font:
a pixel the font covers must differ from the background, and the others not.

**Legacy interrupts.** The kernel keeps the MADT's I/O APICs and its ISA
overrides (the line's global interrupt and its polarity and trigger). It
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

Not done yet: there is one keyboard layout.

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
  controller's registers only below the CPU's physical limit and where the
  firmware's memory map lists nothing but device registers, so a device
  that declares its registers on memory, the kernel's image among it,
  cannot make the loader write there; a controller with a refused register
  is left to the firmware.
- **Then**, before it enters the kernel, it points
  each unit at those tables and turns translation on, or swaps them in under
  translation the firmware left on; an AMD-Vi unit is turned off, given its
  tables and turned on again, since its base registers may not change while
  it runs, and then told to drop every device table entry it cached (one
  `INVALIDATE_IOMMU_ALL` where the unit offers it, else one command per
  device ID), since an entry the firmware left could otherwise keep translating into memory
  the kernel reuses; the kernel does the same when it swaps in its own
  table. An invalidation queue the firmware left
  on is first emptied and turned off, since the driver invalidates through
  registers until the kernel starts its own queue. Doing it after the call
  means no firmware code can turn the unit off again on its way out, and
  between the call and this step only the loader's own code runs.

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
   `0x0806`), which reads its own tables; USB controllers (class `0x0c03`),
   for the `xhci` driver and because the firmware may still emulate the PS/2
   keyboard that `input` reads through an OHCI or UHCI controller, which the
   loader does not take; and, while the boot
   framebuffer is shown, display controllers, which may scan it out of
   memory. A driver's device gets bus mastering back only once an IOMMU
   isolates it (see "PCI and disks"), and
   the isolation probe turns it on only for its own check. The probe runs
   only in an image built for the boot scenarios, never in one that ships,
   when QEMU's `edu` device (1234:11e8) is present, before any driver gets
   DMA, on registers claimed before any driver's as a driver's are, so
   never on memory or another device's registers: it copies a page through
   a mapping, then sends a stray DMA, and prints `iommu mapped dma=yes|no stray dma blocked=yes|no`. If the stray
   DMA is not seen blocked, or the probe cannot run on a machine with an
   IOMMU (`iommu probe unavailable`), the kernel no longer trusts the IOMMU:
   no driven device gets DMA or counts as isolated, outside test mode.
2. **Units block.** Once the kernel has read the DMAR and IVRS tables and
   started interrupt remapping, it turns every unit it started on with its
   own tables, which hold no device yet, so every device faults until it is
   isolated for a driver: an empty VT-d root table, or an AMD-Vi device table
   whose entries are valid with reads and writes refused. It prints
   `iommu units=N active=yes blocking=N pre-boot=yes|no translating=N`,
   where `translating` counts the VT-d units that already translated when the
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
kernel memory, takes them as its own and never turns the unit off. Any other
AMD-Vi unit the firmware left on is turned off for a moment while new tables
are installed, with bus mastering already off; `translating` counts adopted
AMD-Vi units too. What stays open is in
[Known debt](debt.md#known-debt).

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
  reusing memory the device may still reach, and leaves bus mastering off.
  Then it starts the same program again, up to three times, with the same
  handle table: its channel ends never close, so its peers keep their
  handles and simply wait. Bus mastering comes back for the new instance,
  which resets its device before using it. A clean exit is never restarted,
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
- **Block driver.** For every legacy virtio block device (`1af4:1001`, up to
  four) the kernel sizes its I/O BAR with I/O decoding off, turns decoding on
  once the BAR is claimed and starts a `block` process with a ports handle for that BAR, a DMA handle and the
  console. Ports accept 1, 2 and 4 byte accesses, aligned and inside the range.
  A BAR below port `0x1000`, where the chipset's own ports live (PCI
  configuration among them), past the last port, with a size that is not a
  power of two, or over ports already claimed for another device, the power
  management, timer and event blocks the FADT lists (in their extended form
  when it is given, each rounded out to 128
  ports, which also covers Intel's TCO watchdog) or the I/O BAR of a function
  no driver takes is refused:
  its I/O decoding stays off and the device gets no driver. The same holds
  for the virtio network device. A device behind a bridge must also keep its
  BARs inside the I/O, memory or prefetchable window of every bridge up to
  bus 0, so a pluggable device cannot reach the chipset's ports or
  registers; a device on bus 0 is part of the chipset and trusted to report
  its BARs, and one on a bus no bridge leads to gets no driver.
- **Device registers.** A memory BAR (NVMe, AHCI, xHCI) is handed to a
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
  its DMA back (never for a virtio device, see below), and each
  disk that test mode or a closed boot leaves off as `adkos: driver <name>
  for <address> off`.
- **Bus mastering.** A claimed device gets bus mastering, and so DMA, only
  once an IOMMU has isolated it and interrupts are remapped; a machine
  without an IOMMU gives no driver DMA. Otherwise the kernel turns its bus
  mastering, memory and I/O decoding off, prints
  `dma refused` with its address, and the driver gets no DMA. A DMAR or IVRS
  table the kernel cannot read still counts as an IOMMU, and then no device
  falls back to an include-all unit; neither does any device once a unit's
  scope lists a bridge, or a device behind one, that the kernel cannot find at boot, so only
  explicitly scoped devices get DMA. A virtio device, which the base drives
  only through the legacy transport, cannot ask for its DMA to go through
  the IOMMU (`VIRTIO_F_ACCESS_PLATFORM` is past the legacy transport's 32
  feature bits), so a hypervisor such as QEMU lets it bypass the IOMMU and
  no domain holds it back: the kernel gives it DMA only where a device the
  IOMMU cannot isolate would get it, in test mode, or on a machine without
  an IOMMU in an install or `no-iommu` boot
  (`refuses_dma_to_legacy_virtio_behind_an_iommu`). Outside test mode, a
  virtual machine with an IOMMU thus needs an emulated NVMe or AHCI disk
  until the modern transport comes ([Known debt](debt.md#known-debt)).
- **DMA memory.** `map` on a DMA handle allocates 1 to 16 physically
  contiguous frames, clears them, maps them writable and never executable at
  a random address, and returns their physical address too. They are freed
  with the process.
- **Driver.** `block` sets up one virtqueue and sends each request as one
  descriptor chain, polling the used ring. It reads the first page, reports the
  size, the start of sector 0, the disk's model and the last four characters
  of its serial number (`block ok sectors=… first=… serial=… model=…`, the model last so text in it cannot stand for another field; the
  whole serial never goes to the log), then serves the `block` protocol of
  `idl/block.adl` (`adkos_user::block`): `size`, `read`, `write` and
  `flush` travel on a lane (`user::lane`, the `lane` protocol of
  `idl/lane.adl`: two 8 KiB shared-memory rings per client with `kick` on the
  channel as the doorbell). Sectors travel inside the messages, up to 7 per call, so the
  protocol works with copies alone; a local client such as `files` lends one
  shared page with `buffer` on the channel, and then up to 8 sectors per call
  move through that page instead. The driver answers `hello` too. A client that sends what does not
  decode gets an error, and one that stops reading its answers only loses
  them: the driver keeps serving. `nvme` and `ahci` serve the same protocol
  and move each request in one command. What their controllers and disks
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

Each driver's DMA is confined to its own IOMMU domain (Intel VT-d or AMD-Vi,
with interrupt remapping where every unit supports it). While interrupts are
not remapped, a driver's device behind an IOMMU gets no DMA and no memory or
I/O decoding, since its writes could otherwise inject any interrupt; the limits are
in [Known debt](debt.md#known-debt). Without an IOMMU a device with bus
mastering could reach any memory, so such a machine gives no driver DMA: the
kernel and user mode run, and its disk, network and USB drivers start but
cannot reach their devices. Every QEMU scenario therefore boots with an IOMMU
(Intel unless it picks AMD), except `refuses_dma_without_an_iommu` and
`boots_without_acpi`, which check that the drivers start without DMA, and
those of test mode and the install image that check a machine without one.
Their scratch disk is an NVMe one unless a scenario picks another, and their
ESP and network card are modern virtio devices, which no driver takes; a
scenario that needs the network or a virtio disk picks legacy virtio ones,
which get DMA only in test mode or without an IOMMU.
Without KVM, QEMU may leave the Intel IOMMU's extended interrupt mode off;
the kernel then remaps no interrupts for an x2APIC CPU (`-cpu max`), and
such a machine gives no driver DMA.

Not done yet: devices that are not legacy virtio.

## USB (xHCI)

The kernel starts one `xhci` per xHCI controller (class 0x0c03, interface
0x30, BAR 0), as process 17 and then 26 upward, so up to 75, the ids
below the first program the shell launches (100): every controller
that gets DMA once the disks and the network device are isolated, or else
only the first whose registers it can claim, which then logs why it cannot
work. Functions past a gap in a device's functions count here, because the
CPU's own USB controller often follows a missing function. A chipset often
puts its USB and SATA controllers in one group that cannot be split: the
disk controller is isolated first, so a normal boot gives that USB
controller no DMA, while test mode, which relaxes that rule and starts no
disk driver, drives it (see [Self-test](#self-test)). EHCI,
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
- resets every connected port that is not yet enabled, waits the 10 ms
  reset recovery of USB 2.0, then enables a slot and addresses the device
  with its port speed; for a full-speed device it reads the first 8 bytes of
  the device descriptor and, when the control endpoint takes larger packets
  (16, 32 or 64 bytes), tells the controller with Evaluate Context, since a
  longer reply would otherwise end as babble; any other size, which USB 2.0
  does not allow, leaves the device unused (`libs/hid`, tested on the host);
- reads the configuration descriptor and looks for a HID boot keyboard
  interface with an interrupt IN endpoint (`libs/hid`, tested on the host),
  sets the configuration, the boot protocol and idle rate 0, and configures
  that endpoint;
- keeps one 8-byte report request queued, and for each report sends every
  key that was not down in the previous one (US layout with shift, and the
  arrows, home, end and delete as VT sequences, as `input` sends them).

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
being `address`, `packet size`, `descriptors`, `hub`, `keyboard`,
`storage` or, for a hub's port, `hub port`, and the code that of the last
transfer or command the controller failed (0 for none). The `types_on_a_usb_keyboard`
scenario adds two `qemu-xhci` controllers and a `usb-kbd` on the second,
expects both driven, waits for `xhci keyboard port=` from the second, types
`get sys mem free` through the QEMU monitor, and expects `xhci first key`
and the shell's echo of the line.

Hubs are enumerated (five tiers, eight devices; the first keyboard found
is used): USB 2 hubs, and USB 3 hubs, which the driver reads through their
USB 3 hub descriptor and tells their depth (SET_HUB_DEPTH), the place their
port takes in the route string of the devices below them, and whose ports
get a warm reset, which also brings back a link left inactive. A device below a
USB 3 hub is addressed with the SuperSpeed speed id even when it runs
faster, since such a hub reports a faster port only in its extended port
status. No scenario runs a USB 3 hub, because QEMU's hub is USB 1.1; the
descriptor is tested on the host (`libs/hid`). Bulk-only
mass storage is probed: the driver reads its capacity and first sector, but
nothing mounts it yet. With `selftest` the driver also serves the stick's
reports zone ([Self-test](#self-test)), reading and writing it with SCSI
READ (10), WRITE (10) and SYNCHRONIZE CACHE (10) between keyboard events.
The `reads_usb_storage_behind_a_hub` scenario puts a keyboard and a disk
behind a hub and expects both.

Not done yet: mounting mass storage, other HID devices,
key repeat, and keyboards that only speak the report protocol.

## File system

`libs/fs` is our own file system (`adkfs` format 5, or 6 when sealed) on 512-byte blocks
with 48-bit block numbers in 64-bit fields (volumes up to 128 PiB), tested on the host. Block 0 holds the magic, the
size, the inode count, the journal length, the head of the orphan list and
the 128-bit key of the directory hash, then come the journal, the
free-block bitmap and the inode table (and on a sealed volume the tree of
tags), then the data. An inode takes 128 bytes and maps its
data with extents, five inline and the rest in chained extent blocks; a chain
that loops, or a volume that claims more blocks than its disk can read, is
corrupt. A directory is a hash trie of 16-way nodes over leaves of names up to 255 bytes,
indexed by SipHash-2-4 of the name under the volume's key (`files` draws it from `entropy`;
`Fs::format` uses an all-zero key); a leaf holding a name that could not
be created (empty, with `/`, white space or control characters, or `.` or
`..`) is corrupt. The root is inode 0. Listing reads a
directory's blocks through its extents, once each, so neither the size its
inode claims nor the links of its trie set the work, and extents that map more
blocks than that size or the volume holds mark the directory corrupt. A format 4
volume, whose hash had no key, still mounts and keeps hashing names with
unkeyed FNV-1a, so it stays readable by both releases; it is never converted
in place, and only new volumes get a key. Older formats are refused. Writing replaces the whole content, spread over several
transactions and swapped in atomically; writing at an offset extends or
changes part of a file; `rename` is atomic; removing a directory needs it
empty, and large removals survive a crash through an orphan list. A cache of
64 pages of 4 KiB keeps recent blocks: a miss reads the whole page in one disk
request (`Device::read_blocks`), a failed page read falls back to the one
block, and writes go through to the disk and update the cached page.

Every create, write and remove is one transaction. Its blocks are kept in
memory, then written to the journal, which is four descriptor blocks with the
target block numbers and a CRC-32 over the descriptor and the data, followed
by the data. A flush puts the journal on stable storage; only then are the
blocks written in place, and a second flush comes before the descriptor is
cleared. Between two flushes a disk with a write cache may land writes in any
order, torn or not at all, and the checksum turns away a journal that did not
land whole. Mounting replays a journal whose checksum matches and ignores any
other, so a power loss leaves either the old or the new state, and once the
first flush returns the new one; a sealed volume also checks the journal
against its superblock first, and turns away one changed or put back by hand
(below). Replaying flushes the blocks it wrote before
it clears the descriptor, and formatting flushes before and after it writes
the superblock. A transaction holds at most 253 blocks or the journal length,
whichever is smaller; on a sealed volume that count includes the tree path and
the superblock. An operation refused before it writes changes nothing on
disk. After a failed write or flush, the next read or change of the volume
first recovers it as a mount would: it drops what it holds in memory and
replays the journal, so the operation that failed (and answered `Device`)
lands whole or not at all, and the volume serves again once the disk does.
While the disk keeps failing, every read and change answers `Device` (see
Known debt). A sealed volume recovers only to the superblock in force before
that commit or the one it wrote: a disk that serves an older genuine volume
after a failed write is refused as corrupt until the next mount, so a write
error cannot roll the volume back.

A sealed volume (format 6, `Fs::format_sealed` and `Fs::mount_sealed`, in
`libs/fs/src/seal.rs`) also authenticates every block from the bitmap on with
a secret 256-bit key. A tree follows the inode table: each leaf holds 16-byte
tags of 32 blocks, BLAKE2b over a key prefix, the block number and the content, each
node above holds the tags of 32 nodes below, and the superblock holds the tag
of the top node, a generation, a boot epoch, a digest of the transaction that
wrote it and a tag of its own. A block that is changed, moved or put back to
an older version no longer matches its tag and reads as corrupt; a tag of
zeros marks a block never written, which reads as zeros, so formatting writes
only the blocks it fills. Every commit adds the changed tree path and the new
superblock to its transaction, so the tree changes with the blocks under the
same journal and flushes, and a transaction holds fewer data blocks. Mounting
replays a journal only when its superblock is genuine, its digest matches the
other blocks and it follows the superblock in force (or is the one in force,
when its own blocks had already landed), so an older journal put back is
ignored while block 0 is intact; its blocks must also come in order, each
once, as a commit writes them, and the key of the directory hash is taken from
the superblock replay installs. When block 0 itself fails its tag but keeps
its magic and the geometry of the journaled superblock, any genuine journal is
replayed, older ones included; damage to those fields stops the mount before
replay writes anything. This adds nothing to what the disk already allows:
an older journal holds a genuine superblock and every block of its commit,
so whoever keeps one can copy them home by hand, with block 0 intact and no
replay at all, and the volume mounts at that commit with its epoch. Nothing
on the disk outside block 0 records the generation, so no check of the disk
can tell such a state from the commit itself; only the boot counter bounds
it, as for a whole older copy ([Known debt](debt.md#known-debt)), and
`recovered` says that a journal was replayed, not that the volume is fresh.
Replay writes its blocks while the volume mounts, before `files` compares
its epoch with the boot counter, so a volume the counter then refuses is
left at the replayed commit; it was already out of step, and `files` serves
nothing from it.
A sealed volume needs a journal of at least twice the room its metadata and
tree paths take, so it cannot be formatted on a few hundred blocks. A whole
volume put back to an older state still mounts here: the boot epoch is there
for the TPM counter of `files` and `users` (below) to catch it. A block read
once is checked once: the page cache marks it until a write replaces it.
The page cache, 64 lines of eight blocks (256 KiB), is allocated whole
when the volume mounts, so reads allocate nothing and the cache holds the
same memory from the first read on.
Volumes of format 4 and 5 mount unauthenticated with `Fs::mount`, and
`Fs::mount_sealed` refuses them before writing anything, so an unsealed
volume cannot stand in for a sealed one.

The `files` process holds one lane to each block driver and a channel to the
shell. On a disk with a GPT that holds exactly one data partition, overlapping
no other ([installer](installer.md)), `files` serves that partition alone, and
otherwise the whole disk. When that disk also holds exactly one staging
partition, `files` serves it to `users`, and to no one else, over the `block`
protocol as a disk of its own (`adkos_serve::block::Window`), so `users`
reaches nothing outside it. It serves it while it waits for `users` to answer
for the volume too (`protocol::ask_beside`), as `users` reads what it staged
before it offers a reseal ([Secure Boot](secure-boot.md#enrolment)). It mounts
the first disk with a file system, and formats one only when the first sector
it serves starts with `adkos-scratch`, so a real disk is never written by
accident. It serves the `file` protocol of `idl/file.adl` over the [wire
format](wire.md): `list`, `get`, `new`, `new_directory`, `set`, `remove`,
`rename`, `write` and `map`, each with a path relative to `/file`. `list`
answers a page of at most twelve entries from a given index, and whether more
follow, so a directory of any size is listed in pages; a file lists as itself.
`get` answers up to 3 KiB of content from an offset, so larger files are read
in pieces. `write` takes an offset, at most the file's size, and up to 3 KiB
to write there, so larger files are written in pieces. `map` takes a handle to
shared memory the reader made, and so pays for, lent with the write right;
`files` writes the file into it through `fill`, as far as it fits, closes the
handle and answers with the file's size, so a reader whose memory was too
small asks again with enough (up to 1 MiB, 256 shared pages). The copy is a
snapshot: later writes do not change it. The shell forwards `map`, with the
handle, for files lent from `/file` only. A failure answers with the `Failure`
code of the file system error, which the shell prints by name; a request that
does not decode answers with a common status code, and `files` goes on
serving.

The boot scenarios attach a 1 MiB scratch disk next to the boot disk: both
block drivers must report and, once the scenario types the disk password,
`files` must mount the encrypted volume on it.

`files` also holds a channel to `users`. Paths whose first component is
`users` are served only to `users`, and `users` gets nothing else; any other
request answers `Denied`.

## Encrypted users and the TPM

`libs/crypto` is our own AES-256 (and XTS), Argon2id (one
lane), a one-block HKDF and
`seal`/`open` (AES-256-CTR, then HMAC-SHA-512 over the nonce and ciphertext
cut to 32 bytes, compared in constant time), with SHA-256 from `libcrux-sha2`,
BLAKE2b from `libcrux-blake2`, SHA-384 from `libs/sign` and HMAC (RFC 2104)
from `libcrux-hmac`, and P-256 ECDH from `libcrux-p256` ([audited code](dependencies.md)). Its tests check the published
vectors and values computed with Python's `cryptography` and `hashlib`.

After verifying the kernel and initrd, the loader extends PCR 12 with its
root public key (the key that signs the key list), through the firmware's TCG2 protocol when it
has one (`signing key measured into pcr 12`). Measuring the key instead of the
images keeps the seal valid across signed updates and key rotations; a new
root key, such as the one that added SLH-DSA, changes PCR 12, so secrets
sealed before it must be sealed again.

When the ACPI `TPM2` table names the FIFO interface (start method 6), or the
CRB interface (start method 7) with its control area in the register page,
the kernel hands the TPM registers at `0xfed40000` (locality 0, 4 KiB) to
`users` as an uncached register handle and tells it which interface in its
argument. When it names a CRB that the firmware starts through ACPI (start
method 2, or 8 for a CRB with a start method), as AMD's firmware TPMs do,
the control area may lie anywhere, without locality registers in front of
it, and the command and response buffers in other pages. The kernel reads
the buffers' addresses and sizes from the control area at boot and hands
their pages to `users` as two more register handles, only when the control
area fits in one page, each buffer holds a response header and spans at
most four pages below the addresses a page table entry holds, and every
page lies outside the memory map or in memory it marks reserved or ACPI
non-volatile, never memory the kernel or the firmware's runtime services
use, and clear of the kernel's own registers and the framebuffer; a
standard CRB's buffers must stay in its register page, which `users` checks
after taking its locality. A standard CRB's locality counts as taken when
its status register says granted, or when its state register is valid and
shows locality 0 assigned and active, which is all some firmware TPMs
show; otherwise opening it fails as `locality-invalid`,
`locality-unassigned` or `locality-other`, named for the part of the state
that is missing. Such a TPM is not started with the ACPI `_DSM` method, which
needs an AML interpreter: `users` writes the start register and waits for
it to clear, as AMD's `_DSM` does, and skips the locality, ready and idle
requests. `users` drives the TIS FIFO with byte accesses and burst counts,
or the CRB command buffer, through the transport in `adkos_user::tpm` (the
`keeps_users_sealed_with_a_crb_tpm` scenario boots with a CRB TPM that has
only the SHA-256 bank, expects a seal with `bank=sha256 aes=256`, and checks
both protection classes and recovery), and builds TPM 2.0 commands with
`libs/tpm` (tested against the specification encoding and, during
development, against swtpm). The machine secret is 32 random
bytes, kernel entropy mixed with `GetRandom`, sealed under an ECC P-256
storage primary as a keyed-hash object whose only authorization is a
`PolicyPCR` on PCRs 4, 7 and 12 at their values when sealed, PCR 14 as the
loader will measure the release index, PCR 13 at its reset value or, on a
disk installed in another mode, `no-iommu` or `unproven-tpm`, as the
loader leaves it with that mode's mark alone (computed, never read back; see
[modes](installer.md#modes)), and PCR 15 at its reset value, then `PolicyNV` on the release index and `PolicyAuthValue`. The firmware measures every UEFI application it
starts into PCR 4 before running it, so the seal holds only for the loader
that made it: any other system, booted from the ESP or a USB stick, has its
own loader in PCR 4 before it can run a single instruction, and extending
PCR 12 with the public root key no longer releases the secret. PCR 7 holds
the Secure Boot state, its key databases and the keys that let each image
run, so turning Secure Boot on or off, or changing its keys, also keeps the
secret. The loader extends PCR 13 with the SHA-512 of `\adkos\cmdline` when it
holds more than ASCII whitespace (`boot options measured into pcr 13`), and
stops if the firmware refuses the measurement, so a boot with options,
even with the right loader, does not release it either; `users` checks PCR
13 before it asks, and says `tpm changed, type the recovery code` rather than
offering to seal the disk again, and it refuses to seal during such a boot.
A boot whose measured mode differs from the one the volume header records
is answered the same way as one with options.
It extends PCR 13 with `adkos install image` too when the slot it boots lies
on a disk without a data partition (`install image measured into pcr 13`),
so install mode never runs with the secret's PCRs, even on an installed disk
whose data partition entry was removed, and with `adkos-mode-no-iommu` or
`adkos-mode-unproven-tpm` on a disk installed in that mode (`mode no-iommu
measured into pcr 13`, `mode unproven-tpm measured into pcr 13`; see
[modes](installer.md#modes)), so a disk's secret is never released to
another mode. A data partition naming no known mode stops
the boot.
The loader also extends PCR 14 with the TPM's release index (see
[signed images](#signed-images)). The seal binds PCR 14 as the loader will
extend it with the values `users` writes to the index when it seals, and
requires the index to hold exactly those values (`PolicyNV`), so `users`
reads the index before it unseals. When the loader enforced higher values
(an update raised them), `users` seals the machine secret again as the
disk opens, has `files` store that header, and raises the index once the
volume is mounted (`users release raised keys=1 floor=1`); the
`keeps_users_sealed_with_a_crb_tpm` scenario signs a release with floor 1,
expects that line, and expects the disk to open with the TPM on the next
boot. That seal opens under either the values the index holds or the
raised ones (`PolicyOR`, see [TPM hardening](tpm.md#rollback)), so a raise
cut short after `files` stored the header still opens with the password
alone, and the raise is done again; the same scenario then signs a release
with floor 2, stops the machine as soon as `files replaced the volume
header`, and expects the next boot to open with the password and raise the
index, and the boot after to open with the raised values. That boot seals
the header again to the raised values alone, so the previous release reads
it, and the scenario expects `files` to replace the header once more, and
not on the boot after. adkos boots without shim, which uses PCR 14 for its
own keys.
`users` also refuses to seal when PCR 4 or 12 is still zero, as on firmware
that measured nothing: another system could reach the same values. A new
loader, or firmware that starts other applications before it, changes PCR
4, and a firmware update of the Secure Boot databases changes PCR 7; the
TPM then refuses the secret, and the shell asks for the disk recovery code
on every boot, which opens the disk and leaves the accounts unavailable,
until an update seals to the new loader. This relies on the firmware
measuring each application it starts, as the TCG PC client profile requires.
The `keeps_users_encrypted_with_a_tpm` scenario boots the sealed disk with a
loader whose PE time stamp differs and expects `tpm changed, type the
recovery code`, then with the boot option `unused` and expects `boot options
keep the tpm secret: remove them or type the recovery code`, then with
options that are only whitespace and expects the disk to open.
After unsealing it, `users` extends PCR 15 and checks that a second unseal
fails, so no later program can get the secret before a reboot. Without a TPM
the machine secret is zero and only the password protects the keys.

When `users` seals the disk to a TPM that does not hold its key yet, at
setup or when the disk is sealed again to a new or cleared TPM, it creates
the machine's [Secure Boot](secure-boot.md) key: an RSA-2048 key that signs
with RSASSA and SHA-256, under the storage primary of the seal's profile,
whose only authorization is a value derived from the volume key
(`derive(volume key, "adkos secure boot")`) and which does not
count towards the TPM's lockout. The value is stored nowhere: `users` holds
the volume key at setup, at a reseal and when it opens the disk, and keeps
only the derived value. With it, `users` defines the TPM's release index
again, written only with this key, writes the key list version and floor the
loader enforced (read from `/sys/release`), and then seals. The volume
header keeps the key's blob, pinned to that primary as a sealed blob is,
beside the name of the writer it records and under the same MAC, so the key
cannot be lost apart from the seal that needs it. The TPM also keeps the key
as a persistent object at `0x8102ad01`: on every boot `users` reads its
public area, and when the name it hashes to is the writer's it raises the
release index, signs and certifies with that object without the blob;
otherwise it loads the blob and makes it persistent again, and a TPM that
refuses (`users secure boot key not persistent reason=...`) is used with
the blob alone ([rollback](tpm.md#rollback)). A header that records a writer but not its
blob is of an older format and is refused (`users unavailable
reason=older disk format: install again`). A reseal with the recovery code keeps that key
when the TPM's storage primary is still the one the old seal pins and the
TPM holds the release index written with the key the header records: it
reads the index through an HMAC session salted to that primary, seals the
new machine secret to the values the index holds and records the same key
in the new header. A changed primary (a new or cleared TPM), a missing index
or a read the TPM refuses as for another writer gets a new key; any other
failure, such as a busy TPM, fails the reseal, which the next boot tries
again. `users` prints a
fingerprint of it, the first eight bytes of the SHA-256 of its modulus
(`users secure boot key 0123456789abcdef certified`), and the TPM scenarios
check that it stays the same on the same TPM and changes with a new one.
When `/users/.secure-boot-certificate` does not hold this key's self-signed
certificate yet ([Secure Boot](secure-boot.md)), the key signs one
(`TPM2_Sign` through a salted HMAC session, as the release index is
written; the signature is taken only with the TPM's HMAC over its answer)
and `users` keeps it there; a new key gets a new certificate. A kept
certificate is checked to be byte for byte this key's, not its signature,
since only `users` writes the authenticated volume. The key also signs the
loader and the `PK`, `KEK` and `db` writes of
[enrolment](secure-boot.md#enrolment), and nothing else. A TPM may take many seconds to make an
RSA key; it happens at setup and when the disk is sealed to a new or
cleared TPM.

Each sealed blob records a profile: the hash of its PCR bank, policy, session
and names, and the AES key size of the storage primary that wraps it. When
sealing, `users` asks the TPM for its allocated banks (`GetCapability`) and
takes SHA-384 when a SHA-384 bank holds PCRs 4, 7, 12, 13, 14 and 15 and the loader's
measurement reached it (PCR 12 is not zero there), otherwise SHA-256, which
is all many PC TPMs allocate. The loader needs no choice of its own: it
measures through the firmware's `HashLogExtendEvent`, which extends every
active bank. The policy digest, the sealed object's and the primary's name
algorithm, the session's salt (`KDFe`), key, HMACs and XOR mask (`KDFa`) all
use that hash. The primary wraps with AES-256-CFB when `TestParms` accepts it;
otherwise `users` keeps AES-128-CFB, which the TPM 2.0 PC profile requires
of every TPM. The principle allows it because the key is fixed by the
hardware and is never the only guard: the sealed secret is one factor of each
disk slot and account, next to a password through Argon2id. `users` prints
the choice on the console (`users sealed bank=sha384 aes=256`, or `aes=128`).
On release `users` takes the profile from the blob and never asks the TPM
again, so a device that answers for the TPM on a later boot cannot steer the
release to a weaker bank or key. Changing the profile in the blob does not
help either: the primary it names has another name than the one pinned, and
the TPM checks the sealed object's policy digest and its parent's key. Only
the first seal follows the TPM's answers, and a device answering for the TPM
at that moment can offer a primary of its own and read the new secret
(below). PCR 15 is capped in
every bank among SHA-256 and SHA-384 that holds those five PCRs. The
session's nonces are as long as its hash's digest. The boot counter's NV
index keeps its SHA-256 name: it guards no secret, and changing it would
refuse counters already defined. `users` reads it through a salted HMAC
session to the primary the seal pins, after checking that primary's name,
and keeps the value only when the answer's HMAC proves it came from the TPM,
so a device answering for the TPM cannot give an older value without the
machine secret (which an active attacker on the bus can still unseal, see
[TPM hardening](tpm.md#the-tpm-bus)).

The secret crosses the bus encrypted. `users` unseals through a policy session
salted with an ephemeral P-256 ECDH share against the storage primary
(`KDFe`, then the session key by `KDFa`), with the encrypt attribute set, so
the TPM masks its answer with a `KDFa` stream over the session key and both
nonces (XOR parameter encryption, which the TPM 2.0 library recommends; a TPM
without it refuses the session and the volume stays closed). The policy
also requires `PolicyAuthValue`, so the TPM checks an HMAC of the unseal
command under the session key, which covers the request to encrypt, and
`users` checks the HMAC of the answer before decrypting it. When sealing,
`users` appends the primary's name to the blob; before every unseal it refuses
a blob without one or a primary whose name differs, so a device on the bus
cannot stand in for the TPM's key. This closes passive sniffing of the bus and
a device that answers for the TPM.

The sealed object also has an auth value: a key derived from the disk
secret (the password, or a server's secret), which `PolicyAuthValue`
requires. `users` proves it by the HMAC of the unseal command, keyed with
the session key and the auth value, so it never crosses the bus, and asks
the TPM for the machine secret only once the secret is typed at the disk
prompt; until then it checks only what it can without it (the boot has no
options, and the TPM's primary is the pinned one). An active attacker on the
bus of a discrete TPM, who can send commands of their own, therefore needs
the disk secret too, and each wrong guess counts towards the TPM's
dictionary-attack lockout (`TPM_RC_AUTH_FAIL`, which the shell shows as a
wrong password). Each time it seals or releases, `users` checks that lockout:
while the lockout hierarchy has no auth value, it sets the limit to 32 wrong
values, one forgiven every ten minutes of TPM uptime, then gives the
hierarchy a random auth value and forgets it (until the final volume keeps
it, [the TPM's lockout auth](volume.md#the-tpms-lockout-auth)), taking the change as done only
with the TPM's HMAC over its answer, so no one can reset the count or raise
the limits (`users lockout open reason=...` when that fails); a TPM whose
lockout hierarchy already has an auth value keeps its own limits. The auth
value keys the HMAC without its trailing zero bytes, as the TPM uses it. A TPM that was not
shut down in order counts its next boot as one wrong value, which the limit
leaves room for. `users` sends a command again when the TPM answers
`TPM_RC_RETRY`, as it may while it records a failure. A recovery code typed
at the disk prompt opens its slot without the TPM, so on that boot the
machine secret stays sealed and the accounts unavailable (`users
unavailable reason=opened by recovery code`). A volume header made before the
installer, whose seal has no auth value or no release index, does not
record the release index's writer, or holds a boot record of one digest of
PCRs 4 and 7, is refused and left as it is (`users unavailable
reason=older disk format: install again`): it is not converted in place, as
[names](naming.md) asks of every format, and the machine is installed again
([installer](installer.md#disks-made-before-the-installer)). A seal that
does not parse is refused as a corrupt seal; the disk still opens with its
recovery code (the shell asks for it as for a changed TPM, `tpm changed,
type the recovery code`), and its accounts, bound to the machine secret it
held, stay unavailable (`users unavailable reason=corrupt seal`). The session's ECDH
secret comes from the kernel's generator, which without `RDSEED` and `RDRAND`
waits for timing jitter (see Clock and entropy). Sealing goes through a
salted HMAC session of the same kind with the decrypt attribute, so the new
secret, the first parameter of `TPM2_Create`, crosses the bus masked with a
`KDFa` stream over the session key and both nonces; the HMAC authorizes the
primary's empty auth value, and `users` keeps the created object only when the
answer's HMAC proves it came from the TPM. The Secure Boot key's auth value is
sent the same way. A passive probe on the bus therefore sees neither; a device
answering for the TPM when the primary is first created still can (the TPM
bus row of [Known debt](debt.md#known-debt)). The design for the rest of the
bus and for rollback is in [TPM hardening](tpm.md).

P-256 is classical cryptography, which the [principles](FOUNDATIONS.md#principles) treat as
broken and accept only as an extra layer beside a post-quantum one: the salted
session is such a layer, against probes on the bus, and not what keeps the
disk safe. That guarantee comes from the disk key's slots, below: none opens
with the TPM alone, so the disk needs a secret typed at boot as well.

Volume key slots (`libs/vault`, `volume`; the format that replaces them is
designed in [the final volume](volume.md)): a header
lists up to eight slots, each wrapping the same 512-bit volume key under one
factor, so factors can be added or removed without encrypting the volume
again. A slot is a kind, a version, a length and its payload; the kinds are a
PIN with the TPM secret, a PIN on a machine without a TPM and the recovery
code (which works without the TPM), and two reserved for later, a network key
combined with the TPM secret and an escrow to an organization's key, which
opens the volume and never an account, since no account key is derived from
the volume key. No kind
opens with the TPM alone, PINs need eight characters with letters and digits,
and each factor goes through Argon2id outside the TPM, so a TPM whose attempt
limit is bypassed still leaves an offline search. Kinds fix their algorithms
in code and the caller gives the Argon2id cost, so the header names no
parameter an attacker could weaken, and an HMAC-SHA512 under a key derived
from the volume key covers the whole header: a changed, added or removed slot
opens nothing. An older header of the same volume still verifies, so removing
a slot does not revoke a factor from someone who kept a copy of that header;
only a new volume key does. Slots of an unknown kind or version are skipped,
so a later kind, such as one for a post-quantum TPM, needs no new format.

`files` asks `users` for the volume key before mounting, with one call of the
`volume` protocol of `idl/volume.adl` (`new` or `open`, then
`advance` after an `open` checked against the boot counter, below). `users`
owns the volume header and `files` stores it without reading it: one byte
naming what sealed the machine secret (0 for nothing, on a machine without a
TPM, whose blob is then empty; 1 for a TPM 2.0), the length of the sealed
blob (two bytes, little-endian), the blob and the slot header
(`volume::pack` and `volume::unpack`), at most `MAX_HEADER`, 3072 bytes. An
unknown sealer, 0 with a blob or 1 without one is refused, and a sealing
mechanism of another architecture (such as s390x Secure Execution) takes a new value
without a new format. Eight PIN or recovery slots take 1103 bytes and a
sealed blob at most 498, which leaves room for a network slot of about 1.2 KB
in place of one of them; the eight-slot limit is the slot header's own. So
`new` answers the key, the header and the epoch, and `open` takes the header.

- a disk whose first sector starts with `adkos-scratch` is formatted
  encrypted: `users` makes and seals a new machine secret, draws a random
  volume key and builds a header with two slots, one for the disk secret
  (with the TPM secret, or alone without a TPM) and one for a recovery code;
  `files` writes the header area (`adkos-crypt4`, `libs/vault`'s `area`):
  two copies of eight sectors (4 KiB each, enough for `MAX_HEADER`), each
  with the magic, a NUL, a generation (four bytes), the header's length (two
  bytes), the header and a SHA-384 checksum of all that. A new disk gets
  both copies at generation 0, the second first, so a power loss leaves
  either the scratch magic, which formats it again, or a whole copy. A
  reader takes the copy with the highest generation among those whose
  checksum holds, so a header will be replaced by writing over the older
  copy alone and survive a power loss in the middle of the write; a disk
  whose first copy is damaged is found by its second. The file system
  lives from sector 16 on, every block encrypted with AES-256-XTS under
  the volume key, with the block number as the tweak, and the volume is
  sealed (format 6) under a second key derived from that one;
- an encrypted disk is opened by sending the newest whole copy of the header
  to `users`, which answers the key once a secret typed at the
  shell opens one of its slots, and mounts only if it is sealed, so an
  encrypted volume of format 5 or older is refused rather than read
  unauthenticated;
- a disk in an older format is refused (`files refused an encrypted volume
  of an older format`) and left as it is, to be installed again:
  `adkos-crypt3`, whose volume header does not name its sealer,
  `adkos-crypt2`, with one copy of the header, and the first, `adkos-crypt`,
  whose key came from the TPM alone. Each magic ends with a NUL, so none is
  a prefix of another;
- any other disk, a plain `adkfs` volume included, is skipped: every volume
  is encrypted, so a disk swapped in, or a block driver that forges one,
  cannot stand in for the encrypted disk. When no disk holds a volume,
  `files` prints `files found no file system` and ends, which closes its
  channel to `users`; `users` then leaves the disk closed (`users
  unavailable reason=no storage`);
- a volume that does not open once its key is asked for ends `files` the
  same way, after one line that says why: it is damaged (`files cannot
  mount the volume: it is damaged`), the disk failed to read or write it,
  `users` refused the key, the disk could not be formatted, or the boot
  counter could not be recorded or moved. `users` opens the disk only
  once `files` serves the volume, so the shell answers the secret with
  `error: no storage: the files service has ended; its last line says why`,
  never `disk open`, and every later file command with that same line.

While `files` waits for its answer, `users` serves the shell, which asks
`disk` (`idl/account.adl`) once before it prints `shell ready`: `open` and
`failed` need nothing.

- `new`: the shell prints `new disk: type the first user's name`, the same
  on every machine, and refuses an empty one. The person types a name and a
  password, twice; the password is the disk secret (one secret, as FileVault does)
  and must pass `volume::strong_pin` (eight characters with letters and
  digits), and `setup` creates that first account with it, already claimed since
  its own user typed the password, so the shell prints the account's recovery key
  and the disk recovery code, both shown only then. `users` also sets up a
  server, with an empty name: it makes a random 256-bit disk secret and
  creates no account; the shell does not offer it, which the advanced
  install will, with a disk PIN apart from the first user's password
  ([installer](installer.md#the-installer)).
- `locked`: the shell prints `disk locked: type its password or recovery
  code` and sends what is typed with `start`. `users` tries the PIN slot with
  the TPM's secret, which it released when `files` asked, and, when the text
  parses as a recovery code, the recovery slot; a server's secret is typed
  the same way, in either case. A wrong secret answers `wrong password` and
  the shell asks again; after three wrong attempts each one waits, doubling
  from a second up to an hour, as account passwords do, counted in memory
  since the disk is not open yet. When the TPM refuses the secret because it
  changed (a new or cleared TPM, whose primary has another name, or whose
  PCRs no longer match), the disk is in the current format and this boot is
  the one the seal recorded, `start` answers `reseal` to whatever is typed.
  Each seal records the bank and the values of PCRs 4 and 7 in the header,
  authenticated with the volume key; `users` compares them with the current
  values before it offers, and again after the recovery code opens the key,
  so a new loader, other firmware or a forged record never leads to a new
  seal. The one exception is the first boot after enrolling the machine's
  own Secure Boot key: PCR 4 must still match, and the TPM-checked event
  log must show Secure Boot on with that key's certificate as `PK`
  ([Secure Boot](secure-boot.md#enrolment)). A record made before PCR 4 was
  kept apart has another length and never matches. The shell
  then asks for the disk recovery code (`tpm changed: type the disk recovery
  code; each user then needs their recovery key`) and a new disk password,
  twice, refusing an empty one, and sends them with `reseal`. `users` opens
  the recovery slot (a wrong code counts as a wrong disk secret), seals a new
  machine secret to the TPM, builds a header with the same volume key, a slot
  for the new password (or, for an empty one, a new server secret)
  with that secret, and the recovery slot, and answers `open` with it. The
  old password's slot is dropped, since it needs the old secret. When the TPM
  still holds the boot counter, the volume is checked against it as on any
  boot, so an older copy of the disk is refused; only a TPM without one, a
  new or cleared TPM, defines a new counter, and the volume adopts its value
  (`adopt`). `files` mounts the volume, records the adopted epoch, then
  writes the header over the older copy of the header area (`files replaced
  the volume header`), so a power loss before it leaves the old header,
  which is sealed again on the next boot; a header it cannot write refuses
  the disk for that boot. The shell prints `disk open and sealed again`. A
  seal that is corrupt or from an earlier release, or a disk in the previous
  format, which cannot take a new header, is not sealed again: the shell
  prints `tpm changed, type the recovery code`, the recovery code opens the
  disk unchecked against the boot counter, and the accounts stay unavailable
  (`users unavailable reason=...`), as before. So whoever can write the disk
  cannot make its owner seal it again and drop every account's binding.

  Each account records a tag of the machine secret it is bound to (`machine`
  in its directory, a key derived from the secret, which reveals nothing of
  it), and its recovery key wraps its key alone, without the machine secret:
  a recovery key is 160 random bits, so the machine secret adds nothing
  against guessing it offline. An account whose tag names another machine
  secret answers `tpm changed, type the recovery code` to its password, and
  `recover` with its recovery key binds it to the new secret with a new
  password. Accounts made before accounts recorded their tag keep a
  recovery key bound to the old secret, and are lost when it changes.
- `failed`: the disk could not be set up or opened (a refused volume, a TPM
  error); the shell goes on without it. When `files` refuses a volume that
  `users` opened before the boot counter moves (out of step, or not
  sealed), it ends without sending `advance`, which closes its channel and
  ends the wait of `users`, so neither waits for the other.

Recovery codes and a server's secret are 32 random bytes shown as eight
groups of eight lowercase hex digits, each followed by a check digit (Luhn
mod 16 over the group, which catches any one wrong digit and any two swapped
neighbours but `0` and `f`), joined by `-`: 79 characters. `volume::parse_code`
accepts either case and refuses a code whose groups do not check; the
recovery slot wraps the 32 bytes, so the code opens it however it is typed.
Users created later get no disk slot, and changing the first user's password
does not change the disk password ([Known debt](debt.md#known-debt)).

With a TPM, a sealed volume is also checked against a boot counter, so a
whole copy of the disk put back from an earlier boot is refused. `users`
keeps the counter at NV index `0x0180ad00`, defined under the owner
hierarchy (with its empty password) when a volume is created: a TPM counter
only grows, is read and moved with the index's empty password, and is never
orderly, so a power loss cannot make it jump. Before using the index `users`
reads its public area and refuses one with other attributes, which someone
could have defined in its place; an index deleted and defined again starts
above every value the old one held. `new` and `open` answer the counter's
value (0 without a TPM), and a new volume records it as its epoch. On `open`,
`files` refuses a volume whose epoch is neither the counter nor one more
(`files refused a volume out of step with the boot counter`), records one more if
it is not there yet, and only then asks `users` to `advance` the counter to
it, so a power loss between the two leaves a volume one ahead, which the next
boot accepts. A copy taken during one boot still mounts at the next boot,
and not after it: the counter moves once per boot, not once per write.

The shell talks to `users` over the `account` protocol of `idl/account.adl`,
whose failures are a typed code that the shell prints as a short reason
(`wrong password`, `locked`, `not found`), while `users` keeps the detailed
one to itself:
`new user <name>`, `unlock user <name>`, `lock user <name>`, `set user
<name> password`, `unlock user <name> recovery`, `new user <name> recovery`
(a new recovery key, proved by the password, replacing the old one) and
`rm user <name>`, which asks for the name typed back first (the first
spelling, `do /user/<name> create` and so on, still runs with a note),
`set /user/<name>/<file> <text>` (class "only while unlocked": unreadable
after `lock`), `set --keep /user/<name>/<file> <text>` (class "after first
unlock": its key stays in `users` until the user is removed or the system
restarts, for background work, which has no reader yet) and `get
/user/<name>/<file>`. Unlocking (and `recover` and `claim`, which unlock)
answers a session: a new channel to `users` on which alone that user's files
are read and written, by item name and with no user name, so who asks is the
handle, not text anyone can type. The shell keeps one session at a time:
unlocking another user, `lock` or removing the user closes it, and `users`
then wipes that user's "only while unlocked" key. A file of any other user
answers `locked`, whatever its class. The keys held and the sealing of
files live in `adkos_vault::keyring` and `adkos_vault::items`, apart from the
service's system calls, so host tests check them. Setting up the disk leaves the first
user locked. Secrets never go on the command line: after
`unlock`, `password` or `recover` the shell asks for the password, the old
one or the recovery key, and every new password is asked for twice and
refused when the two differ. Nothing typed at these prompts is echoed, and a
`do` on a user is echoed only up to its action, so a password typed after it,
or in its place, by mistake is not shown. `create` takes the owner's proof
and nothing else: `users` makes the account with no password and no key,
only a `pending` record that wraps a throwaway key under a one-use code
(with the machine secret, as a password is), and the shell prints that
code once (`first unlock code`). The owner gives it to the user, who types
it at their first `unlock`; `users` answers `first unlock`, the shell asks
the user for their own password, twice, and `claim` makes the account's
key, wraps it under that password and a new recovery key, removes the
`pending` record and unlocks. The shell prints that recovery key once, to
the user alone, so the owner who created the account can neither open it
nor read what it seals, and the one-use code opens nothing afterwards.
Each of the three records that wrap an account's key (`key`, `recovery`,
`pending`) starts with a format version byte (1), and its wrapping key is
derived from the account's name and the record's kind
(`<name>/<kind>/1`), so a copy of one record put in place of another, or
under another account, opens nothing; a record of another version or size,
as a cut write leaves it, answers `tampered` before any password is tried
and counts no attempt (`adkos_vault::account`).
`recover` uses the recovery key to set a new password. Every boot scenario without a TPM that mounts the scratch disk types its
password and
expects `users ok tpm=no`; the
`keeps_users_encrypted_with_a_tpm` scenario (skipped without swtpm and
`swtpm_setup`, except in
CI, where every skipped scenario fails the run) attaches a
`tpm-tis` backed by swtpm with SHA-256 and SHA-384 banks (allocated by
`swtpm_setup` when the TPM is new) and boots one installed disk
([installer](installer.md)) in place of the ESP drive and scratch disk: the
ESP image, base slot A holding the base and confirmed, an empty slot B, an
empty staging partition and a blank data partition. A kept disk gets the ESP
and base slot of the ESP directory again before each boot, so a scenario
changes what boots as it did with the ESP drive. The scenario expects the
measurement and a seal with `bank=sha384 aes=256`,
answers the first boot's questions (a weak password is refused, then the
first user is created with a strong one), expects an encrypted format and
`users ok tpm=yes`, stores a note,
locks, fails with a wrong password, unlocks, reads the note back, checks that
the shell cannot read `/file/users`, hits the attempt limit, changes the
password and unlocks with the new one, and checks that neither the note, the
file system magic, the names, the passwords nor the disk recovery code reach
the disk, nor the passwords the console, in clear text. It then boots the
same disk again, where a wrong disk password is refused and the right one
opens it, puts back a copy taken before that boot and expects the boot
counter to refuse it, and boots with a new TPM (`reseals_to_a_new_tpm`),
where the password is answered by the recovery prompt, which refuses the
old password, the recovery code and a new password seal the disk to the new
TPM, the account `dan`, made in the
boot before, answers `tpm changed` until his recovery key binds it, and the
next boot opens with the new password and unlocks `dan` with his. `users` creates each user's attempt counter with the user, records
each attempt before it checks the password, and refuses the attempt when the
counter cannot be written; `throttles_passwords_on_a_full_volume` fills the
volume and still expects the attempt limit, and the right password afterwards.
The time of the last failure is kept in memory for the last eight accounts
that failed. Every other account waits from the latest time dropped from
that list, or from the start of `users`, so failing on other accounts or
restarting `users` never cuts a wait short (`adkos_vault::attempts`). This
order lives in `adkos_vault::account`, apart from the service's system
calls, so host tests check it on files in memory.

### Sessions, the powerbox and confirmations

The shell is the session: it holds the only channels to `files` and `users`,
and every program it starts gets just the console and a channel back to the
shell (handle 1). `run <program> [number] with <path>` is the powerbox: the
person picks one file under `/file` or `/user/<name>`, and the shell answers
`get`, `set` and `write` from that child (`file` requests with an empty path)
for that file only, and `map` too for a file under `/file`; for a file under
`/user/<name>` it turns them into the `account` calls `get`, `set` and `write`
on that user's session, only while it is the one unlocked, and `users` opens
the sealed file, writes at the offset (at most its size, at most 256 bytes in
all) and seals it again in the same class; any request that names a path, or
comes from a child given no file,
answers `Denied`. `shout`, an allowed test program of the scenarios build, tries another path, then
reads its file, writes it back in capitals and appends `!` with `write_at`; the boot scenarios run it on
`/file/shout.txt`, and the TPM scenario on an encrypted note.

Creating and removing a user need a proof that `users` checks, not the
shell: creating one takes the disk password or the disk recovery code (the
machine's owner), and removing one also takes that user's own password. A
server's disk secret, typed at every boot, is not enough. The shell asks
for the proof without echoing it, reading it straight from the key channel, which only the keyboard
and serial drivers can write. Wrong proofs are delayed like wrong passwords,
and `users` logs each proof it checks as `users create|remove <name> proof
accepted` or `refused reason=...`. `rm user <name>` deletes the user's files, key
and counter and frees their blocks, which stay encrypted, and `rm /user/<name>/<file>` erases one
file of the user unlocked.

Not done yet: disk slots for users created after the first, disk secrets
that can be changed, a recovery
key that can be printed or replaced, per-user sessions outside the shell, a graphical picker, and Adiantum for CPUs without AES instructions. A killed `users`
is not restarted, so its accounts stay closed until a reboot.

## Network

For the first legacy virtio network device (`1af4:1000`) the kernel claims
its I/O BAR and starts a `net` process with the ports, a DMA handle and the
console; behind an IOMMU it gets DMA only in test mode (see [bus
mastering](#drivers-in-user-space)), where `uses_the_network_in_test_mode`
runs the network checks below. `net` reads the MAC address from the device, posts 16 receive
buffers of 2 KiB and sends one frame at a time; both queues are polled. The
virtqueue code (`adkos_user::virtio`) is shared with `block`.

`libs/net` is our own stack, tested on the host. It checks every length and
checksum before it trusts a byte, and drops IPv4 fragments.

- **DHCP.** Discover, offer, request and acknowledgement; a refusal starts
  again. The discover is resent while there is no lease. `net` sends the
  first one only once a program sends it a request (`echo` listening, the
  shell's first network command), or at once in test mode, where `xhci`'s
  and `net`'s argument carries a test-mode bit above the interrupt count; a
  machine nobody uses the network on sends nothing at all, not even its
  card's address: until then `net` drops every frame it receives, and a
  name lookup waits for the lease instead of failing.
- **ARP.** Answers requests for the leased address and resolves the router.
- **ICMP.** Answers echo requests.
- **UDP.** A bound port keeps up to four waiting datagrams; anything else is
  dropped. Sending looks up the next hop (the address itself inside the
  subnet, otherwise the router) in a small neighbor cache learned from ARP and
  incoming packets, and sends an ARP request first when it is missing.
- **TCP.** Listening ports queue up to four connections not yet accepted;
  each owner accepts or opens only as many connections, and binds or listens
  on only as many ports, as its grant allows. A grant is set by whoever lends the channel with `OPEN`,
  taken out of the lender's own and returned when the channel closes. An outgoing connection takes a random port from 49152 up, sends SYN
  (again after one second, up to eight times), and is established by a
  SYN-ACK that acknowledges it; a reset that does so refuses it. Each has a
  16 KiB receive buffer (the advertised window) and a 16 KiB send buffer on
  the heap.
  The stack acknowledges in-order data, answers out-of-order or duplicate
  segments with the expected sequence number, and sends a window update when
  reading opens room for a full segment. Either side may close first. Unacked
  data, SYN and FIN are sent again after one second, up to eight times, and
  then the connection is dropped. Segments for unknown connections get a
  reset, and a reset only counts when its sequence number is the expected one.
- **DNS.** Names of up to 253 bytes resolve to an IPv4 address (A records)
  through the server the DHCP lease names, which `set /net/dns` can replace.

**Sockets.** `net` serves the socket protocol of `idl/socket.adl` to any
program the shell hands a network channel, one request and one answer at a
time, keeps the level each channel's first request fixes (`hello` or the
first level), and answers bad requests and a late `hello` instead of stopping. A program
opens a lane on that channel (`app::Network`) so payloads skip the kernel; the
lane carries every call but `open` and `network`, which lend channels, while
the shell's own calls stay on the channel: `listen`, `accept`, `connect`,
`read`, `write`, `writable` and `close` for TCP, `bind`, `receive_from` and
`send_to` for UDP, and `resolve` and `server` for names. Failures are typed
(`refused`, `closed`, `unreachable`, `not_found`, `timed_out`). Every port and
connection belongs to the client that claimed or opened it: another client
cannot listen or bind on the same port, accept on it, or read, write or close
the connection, and gets the same answer as for one that does not exist. A
connection is named by its slot and a generation number, so a stale name never
reaches a newer connection. Nothing is pushed to the client: it asks, and an
empty answer means nothing is waiting yet; `connect`, `read`, `writable` and
`resolve` take a patience in milliseconds (at most 30 s) and `net` answers them
once something happens or the patience runs out. `net` serves at most 16
programs at once besides the shell and `echo`: past them, `open` is refused at
once, and a program whose lane `net` cannot map (memory too small for the
rings, or `net`'s own budget or mappings spent) has its channel closed, so a
call on it fails with `closed` instead of waiting. A program that ends gives
its slot and its lane's mapping back.

The `echo` program, started only with the `echo` boot option, is a test
client: it listens on TCP and UDP port 7 and sends every byte back. A normal
boot starts no listener. `net` ends a client whose channel has no other end,
so it serves only the shell when `echo` is not started. `net` reports `net ok
mac=... ip=... mask=... router=...`, then the router's MAC, and logs every TCP
connection it accepts and closes. The boot scenarios set `echo` and attach a
QEMU user network that forwards a host UDP and a host TCP port to port 7.
They expect the lease, the router, an echoed datagram, and 100 000 bytes sent
over TCP to come back intact before the connection closes. Then the shell runs
`do /net/tcp/10.0.2.2:<port> send hola adkos` against a TCP server on the
host: the host must receive the line, and the shell must print the host's
answer. The same command to a closed host port must end with `error:
PeerClosed`. The self-test scenario sets no `echo` and checks that a datagram
to port 7 gets no answer.

Timeouts use the `clock` call (one second before a retransmission, two
seconds between DHCP discovers), and DHCP transaction ids and initial
sequence numbers come from `entropy`.

Not done yet: interrupts instead of polling, the peer's receive window,
round-trip estimates, lease renewal, and other network cards.

`cargo xtask bench net` measures this path from the host, so that a change
to `net` or to its driver can be set against what there was before. It boots
the system in test mode with `echo` and runs five measures against port 7,
five seconds each unless `--seconds` says otherwise, and prints one line for
each:

- `net-udp-rtt-ns`: datagrams of 64 bytes sent one at a time, each after the
  answer to the one before: how many answers came (`count`), the median, the
  99th and 99.9th percentiles and the longest round trip, and how many
  answers did not come within half a second (`lost`), which the times leave
  out.
- `net-tcp-rr-per-second`: one-byte requests on one connection, each after
  the answer to the one before.
- `net-tcp-kbit-per-second`: one connection written as fast as it takes, by
  what comes back.
- `net-udp-rtt-loaded-ns`: the round trips again while such a connection
  runs.
- `net-udp-flood-per-second`: datagrams sent without waiting: how many come
  back (`echoed`) of how many leave the host (`sent`).

`echo` writes until the connection takes nothing more, then waits for room
with `writable` and its patience, so the stream is not tied to the timer;
the release boot scenario that streams through it fails below 3.2 Mbit/s,
twice the 1.6 Mbit/s an echo that slept until the next 10 ms tick after each
segment reached on any machine. When a round of
`echo` finds nothing to do it still sleeps 10 ms, since one call cannot yet
wait for several sockets, and `net` keeps the CPU while frames keep coming,
so a woken `echo` may wait for the next tick: both show in the 99th
percentile of the round trips and in the flood, not in the stack.

With `--peer <ip:port>` nothing is booted and the same measures run against
any echo server that answers on UDP and TCP at that address. That is how
another system is measured for comparison: start it in QEMU with the same
network options and an echo service, forward one host port to it for both
protocols and name that port. The figures compare systems and versions on
one machine, one QEMU and one build profile (the default is the debug
build; `--release` measures the optimised one); QEMU's user network is in
every one of them, and without KVM the machine's speed is too.

## Shell

The shell (`user/src/bin/shell.rs`, logic in `libs/shell`) is an ordinary
process that holds, among others, the input channel, the console and a
namespace handle with the read right. It reads a line, sends the path to the kernel with `query` and
prints the records that come back, following [shell.md](shell.md).

- **Namespace.** `query` resolves `/`, `/proc`, `/sys` and `/dev` and one child
  below them (`/proc/9`, `/sys/mem`, `/sys/release`, `/sys/secureboot`, `/sys/tpm`, `/dev/display`;
  `/sys/machine` says whether the machine has the TPM and the IOMMU the
  base requires, and the install mode the loader named, as its value in
  the boot information: `name=machine tpm=yes iommu=yes remapping=yes
  mode=0`). The answer is text, one
  record per line and `field=value` pairs separated by spaces, at most 4 KiB,
  so it never holds a pointer and can cross a network later. A child is the
  record whose first field matches its name; anything else is "not found".
- **Verbs.** `ls`, `get` and `help` on the kinds `proc`, `sys` and `dev`
  ask the kernel for the kind's branch and at most one name below it:
  `ls proc` asks for `/proc`, `get sys mem free` for `/sys/mem` and prints
  its field `free`, and `help dev` lists the fields of `/dev`'s records. The
  first spelling, `ls /proc` or `get /sys/mem free`, still runs and is
  followed by a note with the line to type instead. On files the
  shell asks the `files` service instead, with whole paths it resolves
  from the current directory: `ls` lists a directory, `get` prints a file,
  `cd` changes the current directory, `new <path>` creates a file
  (`text=<text>`) or a directory (`kind=dir`), `set <file> text=<text>`
  writes, `mv <from> <to>` moves or renames, `cp <from> <to>` copies,
  `rm <path>` removes, and `> file` writes what `ls` or `get` shows to a
  new file, or adds it with `--append` ([shell.md](shell.md#status)).
  `rm`, and `cp`, `mv` or `>` over a file, show the path and ask for `yes`
  first, unless `--force`; `--dry` shows it and changes nothing. The
  first spelling, `/file` before the path, still runs with a note. `run` starts a program
  ([Sessions](#sessions-the-powerbox-and-confirmations)).
- **Filters.** `where <field> <op> <value>` (`= != < > <= >=`, numbers compare
  as numbers), `sort <field> [desc]`, `pick <field>...`, `first <n>` and
  `count`, chained with `|`; on `proc`, `sys` and `dev` also `last <n>` and
  `where` with `like` and `has`, comparing values with units as what they
  measure ([shell.md](shell.md#filters)). A control character in the kernel's
  answer is written escaped.

The boot scenarios type a filtered `ls proc` on the PS/2 keyboard through
the QEMU monitor, then `help`, `get`, an unknown branch and an unknown verb on
the serial line, then create, write, read, list and remove files, moving
into a directory with `cd`, and check every answer.

`do /net/tcp/<address>:<port> send <text>` opens a TCP connection, sends the
text and a newline, prints what comes back until the peer closes (at most
five seconds in all), and closes. The `/user` branch is described under
[Encrypted users and the TPM](#encrypted-users-and-the-tpm).

Not done yet: `watch`, the other `do` actions and the other branches wait for the services behind them,
records print as `field=value` lines instead of tables, and `--json` and the
other common options are not parsed.
