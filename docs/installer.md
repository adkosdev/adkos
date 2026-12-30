# Installer

How a machine gets adkos on its disk, and the disk layout every machine then
shares. It was built in the steps of the order of work below, all done but the
last, which is planned. It
is the first part of item 10 of the [roadmap](roadmap.md), done ahead of the
rest because the
rows of [Known debt](debt.md#known-debt) on the boot chain, the release
index and the TPM bus close only on disks it made. The screens of
the normal and advanced installation, the device phrase and server profiles
come with the rest of item 10.

## One disk, five partitions

A test machine boots an installed disk when it has a TPM or tests the base
slots; the others have the loader on an ESP drive and their volume on a
second disk, whole. An installed machine has one GPT disk
with a protective MBR, the same on x86-64 and, once its loader exists, AArch64:

| Partition | Type | Size | Holds |
| --- | --- | --- | --- |
| ESP | EFI system | 64 MiB | FAT32 with the loader at the removable-media path (`\EFI\BOOT\BOOTX64.EFI`; `BOOTAA64.EFI` once the AArch64 loader exists) and nothing else |
| Base slot A, B | adkos base slot | 1 GiB each | A signed release, as [base slots](boot/loader.md#base-slots-ab) describe, now with its loader |
| Staging | adkos staging | 4 MiB | What the running system leaves for the loader to apply (below) |
| Data | adkos data | the rest | The encrypted volume (`adkos-crypt5`, [the final volume](volume.md)), as on a whole disk today |

A slot's size is fixed at install, so it leaves room for every release a
machine will run: `cargo xtask release` and the boot scenarios refuse a
base over half of it, 512 MiB, so a base that grows is noticed long before
it no longer fits.

`libs/gpt`'s `installed` module lays out this table and writes it with the
protective MBR, for `cargo xtask` and the installer alike.

The loader looks for the slots, the staging partition and the data partition
on the disk it was started from (done for the slots), which closes the gap
where the slot disk was not tied to the loader's disk. Every partition type is a GUID of adkos's
own; nothing else ever has to understand them.

The running system has no FAT driver and never gets one. The installer does
not format the ESP: the install image carries the ESP as a finished FAT32
image, built by `cargo xtask` (for x86-64 today, AArch64 with roadmap item 26), and the installer
copies its bytes into the partition. Only the loader ever changes a file on
the ESP afterwards, through the firmware's own file system, while boot
services run.

## A loader in every base slot

A release carries the loader it was built with: the slot format gains the
loader's length and the loader after the initrd (`adkos-slot-2`; the
signature covers it). `users` signs for Secure Boot only the loader of the
release that is running, after checking that its Authenticode hash is the
PCR 4 event of this boot in the TPM event log, so no file that someone put
on the ESP is ever signed.

## Staging

The staging partition is how the running system, which cannot write the ESP
or set firmware variables, hands work to the loader. It holds two copies of
a small header, as the volume header area does, so a power loss in a write
leaves the older copy whole. A header has a magic (`adkos-stage-2`), a
generation, a list of up to four entries (kind, offset, length, SHA-384), a
SHA-384 over all that and a 32-byte MAC of it (HMAC-SHA512, cut short)
under a key `users` derives from the volume key, so only whoever opened the
volume can stage what `users` later trusts. The MAC does not say which
header is newest: every header ever written under the volume's key stays
authentic, so an older one put back is still accepted ([Secure
Boot](secure-boot.md#enrolment)). `users` stages after the newest copy
whose MAC holds, so a forged copy, whatever its generation, cannot stop it.
The copies are one sector each, at bytes 0 and 4096, so writing one never
touches the other even on a disk of 4 KiB sectors. The rest of the
partition, from byte 8192, is split in two halves, one for each copy: a
writer puts the payloads in the half of the older copy, each from a sector,
flushes, then writes that copy's header one generation on, so the newer
copy and its payloads stay whole until the new ones are complete. A reader
takes the copy with the highest generation among those whose checksum holds
and whose payloads each lie in its own half, on a sector, with a kind of
their own and at most 2 MiB long, so a partition someone changed can make
it read nothing, but never outside the partition or into a large buffer
(`libs/secure-boot`, `staging`). The kinds:

- **signed loader**: the running loader with its Authenticode signature;
- **`db`, `KEK`, `PK`**: the authenticated writes that enrol the machine's
  key ([Secure Boot](secure-boot.md#enrolment)).

The loader reads it only when it has work to do: in setup mode
(`boot/src/enrol.rs`) it checks that `KEK` and `PK` hold one certificate
and `db` starts with it, and that the signed loader is its own image, read
by its own headers, with nothing changed but a certificate table after the
image and the table's entry (`enrol::in_place`). It writes the table and
flushes, then the 8-byte entry and flushes, then sets `db`, `KEK` and
`PK`, in that order, skipping `db` or `KEK` when it already holds the
value. FAT cannot rename a file over another, so the loader changes in
place: a power loss between the writes leaves the old image with part of
the table after it, which boots while Secure Boot is not enforced and is
written over on the next boot; such a boot changes PCR 4, so it needs the
disk recovery code once. The variables are set again on the next boot
until setup mode ends. Each payload is read into pages of its own, since
the loader's heap is 64 KiB. Only an installed disk has a staging
partition, so the install media's loader, which hashes its own file to
boot the ESP files, is never signed in place.
The loader does not read the MAC, which it has no key for: the firmware
checks every signature in the partition. `users` checks it before it
trusts what it staged ([Secure Boot](secure-boot.md#enrolment)); the
partition is never trusted for anything else.

## The installer

The installer is a program on the install image, which boots like any
adkos system (from a USB stick, its loader the removable-media one). Until
adkos drives USB storage (item 20 of the [roadmap](roadmap.md)), the
installer runs in QEMU, from a virtual disk, and `cargo xtask` builds the
same installed disk only as an image file for the scenarios; no physical
machine is installed yet (see the rows on physical machines in
[Known debt](debt.md#known-debt)).

- **The install image** is an installed disk without staging and data
  partitions: the ESP and base slot A with the release, laid out by
  `adkos_gpt::installed`, so its ESP and slot start where they start on the
  installed disk and copy as they are. Its ESP holds no boot options, so
  the copy on the installed disk holds none either and the TPM still keeps
  the machine secret for it (PCR 13). `cargo xtask` builds it for
  x86-64 (AArch64 with roadmap item 26).
- **Install mode.** When the disk the loader booted a slot from has no data
  partition, the loader says so in the boot information
  (`BootInfo::install_image`), and the kernel starts the `install` service
  in place of `files` and `users` and grants it every disk; no volume is
  opened and no account exists. `selftest` wins over it. The loader
  measures the install image into PCR 13, so the TPM keeps the machine
  secret from install mode. A person who removes the data partition of an
  installed disk boots install mode, which opens nothing, gets no secret
  and asks for the confirmation before writing; erasing a disk with
  physical access was always possible. The install image's own disk is the
  one holding the slot the loader booted (the slot token, as `files` finds
  it).
- **Talking to the person.** The shell asks `install` over the `install`
  protocol (`idl/install.adl`), on the channel `files` serves it in a
  normal boot. `disks` lists every disk: its name, by its bus and order
  (`nvme0`, `sata0`, `usb0`, `virtio0`), its size, model and the end of its
  serial number, and whether it is the install image's own disk, the one
  holding the base slot the loader booted; when two disks hold it, either
  could be a changed copy, and `install` copies from neither. The
  `block` protocol's `identity` gives the bus, model and serial number,
  which the NVMe, AHCI and virtio drivers read from the device's own
  identify data. The shell shows the list as `ls disk`
  ([shell](shell/safety.md#disks)), and the serial number's end has as many
  final characters as tell the disk from every other one attached, four
  at least; the whole serial number stays in `install`. `install disk
  <name>` asks to type that end back on the trusted path, or for a disk
  that reports no serial number, or one whose end would be all of it, its
  model, size and name, refused while another disk attached has the same
  model and size. `--force` does not skip the
  confirmation and a script cannot give it ([levels of
  danger](shell/safety.md#levels-of-danger)). `install disk <name> --dry` shows
  what would be written, and `check sys` is the check of step 1. A simple
  screen for people without technical knowledge comes later, on the same
  protocol.

Asked to install on a disk, it:

1. checks the machine as the kernel's `sys/machine` describes it: a TPM
   2.0, and in `strict` and `unproven-tpm` modes an IOMMU that remaps
   interrupts, while `mode=no-iommu` is refused on a machine that has an
   IOMMU; otherwise it
   stops and says how to turn them on (the screens come with the rest of
   item 10);
2. erases the disk as [below](#erasing-a-disk), copies its own ESP and the
   base slot it booted into slot A, clears the header of slot B and the
   staging area, and writes the data partition's scratch magic, the base
   slots taking 1 GiB or the booted slot's size if larger
   (`installed::SLOT_BLOCKS`) and the data partition the rest of the disk
   (`installed::rest`); it then flushes and writes the GPT and protective
   MBR last, with random GUIDs and slot A confirmed, so a disk cut off in
   the middle holds no adkos partitions and is installed again;
3. says the disk is installed; on its first boot `files` formats the data
   partition encrypted and `users` seals it, as a scratch disk is
   formatted today.

### Erasing a disk

`erase disk <name>`, also from the install image, makes what an adkos disk
held unreadable before it changes hands. It chooses and confirms the disk as
`install disk` does and refuses the install image's own. It says first
whether the disk holds an adkos volume, which `--dry` stops after, and then:

1. writes zeros over both copies of the header of every volume on the disk
   ([the final volume](volume.md#layout)), in each data partition that either
   copy of its table lists and at the start of the disk, and flushes them. Only the header has the volume's key,
   wrapped for the disk password with the TPM and for the recovery code, so
   none of them opens the volume again;
2. writes an empty GPT, primary and backup, and a protective MBR.

A disk that refuses to clear a header in a partition keeps its table, so
that asked again `install` finds the same volumes. On a disk with no table,
or with a copy of it that cannot be read, `install` may not find a volume in a
partition, and the shell says, before and after, that it may still open; asked
again, the disk has an empty table and nothing is left to tell. The rest of the disk is not written: a volume is
encrypted whole, but on a disk with no adkos volume other tools may still read
what is there, and the shell says so too. When no disk, or more than one, holds the
install image that booted, none is installed on or erased. A copy of the disk or
of its header made before still opens, a flash disk may keep one of its own
for some time, and the TPM keeps the index of the volume erased
([erasure](debt/erasure.md)).

### The first boot

The first boot asks the same on every machine, laptop, desktop or server:
the first user's name and password, which also opens the disk, always with
the TPM. A server's generated disk secret comes with the advanced install
or a server profile signed by an administrator's key, and a disk PIN apart
from the first user's password, for shared machines, with the advanced
install ([roadmap](roadmap.md) item 10).

`files` never mounts a plain volume, every seal is made in the current
format, and `users` stages Secure Boot on every boot with it off.

## Modes

A machine is installed in one of three modes, kept for good: `strict`, the
default, where every device sits behind an IOMMU as the base requires and
a TPM that may be a chip proves it is genuine and built into the processor; `no-iommu`, for
machines that have no IOMMU, which is not secure against a device or its
driver; and `unproven-tpm`, for machines with an IOMMU whose TPM may be a
chip but cannot prove it is genuine, such as an Intel firmware TPM for
now, or is a chip of its own, which `strict` refuses
([TPM hardening](tpm.md)).
`unproven-tpm` keeps every rule of `strict` but that proof, so a device on
the TPM's bus when the disk is first sealed could read its secret. Both
are always shown as not fully secure: the shell warns before the confirmation
of `install disk <name> mode=no-iommu` or `mode=unproven-tpm`, and the kernel
on every boot. `no-iommu` also takes such a TPM. Both still seal the disk
to the TPM and say what is unproven, giving what security the machine
allows. Test mode is a boot option for diagnosis rather than a way to
install.

The installer writes the mode in bits 48 to 55 of the data partition's
attributes, bits 56 to 63 staying zero: 0 for `strict`, 1 for `no-iommu`,
2 for `unproven-tpm`.
Each mode is one whole policy with one mark, not a set of flags, and a
zeroed attribute reads as `strict`. The GPT is not authenticated, so the
attribute only tells the loader what to measure: it extends PCR 13 with
`adkos-mode-no-iommu` on a `no-iommu` disk, `adkos-mode-unproven-tpm` on
an `unproven-tpm` one and with nothing on a `strict`
one, which stays so for good while every other mode has a mark; it stops
on any other value, and passes the mode in the boot information, where a
value the kernel does not know makes it start neither `files` nor
`users`. The boot options are measured as their SHA-512, so no options
extend PCR 13 as a mark does, and the events come in a fixed order:
options, install image, mode. A disk's secret is therefore never released
to a boot that measured another mode.

`users` reads the mode back from PCR 13, the reset value for `strict` and
one extend with the mark for any other, and refuses anything else as a
boot with options. It also refuses a mode other than the one the kernel
says the loader named (`mode=` in `sys/machine`), as a device answering
for the TPM on its bus could otherwise name a mode that takes an
unproven TPM on a `strict` disk. It seals a disk to PCR 13 as that mode leaves it,
computed rather than read, and the volume header records the mode in a
slot of its own that the header's MAC covers, as the boot and writer
records are (a header without one is `strict`), since a byte outside the
MAC could be flipped along with the attribute. Before it seals again,
after the recovery code or to raise the release index, `users` compares
that record with the measured mode and refuses a mismatch in either
direction (`tampered`), so a flipped attribute cannot move a disk to
another mode. A boot whose measured mode differs from the record is answered
as one with options: the password is refused, and the recovery code opens
the disk without offering to seal it again. A disk set up without a TPM
records no mode, so it reads as `strict`.

The kernel keeps the disk and the accounts closed when the boot
information names a mode it does not know. In `no-iommu` mode it warns on
every boot, before the disk prompt (`no-iommu mode, not secure: any device
or its driver can reach all memory`), and gives drivers DMA without an
IOMMU only on a machine that has none: a machine with one keeps every
rule of `strict`. In `unproven-tpm` mode it keeps every DMA rule of
`strict` and warns on every boot (`unproven-tpm mode, not fully secure:
the TPM need not prove it is genuine, so a device on its bus could have
read the disk's secret at install`). The install image does the same, warning too, so it can install on
such a machine; it opens no secret, and the slot it copies is checked
against its signature on every boot.

## Disks of older formats

Disks made before [the final volume](volume.md), or plain ones,
are not converted: the boot that finds one says it is not supported and
stops, and the machine is installed again. A disk whose header is in an
older format (`adkos-crypt4`, `adkos-crypt3`, `adkos-crypt2` or `adkos-crypt`) is refused
by `files` (`files refused an encrypted volume of an older format`). The
disk is left as it is. A plain disk is skipped (`files found no file
system`). Converting them in place would be
code kept only for test disks, against the rule that nothing is added that
has to be removed later.

## What a sealed disk does not catch

A sealed volume is checked against a TPM counter that moves at every boot, after
a password or an account is taken away, and while files change, at most every
10 minutes. Someone who copies the disk, cuts the power and puts the copy back
takes back what was written since the counter last moved, and the same holds
for the journal of a single commit. The installer's screens say so in plain
words ([Known debt](debt.md#known-debt)).

## Order of work

Each step is a small pull request with its own scenario.

1. The disk layout and staging format in a library (`libs/gpt` types and a
   staging reader and writer), and `cargo xtask` building one installed disk
   (done for the scenarios with a TPM; the others keep an ESP drive and a
   scratch disk holding an encrypted volume, since they test drivers and
   the boot of the ESP files that install media use).
2. `files` taking the data partition (done; the TPM scenarios boot a disk
   with one), and the loader finding its slots (done), staging and data
   partition on its own disk.
3. `adkos-slot-2` with the loader (done: the release signature covers it),
   and `users` staging the signed loader and variable writes (done:
   `files` serves `users` the staging partition alone).
4. The loader applying staging in setup mode (done: the
   `enrols_its_own_secure_boot_key_with_a_tpm` scenario on OVMF's Secure
   Boot firmware stages, enrols, boots the signed loader with Secure Boot
   on, and sees the unsigned loader refused).
5. The reseal after enrolment (done: on the first boot with Secure Boot
   on, the `enrols_its_own_secure_boot_key_with_a_tpm` scenario reseals
   with the recovery code, keeps the enrolled key, and opens the disk with
   the password alone on the next boot; see
   [Secure Boot](secure-boot.md#enrolment)).
6. A raise cut short by a power loss still opens with the password (done:
   a raise seals to either the values the release index holds or the raised
   ones; the `keeps_users_sealed_with_a_crb_tpm` scenario stops the machine
   once `files` stores the raised header, and the next boot opens with the
   password alone and raises the index, and the boot after seals to the
   raised values alone again; see
   [TPM hardening](tpm.md#rollback)).
7. The installer program, in four pull requests: the install image and
   install mode, with an `install` service that lists the disks (done);
   the `install` protocol and its shell commands (done: `ls disk`,
   `install disk`, which checks the confirmation and with `--dry` shows the
   partitions, and `erase disk`); writing the disk (done: the `boots_the_install_image`
   scenario installs on a second disk in QEMU and boots it to the first
   boot's questions); and the machine checks (done: `check sys`, and
   `install disk` stops the same way). Refusing plain volumes and old seals (old
   seals, boot records and plain volumes done: `users` refuses the first
   two and `files` skips the last, see
   [Disks made before the installer](#disks-made-before-the-installer)).
8. Keeping only the drivers the machine needs (planned, roadmap item 15):
   the installer writes into each base slot the release with the base
   drivers that match the machine's devices plus the reserve set
   ([capsules](capsules.md#how-a-machine-gets-its-drivers)).
