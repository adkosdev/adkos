# The final volume

Part of the [foundations](FOUNDATIONS.md). The one on-disk format that item 8
of the [roadmap](roadmap.md#stage-2-the-base-complete-in-qemu) freezes in part
A of stage 2, before any volume holds real data. This document fixes the
encrypted volume: its header, cipher suite, key slots and what it keeps for
the TPM. [The file system](volume/adkfs.md) fixes the `adkfs` blocks inside it
and their journal.

The [header](#the-header), its slots and the file system are built, and every
new disk has them, as [boot](boot/encrypted-users.md#encrypted-users-and-the-tpm)
describes. What is still to build, and what each part leaves open until
then, is in [Known debt](debt.md#known-debt). One change of format brings everything
below, so no volume is converted twice. A byte layout here is normative for
the code that builds it, and is frozen only once that code exists, has been
cut and attacked as [below](#before-the-freeze), and its cost is measured on
real machines.

## Rules for every structure

- Integers are little-endian. Offsets and lengths count bytes or 4096-byte
  blocks, never device sectors, so disks of 512-byte and 4 KiB sectors hold
  identical volumes.
- A reserved byte is written as zero. A reader that finds another value in a
  structure whose version it knows refuses the structure, except where an
  unknown `compat` or `ro_compat` [flag](volume/adkfs.md#feature-flags) of
  `adkfs` may have given it a meaning.
- `‖` joins byte strings. Every field joined into a key derivation has a fixed
  length, except a label, which ends in a NUL.
- An older format is refused, never read half-way. `adkfs` 6 cannot be told
  from a damaged volume, since the keys of its tags were others. Its volumes
  held no real data when this format shipped, so it is one of the exceptions of
  [names and versions](naming.md#on-disk-and-signed-formats) to reading the
  previous format.

## Layout

| Bytes of the partition | What |
| --- | --- |
| 0 to 1 MiB | Copy A of the header |
| 1 MiB to 2 MiB | Copy B of the header |
| from 2 MiB | The file system, in blocks of 4096 bytes numbered from 0 |

The last 4096 bytes of each copy are reserved, written as zeros and ignored,
so a header takes at most 1 MiB less 4096 bytes. The magic is `adkos-crypt5`,
which replaced `adkos-crypt4` and `adkos-slots-1`.

## The cipher suite

- The header and the `adkfs` superblock carry a 16-bit suite number, which
  names the data cipher and the tag MAC. Suite 1 is AES-256-XTS with keyed
  BLAKE2b-256. Suite 2 is reserved for Adiantum (XChaCha12 with AES-256, a
  256-bit key), for CPUs without AES instructions. 0 is never valid.
- Data is encrypted in units of one block, with the block number as a `u64`,
  padded with zeros to the cipher's tweak size, as the tweak.
- The volume key is 64 random bytes. Every key of the volume is
  HKDF-SHA512 with the volume key as input, no salt, and as info
  `label ‖ suite (u16) ‖ volume id`, so a changed suite number gives wrong
  keys instead of a weaker cipher:

| Label | Key |
| --- | --- |
| `adkos-crypt5 header` | the header's HMAC-SHA512, 64 bytes |
| `adkos-crypt5 data` | the data cipher, 64 bytes for suite 1 |
| `adkos-crypt5 tag` | the tag of a block or tree node, 32 bytes |
| `adkos-crypt5 super` | the superblock's own tag, 32 bytes |
| `adkos-crypt5 digest` | the digest of a transaction, 32 bytes |
| `adkos-crypt5 log` | the tag of a logical journal block, 32 bytes |
| `adkos-crypt5 secure boot` | the auth value of the machine's Secure Boot key, 32 bytes |
| `adkos-crypt5 staging` | the HMAC of the [staging partition](installer.md#staging), 64 bytes |

- One key per use separates the uses of BLAKE2b, since the proved library we
  use does not offer its personalization field.
- Every build carries every suite that exists, in portable code, so a disk
  moved to another CPU always opens; an unknown suite is refused. The suite is
  chosen when the volume is made and never changes silently.

## The header

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 16 | magic: `adkos-crypt5`, then zeros |
| 16 | 8 | generation of this copy |
| 24 | 4 | length: the bytes from offset 0 to the end of the MAC |
| 28 | 2 | suite |
| 30 | 1 | state: 0 ready, 1 being made |
| 31 | 1 | reserved |
| 32 | 32 | volume id, random |
| 64 | 8 | length of one copy in bytes, 1 MiB |
| 72 | 8 | start of the file system in bytes, 2 MiB |
| 80 | 8 | length of the file system in bytes |
| 88 | 4 | block size, 4096 |
| 92 | 4 | number of slots and records |
| 96 | 4 | key generation |
| 100 | 4 | next slot id |
| 104 | 24 | reserved |
| 128 | | the slots and records, one after another |
| length − 64 | 64 | MAC: HMAC-SHA512 over every byte before it |
| length | 48 | checksum: SHA-384 over every byte before it |

- **Which copy.** A reader takes the copy with the highest generation whose
  magic, length and checksum hold. The checksum only finds a torn write
  quickly; the MAC decides whether the copy is trusted. When a slot gives a
  key but the MAC of that copy does not check under it, the other copy is
  checked under the same key and used if its MAC holds; the typed secret is
  never tried a second time for this, since the TPM counts tries.
- **Changing it.** The new header is written over the older copy with the next
  generation, with zeros after it up to the reserved end, and flushed, and
  only then used. The reader then rewrites the
  other copy from it, so a removed slot does not stay on the disk. A power
  loss leaves the older copy or the newer one, whole. A writer refuses a
  generation it cannot raise. When the disk refuses the first write, the other
  copy stays as it was and the volume opens with it, without what the new
  header changed: a raise of the release waits, with the accounts closed ([known
  debt](debt.md#known-debt)), and with a new seal the volume can only be read
  ([a disk that takes no writes](#an-older-disk)); when it refuses only the second, or the zeros, the volume
  opens and the console says that an old copy is left.
- **Put back by hand.** The superblock records the lowest header generation
  it accepts ([the superblock](volume/adkfs.md#the-superblock)), raised after
  each change of the header is flushed. A header below it is older than its
  file system, and [does not open](#an-older-disk). Both put
  back together are caught by the boot counter. This stops adkos from acting
  on an old header; it does not stop someone who holds a factor of that
  header and reads the disk with a program of their own.
- **Before acting on it.** Until `files` has accepted the superblock, its
  epoch and its header generation, `users` changes nothing in the TPM but the
  tries it counts (no revocation bit set, no count reset), seals nothing,
  writes no header and lends the machine secret to no account. The only exceptions are the
  first setup and [a new TPM](#sealing-to-the-tpm), which must define the boot
  counter first, and sealing the disk again, which defines a new
  [revocation index](#revoking-a-slot) beside the one in use.
- **Bounds.** A reader refuses a header whose copy length, file system start,
  block size or length differ from the values above or do not fit the
  partition, before it uses them. What it reads before the MAC checks is used
  only to choose what to ask for, and in which keyboard layout: whoever
  writes the disk can change the layout the shell starts in, which the screen
  names wherever it asks for a secret and which stays until the person changes
  it.
- **Being made.** A disk that waits for its first setup starts with
  `adkos-scratch`, whatever follows. The installer, and each setup before it
  begins, writes that over the start of copy A, flushes, and then overwrites
  the start of copy B with zeros and flushes, so a header of an earlier
  installation is never chosen for its higher generation. Setup then writes a
  header with state 1 in copy B, the file system
  and its first epoch, flushes, and writes both copies with state 0, A first,
  before the volume is first used. None of it begins until the person has typed
  back the end of the recovery code. A power loss at any step leaves the mark or
  a header in state 1 or 0. A
  disk found in state 1 holds no data yet, so `files` says that a setup did
  not finish and the disk is set up as a new one, which nobody does without
  typing a name and a password for it: nothing can prove that state before a
  slot opens, and whoever could forge it could also erase the disk.
- **Re-encryption.** The key generation is zero until online re-encryption
  (item 10) uses it. How far it has gone is kept in the superblock, so that it
  moves in the same transaction as the blocks; the old volume key is then
  wrapped by a record of its own, with the required flag. The change that
  builds it says which key each tag and log uses meanwhile, under an
  `incompat` flag.

## Slots and records

A slot wraps the volume key under one factor. A record keeps something else
the header must protect. Both start with the same 16 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 2 | kind |
| 2 | 2 | version, 1 for every kind below |
| 4 | 2 | flags: bit 0, required; the rest reserved |
| 6 | 1 | group, 0 until thresholds exist |
| 7 | 1 | threshold, 0 until thresholds exist |
| 8 | 4 | length of the body that follows |
| 12 | 4 | id |

- A slot takes the header's next slot id, which then rises; an id is never
  used again in the volume. A record about one slot has that slot's id, and
  any other record has id 0. Slot ids start at 1.
- A slot or record of an unknown kind or version is skipped, and kept byte
  for byte when the header is written again, so a later kind needs no new
  format and returning to the previous release loses nothing. One with the
  required flag is refused instead, and the volume with it. A later kind or
  version of slot with a bit in the revocation index sets that flag, since a
  release that skips the slot could give its bit to another. A later version
  of kinds 1 and 4 without a bit needs no flag, and still counts below.
- At most 48 slots with the TPM (kinds 1 and 4) exist at once, so that all of
  them always fit in one [revocation index](#revoking-a-slot) with room for
  changes. Other slots are limited only by the size of the area.

| Kind | What | Opens |
| --- | --- | --- |
| 1 | slot: a password with the TPM | volume, and its sealed object the machine secret |
| 2 | slot: a password without the TPM, for a disk moved to a machine whose TPM does not hold its seal; no machine is installed without a TPM | volume |
| 3 | slot: the recovery code | volume |
| 4 | slot: a network key with the TPM | volume, and its sealed object the machine secret |
| 5 | slot: an organization's escrow | volume |
| 6 | record: the boot the secrets were sealed to | |
| 7 | record: the name of the key that writes the TPM's indexes | |
| 8 | record: the mode the machine was installed in | |
| 9 | record: the blob of the key of kind 7 | |
| 10 | record: the auth value of slot *id*, to seal it again | |
| 11 | record: the TPM's lockout auth | |
| 12 | record: the TPM profile and the revocation index | |
| 13 | record: the highest release this volume was opened by | |
| 14 | slot: the device phrase, with the same body as kind 3 | machine secret |
| 15 | record: the keyboard layout that typed the disk's secret | |

Kind 6 holds the hash of the PCR bank (a TPM algorithm id, big-endian as the
TPM writes it) and the values of PCRs 4 and 7 in it; kind 7 the TPM's name of
the key; kind 8 one byte, the mode's number, and none is there in `strict`;
and kind 9 the key itself, to load it when the TPM keeps no copy: the hash of
its primary (a TPM algorithm id, 2 bytes) and that primary's AES key length in
bits (2 bytes), the `TPM2B_PRIVATE` and `TPM2B_PUBLIC` of the key, and the TPM
name of the primary behind its length (2 bytes), all big-endian as the TPM
writes them. It names its own primary, so it is read without kind 12. A reseal
that keeps the key also keeps the primary and its bank, even when the firmware
has turned on a better one since.

Kind 15 holds the number of the layout (2 bytes, little-endian): 1 for the US
one and 2 for the Spanish one (`libs/hid/src/layout.rs`). A number is never
used again for another layout, and a release that does not know it starts in
the US one. It is written with a header that a proved secret changes: at the
setup, when the disk opens and the layout is another, when it is sealed again
and when its password changes. A disk that opens without the secret its TPM
keeps, or under a release older than one that opened it, keeps the number it
has. It is not encrypted, so a copy of the disk tells it.

### The body of a slot

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 2 | hint |
| 2 | 1 | policy: the rule the password was accepted under |
| 3 | 1 | Argon2id passes |
| 4 | 1 | Argon2id lanes |
| 5 | 1 | reserved |
| 6 | 2 | Argon2id memory in MiB |
| 8 | 32 | salt, random |
| 40 | 16 | nonce, random |
| 56 | 64 | wrapped: the volume key, or in kind 14 the machine secret and 32 zeros |
| 120 | 32 | tag |

Then, in kinds 4 and 5, the id of the server's or organization's key (64
bytes, a SHA-512), the X25519 share (32) and the ML-KEM-768 ciphertext
(1088). Then, in kinds 1 and 4, the slot's bit in the revocation index (`u8`),
the number of that index (`u8`, 0 while there is one), the length of the
sealed object (`u16`), the number of policy branches (`u8`, 1 or 2), the bytes
of a policy digest (`u8`: 32, 48 or 64, as the TPM's hash gives), two reserved
bytes, the policy digest of each branch and the object, the `TPM2B_PRIVATE` and `TPM2B_PUBLIC` the TPM gave. A boot can compute
only its own branch, so it needs the other's digest to satisfy `PolicyOR`. The
first eight bytes are zero where they do not apply. A body of any other length
is refused.

- **From the factor to the key.** `F` is 32 bytes: Argon2id (version 0x13, with
  no secret and no associated data) of the password's bytes as typed, in UTF-8
  and not normalized, under the salt and the slot's cost, or for a 256-bit secret (the recovery
  code, the phrase's below, the network's or the escrow's) HKDF-SHA512 of it under the salt with
  the label `adkos-crypt5 factor`. The 256 bits of the
  [device phrase](authority.md#the-phrase) are the recovery code of kind 3; the
  secret of kind 14 is HKDF-SHA512 of them, no salt, with info
  `adkos-crypt5 phrase ‖ volume id`, cut to 32 bytes. For kinds 4 and 5 that secret is both
  shared secrets, X25519's then ML-KEM's, followed by the share and the
  ciphertext; never a classical exchange alone.
- **The TPM's half.** The machine secret `M` is 32 random bytes, one for the
  machine, which accounts are bound to as well. Each TPM slot has a sealed
  object of its own that holds `M`. The object's auth value is HKDF-SHA512 of
  `F` under the salt with the label `adkos-crypt5 auth`, cut to 32 bytes, so it
  is proved to the TPM and never sent, and each wrong try counts towards the
  lockout.
- **The wrap.** The wrapping key is HKDF-SHA512 of `F ‖ M` in kinds 1 and 4,
  and of `F` alone in the others, under the salt, with info `adkos-crypt5
  wrap ‖ volume id ‖ kind ‖ version ‖ id ‖ the first eight bytes of the body`.
  It gives 32 bytes for AES-256 in counter mode, whose first counter block is the nonce and counts as
  one 128-bit big-endian number, and 32 for
  HMAC-SHA512 over the nonce and the ciphertext, cut to 32 bytes: encrypt,
  then MAC. What follows the tag about the TPM (the bit, the index, the
  digests and the object) is outside the info, because sealing again changes
  them while the password is not at hand; so is the id of a server's or
  organization's key, which only says whom to ask. The header's MAC covers
  both.
- **Who can search a password.** With the disk alone nobody can, since `M` is
  missing. Whoever learns `M` and has the header can search every password of
  the machine offline, through Argon2id and with no count of tries: a user
  with a slot of their own and a device on a discrete TPM's bus, the holder of
  the phrase, or whoever breaks the TPM. The cost and the rule below are what
  holds then, so neither assumes that the TPM counts.
- **The cost.** Version 1 refuses a cost below 64 MiB, three passes and one
  lane, or above 1 GiB, 16 passes and four lanes: the cost is read before
  anything is authenticated, so a forged one must neither weaken the search
  nor stop the machine. Whatever makes a password slot
  times the floor and raises the passes until it takes about a second or they are 16; the
  memory stays at the floor, so a disk opens on a machine with less of it.
- **The rule.** `policy` 1: a password with the TPM, at least eight
  characters, not only digits, and not in a list of common passwords. `users` also asks
  for a digit in one under fourteen characters, and for letters that do not
  just repeat and are not all within two characters.
  `policy` 2: without the TPM, the same and at least fourteen characters, which a
  generated five-word phrase has, since the search then needs only the disk. `policy` 3: a
  password with a firmware TPM or one whose bus is not protected, stricter
  than 1 and fixed by the time Argon2id takes on the slowest reference
  machine. 0 is for slots without a password. A stricter rule later takes a
  new number, which does not change the format; a slot made under an earlier
  rule still opens and keeps its number until its password is changed.
- **The hint.** The first two bytes of BLAKE2b-256 of the account's name,
  keyed with the volume id, or 0 for a slot of no account.
  It lets an unlock try only the matching slots. It reveals sixteen bits of the
  name, enough for someone holding a list of names to tell which hold a slot.
  Two accounts with one hint, which is rare, cost the second a counted try at
  each unlock.
  An unlock tries at most eight slots, lowest id first, so a forged header
  cannot keep the machine busy; a ninth slot with one hint is refused when it
  is made.

## Sealing to the TPM

Record 12 holds, for every sealed object of the header: the hash of the PCR
bank (`u16`, a TPM algorithm id), the AES key bits of the storage primary
(`u16`), the PCRs of the policy as a bit set (`u32`), the revocation index's
handle (`u32`) and number (`u32`), the bits that must be set in it
(`u64`), and the primary's name (its length as a `u16`, then the name). A
later policy, such as one with PCRs 0 and 2, changes the set, not the format.

Each object of a TPM slot opens under `PolicyPCR`, `PolicyNV` on the
[release index](tpm.md#rollback), `PolicyNV` on the slot's revocation bit
(clear) and `PolicyAuthValue`, or under `PolicyOR` of two such branches while
an update is in progress.

**Sealing again without every password.** An update changes what the objects
are sealed to, and only one person is at the keyboard. Record 10 therefore
keeps the auth value of each TPM slot, sealed under `M`: a 16-byte nonce, the
32 bytes encrypted and a 32-byte tag, as the wrap is made, with the key
HKDF-SHA512 of `M`, no salt, and info `adkos-crypt5 reseal ‖ volume id ‖ id`.
Once any slot has released `M`, `users` can seal every slot again to the new
values in one change of the header. An escrow, `files` and a recovery code
without a slot of kind 14 hold only the volume key and cannot read these
records. A record 10 about a slot that does not use the TPM is refused; a TPM
slot without one still opens, but only its own password lets it be sealed
again.

**A new or cleared TPM.** With a slot of kind 14 the phrase gives `M` back, so
`users` seals every slot to the new TPM and nobody else has to do anything.
Without one the recovery code makes a new `M` with one slot, and the other
users prove themselves with their own recovery key, as today. The TPM is new
when its primary is not the one record 12 names; then:

- Its boot counter, if it has one, says nothing about this disk. Once the
  phrase or the recovery code has opened the volume, `users` defines the
  counter again, `files` checks the header generation, records the counter's
  value as the epoch and flushes, and only then are the slots sealed and the
  header written. A power loss before that header repeats all of it. The
  person is told that an older copy of the disk cannot be noticed this once.
- Record 6 is not compared, since another board measures another boot, but
  written again; the boot options and the mode are still checked.
- Record 11 is dropped, as it holds the other TPM's value.
- Records 7 and 9 are made again for a new Secure Boot key. For it the release
  index is defined with the values the loader accepted and the revocation
  index with a new number, and the machine's
  [enrolment](secure-boot.md#enrolment) is done again.

**The release this volume has seen.** Record 13 holds the key list version and
the security floor (`u64` each) of the highest release that opened the volume,
and those the TPM's index was last proved to hold (`u64` each), then how many
raises in a row have failed (`u32`) and four reserved bytes. Every open that
`files` serves, checked against the boot counter, writes the first pair
whether or not the index could be read, so an update records its values
before it raises the index; the next open brings the second pair and the
count up to date. A device on the TPM's bus that fails the unseal or the
counter's read on every boot of the update keeps the record from being
written.
A release whose own values are below the first pair, or unknown, mounts the
disk but withholds the machine secret and says why
(`users unavailable reason=newer release seen`), and the recovery code does
not seal the disk again under it; a return to the previous
release with the same values works as before. So a raise that fails on
every boot, as a device on the TPM's bus can force, no longer lets the release
before the update open accounts, as long as that release knows this record.
The older release checks this itself, and whoever holds the volume key can
rewrite it, so the guarantee is the TPM's index once it has risen. A copy of
the header from before the update put back alone does not lower it, since the
superblock records the lowest header generation.

## Revoking a slot

An attacker who kept a copy of an older header could bring back a slot that
was removed or a password that was changed. Each TPM slot's object therefore
also needs one bit of a set-only TPM index (`TPM_NT_BITS`) to be clear. No two
slots of a header have the same bit; a header where they do is refused.

- Removing or replacing a slot writes the header without it and with its bit
  added to the bits of record 12, flushes, and then sets the bit in the TPM.
  Every open sets the bits of record 12 that the TPM does not have yet, once
  the volume is accepted, so a power loss between the two is made good.
  *Not built yet:* no slot is removed on its own so far, and the only
  password slot of a disk is replaced with a new index instead, as below.
- The index is written only through `PolicySecret` with the machine's Secure
  Boot key, as the release index is ([TPM hardening](tpm.md)). `users` writes
  it once when it defines it, with no bit set, since `PolicyNV` fails on an
  index never written. Each proof of that key holds for one write alone and
  lapses as those of the release index do.
- The policy's `policyRef` is HKDF-SHA512 of the volume id, no salt, with info
  `adkos-crypt5 revocation ‖ number (u32)`, cut to 32 bytes, which every TPM
  takes. `users` draws the number at random, from 1, each time it defines an
  index, also when it finds one missing or never written, as one that someone
  deleted and defined again is. So the name of an index that was deleted does
  not come back (one chance in 2^32 for each index defined), also when the disk
  is sealed again from an older copy of the header.
- Sealing the disk again with the recovery code, which drops every TPM slot,
  sets no bits: `users` defines a new index at the other of two handles,
  `0x0180ad02` and `0x0180ad03`, seals the new slot to it, and deletes the old
  index once that header is flushed; every object sealed to the old index then
  opens no more. An index at the two handles that the header does not name is
  removed once the volume is accepted, so a power loss between the two is made
  good. An index holds 64 bits; when they run out, the remaining slots go to a
  new index in the same way, with bits from 0.
- A new password for an open disk (`set disk password` in the shell,
  `renew_disk` of `idl/account.adl`) takes a new index in the same way. The
  password before or the recovery code gives the volume key. `users` reads
  the PCRs again and goes on only when the policy they make is the one of the
  seal that opened on this boot, so a device on the TPM's bus cannot have it
  seal to anything else. It seals `M` for the new password, has `files` store
  the header with it, first over the older copy and then over the other, and
  reads the disk back to prove that it is the newest there. A raise of the release index
  checks the policy in the same way.
  Only then does it delete the old index, and it anchors the volume
  ([an older disk](#an-older-disk)). The recovery slot stays as it was, so a
  power loss at any point leaves the old or the new password and always the
  recovery code. When the disk fails, the header it holds is not known: `users`
  deletes nothing and changes it no more until the next boot, which goes on
  with the one it finds. Without a TPM a copy of the header from before still
  opens with the password it had. No password may have the shape of a recovery
  code, which the prompt would take it for.
- When the other handle is taken and the header's own is free, the new index
  goes to the header's own: that header is an older copy, or its index was
  deleted, and the index at the other handle may be the one the current header
  needs. A copy of the whole disk still gets that far, and costs what
  [Known debt](debt.md#known-debt) says. One of the header alone does not:
  `users` gives `files` the volume key and changes nothing in the TPM, but for
  a boot counter that is missing, which it may define, until `files` mounted the volume and took the header (`reseal` of
  `idl/volume.adl`), and `files` refuses one older than the superblock
  records, so the current header still opens once it is back.
- A TPM slot whose index is missing, never written, another one or not named by
  the header (number 0, as in disks made before the index was used) is locked,
  and the recovery code seals the disk again.
- That key's auth value comes from the volume key, so whoever holds the volume
  key (the recovery code, a compromised `files`) can bring back an index with
  its bits clear. If a former user may have known the recovery code, the
  answer is a new volume key, not a bit.
- A factor that works without the TPM (the recovery code, a moved disk's
  password, an escrow) is revoked only by a new volume key.
- A new recovery code (`new disk recovery` in the shell, `new_disk_code` and
  `confirm_disk_code` of `idl/account.adl`) replaces the recovery slot in the
  same change of the header as a password's, once the disk's password or the
  code before gave the volume key and the person typed the end of the new code
  back; until then the disk does not change. It ends the code before on this
  disk, not on a copy of the header from before, whose volume key is still
  this disk's ([Known debt](debt.md#known-debt)).
- The bit makes the TPM refuse `M`; it does not make a removed slot useless to
  someone who already knows `M`, who opens it from an old header with that
  slot's password. If `M` may be known, as when the phrase was, a new `M` goes
  with the new volume key.
- **What a new volume key costs.** Only the slots whose secret is at hand can
  be made for it, since no record keeps another person's `F`: doing so would
  give whoever knows `M` every slot. The other slots are dropped, and each
  person or server adds theirs again once somebody has opened the disk. With a
  new `M`, an account is bound to it when its user next proves themselves with
  their recovery key. The Secure Boot key is made again too (records 7 and 9
  and the TPM's object), since its auth value comes from the volume key and an
  old blob would still write the indexes. The header for the new volume key,
  with its new recovery slot shown to the person first and every slot sealed
  to the names the new indexes will have, is flushed before the old release
  index is deleted, since both take the same handle. The release index is then
  defined with the values it held and the revocation index with a new
  number, and the machine's [enrolment](secure-boot.md#enrolment) is done
  again, which needs the person at the firmware's setup. A power loss in
  between, and the first boot after that enrolment, need the new recovery code
  once.

## An older disk

The superblock keeps the boot counter's epoch
([boot](boot/drivers.md#pci-and-disks)), so a whole disk copied back from
before the counter last moved is out of step with it. So is one whose epoch is above the
counter by more than the step a power loss explains, as when the TPM's own
state was put back, and a disk that confirms a flush and then loses what it
wrote.

Such a volume does not open with its password alone. The shell says that the
disk is an older copy, that it lost writes or that the TPM was put back, that
passwords changed and accounts removed since then are back as they were, and
asks for the recovery code. With it the volume adopts the counter's value and
goes on as it is, accounts included, so whoever restores a copy on purpose, or has a disk that failed,
loses nothing but what the disk lost. Whoever only puts an older disk in the
machine gets it in use only if the owner types the code after that warning,
or after the one that the TPM does not answer, when nothing can be compared.
Until then nothing is written in the volume or its header and the boot counter
does not move. Without the code it does not open.

- A copy from before the disk was last sealed again also needs what that
  asks for: the recovery code and a new password first, and each account's
  recovery key.
- A header older than its file system is refused, whatever is typed: only the
  header was put back, and the current one opens ([known
  debt](debt.md#known-debt) when the disk lost that one).

**A disk that takes no writes.** A worn-out disk may refuse every write, and a
newer release may have changed the volume in a way that lets this one only read
it. When such a volume cannot record the boot counter's next value, it does not
open with its password alone either: the shell says why and asks for the recovery code, and
`files` then serves it to be read only. So it does when the disk is sealed again,
as for a new TPM or a forgotten password, and refuses only the header with the new
seal.

- The boot counter does not move, and from then on `files` writes nothing in the
  volume or its header until the next boot, even if the disk takes writes again: a
  copy made before would match the counter too, and putting it back would undo
  them unseen. A header that `users` answered and the disk took before the
  counter could not be recorded stays.
- An older copy is out of step all the same: it asks for the code for that first,
  after its own warning, and then for the code to be read.
- Accounts open to be read. The count of wrong passwords goes on from the one the
  volume has, in memory, so the waits are the same during the boot and start from
  the volume's again on the next. That gives whoever has the recovery code no more
  tries than putting an older copy back on every boot does, nor whoever has the
  password without a TPM, where an older copy needs no code. After the disk was
  sealed again with a new machine secret no password opens its account, and the
  account's recovery key does, without a new password, since nothing can be
  stored. An account never unlocked stays closed, as every account does after an
  update that raises the release, since the raise waits for the disk ([known
  debt](debt.md#known-debt)).
- The TPM is capped as on any other boot, and its release index is not raised nor
  its lockout auth set. What a reseal did in it before stays, and the seals it replaced are dropped if the disk took the
  new header.
- On the next boot the disk opens with its password alone if it takes writes and
  is in step with the counter. One that refused a new seal has the seal from before,
  so it needs the new one again, or the password it had, unless the header reached
  the disk after all.
- Without a TPM, or with the recovery code typed in place of the password, no
  counter is checked, so a code would prove nothing more: `files` writes the
  superblock on each boot all the same, and a volume that does not take it is only
  read without asking for one.

**What a rewritten TPM still gets.** Someone who can rewrite the flash chip a
firmware TPM keeps its state in returns its count of wrong tries to zero, and
can rewrite any count we would keep on the same disk too. The format therefore
keeps none; what holds is Argon2id and the password's rule. The reserved end
of each header copy leaves room for one that only reports.

## The TPM's lockout auth

Of what the system can hold, only the TPM's lockout hierarchy auth value
resets the dictionary-attack count or clears the TPM (the firmware's own
prompt clears it too). The header keeps it (the reset of the count and the
clear from the shell are not built yet, [TPM hardening](tpm.md)):

- Record 11 holds the 32-byte value sealed under `M`, as record 10 is, with
  info `adkos-crypt5 lockout ‖ volume id`. There is at most one. The TPM
  releases `M` only for a boot it was sealed to and a right secret, and each
  wrong try counts towards the same lockout. An escrow, a compromised `files`
  or a recovery code without a slot of kind 14 hold the volume key alone, so
  they cannot reset the count and guess the password without limit. During a
  lockout the TPM does not release `M` either, so only the phrase or the TPM's
  own recovery time ends it. It is no TPM object of its own:
  one that opens without the measured boot would let another system on the
  machine try passwords against it.
- When an accepted volume in state 0 is open with `M` and the TPM's lockout
  hierarchy has an empty auth value, at the first setup or at any later open,
  `users` sets the limits (with a lockout recovery of one day, never
  zero), sets this value through a salted session to the
  primary it proved ([the TPM bus](tpm.md#the-tpm-bus)), so the value never
  crosses the bus in clear, and writes the record; until the endorsement key's
  certificate is checked, a device answering for the whole TPM learns it, as it
  would the machine secret. The record is flushed before the value is set, and
  an open that finds the record and an empty value sets it again, so a power
  loss neither loses the value nor leaves it empty; a setup that starts again
  has not set any. A TPM whose hierarchy already has another value is
  left as it is, with no record, and the console says so on every open
  (`users lockout open reason=held by another value`), as it does when a
  header copy from before the value was taken is put back. While the disk does not store the header,
  as a failing disk or a compromised `files` can make it, the hierarchy keeps
  its limits but no value, so another system on the machine could take it.
- After the TPM releases `M` to a typed disk secret and the volume is
  accepted, `users` resets the count
  (`TPM2_DictionaryAttackLockReset`, proved by an HMAC), so an owner's earlier
  typing errors and unclean power offs no longer narrow the tries left. It does
  so only while a single password slot uses the TPM: with more, one user could
  guess another's password and clear the count with their own, so there only
  an owner resets it, from the shell. A slot opened by the network never
  resets it. A refused reset is reported and changes nothing else; a device on
  the bus that makes it fail on purpose only blocks resets and clears for the
  lockout recovery time.
- The owner can clear the TPM from the shell with the value, after the
  trusted confirmation says that every seal on it is lost, those of other
  systems too, with the release and revocation indexes, and that the next
  boot needs the recovery code.
- When `M` is replaced the value is lost with it, and that TPM keeps its limits
  without resets until the firmware clears it. The phrase's slot keeps `M`.

## Resetting the machine

A reset of the machine first sets the TPM's lockout auth back to empty, when
`M` is at hand to open record 11, so the next setup can keep a new one; a setup
over a volume it cannot open says that only clearing the TPM from the firmware
gives that back. It then overwrites both copies of the header with zeros and
flushes, removes the revocation index from the TPM, and asks the disk to discard every block and, where it offers it, to
sanitize itself. The volume key and `M` then exist nowhere on the machine, so
neither the phrase nor a recovery key opens what the disk may still hold. A
flash disk may keep an old copy of a block it was told to overwrite; reading
it takes the disk's own chips, and the sanitize command is what removes it. A
copy of the header taken before the reset still opens with a factor that works
without the TPM ([device authority](authority.md)).

## Escrow for an organization

An escrow slot wraps the volume key and never an account key, and no account
key can be derived from the volume key or any slot: the names and the
content of a user's files stay under the account key. It is created only by a
profile an owner signs, which names the organization's key in the slot, and
every user sees at login that it exists. Removing it needs a new volume key.

## Before the freeze

- Tests cover a block torn at a 512-byte sector and a disk that lies about
  flushes (`scenario survives_a_power_cut_at_every_flush`), a firmware update that changes the measured boot
  (`scenario opens_the_disk_after_a_firmware_update`), a cleared TPM, a
  TPM whose state is put back, a power loss at
  each step of an A/B update, of a slot's removal and of a new revocation
  index
  (`user/src/volume_mount/tests.rs::power_lost_at_any_write_of_a_new_header_leaves_one_that_opens`,
  `user/src/volume_desk/tests/renewing.rs::a_tpm_that_fails_before_the_disk_changed_leaves_the_old_password`,
  `user/src/volume_desk/tests/renewing.rs::an_index_the_tpm_kept_is_deleted_on_the_next_boot`), a power loss at each step of the first setup
  (`scenario survives_a_power_cut_in_the_first_setup_with_a_tpm`,
  `scenario survives_a_power_cut_sealing_to_a_new_tpm`) and of a new disk
  password (`scenario survives_a_power_cut_changing_the_disk_password`).
- Fuzzers read the header, the slots, the superblock and
  both kinds of journal, and recorded volumes are mounted again by every
  change.
- The test mode measures, on each reference machine, Argon2id at the floor,
  one sealed object made and opened, a read of each index, and the disk with
  tags against the disk without them.
