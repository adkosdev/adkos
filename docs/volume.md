# The final volume

Part of the [foundations](FOUNDATIONS.md). The design of the one on-disk
format that item 8 of the [roadmap](roadmap.md#stage-2-the-base-complete-in-qemu)
freezes in part A of stage 2, before any volume holds real data: the
encrypted volume's header and key slots, and the `adkfs` blocks inside it.
Nothing here is built yet; today's format 6 and its header are described in
[boot](boot.md#pci-and-disks) and their limits in
[Known debt](debt.md#known-debt). One change of format brings everything
below, so no volume is converted twice.

## Blocks and integrity

- Blocks of 4096 bytes. Every offset and length in the header and the
  superblock counts bytes or 4 KiB blocks, never device sectors, so disks of
  512-byte and 4 KiB sectors hold identical volumes.
- Data is encrypted by the volume's suite (below) in units of one block,
  with the block number as a little-endian `u64`, padded with zeros to the
  cipher's tweak size, as the tweak.
- Every block, tree node and the superblock carries a 32-byte tag: a 256-bit
  MAC (BLAKE2b-256 in keyed mode under a 256-bit key, a personalization
  string per use) over the encrypted block, its number and the transaction
  that wrote it. A tree node
  of 4096 bytes holds 128 tags, so tags take about 0.8 % of the disk and a
  volume of 2^48 blocks needs seven levels.
- The superblock's transaction digest is keyed too, and the hybrid journal of
  item 8, with small changes as compact entries, is part of the same format.
- The superblock keeps the boot counter's epoch, as format 6 does
  ([boot](boot.md#pci-and-disks)), so a whole disk copied back from an
  earlier boot is refused.
- An older format is refused with a clear message, never read half-way.
  Volumes of format 6 hold no real data when this format ships, so it is
  one of the exceptions of
  [names and versions](naming.md#on-disk-and-signed-formats) to reading the
  previous format.

## The file system

What `adkfs` keeps inside the volume for the people and programs that use it.
Its code comes with the file system of item 8; the fields are fixed here so
no volume is converted for them later.

### Feature flags

- The `adkfs` superblock, sealed and with its own generation, carries three
  64-bit sets of feature flags, as ext4 and ZFS do: `compat` (an older
  version mounts the volume and ignores the feature), `ro_compat` (it mounts
  it only to read) and `incompat` (it does not mount it). The header keeps
  only what the container needs (suite, slots).
- The flags are checked before the journal is replayed, since a feature may
  add journal records an older version cannot read.
- A flag is set only when its feature is first used, never when the volume
  is made, so returning to the previous release (A/B) still mounts a volume
  that has not used it. An unknown bit in `ro_compat` or `incompat` refuses
  the mount (or the write) with a clear message.

### Inodes

- Inodes live in an inode file, mapped by extents like any file, as in XFS,
  ZFS, Btrfs and APFS, instead of a table fixed when the volume is made. Free
  inodes are found through a structure of that file, never by a linear scan.
- An inode number is a `u64`. Each inode has a 64-bit generation that
  changes whenever its number is used again, and a handle names both, so a
  handle kept from a deleted file never opens the file that took its place.
- An inode takes 256 bytes: its size and type, three dates as `u64`
  nanoseconds since 1970 in UTC, little-endian, the unit of the `clock`
  protocol (`idl/clock.adl`, good until 2554): created, content changed and
  inode changed, its generation, its extents, and reserved bytes that are
  zero. Extents also keep reserved bytes at zero. A reserved byte is used
  only under a feature flag.
- There is no owner field: a file belongs to the account whose key holds it
  ([escrow](#escrow-for-an-organization)).

### Names

- The rule on disk is about bytes and names no Unicode version: valid UTF-8,
  1 to 255 bytes, no `/`, no control character (U+0000 to U+001F and U+007F
  to U+009F), and never `.` or `..`. Reading checks only this rule, so a
  later release that creates more names never makes an earlier one see a
  volume as corrupt.
- Spaces inside a name are allowed. When a name is created, the `files`
  service also requires Unicode normalization form C and no space at the
  start or end, so two names that look the same are the same bytes; reading
  never checks this.
- Lookups compare bytes, and the directory hash is over the bytes. Finding a
  name whatever its case or form is left to the program that asks, such as a
  file picker.
- The names of `/user/<name>` are encrypted under the account key
  ([escrow](#escrow-for-an-organization)); an encrypted name takes more room
  than its 255 bytes in clear, so its limit on disk is fixed apart from
  them.

### Growing

A volume can grow without being made again when its partition or virtual
disk grows: the new blocks join the free space, and the inode file and tag
tree grow with them. It never shrinks.

### Snapshots

Not built; the format leaves room for them so they come without converting a
volume. One `incompat` bit is reserved for shared blocks (a reference count
or lists of dead blocks), and the inode file, the generations and the dates
above are what snapshots of files and of the whole volume need. Until that
bit exists, the snapshots of the [shell](shell.md#disks) design
are a plan, not a feature.

## The cipher suite

- The fixed header and the superblock carry a 16-bit suite number, which
  names the data cipher and the tag MAC. Suite 1 is AES-256-XTS with keyed
  BLAKE2b-256. Suite 2 is reserved for Adiantum (XChaCha12 with AES-256, a
  256-bit key), for CPUs without AES instructions.
- Every key comes from the volume key through HKDF-SHA512, with the suite,
  the volume id and the key's purpose as its info, so a changed suite number
  gives wrong keys instead of a weaker cipher. An
  unknown suite is refused.
- Every build carries every suite that exists, in portable code, so a disk moved to
  another CPU always opens; the suite is chosen when the volume is made and
  never changes silently.

## The header

- Two copies of a 1 MiB area at the start of the partition; the file system
  starts at 2 MiB. Each copy has a 64-bit generation. A change is written
  over the older copy, flushed, and only then used; a reader takes the
  newest copy whose checksum holds and whose MAC verifies, and rewrites the
  other from it. A torn newer copy therefore yields the older one, which
  revocation (below) still governs.
- An HMAC-SHA512 under a key derived from the volume key covers every byte
  of the header: magic, suite, a random 32-byte volume id, the header
  generation, the key generation, the area and file system bounds, the block size, the
  re-encryption mark, and every slot, known or not. A checksum stays only
  to find a torn write quickly; the MAC decides whether a copy is trusted.
- The key generation and the re-encryption mark are zero until online
  re-encryption (item 10) uses them, so it needs no new format.

## Key slots

- One slot per factor of each user: a password with the TPM, the recovery
  code, a network key and an organization's escrow. A password slot without
  the TPM exists only to open a disk moved to a machine whose TPM does not
  hold its seal; no machine is installed without a TPM.
  There is no limit on the number of slots, only the size of the area, which
  holds hundreds of network slots of about 1.3 KB (ML-KEM-768 with X25519).
- Each slot starts with 16 bytes, little-endian: kind (`u16`), version
  (`u16`), flags (`u16`), group (`u8`) and threshold (`u8`), both zero until
  thresholds exist, length (`u32`) and id (`u32`). The hint byte below is
  the first byte of the body.
- A password slot holds a 32-byte random salt, and a slot that uses the TPM
  holds its own sealed object. Each slot wraps the volume key with an
  encrypt-then-MAC under HMAC-SHA512, keyed by HKDF-SHA512 from its factor. A slot of an unknown
  kind or version is skipped, so a later kind needs no new format.
- A password slot stores its Argon2id cost (memory, passes, lanes), bound
  into its key, and the code refuses a cost below the floor of the slot's
  version: 64 MiB and three passes for version 1, raised at setup until it
  takes about a second. Slots for 256-bit secrets (the recovery code, network
  and escrow) use HKDF alone. Network and escrow slots wrap with X25519 and
  ML-KEM-768 together, never a classical exchange alone.
- A password slot also names the rule it was accepted under: with the TPM at
  least eight characters, not only digits, and not in a list of common
  passwords; without the TPM at least fourteen characters or a generated
  five-word phrase, since the search then needs only the disk. A stricter
  rule later asks for a new password instead of changing the format.
- A one-byte hint per slot, keyed BLAKE2b of the volume id and the account
  name, lets an unlock try only the matching slots. It reveals eight bits of
  the name, enough for someone holding a list of names to guess which hold a
  slot.

## Revoking an old header

An attacker who kept a copy of an older header could bring back a slot that
was removed. Each slot that uses the TPM therefore seals its own secret under
a policy that also needs one bit of a set-only TPM bit index (`PolicyNV`,
bit clear) to be clear; the bit is the slot's id. Removing the slot sets its
bit, so its sealed object no longer opens on this TPM, whatever header it
comes from. The index is written only through a policy with the machine's
Secure Boot key, as the release index is ([TPM hardening](tpm.md)), so
nobody can set bits to lock the owner out. A volume has 64 such ids; past
them, the next re-encryption defines a new index. A factor that works
without the TPM (the recovery code, a moved disk's password, an escrow) is
revoked only by a new volume key. The TPM mechanism is reviewed with the
format in part A.

## Escrow for an organization

An escrow slot wraps the volume key and never an account key, and no account
key can be derived from the volume key or any slot: everything of a user,
file names included, stays under the account key. It is created only by a
profile an owner signs, which names the organization's key in the slot, and
every user sees at login that it exists. Removing it needs a new volume key.
