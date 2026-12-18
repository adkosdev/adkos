# The final volume

Part of the [foundations](FOUNDATIONS.md). The design of the one on-disk
format that item 8 of the [roadmap](roadmap.md#stage-2-the-base-complete-in-qemu)
freezes in part A of stage 2, before any volume holds real data: the
encrypted volume's header and key slots, and the `adkfs` blocks inside it.
Nothing here is built yet; today's format 6 is described in
[boot](boot.md#file-system), its header in [boot](boot.md#encrypted-users-and-the-tpm) and their limits in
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
- A disk that confirms a flush and then loses what it wrote looks the same
  as a copy brought back from an earlier boot. So a volume older than the
  counter is refused for normal use, but its owner may open it with the
  recovery code read-only: it is mounted with a warning that the disk lost
  writes or was replaced, nothing is ever written to it in that state, and
  the files can be copied out. This rule is part of the review of the format.
- Before the format is frozen, tests cover a block torn at a 512-byte
  sector, a disk that lies about flushes, a firmware update that changes the
  measured boot, a cleared TPM, and a power loss at each step of an A/B
  update.
- An older format is refused with a clear message, never read half-way.
  Volumes of format 6 hold no real data when this format ships, so it is
  one of the exceptions of
  [names and versions](naming.md#on-disk-and-signed-formats) to reading the
  previous format.

## The file system

What `adkfs` keeps inside the volume for the people and programs that use it.
Its code comes with the file system of item 8; the fields are fixed here so
no volume is converted for them later. Every integer it writes is
little-endian.

### Feature flags

- The `adkfs` superblock, sealed and with its own generation, carries three
  64-bit sets of feature flags, as ext4 does: `compat` (an older version
  mounts the volume and ignores the feature, so the feature must stay
  consistent when that version writes), `ro_compat` (it mounts it only to
  read) and `incompat` (it does not mount it). The header keeps only what
  the container needs, such as the suite, the bounds and the slots.
- The flags are checked before the journal is replayed, both in the
  superblock in force and in the one the journal would install, since a
  feature may add journal records an older version cannot read.
- A flag is set only when its feature is first used, never when the volume
  is made, so returning to the previous release (A/B) still mounts a volume
  that has not used it. An unknown bit in `incompat` refuses the mount, and
  one in `ro_compat` refuses every write, each with a clear message.

### Inodes

- Inodes live in an inode file, mapped by extents like any file, as in XFS,
  ZFS, Btrfs and APFS, instead of a table fixed when the volume is made. Free
  inodes are found through a structure of that file, never by a linear scan.
  The superblock holds the inode file's own inode, and the root directory has
  a fixed number.
- An inode number is a `u64`. Each inode has a 64-bit generation that
  rises whenever its number is used again and never goes back, and a handle
  to a file names both, so a handle kept from a deleted file never opens the
  file that took its place.
- An inode takes 256 bytes: its size and type, three dates as `u64`
  nanoseconds since 1970 in UTC, the unit of the `clock` protocol
  (`idl/clock.adl`, good until 2554): created, content changed and
  inode changed, its generation, its extents, and reserved bytes that are
  zero. A reserved byte is used only under a feature flag.
- An extent takes 32 bytes, little-endian: the first logical block (`u64`),
  the first physical block (`u64`), the physical and the logical length in
  blocks (`u32` each, equal while nothing is compressed), flags (`u8`:
  reserved but never written, shared, compressed), the compression algorithm
  (`u8`, 0 for none), two reserved bytes, and a key id (`u32`, 0 for the
  file's own key). A reserved extent reads as zeros, so space can be set
  aside before it is written. The shared and compressed flags, the algorithm
  and the key id stay 0 until their feature flags are set; the key id lets a
  shared block keep the key it was written with, as APFS does, so a clone
  never needs its source's key.
- There is no owner field: a file under `/user/<name>` belongs to the
  account whose key holds it ([escrow](#escrow-for-an-organization)), and
  every other file to the system.

### Names

- The rule on disk is about bytes and names no Unicode version: valid UTF-8,
  1 to 255 bytes, no `/`, no control character (U+0000 to U+001F and U+007F
  to U+009F), and never `.` or `..`. Reading checks only this rule. A later
  release may accept more names when they are created, but only within this
  rule, so an earlier release never sees its volume as corrupt; a name
  outside it needs an `incompat` flag.
- Spaces inside a name are allowed. When a name is created, the `files`
  service also requires Unicode normalization form C and no space at the
  start or end, so a name typed composed or decomposed is stored as the same
  bytes; reading never checks this.
- Lookups compare bytes, and the directory hash is over the bytes. Finding a
  name whatever its case or form is left to the program that asks, such as a
  file picker.
- The names of `/user/<name>` are encrypted under the account key
  ([escrow](#escrow-for-an-organization)). There the rule above and the
  255-byte limit apply to the name in clear, once the account key opens it;
  the stored name is bytes, longer than the name in clear, with a larger
  limit of its own, and the directory hash is over those stored bytes. A name is
  encrypted deterministically under a key of its directory, as fscrypt does,
  so the same name in the same directory always gives the same bytes and is
  found by its hash; equal names in one directory cannot exist, so this
  reveals nothing, and the same name in two directories gives different
  bytes.

### Growing

A volume can grow without being made again when its partition or virtual
disk grows. The header's bounds are raised first; then one transaction adds
the new blocks to the free space and to the tag tree, which gains a level
when the number of blocks passes a power of 128, and changes the size in the
superblock. A power loss before that transaction leaves the old size. The
new blocks need no writes, since a tag of zeros reads as a block never
written, as in format 6. The inode file grows as files are created, not
with the volume. A volume never shrinks.

### Compression

Not built; it comes under a feature flag, in the extent fields above. Data
is compressed before it is encrypted, per extent, and its physical length
is rounded up to whole 4 KiB blocks. By default only the system and the
installed apps are compressed, since they are public and signed. Each
user's data stays uncompressed, because the compressed size of a block hints
at what it holds, unless an app asks for it on one file of its own, such as
a log.

### Freed blocks

When a block is freed, its tag is set back to zeros in the same
transaction, so the block reads as never written whatever the disk returns
for it afterwards. The blocks freed are then discarded (TRIM) in batches,
never at each delete, so the disk can erase them; this shows which blocks
are free, as on Android, iOS and APFS, and nothing of what they held, since
the encryption tweak is the block number and a block moved elsewhere is
encrypted again there.

### Snapshots

Not built; the format leaves room for them so they come without converting a
volume. One `incompat` bit is reserved for shared blocks (a reference count
or lists of dead blocks), and the inode file, the generations and the dates
above are part of what snapshots of files and of the whole volume need.
Until they are built, the snapshots of the
[shell](shell.md#undoing-changes) design are a plan, not a feature.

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

## The TPM's lockout auth

Of what the system can hold, only the TPM's lockout hierarchy auth value
resets the dictionary-attack count or clears the TPM (the firmware's own
prompt clears it too). Today `users` sets a random one and forgets it
([TPM hardening](tpm.md)); the final header keeps it instead:

- A record of its own kind in the slot area holds the value as a TPM sealed
  object under the storage primary the seal pins, whose only policy is
  `PolicyAuthValue` with the seal's auth value, the one derived from the
  disk secret. It is not bound to PCRs, so a reseal after a changed boot
  still opens it, but only with the disk secret: never with the volume key
  alone, so the recovery code, an escrow, a network slot or a compromised
  `files` cannot reset the count and guess the password without limit, and
  each wrong try counts towards the same lockout. Its hint byte, group and
  threshold are zero, and there is at most one record.
- When `users` first seals to a TPM whose lockout hierarchy has an empty
  auth value, it sets the limits (with a lockout recovery of one day, never
  zero), sets this value and seals it, both through a salted session to the
  primary it proved ([the TPM bus](tpm.md#the-tpm-bus)), so the value never
  crosses the bus in clear; until the endorsement key's certificate is
  checked, a device answering for the whole TPM learns it, as it would the
  machine secret. A TPM whose hierarchy already has another value is left
  as it is, with no record.
- After the TPM releases the machine secret to a typed disk secret, `users`
  unseals the value and resets the count (`TPM2_DictionaryAttackLockReset`,
  proved by an HMAC), so an owner's earlier typing errors and unclean power
  offs no longer narrow the tries left. A refused reset is reported and
  changes nothing else; a device on the bus that makes it fail on purpose
  only blocks resets and clears for the lockout recovery time.
- The owner can clear the TPM from the shell with the value, after the
  trusted confirmation says that every seal on it is lost, those of other
  systems too, with the release and revocation indexes, and that the next
  boot needs the recovery code.
- A new disk secret seals the value again to its auth value; a new or
  cleared TPM gets a new record.

## Escrow for an organization

An escrow slot wraps the volume key and never an account key, and no account
key can be derived from the volume key or any slot: everything of a user,
file names included, stays under the account key. It is created only by a
profile an owner signs, which names the organization's key in the slot, and
every user sees at login that it exists. Removing it needs a new volume key.
