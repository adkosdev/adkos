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
  with the block number, little-endian, as the tweak.
- Every block, tree node and the superblock carries a 32-byte keyed tag
  (BLAKE2b-256 in keyed mode, a personalization string per use). A tree node
  of 4096 bytes holds 128 tags, so tags take about 0.8 % of the disk and a
  volume of 2^48 blocks needs seven levels.
- The superblock's transaction digest is keyed too, and the hybrid journal of
  item 8, with small changes as compact entries, is part of the same format.
- An older format is refused with a clear message, never read half-way.

## The cipher suite

- The fixed header and the superblock carry a 16-bit suite number, which
  names the data cipher and the tag MAC. Suite 1 is AES-256-XTS with keyed
  BLAKE2b-256. Suite 2 is reserved for Adiantum (XChaCha12 with AES-256), for
  CPUs without AES instructions.
- The suite is an input to every key derived from the volume key, so a
  changed suite number gives wrong keys instead of a weaker cipher. An
  unknown suite is refused.
- Every build carries every suite in portable code, so a disk moved to
  another CPU always opens; the suite is chosen when the volume is made and
  never changes silently.

## The header

- Two copies of a 1 MiB area at the start of the partition; the file system
  starts at 2 MiB.
- An HMAC-SHA512 under a key derived from the volume key covers every byte
  of the header: magic, suite, a random 32-byte volume id, the 64-bit epoch
  and key generation, the area and file system bounds, the block size, the
  re-encryption mark, the sealer and its sealed blob, and every slot, known
  or not. A checksum stays only to tell a torn write from a forgery.
- The key generation and the re-encryption mark are zero until online
  re-encryption (item 10) uses them, so it needs no new format.

## Key slots

- One slot per factor, not per user: a password with the TPM, a password
  without it, the recovery code, a network key and an organization's escrow.
  There is no limit on the number of slots, only the size of the area, which
  holds hundreds of network slots of about 1.3 KB (ML-KEM-768 with X25519).
- Each slot starts with 16 bytes: kind, version, flags, a group and threshold
  (zero until thresholds exist), its length and its id. A slot of an unknown
  kind or version is skipped, so a later kind needs no new format.
- A password slot stores its Argon2id cost (memory, passes, lanes), bound
  into its key, and the code refuses a cost below the floor of the slot's
  version: 64 MiB and three passes for version 1, raised at setup until it
  takes about a second. Slots for 256-bit secrets (the recovery code, network
  and escrow) use HKDF alone.
- A password slot also names the rule it was accepted under: with the TPM at
  least eight characters, not only digits, and not in a list of common
  passwords; without the TPM at least fourteen characters or a generated
  five-word phrase, since the search then needs only the disk. A stricter
  rule later asks for a new password instead of changing the format.
- A one-byte hint per slot, from the header's salt and the account name, lets
  an unlock try only the matching slots; it reveals eight bits.

## Revoking an old header

The machine secret is sealed with a TPM policy on a counter equal to the
header's epoch. Changing or removing a factor raises the counter and seals
again, so a copy of an older header no longer opens anything that needs the
TPM. A factor that works without the TPM (the recovery code, a password on a
machine without one, an escrow) is revoked only by a new volume key.

## Escrow for an organization

An escrow slot wraps the volume key and never an account key, and no account
key can be derived from the volume key or any slot: everything of a user,
file names included, stays under the account key. It is created only by a
profile an owner signs, which names the organization's key in the slot, and
every user sees at login that it exists. Removing it needs a new volume key.
