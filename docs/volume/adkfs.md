# The file system of the final volume

Part of [the final volume](../volume.md), whose rules for integers, reserved
bytes and keys hold here too. What `adkfs` format 7 keeps inside the volume
(`libs/fs/src/v7.rs`), which every new volume has;
[boot](../boot/services.md#file-system) says how `files` uses it.

## Tags

- Every block but the superblock and the journal has a 32-byte tag:
  BLAKE2b-256 keyed with the volume's tag key over the block's number (`u64`)
  and its 4096 bytes as they are on the disk, encrypted. A tag of zeros marks
  a block never written or freed, which reads as zeros whatever the disk
  returns; a computed tag of zeros is stored with its first byte 1.
- A bitmap whose tag is zeros is that of a group where nothing was ever used:
  it stands for the bitmap that [groups](#groups) gives a group with no data,
  its first 136 blocks, the journal's and those past the end of the volume
  marked. So making or growing a volume writes nothing in the groups it does
  not use.
- A tree node is a block of 128 tags, itself encrypted and tagged in the node
  above, and the superblock holds the tag of the top node. Tags take about
  0.8 % of the disk. A volume has the fewest levels whose nodes cover its
  blocks, at least two: seven at 2^48 blocks, the most a volume may have.
- The tag names no transaction: a block put back to an older version fails
  against the node above it, and the superblock, which every commit replaces,
  holds the root.

## Groups

A volume is cut into groups of 128 × 128 blocks (64 MiB), so every tree node
and bitmap has a place that does not depend on the size of the volume, and
growing moves nothing:

| Block in the group | What |
| --- | --- |
| 0 | the superblock in group 0; reserved in the others |
| 1 to 128 | the tree's leaves (level 0): leaf *n* tags blocks 128 *n* to 128 *n* + 127 of the group |
| 129 to 134 | the nodes of levels 1 to 6; node *i* of level *L* is in group *i* × 128^(*L* − 1), at block 128 + *L* |
| 135 | the bitmap: one bit for each block of the group, the lowest bit of the first byte first, 1 for a block in use; its second half is reserved |
| 136 to 16383 | the journal in group 0, then data |

Block 0 of the other groups is kept for copies of the superblock. The first 136
blocks of a group are marked in use, and so are the journal's and those past
the end of the volume. The tag slots of the superblock, the
journal and the tree's own nodes are zeros in the leaves. The last group may
be shorter, but not below 1024 blocks: a smaller rest is left out of the
volume. The smallest volume is 1024 blocks (4 MiB). Those slots of zeros are
never read as blocks through a leaf: each of these blocks is checked by its own
rule. No extent, tree block or attributes
cross a group or take one of its first blocks or of the journal's.

## The superblock

Block 0, encrypted like any other:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic: `adkfs`, two zeros and 7 |
| 8 | 8 | blocks of the volume |
| 16 | 8 | first block of the journal, 136 |
| 24 | 4 | slots for a block transaction, 128 to 496 |
| 28 | 4 | blocks of the logical log, 16 to 1551 |
| 32 | 8 | `compat` flags |
| 40 | 8 | `ro_compat` flags |
| 48 | 8 | `incompat` flags |
| 56 | 2 | suite, the header's |
| 58 | 6 | reserved |
| 64 | 32 | volume id, the header's |
| 96 | 16 | key of the directory hash, random |
| 112 | 8 | generation, one more at each block commit |
| 120 | 8 | epoch of the boot counter |
| 128 | 8 | lowest header generation accepted |
| 136 | 8 | first inode of the [unfinished list](#block-commits), or 0 |
| 144 | 8 | first free inode, or 0 |
| 152 | 8 | inodes in the inode file |
| 160 | 32 | tag of the top tree node |
| 192 | 32 | digest of the transaction that wrote it |
| 224 | 256 | the inode of the inode file, of kind 1 and generation 0 |
| 480 | 8 | re-encryption mark: 0 until item 10 uses it, under an `incompat` flag |
| 488 | 3576 | reserved |
| 4064 | 32 | its own tag: BLAKE2b-256 under the superblock key over the bytes before it |

- A volume whose suite, id or number of blocks disagrees with its header is
  refused, except after a grow cut short (below).
- The digest is BLAKE2b-256 under the digest key over each other block of the
  transaction in order: its number, then its 4096 bytes as they are on the
  disk.
- **The anchor.** The epoch is all that ties the volume to the TPM: a block
  commit records the value the boot counter takes next, and then the counter
  moves, at every boot and [during it](../boot/encrypted-users.md#encrypted-users-and-the-tpm).
  A TPM forgets at a power loss whatever is not in its NV memory, which wears,
  so no scheme tells the last commit without a write there. Whoever cuts the
  power, and then the end of the logical log or puts back a commit, takes back
  what came after the last anchor, unnoticed.

## Feature flags

- The superblock, sealed and with its own generation, carries three
  64-bit sets of feature flags, as ext4 does: `compat` (an older version
  mounts the volume and ignores the feature, so the feature must stay
  consistent when that version writes), `ro_compat` (it mounts it only to
  read) and `incompat` (it does not mount it). The header keeps only what
  the container needs, such as the suite, the bounds and the slots.
- A `compat` feature may use reserved bytes of the superblock and of inodes
  only, which a release that does not know it leaves as they were when it
  writes over them, except when it frees or makes an inode, which starts
  from zeros. In the other structures, extents in an inode included, they stay
  zeros. No `compat` feature may keep the number of
  a block there, which such a release would never free. A `ro_compat` feature
  may use any reserved bytes and bits.
- The flags are checked before the journal is replayed, both in the
  superblock in force and in the one the journal would install, since a
  feature may add journal records an older version cannot read.
- A flag is set only when its feature is first used, never when the volume
  is made, so returning to the previous release (A/B) still mounts a volume
  that has not used it. An unknown bit in `incompat` refuses the mount, and
  one in `ro_compat` refuses every write, each with a clear message; a journal
  is then replayed in memory only.

## Inodes

- Inodes live in the inode file, mapped by extents like any file, 16 to a
  block. An inode number is a `u64`, its place in that file. Number 0 is never
  used, so 0 ends a list, and the root directory is number 1.
- Free inodes form a list from the superblock through their `next` field, so
  one is found without a search. When the list is empty the file grows by one
  block, whose other numbers then form the list, lowest first. It grows as files
  are created, not with the volume, and never shrinks.
- Freeing an inode sets it to zeros but for its generation and `next`, and
  makes it the first of the list. So the order of the list is the same
  whichever release replays a log.
- The generation rises whenever a number is used again and is kept while the
  inode is free. A handle to a file names both, so a handle kept from a
  deleted file never opens the file that took its place.
- An inode has one name: there are no hard links.
- There is no owner field: a user's own file, `~/<name>`, belongs to the account
  whose key holds it ([escrow](../volume.md#escrow-for-an-organization)), and
  every other file to the system.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | kind: 0 free, 1 file, 2 directory, 3 orphan, 4 guest link |
| 1 | 1 | reserved |
| 2 | 2 | flags: bit 0, executable for guests; the rest reserved |
| 4 | 4 | reserved |
| 8 | 8 | size in bytes, at most 2^56; a multiple of 4096 in a directory |
| 16 | 8 | generation |
| 24 | 8 | created |
| 32 | 8 | content changed |
| 40 | 8 | inode changed |
| 48 | 8 | next inode of the free or the unfinished list, or 0 |
| 56 | 8 | first block of the guest attributes, or 0 |
| 64 | 4 | bytes of the guest attributes, at most 64 KiB, in consecutive blocks |
| 68 | 4 | reserved |
| 72 | 8 | top block of the [extent tree](#the-extent-tree), or 0 |
| 80 | 64 | up to two extents, when all of the file's fit here: in order, the first place first, zeros for none |
| 144 | 1 | protection class of the key: 1 only while unlocked, 2 after first unlock, 0 without a key; then the bytes up to 231 are zeros |
| 145 | 1 | version of the wrap and of what the key encrypts, 1 |
| 146 | 6 | reserved |
| 152 | 16 | nonce |
| 168 | 32 | the file's own key, encrypted, or for a directory the key of its names |
| 200 | 32 | tag of that wrapped key |
| 232 | 8 | inode number the extent tree was made for, 0 without a tree |
| 240 | 8 | generation of that inode, 0 without a tree |
| 248 | 8 | reserved |

- **The file's key.** A file of a user has a random 32-byte key of its own,
  wrapped under the user's key for its class. `users` wraps and opens it;
  `files` only stores it. The class key is 64 bytes: HKDF-SHA512 of the account
  key, with no salt and as info the label `adkos-crypt5 class`, ended by a NUL,
  and the class. The wrap is made as
  [a slot's](../volume.md#the-body-of-a-slot), from the class key with no salt
  and info `adkos-crypt5 file ‖ volume id ‖ kind ‖ inode number ‖ generation ‖
  class ‖ wrap version`, its label ended by a NUL too, so the
  key of a file does not open under another number, generation, kind or class.
  `files` takes the inode's number and generation before the key is wrapped and
  says them to `users`; the wrap goes in the entry that makes the inode. What it encrypts is under
  [what a file's key encrypts](#what-a-files-key-encrypts). A class or a version
  that a release does not know refuses the file, which is never read as one
  without a key, and no `compat` or `ro_compat` feature
  may use the bytes 144 to 231: a change there takes a new version.
- Dates are `u64` nanoseconds since 1970 in UTC, as the `time`
  protocol tells them (`idl/time.adl`), good until 2554.
- **Shared with a virtual machine.** A guest needs two things adkos does not
  use: a file's executable bit and symbolic links. The bit means nothing to
  adkos. A guest link is opaque: its target, at most 4 KiB, is its content,
  and `files` and the shell show it but never follow it. Guest attributes are
  `user.*` only, never `security.*`, `trusted.*` or access lists; `files`
  shows them and drops them when a file is shared outside its user. In a file
  with a key `users` does all this, since `files` sees neither in clear. All
  three stay unused until virtual machines come. They need no feature flag:
  every release of this format keeps them, the attributes as bytes it need
  not understand, and frees them with the file.
- **Past the size.** The bytes of the last block past the size are zeros: a cut
  that ends inside a block writes that block again with zeros there, in the
  commit that lowers the size. In a file with a key those are the bytes in
  clear, so `files` cannot check them and takes such a cut only with the block
  encrypted again. Written extents past the size are freed before
  the size grows again, so what a file held never comes back.

### Extents

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | first logical block |
| 8 | 8 | first physical block |
| 16 | 4 | physical length in blocks |
| 20 | 4 | logical length in blocks, equal while nothing is compressed |
| 24 | 1 | flags: bit 0, reserved but never written; bit 1, shared; bit 2, compressed; the rest reserved |
| 25 | 1 | compression algorithm, 0 for none |
| 26 | 2 | reserved |
| 28 | 4 | key id, 0 for the file's own key |

A reserved extent reads as zeros, so space can be set aside before it is
written. The shared and compressed flags, the algorithm and the key id stay 0
until their `incompat` flags are set. The key id lets a shared block keep the key
it was written with, as APFS does, so a clone never needs its source's key.

### The extent tree

A file of up to two extents keeps them in its inode. When it needs a third,
all of them move to a tree of blocks sorted by first logical block, and the two
places in the inode are zeros, so an extent is looked for in one place only.
A block of the tree starts with 32 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | level: 0 holds extents, a higher one blocks of the level below; at most 6 |
| 1 | 1 | reserved |
| 2 | 2 | entries in use, at least 1 |
| 4 | 4 | reserved |
| 8 | 8 | inode number the tree was made for, 0 for the inode file's |
| 16 | 8 | generation of that inode |
| 24 | 8 | reserved |

- Level 0 then holds up to 127 extents. A higher level holds up to 254 pairs of
  16 bytes: the first logical block below (`u64`) and the block that holds it
  (`u64`). Places past the ones in use are zeros.
- Entries rise strictly by logical block, and extents never overlap in the file
  nor, unless shared, on the disk. Everything
  below a pair is at or after its first logical block and before that of the
  next pair, so taking away the first extent of a block changes no block above
  it, and a block that hangs from the wrong place, or that belongs to another
  file, is refused.
- The inode that has the tree says what number and generation its blocks name.
  They are its own but after its content was replaced: the new content is made
  under an inode without a name, and one block commit exchanges the size, the
  extents, the tree and these two fields of both, whatever the size of the
  trees. Each inode keeps its key.
- A full block splits in two, and a block left empty is freed. The tree need
  not balance itself again when a file shrinks, and a tree whose extents would
  fit in the inode may stay a tree.
- Extents that follow each other both in the file and on the disk, inside one
  group, may be joined at any time, also by the replay of the log, when their
  flags, algorithm and key id are the same and neither is compressed.

## Names

- The rule on disk is about bytes and names no Unicode version: valid UTF-8,
  1 to 255 bytes, no `/`, no control character (U+0000 to U+001F and U+007F
  to U+009F), and never `.` or `..`. Reading checks only this rule. A later
  release may accept more names when they are created, but only within this
  rule, so an earlier release never sees its volume as corrupt; a name
  outside it needs an `incompat` flag.
- Spaces inside a name are allowed. When a name is created, the `files`
  service also requires no space at the start or end and Unicode normalization
  form C, and refuses the name otherwise, so no two new names differ only in how
  their accents are encoded. A name from before is still read, and kept when its
  file is moved. `files` does not change the name itself: a program that listed
  one name and was given another could replace a file it took for missing. A
  program that takes names from a person brings them to form C.
- Lookups compare bytes, and the directory hash is over the bytes. Finding a
  name whatever its case or form is left to the program that asks, such as a
  file picker.
- The names below `~` are encrypted under the account key
  ([escrow](../volume.md#escrow-for-an-organization)). There the rule above and
  the 255-byte limit apply to the name in clear, once the account key opens it;
  the stored name is bytes, longer than the name in clear, with a larger
  limit of its own, and the directory hash is over those stored bytes. A name
  is encrypted deterministically under a key of its directory, as fscrypt does,
  so the same name in the same directory always gives the same bytes and is
  found by its hash; equal names in one directory cannot exist, so this
  reveals only that a name came back after it was removed, and the same name in two directories gives different
  bytes.

## Directories

The content of a directory is a set of 4096-byte nodes, at the logical blocks
of its inode, that spread its names by hash. The hash is SipHash-2-4 of the
stored bytes of the name under the superblock's key, and its bits are taken
from the highest down. A new directory has no node; the first name
makes node 0, where every search starts. The size of a directory is that of its
nodes, 4096 bytes each. Each node starts with 16 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | kind: 1 a leaf, 2 an inner node |
| 1 | 1 | bits of the hash that everything below shares: 0 to 64 in a leaf, a multiple of 8 up to 56 in an inner node |
| 2 | 2 | bytes of entries, 0 in an inner node |
| 4 | 4 | reserved |
| 8 | 8 | those shared bits, as the highest of a `u64`, the rest zeros |

- **A leaf** then holds its entries one after another, then zeros. An entry is
  the inode number (`u64`), never 0, the length of the name (`u16`) and the
  name. No two are of the same name.
- **An inner node** then holds 256 logical block numbers (`u64`), one for each
  value of the next 8 bits of the hash; the last 2032 bytes are reserved. None
  is 0. Several places next to each other lead to the same leaf while the leaf
  shares fewer bits than the place names.
- **A full leaf splits by its next bit.** When the number of bits it shares is
  not a multiple of 8, the names whose next bit is 1 go to a new leaf, which
  takes the upper half of its places in the inner node above. When it is, the
  leaf's node becomes an inner node and its names go to two new leaves. So an
  added name makes one or two nodes at each split, whatever the size of the
  directory.
- Below an inner node that shares *d* bits, another inner node shares exactly
  *d* + 8 and a leaf *d* + 1 to *d* + 8, and a leaf of *d* + *k* bits is named
  by exactly the 2^(8 − *k*) places those bits lead to. A reader checks this on
  the way down, and that every name in a leaf hashes to the bits it shares. So
  a node never leads back to itself, and a name put where a search would not
  find it is corruption, not a name that is listed and cannot be removed.
- A full leaf that shares all 64 bits refuses the name.
- A leaf that empties stays. A directory never shrinks until it is removed.

## The journal

The journal starts at block 136 with one descriptor block, then the slots of a
block transaction, then the logical log. Its size is set when the volume is
made and is read from the superblock ever after, also once the volume grows:
1/64 of the volume, rounded down, but at least 145 blocks and at most 2048
(8 MiB). Of the blocks after the descriptor, all but 16 are slots, up to 496 of
them, and the rest is the log.

A commit takes one of two forms: a **block commit** writes whole blocks, and a
**logical commit** records a small change as an entry of a few bytes, as ext4's
fast commits do.

**Writing over data.** A block outside a block transaction is never written in
place, since a power loss would leave it torn and failing its tag. New content
goes to free blocks and the commit changes the extents and tags, or the block
goes through the slots. The second is how the content of a file of one block is
replaced when no block is free, so a full volume still counts wrong passwords.

### Block commits

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic: `adkjrnl` and 3 |
| 8 | 1 | 1, a block commit |
| 9 | 3 | reserved |
| 12 | 4 | number of blocks |
| 16 | 8 | the generation this commit makes |
| 24 | 104 | reserved |
| 128 | 3968 | the number of each block, `u64`, rising, the superblock's first |

- Each block is encrypted once, for its own number, and the same bytes go to
  its slot and to its home. The descriptor is encrypted for its own number.
- The order is: slots and descriptor, flush, homes, flush, clear the
  descriptor. A flush comes first when the commit adds blocks written straight
  to free places, so its descriptor is never safe before they are.
- Finding a commit cut short writes nothing: it is read from memory, and the
  first change, which may be the one that carries out the log, writes it again,
  slots included, before anything else. When the disk
  cannot read a block of the journal the mount fails, since the homes may be
  half written and trying again loses nothing.
- A mount replays it only when the superblock in it is genuine, the numbers
  rise, none is in the journal or past the volume that superblock describes,
  which must fit the header's length, its digest matches the others, and its
  generation is the one in the descriptor and either follows the superblock in
  force or is the one in force. Anything else is left out.
- After a commit that failed, the volume is read from the disk again, and only
  the superblock in force before, with every logical commit that was safe, or
  the one of that commit is taken. Otherwise a disk that refuses a write could
  put an older volume in place of the one in use, past the boot counter, which
  only a mount checks.
- A commit is whole when its superblock is genuine, of the descriptor's
  generation, which follows the one in force or is that one, and its digest
  matches the others. A whole commit with an unknown `incompat` flag refuses
  the mount before any other check. One that is not whole is left out whatever
  its flags say.
- When block 0 itself is not genuine, as after a write torn at a 512-byte
  sector, any journal that passes the other checks is replayed. That is why the
  journal's place is fixed and the descriptor alone says how many slots to
  read. It adds nothing to what whoever can write the disk could do by hand.
- A transaction counts the tree path of each block it changes and the
  superblock, which takes a slot too. At seven levels one metadata block costs
  at most eight, so the 128 slots are almost twice the room that eight such
  blocks need.
- **A free that does not fit** in one transaction, since each tag set back to
  zeros changes a leaf of the tree, is done in several, from the end of the
  file. The first of them, a block commit, puts the inode in the unfinished
  list, which starts in the superblock and follows the `next` field: as an
  orphan when it is removed, and with its kind kept and its size lowered when
  it is cut. The last one takes it out. Whoever mounts the volume to write goes
  through that list and frees the orphans and the extents past the size of the
  others, after the log is replayed. A file that is cut and then removed stays
  in its place as an orphan. An inode leaves the list only by a block commit:
  until then no log entry frees it or raises its size, and none names an
  orphan.
- **A file made aside**, to take the place of the content of another once it is
  whole or to be a new one, is in the memory of whoever serves the volume while
  it is small, and the disk has nothing of it but free blocks that no other file
  takes. It is then placed in one commit
  that writes its content, in the log when it fits there. A larger one is an
  orphan of that list too, after the ones that wait to be freed.
  It stays there while whoever serves the volume keeps it, and every change of
  it is a block commit; the other files go on using the log meanwhile. One
  block commit gives its content to the other file, which it may make with its
  name, and takes that one's, which is then freed. After a power loss the next mount frees it, as any orphan.
- **A damaged file**, whose extents or tree are refused, never keeps a volume
  from being mounted; only an error of the disk does. Its inode leaves the
  list, the blocks it has stay in use, and an orphan stays one, in no list. A
  file that was cut cannot grow while it has written extents past its size,
  until it is removed or its whole content is replaced, which for a file with a
  key takes a new file that is given its name. If the inode itself is
  refused, or is a free one or a directory, the list ends there and that inode
  is not changed: at a mount, the files made aside after it stay orphans in no
  list too. Removing a file whose inode is refused takes only its name
  away: the inode and its blocks stay in use. A directory with a node that is
  refused is not removed, since names it still has would go with it.
- **Damage never keeps a new file from being made** while the rest has room. A
  `next` that is no inode ends its list. When the head of the free list is
  refused or is not free, the list is given up and a new one starts with a new
  block of the inode file. A group whose bitmap is refused has no free blocks,
  and neither has a leaf of tags that is refused. A block with a tag is in
  use, also when its bitmap says that it is free.

### Logical commits

A logical commit writes no tree node and no superblock. It says what to
change on top of the block commit in force, and the next block commit carries
out all of them at once and makes them stale. Each log block is encrypted for
its own number, like any other.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic: `adkjrnl` and 3 |
| 8 | 1 | 2, a logical commit |
| 9 | 1 | reserved |
| 10 | 2 | bytes of entries |
| 12 | 4 | sequence, from 0 after each block commit |
| 16 | 8 | generation of the superblock it applies to |
| 24 | 8 | reserved |
| 32 | 32 | tag |
| 64 | 4032 | entries, then zeros |

- The tag, taken before encryption, is BLAKE2b-256 under the log key over the
  tag of the block before it, or for sequence 0 the own tag of the superblock
  in force, then this block with its tag as zeros. Block *n* of the log holds
  sequence *n*, so no place of the log is written twice under one generation.
  Starting from the superblock's tag, and not only its generation, keeps out
  entries made on another superblock of the same generation, which a disk that
  loses writes can leave behind.
- **It must fit.** A logical commit is accepted only while everything the log
  then holds, with its tree paths and the superblock, fits in one block
  transaction, and the free blocks its replay needs exist. A block the replay
  will have to choose itself (a directory's leaf, the extent tree, the inode
  file growing) counts as if it fell in a group of its own, with its whole tree
  path, that group's bitmap and the bitmap's leaf, because another release may
  choose differently. A file emptied and filled again counts each of the trees
  it had, and a replay gives up a tree only when its file has no extent left.
  The count joins no extents and takes the most blocks that a split may use.
  Otherwise, or when the log is full, a block commit comes first. So the change
  from the log to the tree is always a single commit, and a power loss in it
  leaves the log or its result, never part of it. A change that does not fit in
  one log block is a block commit.
- A mount reads the log after it chose the superblock in force, which may be
  the one of a commit cut short that the journal holds. It takes the blocks
  from sequence 0 while each has the generation in force, the next sequence
  and a right tag; the first that has not ends the log. When a data block that
  the last one adds does not match its tag, the power went before that commit
  was safe, and it is left out; the blocks it names are set aside too, since
  the same data written there again would make it count. In any other, each
  safe before the next was written, such a block was damaged later: the commit
  counts, and whoever reads the block is told. When the disk cannot read a
  block of the log, or one of the data blocks of the last one, the mount
  fails, as with the journal. It then sets aside every block that those
  entries name or free, so nothing the replay allocates, such as a directory's
  new leaf, takes one, and applies the entries in order in memory before the
  volume serves anything. The first commit after any mount, also one that
  found no log, and after any write of the log that failed, is a block commit,
  which writes the result too: so carrying out the log needs no write to read
  the files, and no place of the log is written again under its generation. A
  flush comes before it, since a volume mounted again without a power loss may
  have found data only in the cache of the disk. What a mount changes itself,
  such as the epoch or the unfinished list, goes in that commit or after it.
- **Damage** found while the log is carried out, in a file, a directory, an
  inode or a bitmap that it needs, never keeps the volume from being mounted.
  A logical commit is done as a whole or left out as a whole. One that meets
  damage is left out, and so are the later ones that change the same files in
  more than their names or give them a new name, since that name may be the
  one of a whole file they would replace; the rest is done. So a rename left
  out leaves the file under its old name, unless the directory that has it is
  what is damaged. So is a commit left out that, without those before it,
  lacks a free block or no longer fits in the block commit. A directory that
  still has something in it is not removed, and once the move of a directory
  to another was left out so are the later ones, since one could now go below
  itself. A damaged file that is removed goes away all the same: its blocks
  are freed when its extents can be read, and else stay in use. A change whose
  tags or tree path are already damaged does not go in the log, since no block
  commit could carry it out.
- Before anything else, the replay takes the number of every inode that the
  log makes out of the free list, or grows the inode file to have it, and
  gives it the generation of its entry. So an inode that is not made after all
  keeps that generation while free, and what had it open never reaches another
  file. When a number cannot be taken, for damage or for lack of a free block,
  the free list no longer starts at it, or the inode file grows no more until
  the next mount.
- The number of an inode freed since the block commit in force joins the free
  list only in the next one, and is not used again before it. So all that the
  log says of a number is of one file, a damaged file left out never touches
  one made after it, and a log that makes a number twice is corrupt.
- Its data goes only to blocks that were free at the block commit in force, and
  a block freed since then is not used again, nor discarded, before the next
  one. Data and log block share one flush, since the tags tell whether both
  landed. Space set aside is filled in place only by a block commit.

Each entry starts with its kind (`u8`), a reserved byte, the length of what
follows (`u16`) and four reserved bytes:

| Kind | Entry | What follows |
| --- | --- | --- |
| 1 | set an inode | number, its generation, size (0 for a directory, whose names say it), the three dates (`u64` each) |
| 2 | add an extent | inode number (`u64`), the extent, a tag for each physical block |
| 3 | free a range | inode number, first logical block, blocks (`u64` each) |
| 4 | make an inode | number (the head of the free list, or the first of a new block of the inode file when the list is empty or its head is damaged), generation (one more than the free inode's, 1 for a number never used), created (`u64` each), kind (`u8`), 7 reserved bytes, then the 88 bytes of the inode from offset 144 to 231: class, wrap and key |
| 5 | add a name | directory and inode number (`u64` each), the stored name |
| 6 | remove a name | directory and inode number (`u64` each), the stored name |
| 7 | free an inode | number, generation (`u64` each); its extents are freed by entries of kind 3 before it, the number joins the free list in the next block commit, and an inode that had guest attributes or an extent tree at the block commit in force is freed by a block commit instead |

A rename is kinds 6 and 5 in one log block. So are the kinds 6, 3 and 7 that
remove a file; when they do not fit there, a block commit makes it an orphan
first. Setting an inode does not change
its kind, flags, key or the file its tree was made for, which only a block
commit does; making one leaves its other fields, the reserved ones too, as zeros.

An entry is exactly as long as its fields. An unknown kind, another length, or
a number that nothing in the volume may have, under a right tag means the
volume is corrupt and refuses the mount: a new kind, or more in an old one,
comes under an `incompat` flag, set by a block commit before it is first used.
An entry whose inode, generation or name is not as it says is left out like one
that meets damage.

## Growing

A volume can grow without being made again when its partition or virtual
disk grows. The header's length is raised first, and a block commit carries out
the log if it holds anything; then another block commit raises
the number of blocks in the superblock, frees the new blocks of the last group
in its bitmap when that has a tag, and makes the levels the tree lacks: the
first node of each new level starts with the tag of the first node of the level
below, from the old top node up. A power loss leaves a volume
smaller than its header says, which mounts and goes on growing. The new blocks
need no other writes, since a tag of zeros reads as a block never written, or
as the bitmap of a group never used. A volume never shrinks.

## Freed blocks

When a block is freed, its tag is set back to zeros in the same transaction.
The blocks freed are then discarded (TRIM) in batches, never at each delete,
so the disk can erase them: every free one of a group where some were freed
since the mount, as its bitmap and its tag say, only after the block commit
that frees them is finished, its descriptor cleared, and never one used again
since. The blocks of a damaged leaf of tags are left out. What a mount finds
free waits until something else is freed in its group. This shows which
blocks are free, as on Android, iOS and APFS, and nothing of what they held.

## Compression

Not built; it comes under a feature flag, in the extent fields above. Data
is compressed before it is encrypted, per extent, and its physical length
is rounded up to whole 4 KiB blocks. By default only the system and the
installed apps are compressed, since they are public and signed. Each
user's data stays uncompressed, because the compressed size of a block hints
at what it holds, unless an app asks for it on one file of its own, such as
a log.

## Snapshots

Not built; the format leaves room for them so they come without converting a
volume. One `incompat` bit is reserved for shared blocks (a reference count
or lists of dead blocks), and the inode file, the generations and the dates
above are part of what snapshots of files and of the whole volume need.
Until they are built, the snapshots of the
[shell](../shell/safety.md#undoing-changes) design are a plan, not a feature.

## What a file's key encrypts

An inode whose class is not 0 has a key of its own (`libs/vault/src/file_key.rs`).
Its names or its content are encrypted under it by whoever holds the account's
keys, and `files` stores the result as it stores any other bytes: the volume
encrypts it again, so whoever has the volume key still reads none of it.
`files` serves such files to `users` ([services](../boot/services.md)), which
keeps an account's items so, in `/users/<name>/home`, a directory of class 2 made
with the first one; larger files wait ([Known debt](../debt.md#known-debt)).

- **Keys.** Each is 64 bytes, HKDF-SHA512 of the file's key, with no salt and as info
  `label ‖ suite (u16) ‖ volume id ‖ version (u8)`. The labels, each ended by a
  NUL, are `adkos-crypt5 names`, `adkos-crypt5 content` and `adkos-crypt5
  attributes`. The version is the inode's byte 145, so a later release can
  change how one file is encrypted without the keys of the accounts that are
  locked.
- **Names.** A directory with a class holds encrypted names only, and one
  without holds names in clear only. The name is filled with zeros up to a
  multiple of 32 bytes. Its seal is the first 32 bytes of HMAC-SHA512 over
  that, under the second half of the key. It is then encrypted with AES-256 in
  counter mode under the first half, whose first counter block is the first 16
  bytes of the seal and counts as one 128-bit big-endian number. The same in
  every suite. The stored name is the seal and then the encrypted name: 64 to 288
  bytes, a multiple of 32, which is all that `files` can check. A leaf holds at
  least 13. Whoever opens it checks the seal, that the filling is the shortest,
  and the rule for names. What else a new name must meet (normalization form C,
  no space at the start or end) `users` sees to, since `files` cannot.
- **Content.** Each block is encrypted whole with the suite's data cipher, its
  number in the file as the tweak, as the volume does with the block's number on
  the disk. So content moves, and replaces that of another file, without being
  encrypted again: it is made under the key of the file that gets it. That is for
  key id 0; another key id will say what its tweak counts from. A guest link's
  target is content. Guest attributes are encrypted the same way under their own
  key, their first block being 0 and the bytes past their length zeros in clear.
- **Items.** The content of an account's item (`libs/vault/src/home.rs`) is a
  nonce of 16 bytes, a tag of 32 and up to 256 bytes of text, in one block. The
  text is encrypted and sealed as the wrap of a key is, under the file's key
  with the label `adkos-crypt5 item`, a NUL, the item's name and a NUL. So
  another file in its place, or a changed one, opens nothing, though content
  alone has no seal.
- **A block that is not there**, in a hole or in a reserved extent, reads as
  zeros and is not decrypted. `files` says which ones are not there; bytes that
  are all zeros do not mean it.
- **Classes.** In a directory with a class everything has one, and none that
  stays open longer than the directory's: a file is not made, moved or given a
  class otherwise, since its name could not be found. One found otherwise is
  refused, and so is `~` itself without a class. `~` is of class 2, so that it
  can have files of both: once an account was unlocked `users` can still read the
  names in it after a lock, and only a directory of class 1 closes its names. To
  go from class 2 to class 1 a file takes a new key and is encrypted again, as a
  directory's names are, since a wrap kept from before still opens the old key;
  from 1 to 2 only the wrap changes. Otherwise a compromised `files`
  could give what it wrote in clear as a file of the account.
- **What it does not hide.** The volume key shows the kind of each file, its
  class, its size, dates and executable bit, how much its guest attributes take,
  which of its blocks are not there, how files are spread over directories, the
  length of each name in steps of 32 bytes and, since the disk keeps old blocks
  for a while, which 16 bytes changed between two versions of a block.
- **What it does not stop.** The content has no seal of its own under the file's
  key. So a compromised `files`, or whoever writes the disk with the volume key,
  reads nothing but can damage a block, give back an old one or one made of
  16-byte pieces of its versions, say that a block is not there, change a size or
  a date, or say that a name leads to another file of the same account or to
  none; and put a directory without a key in the place of `home`, which refuses to
  remove the account until it goes. A `files` that gives two inodes one number can also exchange their keys,
  with their classes.
