# Sealed adkfs volumes with short tags

Sealed `adkfs` volumes (format 6) use 128-bit tags, and the transaction digest in the superblock is an unkeyed 128-bit BLAKE2b.

- Class: Minor
- Why: Forging a keyed tag takes about 2^128 tries, guessing either the tag or, with a quantum computer, its 256-bit key; the digest only selects which genuine journal to replay; both are below the 256-bit integrity floor of the principle
- Stage: 2 (item 8): one final format with 4 KiB blocks and 32-byte tags in BLAKE2b's keyed mode, the digest keyed too, before any volume holds real data
