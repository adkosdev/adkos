# Disk that refuses the older header copy

A disk that for good refuses to write the older copy of its volume header, though it takes other writes, opens with the newer copy but takes no change of the header: a changed one always goes over the older copy first, since a power loss while writing over the only good one would lose both. So after an update that raises the release the accounts stay closed, and once the disk needs a new seal, as for a new TPM or a forgotten password, it can [only be read](../volume.md#an-older-disk), without [the accounts](accounts-of-a-disk-only-read.md).

- Class: Minor
- Why: The files outside the accounts can still be copied out, and nothing opens with fewer factors; a drive moves a worn block elsewhere on its own until it is close to failing
- Stage: 2 (item 8: the recovery key opens an account to be read); the rest is kept by design, since a third copy of the header would change the disk format for a drive that has to be replaced anyway
