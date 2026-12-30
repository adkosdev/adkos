# Disk that refuses the older header copy

A disk that for good refuses to write the older copy of its volume header, though it takes other writes, opens with the newer copy but takes no change of the header: a changed one always goes over the older copy first, since a power loss while writing over the only good one would lose both. Once such a disk needs a new seal, as for a new TPM or a forgotten password, it can [only be read](../volume.md#an-older-disk), each account with its recovery key. After an update that raises the release its accounts stay closed on that TPM, also with their recovery key and once the disk is sealed again, since the raise waits for the header.

- Class: Minor
- Why: The files outside the accounts can still be copied out, and after such an update those in them wait for a drive that takes the header; nothing opens with fewer factors, and a drive moves a worn block elsewhere on its own until it is close to failing
- Stage: Kept by design: a third copy of the header would change the disk format for a drive that has to be replaced anyway
