# Disk that refuses the older header copy

A disk that for good refuses to write the older copy of its volume header, though it takes other writes, opens with the newer copy but takes no change of the header: a changed one always goes over the older copy first, since a power loss while writing over the only good one would lose both.

- Class: Minor
- Why: After an update that raises the release the accounts stay closed, and with a new TPM the disk does not open; a drive moves a worn block elsewhere on its own until it is close to failing, and nothing opens with fewer factors
- Stage: 2 (item 8: the recovery code mounts such a volume to read only)
