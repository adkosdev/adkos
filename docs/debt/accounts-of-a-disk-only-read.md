# Accounts of a disk only read

A disk that refuses writes when the machine starts, or a volume that a newer release changed in a way that lets this one only read it (a `ro_compat` flag), opens with the recovery code [to be read only](../volume.md#an-older-disk), its accounts too. But after an update that raises the release the accounts stay closed, since the raise waits for a disk that stores the header it needs. So does an account never unlocked, which holds nothing yet.

- Class: Minor
- Why: Nothing is lost, but what those accounts keep cannot be read on this machine until the disk takes writes
- Stage: 2 (item 8)
