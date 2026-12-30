# Accounts of a disk only read

A disk that refuses writes when the machine starts, or a volume that a newer release changed in a way that lets this one only read it (a `ro_compat` flag), opens with the recovery code [to be read only](../volume.md#an-older-disk), its accounts too. But after an update that raises the release the accounts stay closed, since the raise waits for a disk that stores the header it needs. The same goes for an account never unlocked, and for each account after the disk is sealed again with a new machine secret (its password forgotten, or the TPM cleared or replaced), since its recovery key opens it only by writing its records again. A machine without a TPM checks no boot counter, so it opens such a disk as any other: each change fails when it is made, and no account opens, since it cannot count the try.

- Class: Minor
- Why: Nothing is lost, but what those accounts keep cannot be read on this machine until the disk takes writes
- Stage: 2 (item 8: the recovery key opens an account to be read, and such a disk is only read without a TPM too)
