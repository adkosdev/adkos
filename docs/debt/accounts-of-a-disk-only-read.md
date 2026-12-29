# Accounts of a disk only read

A disk that refuses writes when the machine starts, or a volume that a newer release changed in a way that lets this one only read it (a `ro_compat` flag), opens with the recovery code [to be read only](../volume.md#an-older-disk), but its accounts stay closed: each counts its wrong passwords in the volume, and a count that starts again on every boot would let whoever has the code guess them faster. A machine without a TPM checks no boot counter, so it opens such a disk as any other, and each change fails when it is made.

- Class: Minor
- Why: Nothing is lost, but what an account keeps cannot be read on this machine until the disk takes writes
- Stage: 2 (item 8: the accounts open to be read, with a wait before each try that a new boot does not shorten)
