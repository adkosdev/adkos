# Disk that refuses writes at boot

A disk that already refuses writes when the machine starts, as a worn-out SSD does, opens no volume: the boot must record its number in it, and a journal or orphans left behind must be dealt with first. A volume that a newer release changed in a way that lets this one only read it (a `ro_compat` flag) opens only when the boot has nothing to record in it, as on a machine without a TPM, and a write in it is answered `Denied`, whose text speaks of the users service's own files.

- Class: Minor
- Why: Nothing is lost, but its files cannot be read on this machine until the disk takes writes, though a disk that starts refusing them later is read as before
- Stage: 2 (item 8: such a volume mounts read only, without moving the boot counter, and the accounts, which count wrong passwords in it, say how they open then)
