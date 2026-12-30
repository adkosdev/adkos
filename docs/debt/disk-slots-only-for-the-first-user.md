# Disk slots only for the first user

Disk slots only for the first user: users created later get no disk slot, changing the first user's password leaves the disk password as it was until `set disk password` changes it, and a server's secret can only be changed for a password; accounts made before accounts recorded their machine keep a recovery key bound to the old machine secret, so they are lost when the TPM changes or a forgotten disk password is replaced.

- Class: Minor
- Why: It refuses work: the first user, a server's secret or the recovery code still opens the disk, and nothing opens it with fewer factors; only volumes and accounts made before this release are affected
- Stage: 2 (item 10)
