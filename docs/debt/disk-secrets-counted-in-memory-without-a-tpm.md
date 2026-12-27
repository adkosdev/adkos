# Disk secrets counted in memory without a TPM

On a machine without a TPM, wrong disk secrets are counted only in memory, since the disk is not open to record them, so a reboot starts the count again; with a TPM, its lockout counts them too (32 wrong guesses, then one more every 10 minutes).

- Class: Minor
- Why: Each guess still costs Argon2id and a boot, and needs the machine in hand
- Stage: 2 (item 11): machines without a TPM refused
