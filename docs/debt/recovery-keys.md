# Recovery keys

Recovery keys shown once and not printable, of 160 bits in hexadecimal without a digit that catches a mistake: `libs/vault` reads the 24 words of [a user's recovery key](../authority.md#a-users-recovery-key), and the shell takes them, but nothing makes them yet, since the release before must read them first. The disk's code is not yet the device phrase of [authority](../authority.md).

- Class: Minor
- Why: A lost key costs the data of a machine whose TPM fails, but nobody gains access, and no disk is set up until the end of its code is typed back
- Stage: 2 (item 10)
