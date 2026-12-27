# Erasure

Erasure: removing a user only deletes their key files and frees their blocks, which still open, until reused, with the disk secret, the user's password and the TPM; there is no machine reset yet. Erasure by destroying a key in the TPM is not built; what a reset must do so that the recovery code (the device phrase of [authority](../authority.md)) opens nothing it leaves is designed in [the final volume](../volume.md#resetting-the-machine).

- Class: Minor
- Why: Reading erased data needs the disk and every secret that opened it before; nothing opens with fewer
- Stage: 2 (item 10: removing a user and resetting the machine destroy a key held in the TPM, with a test)
