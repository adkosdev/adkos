# Erasure

Erasure: removing a user only deletes their key files and frees their blocks, which still open, until reused, with the disk secret and either the user's password and the TPM or their recovery key; there is no machine reset yet. `erase disk`, from the install image, zeroes the header with the volume's key, but a flash disk may keep an older copy of it, which the disk password with the TPM or the recovery code would open, the TPM keeps the volume's index, and on a disk whose partition table cannot be read whole it may not find a volume in a partition, which the shell says that once: erased again, the disk has an empty table and nothing tells that it held one. Erasure by destroying a key in the TPM is not built; what a reset must do so that the recovery code (the device phrase of [authority](../authority.md)) opens nothing it leaves is designed in [the final volume](../volume.md#resetting-the-machine).

- Class: Minor
- Why: Reading erased data needs the disk and every secret that opened it before; nothing opens with fewer
- Stage: 2 (item 10: removing a user and resetting the machine destroy a key held in the TPM, with a test)
