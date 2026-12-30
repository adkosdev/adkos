# Old disk password without a TPM

Old disk password without a TPM: once the disk's password changes, the disk no longer takes the one before, but a copy of its header from before the change still opens with it, since no TPM refuses it; put back on the disk it opens the files there now only while the volume cannot record the new header, as when its disk takes no writes.

- Class: Minor
- Why: It takes a copy of the disk made before the change and the old password, on a machine below the [hardware minimum](../FOUNDATIONS.md#hardware-target); such a copy already opened with that password when it was made
- Stage: 2 (item 11): machines without a TPM refused, and a new volume key for a disk whose copy may be in other hands
