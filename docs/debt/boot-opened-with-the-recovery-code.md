# Boot opened with the recovery code

A boot opened with the recovery code leaves the accounts unavailable until the next boot, since the machine secret is only released with the disk secret; for the same reason a disk password that was forgotten cannot be replaced while the TPM still holds its seal, so the disk takes the recovery code on every boot and its accounts stay unavailable.

- Class: Minor
- Why: The accounts refuse work; nothing opens with fewer factors
- Stage: 2 (item 10: the recovery code releases the accounts and replaces a forgotten disk password)
