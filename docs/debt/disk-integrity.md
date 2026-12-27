# Disk integrity

Disk integrity: sealed volumes are checked against a TPM counter that moves once per boot, so a copy of the disk taken since the last boot still mounts, or even just the journal of one commit (its superblock and blocks, put back, make every block read as at that commit or as corrupt), and on a machine without a TPM any older copy does.

- Class: Minor
- Why: It needs the disk in hand; a counter moved on every write would wear the TPM's NV memory, and a machine without a TPM keeps its key in clear anyway
- Stage: 2 (item 8): the sealed volume gets an anchor in the TPM that moves with its commits without wearing the NV memory, designed with the final format; until then the [installer](../installer.md#what-a-sealed-disk-does-not-catch) states the limit
