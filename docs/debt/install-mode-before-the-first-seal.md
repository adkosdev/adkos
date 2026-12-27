# Install mode before the first seal

Install mode before the first seal: the loader reads the mode from the data partition's GPT attribute, which nothing authenticates until `users` records it in the volume header at the first seal.

- Class: Minor
- Why: Someone who can write the disk between the install and its first setup, and has a device on a discrete TPM's bus at that setup, can turn a `strict` install into `unproven-tpm` (or `no-iommu` on a machine without an IOMMU), so the TPM is not proved and the device reads the new machine secret; every boot of that disk then warns of its mode
- Stage: 2 (item 10): the installer seals the mode with the disk's first secret at install time, or the first setup asks the person to confirm a mode other than `strict`
