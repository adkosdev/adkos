# TPM bus, first primary

TPM bus, first primary: before a seal makes a new writer (at setup, and when the recovery code or phrase seals the disk to a TPM whose primary reads as new, which a device on the bus can fake, as it can the PCR reads that offer that reseal), `users` proves with `TPM2_ActivateCredential` that the primary lives in the TPM of the endorsement key and, for a TPM that may be a chip of its own, checks the key's certificate against the manufacturers' CAs: `strict` refuses a TPM that shows none, makes no endorsement key or fails the check, and `no-iommu` and `unproven-tpm` seal with a warning (what the store or the check cannot follow only makes `strict` refuse a genuine chip, never take a false one, as the row on the manufacturers' CA store says).

- Class: Minor
- Why: Only in `no-iommu` and `unproven-tpm`, which warn on every boot that the TPM is unproven: a device on a discrete TPM's bus at such a seal can offer its own primary and read the machine secret sealed then; `strict` refuses it as long as no CA of the store signs for one; firmware TPMs have no bus to reach
- Stage: 2 (item 10), with the rows on Intel firmware TPMs and the install mode
