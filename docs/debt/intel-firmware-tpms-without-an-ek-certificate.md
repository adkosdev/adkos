# Intel firmware TPMs without an EK certificate

Intel firmware TPMs before the 11th generation keep no EK certificate inside the TPM (Intel serves them online, which would tell Intel of the machine) and use the same CRB interface a chip on SPI may use, so nothing a device on the bus cannot fake tells them apart from a chip; which TPM may be a chip is read from the firmware's ACPI table, which holds only while the firmware is intact (on some boards the firmware's flash shares the TPM's SPI bus), and a CRB started through ACPI is taken as a firmware TPM by convention, not by specification.

- Class: Minor
- Why: As a certificate is required for a TPM that may be a chip, such machines (Intel processors of about 2015 to 2020) cannot install in `strict`: they install in `unproven-tpm`, which keeps the IOMMU, seals with them and says on every boot that the TPM is unproven (so a device on a discrete TPM's bus at install could read the disk's secret), or in `no-iommu` on a machine without an IOMMU, or run test mode; a firmware whose flash is rewritten is already outside what the boot chain can hold
- Stage: 2 (item 10): tell Intel's own TPM apart through the chipset, if its management engine's status shows it; the firmware's integrity rests on Boot Guard or the PSP where the board enables them
