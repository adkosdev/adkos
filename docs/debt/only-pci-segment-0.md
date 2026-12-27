# Only PCI segment 0

Only PCI segment 0: a machine whose ACPI tables list another segment, or cannot be read to tell, does not boot; when an IOMMU unit's scope lists a bridge, or a device behind one, that the kernel cannot find at boot, or an entry it cannot read, only explicitly scoped devices get DMA.

- Class: Minor
- Why: Hardware is refused or lost rather than reached: a device the kernel cannot place gets no DMA, and large servers with several segments do not boot
- Stage: 4 (item 19): other segments with ECAM; a scope the kernel cannot place keeps failing closed, by design
