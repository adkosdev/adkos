# Bus addresses past the width of a unit

On a machine with less than 64 MiB of memory in a row below 4 GiB, bus addresses come from its longest range of memory whatever the width each IOMMU unit translates (`libs/iommu/src/bus.rs`), even if a shorter range lies within it.

- Class: Minor
- Why: It refuses work: a device behind a unit too narrow for that range gets no DMA, which no `x86_64` PC with UEFI is known to meet
- Stage: 2 (with the SMMU, whose `aarch64` machines may have all their memory above 4 GiB)
