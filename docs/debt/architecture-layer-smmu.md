# Architecture layer, SMMU

Architecture layer, SMMU: taking over the IOMMUs reads only DMAR and IVRS (`boot/src/iommu.rs`), so on `aarch64` an SMMU is left as the firmware set it and a device can reach memory during the handoff.

- Class: Minor while no `aarch64` image is built for release (the kernel only reaches its log there, in the scenarios); it becomes critical, and blocks signing one, the day one is
- Why: A device on an `aarch64` machine could read or write memory the IOMMU should block
- Stage: 2 (before the first `aarch64` release image)
