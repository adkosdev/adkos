# Architecture layer, boot information

Architecture layer, boot information: the loader hands over a copy of the firmware's Devicetree blob, which the kernel reads only on `aarch64`, for its console and its virtio devices; the blob is not measured into the TPM, though on a machine described only by it, it names the memory and the IOMMU.

- Class: Minor
- Why: No `aarch64` image is released and the `aarch64` kernel stops after its log; on `x86_64` firmware lists ACPI tables
- Stage: 2 (when the `aarch64` kernel starts the TPM, which measures the blob before the kernel reads it)
