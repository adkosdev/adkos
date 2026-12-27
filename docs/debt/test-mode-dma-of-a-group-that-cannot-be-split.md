# Test mode, DMA of a group that cannot be split

Test mode's DMA for every device of a group the hardware cannot split has no boot scenario, since QEMU builds no such group, and its DMA behind an IOMMU without interrupt remapping has none either.

- Class: Minor
- Why: Only test mode, which opens no disk or account, is affected; it is checked on hardware with the report
- Stage: 4 (item 20)
