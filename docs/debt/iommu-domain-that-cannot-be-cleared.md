# IOMMU domain that cannot be cleared

An IOMMU domain that cannot be cleared (the unit stops answering or no frame is free for a fresh table) keeps all its driver's frames, and on a timeout its old IOMMU tables, allocated until reboot.

- Class: Minor
- Why: Memory is lost, never reused while a device may reach it; reusing it would need proof that no device can still reach it, which an unresponsive unit cannot give
- Stage: Kept by design
