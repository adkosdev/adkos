# Test mode, blocked DMA

Test mode: a driver reads the DMA of its device the IOMMU blocked (`adkos::blocked_dma`) from its unit's fault log, which other devices share; the kernel keeps the faults of other devices it reads on the way, at most 16, dropping the oldest, and a unit with few fault records (QEMU's VT-d has one) drops a fault that arrives while another is unread, so the stray-DMA proof (`adkos_user::driver`, used by `xhci`, `nvme`, `ahci` and `block`) runs up to three times; kept faults are not cleared when a device gets a new driver; no normal boot reads the fault log; the `nvme`, `ahci` and virtio `block` proofs have run in QEMU only, not yet on a real drive; the `xhci` proof makes its stray DMA by fetching a command ring, so on a machine whose IOMMU claims to isolate the controller but does not block, and that no probe caught, the controller runs whatever lies at that address in the first MiB (the disk drivers' proofs only have the device's answer written there).

- Class: Minor
- Why: Only in test mode: with more than 16 unread faults of other devices, or three dropped attempts, the proof says `no` though the IOMMU blocked the fetch; a new driver of the same device may read the stray addresses its predecessor's DMA hit
- Stage: 3 (item 15), when the kernel takes the IOMMU's fault interrupts and keeps each device's faults apart
