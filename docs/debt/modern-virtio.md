# Modern virtio

Modern virtio: a device whose common, notification and device configuration do not all sit in the BAR of its common configuration gets no driver, though the specification allows several BARs; the kernel reads a virtio device's feature word through one page of its own register window, which stays mapped for the boot; it counts a device that offers `VIRTIO_F_ACCESS_PLATFORM` as isolated without checking that the driver accepted the feature.

- Class: Minor
- Why: Such a device is left unused (QEMU and the usual hypervisors put the three in one BAR); the leftover page maps only the device's registers, which its driver also holds, and the window has 256 pages for at most five probed devices (four disks and one network card, refused ones included); a hypervisor that let a device's DMA bypass the IOMMU when its driver declines the feature would make a compromised driver's device unisolated, which QEMU does not do, since it fixes a device's DMA address space when the device is plugged in
- Stage: 3 (item 16, with the rest of PLAT)
