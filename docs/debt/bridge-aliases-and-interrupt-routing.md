# Bridge aliases and interrupt routing

Bridge aliases; all device interrupts on the boot processor; HPET not remapped; AMD-Vi interrupt limits (APIC IDs below 255, no NMI, ExtINT, HPET, bridge or IVRS aliases, interrupt tables never freed, item 19); QEMU's AMD-Vi probe checks the device but not the address; firmware tables trusted at boot and about 2 MiB of tables per AMD-Vi unit; a DMA buffer the IOMMU fails to map stays charged to its driver; functions after a missing one of a multi-function device get no driver, USB controllers apart, which in a normal boot still need their device's group: one that shares it with a function already isolated gets none; at most 75 USB controllers are driven (the base's fixed process ids), each driver's quota taking about 2 MiB of kernel reserve from the services' share; physical memory above 64 TiB refused by the loader.

- Class: Minor
- Why: A device loses DMA or interrupts rather than escaping; a stale vector only lets the same device interrupt again; one CPU for interrupts costs throughput; the firmware is trusted like the CPU at boot; the rest costs memory or leaves hardware unused
- Stage: 3 (item 17) and 4 (item 19)
