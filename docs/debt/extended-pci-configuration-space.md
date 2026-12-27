# Extended PCI configuration space

Extended PCI configuration space only through an ECAM region of segment 0 inside the first 4 GiB, reached through the physical window, whose cache type the firmware's MTRRs set to uncached as they do for every register range below 4 GiB.

- Class: Minor
- Why: Devices are left unused; without such a region the kernel cannot read ACS
- Stage: 3 (item 16) and 4 (item 19)
