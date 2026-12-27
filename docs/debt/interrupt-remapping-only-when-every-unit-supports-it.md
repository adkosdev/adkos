# Interrupt remapping only when every unit supports it

Interrupt remapping only when every unit supports it and lists every I/O APIC.

- Class: Minor
- Why: Without it drivers behind an IOMMU get no DMA, so their devices do not work; a device whose interrupts are not remapped could raise any vector, so the kernel fails closed
- Stage: Kept by design
