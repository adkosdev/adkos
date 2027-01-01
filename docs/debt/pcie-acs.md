# PCIe ACS

PCIe ACS: the root complex is trusted to route requests between its slots through the IOMMU, as Linux trusts it, and a group the hardware cannot split (functions or ports without ACS, conventional PCI bridges) gives DMA only to its first device isolated for a driver, turning the others' bus mastering and decoding off.

- Class: Minor
- Why: Every port and function that offers ACS has it turned on, up to a limit of capabilities read below each root port that only a hostile or broken switch reaches, so it isolates wherever the hardware can; inside a group it cannot split, a device that ignores its command register (hardware in hand) can still reach its neighbour's registers, as on every system, so the whole group is one unit of trust; and below a switch or root port without the enhanced ACS controls it can send I/O requests and reach that port's registers, and below one that offers them, has memory of its own and leaves the controls for it at zero it can reach those registers, but never another device's memory
- Stage: 4 (item 19: a quirk table only if real hardware needs one)
