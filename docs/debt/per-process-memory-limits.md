# Per-process memory limits

Per-process memory limits: allocation sizes per call, small heap blocks and large page pieces kept until exit, large pages only for the heap and DMA buffers of 2 MiB, linear search and fragmentation, which can refuse a DMA buffer of several pages where no IOMMU holds the device back, pressure only reported; an allocation refused at the kernel's reserve, and a default launch quota cut to a quarter of the free memory, tell a program that the system is short of memory.

- Class: Minor
- Why: They refuse or slow work, and every page stays inside a budget; the budgets given at boot add up to less than the free memory, so a program meets its own limit before the system's
- Stage: 2 (item 7)
