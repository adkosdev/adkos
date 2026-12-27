# Architecture layer, traits

Architecture layer, traits: `Entropy`, `Timer`, `EarlyConsole`, `Context`, `Paging`, `InterruptController`, `Iommu` and `Chipset` are traits, `Cpu` only in part; finding and starting the IOMMUs, reading the firmware's routing of legacy interrupt lines (`keep_routing`) and HPETs (`keep_timers`) and the boot information are still `x86_64` functions, and `DeviceIsolation` names a device by its PCI requester ID.

- Class: Minor
- Why: Nothing breaks on `x86_64`, but `aarch64` and `riscv64` would need parts of the kernel rewritten
- Stage: 2 (before the rewrites)
