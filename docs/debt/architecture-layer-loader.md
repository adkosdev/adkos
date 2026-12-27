# Architecture layer, loader

Architecture layer, loader: the `aarch64` layer (`boot/src/aarch64.rs`) hands over only at EL1 and stops at EL2; it gives both halves one root, the lower half reaching only its first 256 entries, with every entry global, and maps the physical window as device memory only where a 2 MiB page holds no RAM, so registers sharing a 2 MiB page with RAM are mapped as normal memory, until the kernel's own tables replace them (the kernel must also set its exception vectors first and empty the TLBs after); it takes the counter's rate from `CNTFRQ_EL0` without timing it against `Stall`; flushing IOMMU tables steps by 64 bytes, not the line size `CTR_EL0` gives; and some lint reasons still name `x86_64`.

- Class: Minor
- Why: Nothing breaks on `x86_64`; on `aarch64` only QEMU's `virt` board at EL1 boots, and a speculative read of a register that shares a 2 MiB page with RAM could raise an error once the kernel unmasks them; QEMU's `virt` board keeps its devices below its RAM
- Stage: 2 (ARQ, with the `aarch64` kernel's own tables, which map each device's registers alone)
