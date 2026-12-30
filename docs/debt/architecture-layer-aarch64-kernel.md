# Architecture layer, aarch64 kernel

Architecture layer, `aarch64` kernel: the kernel for `aarch64` (`core/src/board.rs`, `core/src/arch/aarch64/`) implements none of the layer's traits; it starts, logs the console UART and the virtio devices its Devicetree names, and stops: it has no heap (every allocation fails), parks the CPU on any exception or panic instead of restarting the machine through PSCI, and starts no timer, interrupts, paging of its own, processes or other CPUs; the jump-table check reads only the `x86_64` image; its console's registers are refused on any memory the firmware lists, but the loader lists persistent and unaccepted memory as reserved, as it does device registers, and a register of another device (such as the GIC's) named as the UART is not told apart.

- Class: Minor
- Why: No `aarch64` image is released, and the firmware that writes the Devicetree ran before the kernel with the same reach; the scenario `boots_the_kernel_on_aarch64` shows the start path on QEMU's `virt` board
- Stage: 2 (ARQ, the `aarch64` layer's traits, one by one)
