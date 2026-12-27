# Architecture layer, platform

Architecture layer, platform: the kernel's `Platform` is built on PCI and legacy interrupt lines.

- Class: Minor
- Why: Nothing breaks on `x86_64`, but `aarch64` and `riscv64` would need parts of the kernel rewritten
- Stage: 2 (before the rewrites)
