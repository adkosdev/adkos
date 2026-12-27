# Architecture layer, kernel logic

Architecture layer, kernel logic: its test-mode checks expect `x86_64`'s kernel half and page-fault codes (`kernel/src/lib.rs`), and its PCI code the 52-bit physical end (`kernel/src/pci.rs`).

- Class: Minor
- Why: Nothing breaks on `x86_64`, but `aarch64` and `riscv64` would need parts of the kernel rewritten
- Stage: 2 (before the rewrites)
