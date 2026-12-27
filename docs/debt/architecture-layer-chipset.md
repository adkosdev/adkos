# Architecture layer, chipset

Architecture layer, chipset: `Chipset::route_legacy_line` takes a PC-AT ISA line number (a `u8`), not the firmware's wired interrupt number other architectures use.

- Class: Minor
- Why: `aarch64` and `riscv64` lines do not fit the type
- Stage: 2 (before the rewrites)
