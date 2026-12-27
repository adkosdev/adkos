# Architecture layer, console and timer

Architecture layer, console and timer: `EarlyConsole` takes the UART as the ACPI SPCR table describes it, with a 16550 baud divisor and a PC-AT interrupt line, and starting the timer and the clock still takes `x86_64` inputs.

- Class: Minor
- Why: Nothing breaks on `x86_64`, but `aarch64` and `riscv64` would need parts of the kernel rewritten
- Stage: 2 (before the rewrites)
