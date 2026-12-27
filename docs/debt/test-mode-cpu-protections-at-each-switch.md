# Test mode, CPU protections at each switch

Test mode counts that IBPB ran at each switch between programs and reads `IA32_SPEC_CTRL` back, not that either has its effect: the count comes from the code that runs it, so it shows a switch that a later change leaves out, not a CPU that ignores it; QEMU's emulator has neither and a virtual CPU has them only on some hosts, so on most its scenario sees only the count of switches.

- Class: Minor
- Why: An IBPB or a register that the CPU accepts and ignores would not show; the kernel relies on what the CPU says it has either way
- Stage: The first report of a machine with both; a leak test needs research code and stays out
