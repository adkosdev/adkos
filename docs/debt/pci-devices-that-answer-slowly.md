# PCI devices that answer slowly

At boot the kernel reads the configuration space of every PCI function it finds, and a device chooses how slowly it answers each read, so a hostile switch that shows thousands of functions can still delay the boot.

- Class: Minor
- Why: The reads are bounded, a few for each function plus a limit on the capabilities walked below each root port, and it reaches no memory; the CPU waits for each read to end, which the kernel cannot cut short
- Stage: Kept by design, as other kernels do
