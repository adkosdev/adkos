# PCI devices that answer slowly

At boot the kernel reads the configuration space of every PCI function it finds, and a device chooses how slowly it answers each read, so a hostile switch that shows thousands of functions can still delay the boot. If its capability lists loop it can also use up the limit of its root port, and then the devices beside it below that port count as not isolating and may get no DMA.

- Class: Minor
- Why: The reads are bounded, a few for each function plus a limit on the capabilities walked below each root port, and it reaches no memory and, where the firmware lists the root buses, nothing outside its port; the CPU waits for each read to end, which the kernel cannot cut short
- Stage: Kept by design, as other kernels do
