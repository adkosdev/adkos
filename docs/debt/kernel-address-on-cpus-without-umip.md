# Kernel address on CPUs without UMIP

Kernel address on CPUs without UMIP: there any program can run `sgdt` and `sidt`, which the CPU does not refuse, and read where the kernel's descriptor tables lie; they are part of the kernel image, so that gives the image's random address, though not those of the physical window, the heap or the stacks. Boot shows such a CPU as `umip=off`.

- Class: Minor
- Why: It gives no access to kernel memory by itself; it only makes a flaw that needs the image's address easier to use. Closing it means mapping the descriptor tables apart from the image
- Stage: 2 (item 12), with the `syscall` entry, which changes the same pages
