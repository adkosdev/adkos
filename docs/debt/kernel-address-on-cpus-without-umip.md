# Kernel address on CPUs without UMIP

Kernel address on CPUs without UMIP: there any program can run `sgdt` and `sidt`, which the CPU does not refuse, and read where the kernel's descriptor tables lie; they are part of the kernel image, so that gives the address the loader chose at random (KASLR). Boot shows such a CPU as `umip=off`.

- Class: Minor
- Why: It opens nothing by itself: a program still cannot read or write the kernel, and only a flaw that needs the kernel's address becomes easier to use; closing it means mapping the tables of each CPU at an address apart from the image
- Stage: 2 (item 12), with the `syscall` entry, which changes the same pages
