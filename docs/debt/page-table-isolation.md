# Page table isolation

Page table isolation: Meltdown can still read the entry pages, where the frame of each CPU's last return to user mode (code and stack addresses and flags) stays until its next entry, other processes' `rax`, `rcx` and `rdx` pass for a few instructions, so does the stack pointer of a program that makes a system call, and the headers hold kernel stack addresses and physical roots, as on Linux; the scenario sees the exit path that sets IBRS only under KVM on hosts with branch controls.

- Class: Minor
- Why: Only Intel CPUs without `RDCL_NO` (before 2019) use it; the entry pages never hold the contents of kernel or another process's memory, except that after a fault of the kernel itself, which stops its CPU, the fault stack keeps what its report used
- Stage: Kept by design, as other kernels do. The frame stays because the return reads it from there, as on Linux
