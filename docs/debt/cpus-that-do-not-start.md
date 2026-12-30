# CPUs that do not start

No scenario has a CPU that the firmware lists and that does not start, nor one that comes after the kernel stopped waiting, since QEMU starts every CPU it lists as enabled; no test races a CPU that becomes ready with the end of the wait, which one atomic count decides.

- Class: Minor
- Why: The kernel then runs with the CPUs that are ready and logs how many are missing; it was tried by hand with an APIC ID that no CPU has, and a fault there shows only on a machine with such a CPU
- Stage: 3
