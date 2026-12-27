# Model-specific registers read without a check

The kernel reads model-specific registers (`IA32_ARCH_CAPABILITIES`, AMD's `PATCH_LEVEL`, the microcode revision, the virtualization controls and, on AMD and Hygon families 17h to 1Ah, the hardware configuration and P0 state that give the TSC's rate) only on bare metal, as the CPUID hypervisor bit tells it, and cannot recover if one faults: a hypervisor that hides that bit and refuses one of them stops the boot.

- Class: Minor
- Why: Only such a guest fails to boot, and KVM, Hyper-V, VMware, Xen and QEMU accept these registers
- Stage: 3 (item 16)
