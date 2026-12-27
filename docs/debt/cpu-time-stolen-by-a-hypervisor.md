# CPU time stolen by a hypervisor

CPU time leaves out the time a hypervisor steals only under KVM, which reports it (`core/src/arch/x86_64/steal.rs`); other hypervisors' reports (Hyper-V, Xen) are not read, and on aarch64 the paravirtual time of SMCCC waits for the aarch64 kernel.

- Class: Minor
- Why: Under another hypervisor with a busy host, the CPU statistics count the time the host ran other work as busy, as they did before under KVM; nothing else reads them
- Stage: 2, with the aarch64 layer; other hypervisors when a supported cloud runs one
