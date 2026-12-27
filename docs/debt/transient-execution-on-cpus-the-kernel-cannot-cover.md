# Transient execution on CPUs the kernel cannot cover

Transient execution on CPUs the kernel cannot cover: without IBRS or IBPB in their microcode, AMD Zen 1 and 2 whose LFENCE cannot be made serializing, Zen 3 and 4 whose IBPB is not known to clear return predictions (`returns=open`: old microcode, or a guest whose hypervisor hides `SBPB` and `IBPB_BRTYPE`), and Intel without `MDS_NO` or Zen 3 and 4 whose VERW does not clear buffers stop before the first program starts; retpolines and return thunks would let the first three run, but stable Rust has neither (`-Zretpoline`, `-Zfunction-return`).

- Class: Minor
- Why: Nothing is left open: the kernel refuses that hardware until its microcode is updated, or its hypervisor exposes the branch controls
- Stage: Kept until stable Rust has both flags
