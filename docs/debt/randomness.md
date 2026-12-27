# Randomness

Randomness: the random bytes the loader draws from the TPM and the firmware also stay on its own stack until those frames are used again; the jitter credit of 1/16 bit per sample is a conservative guess, not an SP 800-90B assessment of each CPU, and a counter that moves by a fixed rule (QEMU with `-icount`, or a hypervisor that traps `RDTSC`) still passes the stuck test, so without CPU generators, a TPM or the firmware's generator it seeds keys and address layout alike, the same on every boot; on a CPU without `RDSEED` and `RDRAND` whose counter does not jitter, `entropy` blocks forever and each waiting caller takes 1024 samples a millisecond, the kernel's heap, stacks and register pages stay at their base and no program starts.

- Class: Minor
- Why: Keys never come from the counter alone; an emulator whose counter does not move refuses keys instead of handing out weak ones, and layout randomness only makes a bug harder to exploit
- Stage: 2 (item 11)
