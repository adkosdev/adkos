# Counters a program can still read

Counters a program can still read: the time stamp counter (`rdtsc`, which `adkos` uses to time its work, as `adkos::cycles`) and, on AMD Zen 2 and later, the CPU's frequency counters through `RDPRU`; on aarch64 nothing clears `PMUSERENR_EL0` yet, as the aarch64 kernel starts no programs yet.

- Class: Minor
- Why: A program can time itself and others finely, and on AMD follow the CPU's frequency, which leaks power use (as Hertzbleed did); performance and energy counters stay out of reach on x86_64
- Stage: 2: clearing `CR4.TSD` takes away `rdtsc` and `RDPRU` together, so it waits for a coarse time call in the ABI; the aarch64 layer clears `PMUSERENR_EL0` when it starts each CPU
