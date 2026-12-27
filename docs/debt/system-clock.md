# System clock

System clock: it reads the TSC at the rate the hardware reports (hypervisor leaf, CPUID or AMD's P0 state) when the loader's measure against the ACPI PM timer, or across the firmware's `Stall` without one, agrees within 1 %, and at the measure otherwise (no HPET yet), trusts a hypervisor to keep the counter steady without reading its paravirtual clock (kvmclock, Hyper-V's reference TSC), does not check that the CPUs' counters agree (no `IA32_TSC_ADJUST` or start-up comparison), and falls back to counting timer ticks, which lose the time a CPU does not run, when the rate is missing or implausible or the CPU's TSC is not invariant.

- Class: Minor
- Why: Waits (the password delay, handle expiry, driver timeouts) can be off by the loader's measuring error when no report agrees with it, and on the fallback last longer than asked on a busy host; a CPU whose counter the firmware left ahead moves the clock forward by the gap, so deadlines then end early and the boot CPU's sleeps wait for the gap; no guarantee rests on a wait being exact
- Stage: 2: the paravirtual clocks
