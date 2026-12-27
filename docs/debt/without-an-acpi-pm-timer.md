# Without an ACPI PM timer

Without an ACPI PM timer (no ACPI, a hardware-reduced FADT, or firmware that turns the timer off, as many recent laptops and cloud VMs do) the loader measures the TSC across the firmware's `Stall` service, which no reading can pair with, so a virtual CPU its host pauses at the end of every wait measures it too high (several times too high under heavy host load); a rate the hardware reports replaces the measure only when they agree within 1 %, so it does not mend such a measure, and a firmware whose `Stall` runs more than 1 % off replaces a correct report with its measure; no scenario boots with a reported rate (QEMU's emulator reports none, and the timing leaf needs KVM with `vmware-cpuid-freq` and an invariant TSC), so choosing between them is checked only by host tests.

- Class: Minor
- Why: On such a machine the timer and every wait run off by the same factor; real hardware pauses the loader only rarely (for a system management interrupt), so it measures right there; with a PM timer both rates come from paired readings
- Stage: 2: the HPET as a second measure, a KVM scenario with a stated and a wrong `tsc-frequency`, and the hypervisors' paravirtual clocks
