# Restarts without end

A confirmed kernel that fails in every boot restarts the machine again and again: only a slot on trial runs out of tries and gives way to the other, and there is no smaller system to start instead. So does a confirmed slot, or an ESP, whose files take the loader more than a minute to read. A firmware that hangs in ExitBootServices and a kernel that hangs without failing are not restarted: no hardware watchdog is armed. A machine check has no handler of its own: it is reported as an exception, with nothing of what the hardware says about it, and only for the errors the firmware left turned on. With a TPM, each of those boots also counts as a [wrong guess](tpm-shutdown.md) of its lockout.

- Class: Minor
- Why: The report stays on the screen for a few seconds in each boot, each boot is checked and measured anew, and nothing opens with fewer factors; a machine that restarts alone for half an hour can lock its TPM, and then opens its disk only with the recovery code until the lockout passes
- Stage: 2 (UPD, with the hardware watchdog and the three boots that do not reach health)
