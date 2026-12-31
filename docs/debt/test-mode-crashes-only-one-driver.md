# Test mode crashes only one driver

Test mode crashes only the `xhci` that serves the reports stick, and a service that drives nothing, to show that a driver comes back, and only when its stray DMA was logged at the address it was sent to; the other drivers' restarts have no test on a running device; `selftest` crashes nothing once the boot log is past 128 KiB.

- Class: Minor
- Why: A driver of another kind that cannot restart its device after a crash would only show it when it really crashes: its device stays unused until the next boot, and nothing else is affected; an `xhci` that serves the zone and then hangs keeps the test mode's shell from starting for up to an hour, with the first summary already on the console
- Stage: 2 (item 13): each driver crashed under load in the random boots
