# Driver restarts

Driver restarts: the kernel restarts a killed driver or service other than `users` up to three times (thirteen for what test mode crashes) with the same handles, with no device reset, timeout, heartbeat or backoff.

- Class: Minor
- Why: Its DMA is stopped while it is down and its mappings dropped, so a restart gains it nothing new; no test checks that each driver stops its device before it takes DMA memory, on its first start too: without an IOMMU, one that did not could get there a transfer the dead instance asked for, or let a device the firmware left active write to memory the kernel reuses; nor does any scenario make an AHCI port fail to stop, so the reset of the controller that follows has run only with that failure forced; a hung driver stays hung, and a hung disk driver leaves `files`, or `install` and with it the shell's `ls disk`, waiting for good
- Stage: 3 (item 15)
