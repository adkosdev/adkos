# No hot plug

No hot plug: devices are found once at boot, so a device plugged in later, Thunderbolt and USB4 included, gets no driver at all; when hot plug comes, nothing yet keeps a device plugged into a locked machine away from its driver.

- Class: Minor
- Why: None today; the rule must arrive with hot plug, or a hostile device plugged into a locked machine would get a driver and DMA into its own buffers
- Stage: 2 (item 15, with the device manager, once the session of item 14 can say it is locked): a new device stays in a blocked domain with no driver until the session is unlocked on the machine's own input
