# A reset SATA controller waits a second

When a port of a SATA controller does not stop, `ahci` resets the controller and then waits a second for the disks to come back, however soon they do, since a port without a disk never says that nothing will come.

- Class: Minor
- Why: Only a boot that finds a port the firmware left stuck waits that second before its first disk is read; a shorter wait that ends once the links stop changing must first be measured on real disks, since a slow one that is missed is not served
- Stage: 4 (item 20)
