# Base slots

Base slots: at most four; a healthy boot means only that `files` started; a stale trying mark can be confirmed after an ESP boot; a table copy that cannot be written, as on a bad sector, leaves one copy, which a power cut during a change can lose; a second disk with slots stops the boot; only virtio, NVMe and AHCI disks confirm.

- Class: Minor
- Why: They cost a fallback or a boot, not security; a second disk needs the machine in hand
- Stage: 2 (item 11)
