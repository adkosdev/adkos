# Boot service that runs out of frames

A boot service whose share passed the check can still end `not started` when the frames run out while it loads, as other boot work takes frames after the check, or exit when its first heap allocation fails. When that service is `users`, the shell says it cannot reach it and that the disk stays closed; when it is the driver of the volume's disk, `users` says it has no storage, after the driver said it had no memory if it lived to say it; when it is `files`, `users` says the same, after `files` said that it had no memory to open the channel to a disk or the kernel recorded that it went past its share; for another service the boot says only that the process ended. A disk's driver without the memory for its end of the channel does not say so, and `files` then takes the disk for one that does not answer; `install` leaves a disk that it had no memory to open out of its list.

- Class: Minor
- Why: Only on a machine below the least memory in [Limits](../limits.md); under KASAN `users` runs out this way near 89 MiB, and `nvme` at 100 MiB once its image grows by 5 pages (measured on 26-12-2026) or `files` once its image grows by 128 KiB (28-12-2026), which `lacks_memory_cleanly_below_the_least` boots and takes as a clean end
- Stage: 3 (item 15): when the supervisor stops the boot, with a line, once a boot service ends without starting
