# Network memory kept by a crash of the driver

What `net` had sent to the driver of the card when it crashed stays charged to `net` until the next boot, and it opens all again before it gives back the memory of before.

- Class: Minor
- Why: Bounded: at most 19 messages and 64 KiB for each of the three crashes after which the kernel starts the driver again, of the 256 messages `net` may have unread. Without 128 KiB free at that moment `net` ends, and the network with it
- Stage: 3 (item 15: timeouts and device reset)
