# Net slow when packets are lost

`net` sends again only the first segment that was not acknowledged, once a second, and drops data that arrives ahead of a gap. On a network that loses a tenth of the packets, an 8 KiB echo that takes 17 ms at best took 2.2 seconds in the median of 1077 connections and over 8.5 in the slowest tenth.

- Class: Minor
- Why: Nothing is lost or wrong, and a network that loses few packets is hardly slowed; part of that time is the other side's, QEMU's, which is slow to send again too
- Stage: 3 (item 16)
