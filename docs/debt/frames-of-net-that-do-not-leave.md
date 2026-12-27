# Frames of net that do not leave

When a frame of `net`'s own (DHCP, ARP, a retransmission or a reply) does not leave within two seconds, counting the wait for an earlier frame the card still holds, `net` ends and is not started again.

- Class: Minor
- Why: It refuses work: the machine has no network until the next boot, and `net` resets the card as it ends
- Stage: 3 (item 15: timeouts and device reset)
