# Network card that stops sending

When the card takes more than two seconds to send a packet, new ones are dropped until it sends again, and its driver does not reset it. When the card answers what cannot be, its driver ends, and so does the network service: the kernel starts again only a driver that crashed, up to three times.

- Class: Minor
- Why: It refuses work: a card that never sends again, one that fails, or a driver that crashes a fourth time leaves the machine without network until the next boot
- Stage: 3 (item 15: timeouts and device reset)
