# Network limits

Network: card polled, no peer receive window, no round-trip estimate, no lease renewal.

- Class: Minor
- Why: Throughput and CPU time; the address is kept after its lease runs out, until the next boot, so the DHCP server may hand it to another machine
- Stage: 3 (item 16)
