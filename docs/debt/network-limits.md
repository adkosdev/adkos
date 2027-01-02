# Network limits

Network: no peer receive window, no round-trip estimate, no lease renewal.

- Class: Minor
- Why: Throughput; the address is kept after its lease runs out, until the next boot, so the DHCP server may hand it to another machine
- Stage: 3 (item 16)
