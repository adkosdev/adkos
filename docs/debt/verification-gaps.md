# Verification gaps

Verification gaps: Kani bounds, the Loom `tail` pair, sanitizers without leak detection, KASAN without quarantine or device registers, Miri runs shrunk, the big-endian run leaving out the disk, partition, vault and TPM libraries (too slow under Miri), line coverage leaves the `adkos` library out, drivers fuzzed from the device side only in their readers (`nvme` and `ahci` in `libs/disk`, USB descriptors and the `xhci` driver's readers of controller events, hub routes and capabilities in `libs/hid`), not through their whole state machine, and the virtio drivers not at all.

- Class: Minor
- Why: Gaps in coverage, not known defects
- Stage: 2 (item 13)
