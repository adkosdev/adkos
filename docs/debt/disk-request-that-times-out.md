# Disk request that times out

A disk request that times out leaves its driver refusing every later request until the next boot, with no queue reset.

- Class: Minor
- Why: It refuses work and stops the volume cleanly; it never lets a late completion land in a later request
- Stage: 3 (item 15: timeouts and device reset)
