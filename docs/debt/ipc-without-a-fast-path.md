# IPC without a fast path

IPC without a fast path: every call goes through the scheduler, with no direct switch to the server and no CPU affinity.

- Class: Minor
- Why: Speed only; the gap to the target of item 12 is recorded in stage 2
- Stage: 2 (item 12, measured), then 3 (item 17)
