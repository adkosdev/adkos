# Network service keeps the CPU while frames come

`net` keeps the CPU while frames keep coming, so a program that it answers may wait for the next tick. `bench net` measures it with `echo`, in the flood.

- Class: Minor
- Why: Only latency under a flood: nothing is lost or refused
- Stage: 2 (item 12, with the row on IPC without a fast path)
