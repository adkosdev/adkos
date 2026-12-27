# Echo server sleeps

`echo`, the test server `bench net` measures, sleeps 10 ms whenever a round finds nothing to do, since no socket call waits for several sockets at once, and `net` keeps the CPU while frames keep coming, so a program it answers may wait for the next tick.

- Class: Minor
- Why: Only latency: the 99th percentile of the UDP round trips (about 10 ms) and the UDP flood in `bench net` show the tick, not the stack; nothing is lost or refused
- Stage: 2 (item 5: the wait set for many handles lets `echo` wait for any of its sockets); the wait for `net` to give up the CPU goes with the row on IPC without a fast path (item 12)
