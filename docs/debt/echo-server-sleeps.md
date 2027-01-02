# Echo server sleeps

`echo`, the test server `bench net` measures, looks at its TCP connections only every 10 ms when it finds nothing to do, since no call of `socket` waits for several at once (its UDP socket wakes it), and `net` keeps the CPU while frames keep coming, so a program it answers may wait for the next tick.

- Class: Minor
- Why: Only latency: the TCP round trips and the UDP flood in `bench net` show the tick, not the stack; nothing is lost or refused
- Stage: 2 (item 6: `tcp`, where each connection is a channel that `echo` can wait for); the wait for `net` to give up the CPU goes with the row on IPC without a fast path (item 12)
