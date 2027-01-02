# One run queue and one lock

One run queue shared by every CPU, and every process and channel behind one lock; a halted CPU is kicked only by a waker that goes on making system calls, starts a thread, switches or takes a device interrupt, so a thread woken by one that then computes, or by a deadline, waits up to a tick (10 ms) of the waker's CPU, since a CPU at rest has none, and longer if the waker stays in one long call, and the halted marks fit one word (64 CPUs, the current `MAX_CPUS`); the call count and the word go with per-CPU queues. `SEAL`, and closing or sending the end of a channel, look through every process under that lock, so each costs by how much runs.

- Class: Minor
- Why: Throughput on many cores, and wake latency on an idle CPU
- Stage: 3 (item 17)
