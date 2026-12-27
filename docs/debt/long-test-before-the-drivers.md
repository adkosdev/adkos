# Long test before the drivers

The long test (`selftest long=<minutes>`) runs before the drivers and services and restarts only a test program, takes at most 2 GiB in each of its six programs, and keeps no figures of how its times change; it sees the kernel heap's pages, not its blocks, so a leak of small blocks shows only once it has used up the free ones, and one that makes the heap grow rarely, or takes few pages in a round where the heap grew, only as `heap-grown=` in the line.

- Class: Minor
- Why: A leak or a slowdown in a driver, a service or a long idle machine is not seen by it, nor one that needs more than about 12 GiB in use
- Stage: 2 (item 13): drivers crashed and services loaded in rounds, with the trend of the times
