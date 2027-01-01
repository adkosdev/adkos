# Room kept for files aside

Room kept for files aside: while one is in memory, each commit that takes a block counts free blocks until it has those that the files aside need, some 70 at most, and reads the bitmap of every group it goes through. On a nearly full volume whose free blocks are scattered over 300 groups a commit takes 2.5 ms instead of 0.14 ms on a disk in memory, for every program of the volume (`libs/fs/src/v7/files/aside.rs`).

- Class: Minor
- Why: It is bounded, and only such a volume is slower; on an ordinary one the count ends in the first group
- Stage: 2 (with the measurements before the freeze of the volume)
