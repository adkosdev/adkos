# Panic lines another CPU can cut

A panic or an exception of the kernel writes its lines piece by piece without the output lock, while the other CPUs still run, so a line of theirs can cut one of its own.

- Class: Minor
- Why: The report still comes out, only harder to read, and waiting for a lock that the CPU that failed may hold would lose it
- Stage: 2 (write it with the lock when it is free, and without it when it is not)
