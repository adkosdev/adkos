# Programs wake on the timer's tick

Programs wake on the timer's tick: a wait that ends at its deadline ends at the first tick after it, every 10 ms, and the program then waits its turn behind every other ready one, since threads have no priorities; the `wakes` check of test mode measures it with every CPU busy, but with no disk or network traffic.

- Class: Minor
- Why: A program that must act on time, such as one that plays sound, is late by up to a tick and one turn of each ready program; nothing in the base needs less
- Stage: 3 (item 17)
