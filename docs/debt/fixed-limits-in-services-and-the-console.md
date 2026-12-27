# Fixed limits in services and the console

Fixed limits in services and the console: 128 KiB user stacks, 8 accounts with a key kept since boot (the "after first unlock" key of each account unlocked since boot counts until the account is removed or the system restarts, so a ninth account is refused even when none is unlocked now), the times of the last wrong passwords of 8 accounts (the others wait from the latest time dropped, so more failing accounts only make waits longer), 4 disks, 8 disk slots, a text console of at most 192 columns and 64 rows, and in the network 14 programs served at once, shared by all (the next is refused at once, one whose lane `net` cannot map before its first request is ended, and since the shell lends a channel on every ask, one program can hold all 14 until it ends; harmless while the shell runs one program at a time), 16 neighbours, 8 cached names, 16 KiB TCP buffers and boot grants of 4 connections and 4 ports for `echo` and 16 connections and 32 ports for the shell, which lends programs a share of its own.

- Class: Minor
- Why: Each refuses work past its limit; the neighbour and name caches are shared, but a full one drops its oldest entry, so filling it only slows other programs' lookups
- Stage: 2 (item 6 for the console size, item 7 for stacks, item 10 for users and slots) and 3 (item 15 for disks, item 16 for the network)
