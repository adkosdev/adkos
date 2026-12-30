# A shell list of at most 64 records

The shell lists at most 64 records and refuses more, before any filter, so `ls user` shows no account on a machine with more than 64 of them.

- Class: Minor
- Why: It refuses the list; every account still opens, and `rm user` takes its name
- Stage: 2 (the shell rebuilt before the rewrites)
