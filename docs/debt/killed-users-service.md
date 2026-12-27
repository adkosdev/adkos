# Killed users service

A killed `users` is not restarted, so its accounts stay closed until the next boot.

- Class: Minor
- Why: It keeps the count of wrong disk secrets and owner proofs in memory, and a restart would give those attempts back; a crash of `users` locks every user until a reboot, but leaks nothing
- Stage: 2 (item 11)
