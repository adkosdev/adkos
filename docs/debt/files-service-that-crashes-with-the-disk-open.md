# Files service that crashes with the disk open

A `files` that crashes once the disk is open, or while it makes a new volume, is started again and ends: the disk stays closed until the next boot, and every file command says that there is no storage.

- Class: Minor
- Why: `users` does not keep the volume's key once the disk is open, and the TPM gives its seal once a boot, so the key could come back only from a copy in memory or from the recovery code; what was written is safe, since the volume is made to lose its power at any point, but whoever had a file open loses it until the machine starts again. One that crashes just as it reads the staging partition for `users` leaves that read, and the shell that waits for `users`, without an answer for up to 24 minutes. That `files` starts again as the disk opens has one boot that checks it, the kept seed 5116369457928031220, whose refused page falls elsewhere once the memory taken before it changes
- Stage: 3 (item 15)
