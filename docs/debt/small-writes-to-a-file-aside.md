# Small writes to a file aside

Small writes to a file aside that is past what is held in memory (64 KiB), other than at its end, or at the end of more files at once than memory holds (256 KiB in all): each one is a block commit of its own, some five to seven times the writes of the disk that one to a file with a name takes, since the log names no orphan; one of a megabyte takes the same. A cut or a replacement of a file whose end is in memory writes that end before it frees it (`libs/fs/src/v7/files/aside.rs`).

- Class: Minor
- Why: It is slower only for a program that writes the large file it made aside in small pieces; what it writes is as safe
- Stage: 2 (with the measurements before the freeze of the volume)
