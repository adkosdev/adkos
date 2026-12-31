# No key service

Keys are not kernel objects and there is no key service: the user, file and disk keys live in the memory of `users` and `files`, and so, until the machine stops, do the disk's keys in `files` and the machine secret, the staging key and the auth value of the Secure Boot key in `users`. What a program held in its registers across a system call stays on the kernel's stack until a later call or interrupt writes there, or the program ends. `users` wipes the key of an account's unlocked class when the account locks and its kept key when it is removed, and the account key, the file keys and item texts it works with after each request.

- Class: Minor
- Why: Only those services hold them and they never reach disk in clear; a bug in either service could read them
- Stage: 2 (item 11)
