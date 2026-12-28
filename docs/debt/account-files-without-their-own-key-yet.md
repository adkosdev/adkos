# Account files without their own key yet

[What a file's key encrypts](../volume/adkfs.md#what-a-files-key-encrypts) is written and tested, and `libs/fs` keeps directories of encrypted names, but no service uses it: `users` still keeps an account's files as sealed items of at most 256 bytes in `/users/<name>/files`, whose names whoever has the volume key can read. `files` does not yet refuse a cut inside a block of a file with a key, which it cannot make alone, and nothing yet enforces the rule of classes; no service makes such a file.

- Class: Minor
- Why: The content of those files stays sealed under the account's key; what shows, to whoever holds the volume key only, is their names
- Stage: 2 (item 8): `files` serves those directories to `users`, which moves an account's items there when it is unlocked
