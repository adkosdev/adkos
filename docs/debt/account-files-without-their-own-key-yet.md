# Account files without their own key yet

[What a file's key encrypts](../volume/adkfs.md#what-a-files-key-encrypts) is written and tested, and `files` serves directories of encrypted names and files of encrypted blocks to `users`, which does not use them yet: it still keeps an account's files as sealed items of at most 256 bytes in `/users/<name>/files`, whose names whoever has the volume key can read. Nothing yet enforces the rule of classes, no service asks for such a file, and `files` has no request that replaces a file's wrapped key, which a file that changes class needs. Kept that way, an item is replaced by a new file, so on a full volume it keeps its old text until something is removed.

- Class: Minor
- Why: The content of those files stays sealed under the account's key; what shows, to whoever holds the volume key only, is their names
- Stage: 2 (item 8): `users` keeps an account's items in one of those directories
