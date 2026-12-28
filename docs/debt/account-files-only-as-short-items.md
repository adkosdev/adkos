# Account files only as short items

`users` keeps an account's files as [items](../volume/adkfs.md#what-a-files-key-encrypts) of at most 256 bytes in one directory with a key of its own, `/users/<name>/home`. No program is served a larger file or a directory of its own there, nothing yet enforces the rule of classes on such files, and `files` has no request that replaces a file's wrapped key, which a file that changes class needs. Until then an item is replaced by a new file, so on a full volume it keeps its old text until something is removed.

- Class: Minor
- Why: What is there is encrypted, names included, under keys only its account opens; what is missing is room for larger files, which no program asks for yet
- Stage: 2 (item 14: the session service, which gives a program files of the account)
