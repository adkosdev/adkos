# Destructive steps outside the trusted path

`rm user` asks for the account's name typed back at the console, not on the trusted path, and `erase disk`, `ls user` and `set user <name> owner=yes` are not built.

- Class: Minor
- Why: Removing an account also needs its password or the disk's, which only its owner knows; the console is the only path the shell has
- Stage: 2 (item 10: the trusted path with the session service, and `erase disk` and `ls user` with the services that answer them)
