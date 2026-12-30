# Destructive steps outside the trusted path

`rm user` asks for the account's name typed back at the console, as `install disk` and `erase disk` ask for the end of the disk's serial number, not on the trusted path, and `ls user` and `set user <name> owner=yes` are not built.

- Class: Minor
- Why: Removing an account also needs its password or the disk's, which only its owner knows, and a disk is installed on or erased only from the install image; the console is the only path the shell has
- Stage: 2 (item 10: the trusted path with the session service, and `ls user` with the service that answers it)
