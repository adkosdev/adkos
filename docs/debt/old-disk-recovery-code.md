# Old disk recovery code

Old disk recovery code: once the disk's recovery code changes, the disk no longer takes the one before, but a copy of its header from before the change still opens with it, and gives the volume key of the disk as it is now.

- Class: Minor
- Why: It takes a copy of the disk made before the change and the old code, which already opened that copy; the shell says so when the code changes, and accounts stay closed without their own password or recovery key
- Stage: 2 (item 11): a new volume key for a disk whose copy may be in other hands
