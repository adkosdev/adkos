# Disk header records nothing uses yet

The disk's header keeps records nothing uses yet: no bit of the revocation index but the first is given or set, since only sealing the disk again replaces a slot, and that takes a new index; the phrase's slot is not written; record 13 keeps the index's values and the failed raises, which nothing reads yet; and a volume does not open with [a header older than its own](../volume.md#an-older-disk), whatever is typed, so a disk that loses both copies of a header just changed keeps its files closed.

- Class: Minor
- Why: Each part gives what [the final volume](../volume.md) says only once it is built; until then the disk is as strong as with the format before, and nothing opens with fewer factors
- Stage: 2 (item 8): each with the change that uses it
