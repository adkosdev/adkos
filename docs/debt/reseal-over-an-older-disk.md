# Reseal over an older disk

Reseal over an older disk: whoever can write the disk can put an older copy of all of it back, and `users` then seals it again with the recovery code before `files` can tell from the boot counter that it is old, or without noticing when the copy is from before a new or cleared TPM. The current disk still opens once it is back, unless the older copy was sealed twice in a row, which takes the revocation index the current one needs, or is from before the disk was last sealed to a new or cleared TPM, which takes the release index: the current disk must then be sealed again too. An older copy of the header alone is refused first.

- Class: Minor
- Why: It takes a copy of the whole disk, writing it and the owner typing the recovery code; it opens nothing and loses no data, but costs each account its recovery key, since the new seal has a new machine secret
- Stage: 2 (item 10): the recovery code asks first whether the disk may be older, with the epoch it records and the one the TPM holds
