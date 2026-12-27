# Reseal over an older header

Reseal over an older header: whoever can write the disk can put an older copy of its header back, and `users` then asks for the recovery code to seal the disk again before `files` can tell that the copy is old; `files` refuses it, and the current header opens as before once it is back, but if the owner seals the older copy twice, the second time takes the handle of the revocation index the current header needs, which must then be sealed again too.

- Class: Minor
- Why: It takes the owner typing the recovery code twice over a disk that says it was refused, opens nothing, and costs each account its recovery key once, since the new seal has a new machine secret
- Stage: 2 (item 8): `files` tells `users` the lowest header generation its superblock takes before a reseal
