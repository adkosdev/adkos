# Reseal over an older header

Reseal over an older header: whoever can write the disk can put an older copy of its header back, and `users` then asks for the recovery code to seal the disk again before `files` can tell that the copy is old and refuse it. The current header still opens once it is back, unless the older copy was sealed twice in a row, which takes the revocation index the current one needs, or is from before the disk was last sealed to a new or cleared TPM or a lost release index, which makes a new Secure Boot key and takes the release index: the disk must then be sealed again too, and after a new or cleared TPM the boot counter has moved without the volume, so the disk opens only with the recovery code and without its accounts until the TPM is cleared.

- Class: Minor
- Why: It takes a copy of the header, writing the disk and the owner typing the recovery code; it opens nothing and loses no data, but costs each account its recovery key, since the new seal has a new machine secret
- Stage: 2 (item 8): `files` tells `users` the lowest header generation its superblock takes before a reseal changes the TPM
