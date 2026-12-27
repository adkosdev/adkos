# TPM lockout

TPM lockout: the volume header keeps the lockout hierarchy's auth value, but nothing uses it yet to reset the count or clear the TPM; the seal's blob crosses the bus on every load, and opening it needs the disk secret, proved by an HMAC, with each wrong guess counting towards the lockout; a TPM whose lockout hierarchy already had another value at setup keeps its own limits, which `users` neither sets nor records (`users lockout open reason=held by another value`).

- Class: Minor
- Why: On a TPM `users` set, an owner's typing errors and unclean power offs only narrow the 32 tries until one is forgiven every 10 minutes, and an attacker on the bus only guesses online; whoever gave the hierarchy its value before setup can reset the count, and each guess still costs Argon2id
- Stage: 2 (item 11): the count reset after a right disk secret and the clear from the shell ([the final volume](../volume.md#the-tpms-lockout-auth)), and such a TPM refused at setup until the owner clears it in the firmware
