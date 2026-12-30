# Cost of Argon2id

Account passwords go through Argon2id with 4 MiB and four passes on every machine. A new disk password takes up to about a second on the machine that sets it, but only through more passes, and a fast machine reaches the 16 a slot may ask for before that: its memory stays at the least of [the final volume](../volume.md#the-body-of-a-slot), 64 MiB. A password set before that keeps its three passes until it is changed.

- Class: Minor
- Why: A guess costs an attacker less than the machine could make it cost; both also need the machine secret on a machine with a TPM, whose lockout limits guesses on the machine itself. More memory for the disk could keep it from opening with less of it free
- Stage: 2 (item 10): the key service, for accounts
