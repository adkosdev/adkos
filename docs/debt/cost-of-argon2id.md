# Cost of Argon2id

Account passwords go through Argon2id with 4 MiB and four passes, and a disk password at the least cost of [the final volume](../volume.md#the-body-of-a-slot), 64 MiB and three passes: setup does not raise it until it takes about a second.

- Class: Minor
- Why: A guess costs an attacker less than the machine could make it cost; both also need the machine secret on a machine with a TPM, whose lockout limits guesses on the machine itself
- Stage: 2 (item 8): setup measures the machine, and the key service of item 10 for accounts
