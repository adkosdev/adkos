# Disk password checks

A disk password is checked for its length and for letters and digits, not against a list of common passwords, and policy 1 is recorded for it on a machine without a TPM too, where [the final volume](../volume.md#the-body-of-a-slot) asks for the longer one of policy 2.

- Class: Minor
- Why: A weak password is only as strong as Argon2id makes it once the TPM is bypassed; only machines installed before item 8 ends, which hold no real data, record the wrong policy
- Stage: 2 (item 8)
