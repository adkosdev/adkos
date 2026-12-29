# Disk password without a TPM

Policy 1 is recorded for a disk password on a machine without a TPM too, where [the final volume](../volume.md#the-body-of-a-slot) asks for the longer one of policy 2.

- Class: Minor
- Why: Without a TPM a password of eight characters is only as strong as Argon2id makes it; only machines installed before item 8 ends, which hold no real data, record the wrong policy
- Stage: 2 (item 8)
