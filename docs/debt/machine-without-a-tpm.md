# Machine without a TPM

A machine without a TPM runs, and its disk opens with the password alone (Argon2id, no sealed factor).

- Class: Minor
- Why: A TPM is a [hardware minimum](../FOUNDATIONS.md#hardware-target), but nothing opens with fewer factors than the password
- Stage: 2 (item 11): refused
