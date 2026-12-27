# Older staging header put back

A staging header put back after a later one still passes its MAC, as every header staged under the volume's key does.

- Class: Minor
- Why: Someone with the disk can bring back an older `db`, such as one that still allows an option ROM a later staging dropped, for the reseal after enrolment; `PK` and `KEK` must still be the machine's current key, and the reseal still needs the recovery code
- Stage: 2 (item 11): monotonic state, such as a TPM counter, in the header
