# TPM bus, first write of an index

TPM bus, first write of an index: the proof of the Secure Boot key that `users` gives for the first write of an NV index it just defined does not tell that index from one defined again in its place with the same public area. A device on the bus of a TPM chip of its own can take that proof over with a session of its own and, until the TPM is next reset, delete the index, define it again and write its first values once more.

- Class: Minor
- Why: Only at a setup or a reseal, and only until that boot ends, since a session does not outlive a reset of the TPM: it takes back no more than what was raised or revoked in the same boot; `strict` seals only to a TPM built into the processor, which has no bus to reach
- Stage: 2 (item 10), with the row on the TPM bus and the release index
