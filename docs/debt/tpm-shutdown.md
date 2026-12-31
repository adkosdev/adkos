# TPM shutdown

The TPM is told of a shutdown (TPM2_Shutdown) only before the restarts of a run of boots in test mode, so each boot after a power off, or after the kernel failed, counts as one wrong guess towards its lockout until 10 minutes pass.

- Class: Minor
- Why: It only narrows the 32 guesses the lockout allows; nothing opens with fewer factors
- Stage: 2 (item 10: an ordered power off); the final volume also resets the count after a right disk secret ([the TPM's lockout auth](../volume.md#the-tpms-lockout-auth))
