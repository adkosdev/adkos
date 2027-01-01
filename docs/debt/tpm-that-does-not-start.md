# TPM that does not start

When the TPM does not answer or fails its start at boot, `users` leaves the disk closed and the shell never asks for a secret, so the recovery code, which does not need the TPM, cannot be typed on that machine.

- Class: Minor
- Why: The disk stays closed, and it opens with the recovery code on another machine, or on this one once the TPM starts
- Stage: 2 (item 10)
