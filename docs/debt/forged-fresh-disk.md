# Forged fresh disk

A block driver can forge a fresh disk, so the shell offers to set up a new one.

- Class: Minor
- Why: Every volume is encrypted and a plain disk is never mounted, so a disk swapped in or a forging driver cannot stand in for it; a fresh disk is encrypted under a key the driver never sees, and the person sees the setup prompt instead of the usual password prompt
- Stage: 2 (item 11: machines without a TPM refused)
