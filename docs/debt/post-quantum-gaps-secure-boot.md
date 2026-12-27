# Post-quantum gaps, Secure Boot

Post-quantum gaps: the Secure Boot key is RSA-2048, the only key type every UEFI firmware verifies.

- Class: Minor
- Why: A future quantum computer could forge a loader signature, so another loader runs, but the machine secret stays sealed to PCR 4 and PCR 7 and the disk still needs a typed secret ([Secure Boot](../secure-boot.md))
- Stage: Later: when UEFI firmware verifies a post-quantum signature
