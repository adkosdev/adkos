# Post-quantum gaps, TPM session

Post-quantum gaps: the unseal session is salted with P-256 ECDH, so a recording of the TPM bus taken at setup or at any boot's unseal could be decrypted by a future quantum computer; a TPM without AES-256 or a SHA-384 bank falls back to AES-128 or SHA-256.

- Class: Minor
- Why: Breaking it needs the bus recorded (a discrete TPM and the machine in hand) and a quantum computer later; the sealed secret is one factor beside the password and Argon2id, so it never opens user files alone
- Stage: 2 (item 11) for SHA-384 on TPMs that implement it without its bank; the salt is closed on TPMs that implement the ML-KEM of the TPM 2.0 library specification 1.85, which defines it but which no shipping TPM implements yet
