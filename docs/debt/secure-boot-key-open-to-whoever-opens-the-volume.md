# Secure Boot key open to whoever opens the volume

Whoever opens the volume can use the Secure Boot key to sign a loader or write the release index, since its auth value is derived from the volume key: with the disk password, with the recovery code alone, even from another system started on the machine while this TPM is present, and a compromised `files` service, which holds the volume key.

- Class: Minor
- Why: The key must outlive the PCR 7 change that enrolment causes, so it cannot depend on the machine secret, and the recovery code and `files` already open every file; `users` itself uses the key only on a boot the TPM released the machine secret to, and a loader signed elsewhere changes PCR 4, so it unseals nothing
- Stage: 2 (item 11: predicting PCR 7 binds the key's use to a measured boot again)
