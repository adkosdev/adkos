# Lockout auth not yet stored

While the disk does not store the header that keeps a new lockout auth (a failing disk, a compromised `files`, or a header at its last generation), the TPM's lockout hierarchy keeps its limits but no value, and another system on the machine could give it one of its own and reset the count.

- Class: Minor
- Why: It needs `files` or the disk to fail on every boot and another system booted on the machine; `users` says so (`users lockout open reason=...`) and each guess still costs a boot and Argon2id
- Stage: 2 (item 10): an empty hierarchy refused once the disk stores headers proved by the TPM
