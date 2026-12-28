# Boot counter behind the owner password

The boot counter is defined with the owner hierarchy's empty password, so a machine whose TPM has an owner password set, or its owner hierarchy disabled, cannot create an encrypted volume. Whoever can command the TPM (another system booted on the machine, or a device on its bus) can delete the counter or say that it is missing, or define another in its place, which only clearing the TPM undoes. The disk password then no longer opens the disk alone: the recovery code must seal it again, with a new counter whose value the volume takes, or opens it unchecked and without its accounts; a cut or a failure between the first step of that counter and the volume's record of it leaves the volume out of step until the TPM is cleared.

- Class: Minor
- Why: It takes the recovery code to open or seal such a disk, of which an older copy then mounts too, with its accounts and the passwords they had while the TPM still releases the secret, and so does an older header with the old disk password, unless the disk was sealed again since; a forged copy of the header beside the lost counter makes every account need its recovery key; nothing is read or written unauthenticated
- Stage: 2 (item 11, with encrypted TPM sessions)
