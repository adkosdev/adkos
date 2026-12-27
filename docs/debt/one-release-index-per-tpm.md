# One release index per TPM

One release index per TPM: every seal to a TPM that does not hold the index the header records (setup, a new or cleared TPM) makes a new Secure Boot key and defines the index again for it, so any other seal on the same TPM, such as a second adkos disk, stops opening.

- Class: Minor
- Why: It refuses work: the recovery code still opens the other disk, and nothing opens with fewer factors
- Stage: 2 (item 10: the installer seals one system disk per machine)
