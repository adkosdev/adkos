# Rollback variable known to earlier firmware programs

Any program the firmware runs before boot services end can compute the vendor GUID of the loader's rollback variables from the public root key and raise them to values no release reaches.

- Class: Minor
- Why: Every boot then stops with `key list version N is older` or `below the security floor` until the variable store is cleared, which also clears the rollback values; it opens nothing, and once the machine's own Secure Boot key is enrolled the firmware runs no such program
- Stage: Kept by design: the variables can only be guarded by the firmware's own Secure Boot
