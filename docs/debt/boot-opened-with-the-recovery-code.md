# Boot opened with the recovery code

A boot opened with the recovery code leaves the accounts unavailable until the next boot, since the machine secret is only released with the disk secret; a forgotten disk password is replaced with that code (`forgot` at the disk prompt), but then with a new machine secret, so each account needs its own recovery key.

- Class: Minor
- Why: The accounts refuse work; nothing opens with fewer factors
- Stage: 2 (item 10: the recovery code releases the accounts)
