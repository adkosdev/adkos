# Boot opened with the recovery code

A boot opened with the recovery code leaves the accounts unavailable until the next boot, since the machine secret is only released with the disk secret; a forgotten disk password is replaced with that code (`forgot` at the disk prompt), but then with a new machine secret, so each account needs its own recovery key. Such a boot does not check nor move the boot counter either, though files can be written in it: a copy of the disk made just before it still matches the counter, so putting it back undoes what that boot wrote, unseen.

- Class: Minor
- Why: The accounts refuse work; nothing opens with fewer factors, and the copy needs the disk in hand and takes back that boot alone
- Stage: 2 (item 10: the recovery code releases the accounts, and the boot counter with them)
