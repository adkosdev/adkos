# Wrong passwords counted per account

Each account counts its wrong passwords in a row on disk, and from the third each one makes it wait, from one second doubling up to an hour; the time of the last failure is kept only in memory, for the last 8 names, so each boot starts as if every account had just failed; during the wait neither the right password nor the recovery key opens it. On a volume that is [only read](../volume.md#an-older-disk) the count stays in memory too, so each boot goes on from the one the disk has, as with an older copy of the disk put back with the recovery code, or without one on a machine without a TPM (`adkos_vault::account`, `check`; `adkos_vault::attempts`).

- Class: Minor
- Why: A person at the console can keep one user out for as long as they keep typing one wrong password into that account each hour; the count is cleared only by a right password typed once a wait ends; nothing opens and no data is read. Whoever has the disk's recovery code, or without a TPM its password, gets a few tries at each account on every boot, each at the cost of Argon2id
- Stage: 2 (item 10, with the owners of [authority](../authority.md)): whether an owner can clear a user's wait is decided there
