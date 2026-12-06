# TPM hardening

How the TPM seal is closed against two attacks that remain in
[Known debt](debt.md#known-debt): rolling the machine back to an older
release or key list, and reading the machine secret from a discrete TPM's
bus. This is a design: [boot](boot.md#encrypted-users-and-the-tpm) describes
what is built today.

## Rollback

Today the loader keeps the highest key list version and security floor it
has seen in UEFI variables. Clearing the variable store, from the firmware
setup or the flash chip, reads as a first boot: the loader then accepts a
key list that still trusts revoked keys, or a release below the floor, and
that release unseals the machine secret like any other.

**Design.** Both values move to a TPM NV index, `0x0180ad01`, of 16 bytes:
the key list version, then the floor, each a big-endian `u64`.

- **Only a genuine boot raises them.** The index's auth value is derived
  from the machine secret (`derive(machine, "adkos release floor")`), and
  writing needs it, through a salted HMAC session, so the value never
  crosses the bus. The loader cannot write it, since it never holds the
  secret: it passes the version and floor it accepted to `users` in the
  boot information, and `users` raises the index once it has released the
  secret. The index is read with the owner hierarchy's empty auth
  (`OWNERREAD`), so the loader and the seal's `PolicyNV` read it without
  the secret.
- **The loader enforces them.** It reads the index through the firmware's
  TCG2 protocol and refuses a key list or a release below it, as it does
  with the UEFI variables today, which it keeps as a second copy.
- **The seal depends on them.** The seal policy adds `PolicyNV` on the index:
  the version and the floor must be at least the values when sealing. Each
  time `users` raises the index, it seals the machine secret again with the
  new values, and `files` writes the new header as a reseal does. Someone
  who deletes the index with the owner hierarchy (whose auth is empty) and
  defines it again with lower values and an auth value of their own gets a
  boot of the old release, but the TPM refuses it the secret: the policy
  compares the contents, and the index's name, which the policy also binds,
  does not depend on its auth value. Deleting the index and not defining it
  again does the same.
- **First boot.** When the index does not exist, the loader takes the UEFI
  variables, as today, and `users` defines the index with those values when
  it seals.

## The TPM bus

On a machine with a discrete TPM, a device on the bus between the board and
the TPM can watch and send commands. All three are closed for disks
sealed from now on, as far as the TPM allows:

1. **Sealing sent the machine secret in clear,** once, when the disk was set
   up or sealed again. *Done:* `TPM2_Create` goes through a salted session
   with the decrypt attribute, so its first parameter, the secret, crosses
   the bus masked with a `KDFa` stream over the session key, as the unsealed
   answer already is. The Secure Boot key's auth value is created the same
   way.
2. **The seal policy needed no secret,** so an active attacker could send
   commands of their own and unseal. *Done:* the sealed object has an auth
   value derived from the disk secret (the password, or a server's secret),
   which `PolicyAuthValue` requires. The secret is released only after the
   person types the disk secret, through the salted session, which proves
   the auth value by an HMAC and never sends it. An attacker on the bus gets
   nothing without the disk secret, and each wrong guess counts towards the
   TPM's dictionary-attack lockout, so it cannot be guessed offline. When it
   seals, `users` sets the lockout limits and gives the lockout hierarchy a
   random auth value that it forgets, so that no one can reset the count.
   The recovery slot does not use the machine secret, so the recovery code
   still opens the disk, without releasing the secret that boot. A disk
   sealed before keeps its seal without an auth value, since a format is
   not converted in place, so it stays open to this attack until it is made
   again ([Known debt](debt.md)).
3. **The boot counter was read without a session,** so a device answering for
   the TPM could give an older value. *Done:* it is read through a salted
   HMAC session to the primary the seal pins, and `users` checks the response
   HMAC, which only the TPM can make. While gap 2 is open, an attacker who
   unseals the machine secret can still build a disk header whose seal pins a
   primary of their own, and answer for it. Such a device can still say that
   no counter exists, which an error answer cannot prove, so a plain volume
   is accepted; the installer's rule that every disk is encrypted closes
   that.

## Order of work

1. Command parameter encryption for `TPM2_Create`, and the Secure Boot key
   created through it (gap 1). (done)
2. The boot counter read through an authenticated session (gap 3). (done)
3. The seal's auth value from the disk secret, released after the password,
   and the lockout auth (gap 2). This changes the seal and when the secret
   is released. (done)
4. The NV index of version and floor, the loader reading it, `users`
   raising it, and `PolicyNV` in the seal (rollback). This changes the seal
   and the boot information.
