# TPM hardening

How the TPM seal is closed against two attacks that remain in
[Known debt](debt.md#known-debt): rolling the machine back to an older
release or key list, and reading the machine secret from a discrete TPM's
bus. Both are built for disks sealed from now on, as the order of work
below marks; what stays open is in the rows of
[Known debt](debt.md#known-debt), and
[boot](boot.md#encrypted-users-and-the-tpm) describes the code.

## Rollback

Before the release index, the loader kept the highest key list version and security floor it
had seen only in UEFI variables, one pair per root key
([boot](boot.md)). Clearing the variable store, from the firmware
setup or the flash chip, read as a first boot: the loader then accepted a
key list that still trusts revoked keys, or a release below the floor, and
that release unsealed the machine secret like any other.

**Built.** Both values are also kept in a TPM NV index, `0x0180ad01`, of 16 bytes:
the key list version, then the floor, each a big-endian `u64`.

- **Only a genuine boot raises them.** The index is written only through a
  policy (`TPMA_NV_POLICYWRITE`): `PolicySecret` with the machine's
  [Secure Boot](secure-boot.md) key, whose auth value is derived from the
  volume key and is proved through a salted HMAC session, so it never
  crosses the bus. The policy is part of the index's name, so an index
  someone deletes and defines again in its place, with the same name, can
  only be written with that key; with any other policy its name changes and
  the seal's `PolicyNV` fails. `users` computes the key's name from the
  public area in its own blob, never from the TPM's answer. The loader cannot write it, since it never
  holds the volume key the key's auth value is derived from: it passes the version and floor it accepted to `users` in the
  boot information, and `users` raises the index, never lowers it, once it
  has released the secret and loaded the key, writing the larger of each
  value it reads from the index and the loader's. The index is read with the owner hierarchy's empty auth
  (`OWNERREAD`), so the loader and the seal's `PolicyNV` read it without
  the secret.
- **The loader enforces and measures them.** It reads the index through
  the firmware's TCG2 protocol, refuses a key list or a release below it or
  below the UEFI variables, which it keeps as a second copy, and extends
  PCR 14 with the version and floor it read from the index. That read is
  not authenticated, so a device on the bus can make the loader start an
  older release, but it then measures values other than the index holds.
  The loader cannot tell who wrote the index, so whoever holds the owner
  hierarchy's empty auth, such as another system booted on the machine,
  can define it with values no release reaches and stop every boot; the
  index is then deleted from that other system, or the TPM cleared from the
  firmware setup.
- **The seal depends on them.** The seal binds PCR 14 to the values when
  sealing, and adds `PolicyNV` on the index, requiring exactly those values
  (`TPM_EO_EQ` over all 16 bytes). Together they mean that the values the
  loader enforced are the ones the TPM holds: a loader misled on the bus
  measures other values and fails `PolicyPCR`, and a copy of an older
  header, sealed to older values, fails `PolicyNV` once the index has risen,
  since no one but the machine can write it, and it only rises. A check of
  "at least" the sealed values would hold for every older seal and stop
  nothing. To raise the index, `users` first seals the machine secret again,
  `files` writes the new header as a reseal does, and only then does `users`
  write the index. That seal opens under either the values the index holds
  or the new ones: its policy is `PolicyOR` over two branches, each the
  whole policy above (`PolicyPCR` with PCR 14 as the loader extends it from
  those values, `PolicyNV` requiring exactly them, `PolicyAuthValue`), one
  with the held values and one with the new values. The blob records both
  branch digests (its format byte is 2). To release it, `users` reads the
  index, runs the branch of the values it holds and ends with `PolicyOR`
  naming both, so a power loss or a failure between the header and the index
  write leaves a seal the next boot still opens with the password alone, and
  the raise is done again. Rollback protection is unchanged: once the index
  holds the new values, the branch of the held values never holds again,
  since `PolicyNV` compares against what the index holds now and the index
  only rises; a seal of older values is refused as before. A branch that
  does not hold is refused at `PolicyOR`, before the TPM checks the auth
  value, so it never counts towards the lockout, and a typed password still
  reaches the TPM once. When the disk opens with the index already at the
  new values, `users` seals the machine secret again to the index as it
  stands with one branch, and `files` stores that header, so the format byte
  is 1 again and the previous release reads the volume
  ([naming](naming.md#on-disk-and-signed-formats)). The writer's blob
  lives in the volume header beside its name, under the header's MAC, so a
  power loss or a failed write cannot lose the key that raises the index.
  The TPM also keeps the writer as a persistent object at `0x8102ad01`, in
  the owner's range above the storage primaries and endorsement keys the
  TCG reserves (`0x81000000` to `0x8101ffff`). Before every use `users`
  reads that object's public area and computes its name from it; when the
  name is the writer's, which the header's MAC covers, it raises the
  index, signs and certifies with the persistent object, salting its
  sessions to the primary the seal pins, and never parses the header's
  blob, so a compromised `files`, which holds the volume key and so can
  store a header whose blob keeps the name but does not load, no longer
  stops a raise. A planted object with another name is never used, so it
  costs no lockout try, and the HMAC sessions cover the key's name, so the
  TPM refuses one swapped in between. Without the object, as on the first
  boot after this change or after another system evicted it, `users` loads
  the header's blob and makes it persistent, evicting any other object at
  the handle; it does so only on a boot whose seal released its secret or
  that makes a new writer, and only once the release index's public area
  shows it is written with that key, so a header naming another key cannot
  evict the writer (`reason=not the release writer`). A TPM that refuses, such as one with no room
  left (`users secure boot key not persistent reason=...`), is used with
  the blob as before and the seal is not affected; while it holds no
  persistent copy the attack on the blob works again (the release index
  row of [Known debt](debt.md#known-debt) about another system). A device
  on the TPM bus can still make every raise fail, which leaves the index at
  the held values while the seal keeps opening under them, with `users
  release kept reason=...` on the console (the TPM bus row). Someone who deletes
  the index with the owner hierarchy (whose auth is empty) can define it
  again, but never write it: an index that was never written fails
  `PolicyNV`, so the TPM refuses the secret, as it does when the index is
  deleted and not defined again. A seal at setup or after a new TPM makes a
  new Secure Boot key and defines the index again for it; a reseal with the
  recovery code keeps the key the header records when the TPM's storage
  primary is the one the old seal pins and the TPM holds the index written
  with that key, and seals to the index as it stands. That is how the
  enrolled key survives the reseal on the first boot with Secure Boot on,
  the one boot a changed PCR 7 may seal again, and only when the event log
  the TPM's PCR 7 vouches for shows that key's certificate as `PK`
  ([Secure Boot](secure-boot.md#enrolment)). Whoever holds the owner
  hierarchy's empty auth can delete the index, and the next boot then needs
  the recovery code, which seals the disk again with a new key and leaves
  the accounts bound to the old machine secret unavailable; after enrolment
  the key the firmware trusts is then lost, and enrolment is done again in
  setup mode.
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
   sealed before seals had an auth value is refused and installed again
   ([installer](installer.md#disks-made-before-the-installer)).
3. **The boot counter was read without a session,** so a device answering for
   the TPM could give an older value. *Done:* it is read through a salted
   HMAC session to the primary the seal pins, and `users` checks the response
   HMAC, which only the TPM can make. While gap 2 is open, an attacker who
   unseals the machine secret can still build a disk header whose seal pins a
   primary of their own, and answer for it. Saying that no counter exists
   gains such a device nothing: every volume is encrypted, so `files` never
   mounts a plain one.

A device already on the bus when the disk is first set up, placed by someone
who had the machine before it was installed, could answer for the TPM
and offer a primary of its own, and so learn the machine secret. It would
get only the TPM's half, and the disk still needs the password through
Argon2id; a firmware TPM has no bus to reach. It is closed in item 11 in
two steps, for the discrete TPMs `users` can tell apart (step 2):

1. **The primary lives beside the endorsement key.** *Done:* before the
   first seal (whenever `users` seals to a TPM that does not hold the
   release index the header records, and so makes a new writer), `users`
   creates the endorsement key (EK) from the TCG EK Credential Profile's
   ECC P-256 template (L-2), makes a random credential for it bound to the
   storage primary's name (`TPM2_MakeCredential`, computed by `users`, with
   the AES-128 the template fixes, which wraps only that one-use credential), and
   asks the TPM to give it back with `TPM2_ActivateCredential`, the EK
   authorized by `PolicySecret` with the endorsement hierarchy's empty auth
   value. Only a TPM that holds both the EK's private key and an object of
   that name can. When the credential comes back different or the TPM
   refuses, nothing is sealed: `users unavailable reason=tpm not genuine`.
   A TPM that will not create the EK cannot be checked: a firmware TPM
   seals on with `users tpm unverified reason=no endorsement key`, and a
   discrete one is treated as one whose certificate is not genuine (step 2).
   The Secure Boot key and the seal are then made only under a primary of
   the proved name. This is done for every TPM, CRB ones too.
2. **The EK is a real TPM's.** *Done:* the proof above means nothing
   until the EK's certificate is checked against its manufacturer's CA,
   since a device answering for the whole TPM can make an EK of its own and
   answer the credential with it. Before the proof, `users` checks the
   certificate with `adkos_tpm::certificate::check`. It reads the certificate of the P-256
   EK from NV index `0x01c0000a` (`TPM2_NV_ReadPublic` for its size, then
   `TPM2_NV_Read` in 512-byte pieces, authorized with the index's own empty
   auth value, or the owner's when only `TPMA_NV_OWNERREAD` allows it),
   drops the PC Client header and trailing padding a TPM may keep around it,
   and reads it with a strict DER reader that never panics. The certificate
   must be signed with ECDSA on SHA-256, SHA-384 or SHA-512 (the digest
   fitted to the CA's curve), verified over its own
   `TBSCertificate` bytes (names are never encoded again, since Nuvoton's are
   not in DER's sorted order), by a CA whose subject is the certificate's
   issuer; and its key must be the EK's point. The CAs are a fixed list of
   *anchors* compiled into the crate (`libs/tpm/anchors`): the CAs that sign
   EK certificates themselves, with P-256, P-384 or P-521 keys, from Infineon,
   STMicroelectronics and Nuvoton; each anchor's own signature is checked
   against its vendor root in the unit tests. Validity dates are not
   checked, since nothing at boot has a trusted clock, and revocation is not
   either. The verdict is *genuine* (and by which anchor), *unknown* (no
   certificate, a malformed one, or an issuer that is no anchor, such as a
   CA published after this list) or *forged* (an anchor's name with a
   signature that does not verify or with another signature algorithm, or
   a certificate for another key or not for a P-256 one), each with its
   own reason for the console.
   A genuine certificate is public, so a device answering for the TPM can
   copy one from another TPM. `check` defeats that only when the caller
   passes the exact EK point that it then gives `TPM2_MakeCredential`: the
   certificate then names a key whose private half the device does not
   hold, and the credential cannot be activated. A point read apart from the
   one the credential is made for proves nothing.
   A device on the bus can always make the verdict unknown: by leaving the
   index empty, by sending garbage, or by a certificate from an issuer that
   is no anchor. So an unknown verdict must never count as genuine, and
   this gap closes only once unknown stops the TPM from being used on
   discrete TPMs (firmware TPMs, which have no bus, can be told apart).
   `users` passes `check` the point of the EK it has just created, the
   same `key.point` it then makes the credential for, and decides with
   `adkos_tpm::trust::decide`, by the interface, the evidence and the
   owner's choice:
   - A forged certificate, or a credential the TPM does not give back,
     seals nothing on any TPM: `users tpm not genuine reason=...`, then
     `users unavailable reason=tpm not genuine`.
   - A genuine certificate whose credential comes back seals as before:
     `users tpm genuine issuer=...`.
   - Anything else (no certificate, a malformed one, an issuer that is no
     anchor, an unsupported algorithm, or no EK) on a discrete TPM leaves
     the TPM unused by default. `users` answers `setup` or `reseal` with
     `tpm_unverified` and says why (`users tpm unverified reason=...`); the
     shell then asks, and only the typed word `unverified` uses the TPM. An
     empty line or any other answer seals nothing: the disk is protected
     by its password alone, as on a machine without a TPM (`users tpm
     unverified reason=...: the disk is protected by its password alone`),
     and every later boot of that disk leaves the TPM unused (`users tpm
     unused`). The typed word seals with the TPM (`...: used as the owner
     confirmed`) and adds a record to the volume header that marks the TPM
     as unverified, covered by the header's MAC like the others (kind 10
     in `libs/vault/src/volume.rs`, kept by a reseal that keeps the
     writer). Every boot that opens such a disk checks the TPM again with
     the primary the seal pins: when it is genuine and the credential comes
     back, as after an update whose anchors know its maker, `users` drops
     the record and `files` stores the new header (`users tpm genuine
     issuer=...: unverified mark cleared`); otherwise it warns (`users
     warning: tpm unverified reason=...`). An owner who types the word
     accepts that a device on the bus may read the machine secret. A
     compromised `files` service, which holds the volume key, can store a
     header re-MACed without the mark and so silence the warning, as it can
     already rewrite the other records.
   - On a firmware TPM, the same verdicts seal as before, with the warning
     only when there is no EK.

   The interface is the one the firmware's ACPI `TPM2` table names, which
   the kernel passes `users` with the TPM: the TIS FIFO (start method 6)
   is a discrete TPM; a CRB (start methods 2, 7 and 8) is taken for a
   firmware TPM, as Intel's and AMD's are. A discrete TPM behind a CRB
   cannot be told apart from the table and is taken for a firmware one
   ([Known debt](debt.md#known-debt), the CRB row). CAs on P-521, such as Infineon's TPM 2.0 ECC CAs under its
   ECC Root CA 2, are anchors like the others, so real TPMs certified on
   P-521 come out genuine ([Known debt](debt.md#known-debt), the EK
   certificate row, for the CAs still left out).
   A device can also refuse to make the EK; on a discrete TPM that counts
   as unverified, as a missing certificate does, so the owner is asked and
   refusing it cannot skip the check. Revocation comes
   with remote attestation, which also needs the certificate.

## Order of work

1. Command parameter encryption for `TPM2_Create`, and the Secure Boot key
   created through it (gap 1). (done)
2. The boot counter read through an authenticated session (gap 3). (done)
3. The seal's auth value from the disk secret, released after the password,
   and the lockout auth (gap 2). This changes the seal and when the secret
   is released. (done)
4. The NV index of version and floor, the loader reading it, `users`
   raising it, and `PolicyNV` in the seal (rollback). This changes the seal
   and the boot information. Started: `libs/tpm` builds the commands that
   define the index, write it through `PolicySecret` with the key and read
   it through salted sessions, and the `PolicyNV` term of the seal policy.
   The loader reads, enforces and measures it (PCR 14) and passes the
   values in force in the boot information, which the kernel shows as
   `/sys/release`. `users` defines the index with a new Secure Boot key
   when it seals the disk to a TPM that does not hold the index yet, writes
   the values in force and seals to them; a reseal on a TPM that holds the
   index the header records keeps the key and seals to the values the index
   holds, read through an HMAC session salted to the primary the old seal
   pins, which `users` first checks is the TPM's primary. When the loader enforces higher values than the index
   holds (an update raised them), `users` seals the same machine secret to
   them as the disk opens, `files` stores that header, and once the volume
   is mounted `users` writes the index with the key whose name the header's
   MAC covers, held by the TPM as a persistent object, or else loaded from
   the blob the header holds beside its name and made persistent
   (`users release raised keys=K floor=F`). Done for encrypted disks sealed
   from now on; what is left is the TPM bus row of
   [Known debt](debt.md#known-debt).
5. Before the first seal, the proof with `TPM2_ActivateCredential` that the
   storage primary lives in the TPM of the endorsement key
   ([The TPM bus](#the-tpm-bus), step 1). (done)
6. The endorsement key's certificate checked against its manufacturer's CA
   ([The TPM bus](#the-tpm-bus), step 2), without which step 5 proves
   nothing against a device that answers for the whole TPM. (done)
