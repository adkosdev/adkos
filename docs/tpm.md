# TPM hardening

How the TPM seal is closed against two attacks that remain in
[Known debt](debt.md#known-debt): rolling the machine back to an older
release or key list, and reading the machine secret from a discrete TPM's
bus. Both are built for disks sealed from now on, as the order of work
below marks; what stays open is in the rows of
[Known debt](debt.md#known-debt), and
[boot](boot/encrypted-users.md#encrypted-users-and-the-tpm) describes the code.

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
  policy (`TPMA_NV_POLICYWRITE`): `PolicySecret` with the machine's [Secure
  Boot](secure-boot.md) key, whose auth value is derived from the volume key
  and is proved through a salted HMAC session, so it never crosses the bus. The
  proof names the hash of the one write it is for (`cpHashA`) and lapses a
  minute of the TPM's own clock after its session began, or when the TPM is
  powered off, so a device on the bus that takes it over with a session of its
  own can write nothing else with it, nor keep it past that minute to undo a
  later raise. `users` refuses a session whose nonce from the TPM is not a
  whole digest, since an empty one would lift that time limit. The policy is
  part of the index's name, so an index someone deletes and defines again in
  its place, with the same name, can only be written with that key; with any
  other policy its name changes and the seal's `PolicyNV` fails. `users`
  computes the key's name from the public area in its own blob, never from the
  TPM's answer. The loader cannot write it, since it never holds the volume key
  the key's auth value is derived from: it passes the version and floor it
  accepted to `users` in the boot information, and `users` raises the index,
  never lowers it, once it has released the secret and loaded the key, writing
  the larger of each value it reads from the index and the loader's. The index
  is read with the owner hierarchy's empty auth (`OWNERREAD`), so the loader
  and the seal's `PolicyNV` read it without the secret.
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
  those values, `PolicyNV` requiring exactly them, `PolicyNV` on the slot's
  [revocation bit](volume.md#revoking-a-slot), `PolicyAuthValue`), one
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
  row of [Known debt](debt.md#known-debt) about another system). Someone
  who deletes the index with the owner hierarchy (whose auth is empty) can define it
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
- **A raise that fails closes the accounts.** To tell whether an update
  asks for a raise, `users` reads the index through an HMAC session salted
  to the primary the seal pins, so a device on the bus cannot make it look
  raised. When that read fails twice, the header's writer or seal does not
  check, the raised seal cannot be made, or the raise itself fails (`users
  release kept reason=...`), `users` withholds the machine secret that boot
  (`users unavailable reason=release not raised`). So does a boot whose
  loader enforced values below those the index holds, which only a forged
  read of the index on the bus can cause, and a reseal with the recovery
  code that keeps a writer whose index holds other values than the
  loader's. The disk is open, but no account opens under a release whose
  values the TPM does not hold, and the header stays sealed to the values
  the index holds, so the next boot opens with the password and tries
  again. A device on the TPM bus that fails every raise can therefore keep
  the index at the held values, and with the UEFI variables cleared the
  release before the update still gets past the loader, but the updated
  release never runs an account while the index lags it, and says why on
  every boot; when record 13 holds a release above the values the index
  was last proved to hold, it also warns (`users warning release index
  lags the release seen: check the TPM's bus`), as it does after a raise
  when the next read of the index fails. The first open of the update that `files` serves records its
  values in the header, even when the index cannot be read
  ([record 13](volume.md#sealing-to-the-tpm)), so the release before it
  opens the disk but gets no machine secret either
  (`users unavailable reason=newer release seen`), as long as it knows the
  record; a device that fails the unseal or the counter's read on every
  boot of the update keeps it from being written, whoever holds the volume
  key can rewrite it, and a copy of the
  header from before the update put back on the disk lowers it (the TPM bus
  row of
  [Known debt](debt.md#known-debt)).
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
   seals or releases, `users` sets the lockout limits while the lockout
   hierarchy has no auth value, and the volume header then keeps the value
   it gives the hierarchy (item 7 below).
   The recovery slot does not use the machine secret, so the recovery code
   still opens the disk, without releasing the secret that boot. When the
   TPM does not start or fails later, the right password does not open the
   disk, and the shell asks for the recovery code; a new disk is not made
   when the machine has a TPM that does not start. A disk
   sealed before seals had an auth value is refused and installed again
   ([installer](installer.md#disks-made-before-the-installer)).
3. **The boot counter was read without a session,** so a device answering for
   the TPM could give an older value. *Done:* it is read through a salted
   HMAC session to the primary the seal pins, and `users` checks the response
   HMAC, which only the TPM can make. While gap 2 is open, an attacker who
   unseals the machine secret can still build a disk header whose seal pins a
   primary of their own, and answer for it. Saying that no counter exists
   opens nothing, as every volume is encrypted, but when the owner seals the
   disk again with the recovery code, the volume takes a new counter's value
   that once, whatever the age of the copy on the disk (see
   [Known debt](debt.md)).

A device already on the bus when the disk is first set up, placed by someone
who had the machine before it was installed, can still answer for the TPM
and offer a primary of its own, and so learn the machine secret. This is
accepted until stage 2: it gets only the TPM's half, and the disk still
needs the password through Argon2id; a firmware TPM has no bus to reach. It
closes in item 11 in two steps:

1. **The primary lives beside the endorsement key.** *Done:* before the
   first seal (whenever `users` seals to a TPM that does not hold the
   release index the header records, and so makes a new writer), `users`
   creates the endorsement key (EK) from the TCG EK Credential Profile's
   ECC P-256 template (L-2), draws an HMAC key for this one
   proof, wraps it to the EK (with the AES-128 the template fixes, which
   protects only that one-use key), and has the TPM import and load it under
   the EK (`TPM2_Import`, `TPM2_Load`), the EK authorized by `PolicySecret`
   with the endorsement hierarchy's empty auth value. With that key, which
   signs only what the TPM itself states, the TPM then signs that it created
   the storage primary (`TPM2_CertifyCreation`, against the ticket the
   creation gave). Only a TPM that holds the EK's private key can sign it,
   and only for an object it made. When the statement is of another kind,
   names another object or does not check, or the TPM refuses, nothing is
   sealed: `users unavailable reason=tpm not genuine`. This is the exchange
   the TCG gives in *EK-Based Key Attestation with TPM Firmware Version*. It
   takes the place of `TPM2_ActivateCredential`, which on a TPM whose
   firmware lacks the fix for
   [CVE-2026-6726](https://www.kb.cert.org/vuls/id/431093) can vouch for a
   key that is not in the TPM, as `TPM2_Certify` can; the ticket of
   `TPM2_CertifyCreation` holds on those TPMs too, so `users` asks for no
   firmware version.
   A TPM that will not create the EK cannot be checked: a firmware TPM is
   sealed with `users tpm unverified chip=no reason=no endorsement key`,
   and one that may be a chip is judged as in step 2.
   The Secure Boot key and the seal are then made only under a primary of
   the proved name. This is done for every TPM, CRB ones too.
2. **The EK is a real TPM's.** *Done in `users`; the store is not yet
   confirmed on real TPMs* ([debt](debt.md)). The proof above means nothing
   unless the EK's certificate is checked against its manufacturer's CA,
   since a device answering for the whole TPM can make an EK of its own and
   answer the proof with it. Before the proof, `users`
   (`Tpm::check_endorsement`) reads the certificate from the TPM's NV index
   in pieces (`adkos_tpm::certificate`) and checks its chain
   (`adkos_tpm::genuine`) against the store of the manufacturers' CAs
   (`adkos_tpm::manufacturers`, built from one file per CA under
   `libs/tpm/manufacturers/`, whose README says where each comes from).
   In `strict`, a TPM that may be a chip of its own and makes no EK, holds
   no certificate or fails the check is refused before anything is sealed:
   `users tpm refused chip=maybe reason=<why>`, then
   `users unavailable reason=tpm unproven`; in `no-iommu` and
   `unproven-tpm` it is sealed with `users tpm unverified chip=maybe reason=<why>`
   (`adkos_user::tpm::verdict`). Only the certificate of the ECC P-256
   EK is read, at index `0x01c0000a`, and anything after its DER in the
   index is dropped ([debt](debt.md)). The boot scenarios' TPMs carry a
   certificate from a test CA whose key `cargo xtask` publishes, kept in
   `libs/tpm/manufacturers/scenarios/`; only their build of
   `users` trusts it (the `scenarios` feature), and one scenario gives a
   TPM no certificate and another one from a CA nobody trusts. The store trusts only the roots,
   and holds the CAs between them and the EKs too, since a TPM keeps only
   its EK certificate and nothing is fetched at boot; the signatures of
   P-384 roots on their P-256 CAs are checked by the tests, so `strict`
   takes them as they are and checks the rest of such a chain with proved
   code. The roots also sign their makers'
   other products, so an EK certificate must name a TPM maker in its
   `subjectAltName`, as the TCG profile requires. The chain is checked as it stood when the EK
   certificate was issued, since there is no trusted clock at boot (one
   dated before 1970 as of 1 January 1970), and no revocation is checked
   ([debt](debt.md)); ECDSA
   on P-256 and RSA with PKCS #1 v1.5 over SHA-256 or SHA-384 are checked
   with proved code. A CA on P-384 or P-521, as most manufacturers' ECC
   roots are, has no proved or audited check yet: `strict` refuses it, and
   `no-iommu` and `unproven-tpm` check it with RustCrypto's `p384` and `p521`, over SHA-384, or for P-521 also SHA-512, as manufacturers pair them, and says so
   (`Proof::Unproven`), until proved code covers these curves
   ([dependencies](dependencies.md), [debt](debt.md)). Remote attestation
   will need the same check. Only a TPM that may be a chip of its
   own needs the certificate (`adkos_user::tpm::may_be_a_chip`). The
   firmware's ACPI table names the interface, and a device on the TPM's bus
   cannot change it while the firmware itself is intact: a FIFO is always a
   chip, a CRB with a start register may be one (Intel's firmware TPM uses
   it, and so may a chip on SPI), and a CRB the firmware starts through
   ACPI is taken as inside the processor, as AMD's firmware TPMs are,
   though no specification ties that start to them. Intel's firmware TPMs
   from the 11th generation on carry their certificate, under Intel's
   on-die CA, through a CA each processor holds that `users` does not read
   yet; older ones hold no certificate in the TPM. Both are left out of
   the `strict` mode until that chain is read, or the chipset can show
   that the TPM is Intel's own ([debt](debt.md)); the `unproven-tpm` mode, for machines with an
   IOMMU, and the `no-iommu` mode, for those without, give what security
   they can: they seal with them and say the TPM is unproven
   ([modes](installer.md#modes)). A TPM that may be a chip and refuses to
   make the EK is refused too, so that refusing it cannot skip the check.
   `strict` also refuses a chip of its own whose certificate chains to its
   maker's CA (`users tpm refused chip=maybe reason=separate chip`): its
   chain must reach a CA of a TPM built into the processor
   (`adkos_tpm::manufacturers::PROCESSOR_CAS`, Intel's on-die root, which
   no chain reaches yet, so `strict` takes no Intel firmware TPM today;
   see [debt](debt.md)), since
   a device on a chip's bus can block every raise of the release index
   ([debt](debt.md)). `no-iommu` and `unproven-tpm` take such a chip, and
   the test mode report says `ek-chain=separate chip`
   (`adkos_user::tpm::endorsement_proof`).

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
5. Before the first seal, the proof with `TPM2_CertifyCreation` that the
   storage primary lives in the TPM of the endorsement key
   ([The TPM bus](#the-tpm-bus), step 1). (done)
6. The endorsement key's certificate checked against its manufacturer's CA
   ([The TPM bus](#the-tpm-bus), step 2), without which step 5 proves
   nothing against a device that answers for the whole TPM. (done in
   `users`; the store of CAs is not yet confirmed on real TPMs, see
   [debt](debt.md))
7. The lockout hierarchy's auth value kept in the final volume's header
   ([the final volume](volume.md#the-tpms-lockout-auth)). *Done:* setup, or
   any open that finds the hierarchy without a value, gives it a random one
   through the salted session once the disk stored the header that keeps
   it, and an open sets the header's value again when the TPM lost it
   (`users lockout set`). Still to build: `users` resetting the count after
   a right disk secret, and the owner clearing the TPM from the shell.

## The TPM in the test report

The `[tpm]` section of the test mode report ([self-test](boot/self-test.md#self-test)) gives the
`interface` from the kernel's `adkos: tpm interface=` line, the TPM's `place`
that follows from it and from the vendor the TPM names (`chip`, `processor`,
`processor, by its vendor` for a CRB of Intel's, or `chip or processor`;
nothing tells whether the bus of a chip is within reach) and, when the
kernel kept a TPM, `unreachable` with the step at which `selftest` failed
to open it or to ask its first question, after which it asks nothing
more (such as `locality`, `buffer`,
`not ready` or `no answer`), or else what `selftest` asks it: whether the firmware started it
(`started=yes|no`), its `vendor` and `firmware` version (as `3.87 build 0.5`,
which the address filter does not take for an IPv4 address), its dictionary
attack `lockout` count and maximum with `lockout-interval-s` and
`lockout-recovery-s`, the PCR `banks` it allocates, and for each NV
index where a manufacturer may store the endorsement key certificate
(`ek-cert-rsa`, `ek-cert-p256`, `ek-cert-p384`) `no` or the size it holds,
rounded down to 64 bytes so that it tells the model and not the chip, from
its public area alone (`adkos_tpm::probe`), then whether the ECC P-256
certificate chains to the manufacturers' CAs, checked as `users` checks
it but against the key the certificate names, since test mode makes no
EK, so it shows the chain, not that this TPM holds the key
(`ek-chain=proven` when `strict` takes it, `unproven` when only
`no-iommu` and `unproven-tpm` do, or why neither does, such as `no certificate`,
`certificate unreadable` or `certificate untrusted`, and `unread` when
the TPM did not answer; `adkos_user::tpm::chain_report`), with the name
of the CA that issued it (`ek-issuer`) when it is not proven, so a CA the
store lacks can be added: as nothing vouches for that name, only its
printable ASCII is kept, at most 64 characters, with every digit shown as
`#`; the certificate itself is never reported, then whether the loader handed over a TPM event log
(`event-log=yes|no|unreadable`), how many of its entries extend a
register (`events`), and whether replaying their SHA-256 digests gives
the values the TPM holds in PCRs 0 to 7 (`replay=matches`, `differs:`
and the PCRs that do not, or `unchecked` when the TPM did not answer;
`adkos_secure_boot::replay`). PCR 5 also matches with the two
`ExitBootServices` actions the firmware measures after the loader copied
the log. With a stick, `pcr4` and `pcr7` say whether PCR 4 (the loader
the firmware ran) and PCR 7 (the Secure Boot state) are the `same` as on
this machine's previous report on that stick, `changed`, or `first`,
compared by keyed tags the record's header keeps and never by their
values (`adkos_user::report::Marks`, below). In test mode the kernel
hands the TPM and the event log to `selftest` instead of `users`, and
`selftest` sends it only `GetCapability`, `PCR_Read`, `NV_ReadPublic`
of those three indices and of the boot counter, and `NV_Read` of the ECC
P-256 certificate and of that counter with their empty passwords, the
commands that change nothing in it: any other command is refused before it
reaches the TPM (`adkos_user::tpm::ReadOnly`), but for a last `TPM2_Shutdown`
in a [run of boots](boot/self-test.md#a-run-of-boots), so a test boot never seals, unseals,
extends nor clears anything, and the report never carries a PCR value or
a key.
