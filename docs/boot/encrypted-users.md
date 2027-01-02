# Encrypted users and the TPM

Part of [boot](../boot.md). The encrypted user volumes, their TPM seal, sessions and confirmations.

## Encrypted users and the TPM

`libs/crypto` is AES-256 through RustCrypto's `aes` (and our XTS over it),
Argon2id (one lane, through RustCrypto's `argon2`), a one-block HKDF and
`seal`/`open` (AES-256-CTR, then HMAC-SHA-512 over the nonce and ciphertext
cut to 32 bytes, compared in constant time), with SHA-256 from `libcrux-sha2`,
BLAKE2b from `libcrux-blake2`, SHA-384 from `libs/sign` and HMAC (RFC 2104)
from `libcrux-hmac`, and P-256 ECDH from `libcrux-p256` ([audited code](../dependencies.md)). Its tests check the published
vectors and values computed with Python's `cryptography` and `hashlib`.

After verifying the kernel and initrd, the loader extends PCR 12 with its
root public key (the key that signs the key list), through the firmware's TCG2 protocol when it
has one (`signing key measured into pcr 12`). Measuring the key instead of the
images keeps the seal valid across signed updates and key rotations; a new
root key, such as the one that added SLH-DSA, changes PCR 12, so secrets
sealed before it must be sealed again.

When the ACPI `TPM2` table names the FIFO interface (start method 6), or the
CRB interface (start method 7) with its control area in the register page,
the kernel hands the TPM registers at `0xfed40000` (locality 0, 4 KiB) to
`users` as an uncached register handle and tells it which interface in its
argument. When it names a CRB that the firmware starts through ACPI (start
method 2, or 8 for a CRB with a start method), as AMD's firmware TPMs do,
the control area may lie anywhere, without locality registers in front of
it, and the command and response buffers in other pages. The kernel reads
the buffers' addresses and sizes from the control area at boot and hands
their pages to `users` as two more register handles, only when the control
area fits in one page, each buffer holds a response header and spans at
most four pages below the addresses a page table entry holds, and every
page lies outside the memory map or in memory it marks reserved or ACPI
non-volatile, above the first MiB, never memory the kernel or the firmware's
runtime services use, and clear of the kernel's own registers and the
framebuffer; a
standard CRB's buffers must stay in its register page, which `users` checks
after taking its locality. The register page of a standard CRB or a FIFO
is the one the TCG fixes, `0xfed40000`, and must lie outside the same memory; every TPM's register page must also keep
clear of the kernel's own registers, the ranges where a write raises an
interrupt and the framebuffer, and buffers outside that page of the whole
chipset range from `0xfec00000` to 4 GiB. A standard CRB's locality counts as taken when
its status register says granted, or when its state register is valid and
shows locality 0 assigned and active, which is all some firmware TPMs
show; otherwise opening it fails as `locality-invalid`,
`locality-unassigned` or `locality-other`, named for the part of the state
that is missing. Such a TPM is not started with the ACPI `_DSM` method, which
needs an AML interpreter: `users` writes the start register and waits for
it to clear, as AMD's `_DSM` does, and skips the locality, ready and idle
requests. `users` drives the TIS FIFO with byte accesses and burst counts,
or the CRB command buffer, through the transport in `adkos_user::tpm` (the
`keeps_users_sealed_with_a_crb_tpm` scenario boots with a CRB TPM that has
only the SHA-256 bank, expects a seal with `bank=sha256 aes=256`, and checks
both protection classes and recovery), and builds TPM 2.0 commands with
`libs/tpm` (tested against the specification encoding and, during
development, against swtpm). The machine secret is 32 random
bytes, kernel entropy mixed with `GetRandom`, sealed under an ECC P-256
storage primary as a keyed-hash object whose only authorization is a
`PolicyPCR` on PCRs 4, 7 and 12 at their values when sealed, PCR 14 as the
loader will measure the release index, PCR 13 at its reset value or, on a
disk installed in another mode, `no-iommu` or `unproven-tpm`, as the
loader leaves it with that mode's mark alone (computed, never read back; see
[modes](../installer.md#modes)), and PCR 15 at its reset value, then
`PolicyNV` on the release index and on the
[revocation index](../volume.md#revoking-a-slot), and `PolicyAuthValue`. The
firmware measures every UEFI application it starts into PCR 4 before running it, so the seal holds only for the loader
that made it: any other system, booted from the ESP or a USB stick, has its
own loader in PCR 4 before it can run a single instruction, and extending
PCR 12 with the public root key no longer releases the secret. PCR 7 holds
the Secure Boot state, its key databases and the keys that let each image
run, so turning Secure Boot on or off, or changing its keys, also keeps the
secret. The loader extends PCR 13 with the SHA-512 of `\adkos\cmdline` when it
holds more than ASCII whitespace (`boot options measured into pcr 13`), and
stops if the firmware refuses the measurement, so a boot with options,
even with the right loader, does not release it either; `users` checks PCR
13 before it asks, and says `tpm changed, type the recovery code` rather than
offering to seal the disk again, and it refuses to seal during such a boot.
A boot whose measured mode differs from the one the volume header records
is answered the same way as one with options.
It extends PCR 13 with `adkos install image` too when the slot it boots lies
on a disk without a data partition (`install image measured into pcr 13`),
so install mode never runs with the secret's PCRs, even on an installed disk
whose data partition entry was removed, and with `adkos-mode-no-iommu` or
`adkos-mode-unproven-tpm` on a disk installed in that mode (`mode no-iommu
measured into pcr 13`, `mode unproven-tpm measured into pcr 13`; see
[modes](../installer.md#modes)), so a disk's secret is never released to
another mode. A data partition naming no known mode stops
the boot.
The loader also extends PCR 14 with the TPM's release index (see
[signed images](loader.md#signed-images)). The seal binds PCR 14 as the loader will
extend it with the values `users` writes to the index when it seals, and
requires the index to hold exactly those values (`PolicyNV`), so `users`
reads the index before it unseals. When the loader enforced higher values
(an update raised them), `users` seals the machine secret again as the
disk opens, has `files` store that header, and raises the index once the
volume is mounted (`users release raised keys=1 floor=1`); the
`keeps_users_sealed_with_a_crb_tpm` scenario signs a release with floor 1,
expects that line, and expects the disk to open with the TPM on the next
boot. That seal opens under either the values the index holds or the
raised ones (`PolicyOR`, see [TPM hardening](../tpm.md#rollback)), so a raise
cut short after `files` stored the header still opens with the password
alone, and the raise is done again; the same scenario then signs a release
with floor 2, stops the machine as soon as `files replaced the volume
header`, and expects the next boot to open with the password and raise the
index, and the boot after to open with the raised values. That boot seals
the header again to the raised values alone, so the previous release reads
it, and the scenario expects `files` to replace the header once more, and
not on the boot after. adkos boots without shim, which uses PCR 14 for its
own keys.
`users` also refuses to seal when PCR 4 or 12 is still zero, as on firmware
that measured nothing: another system could reach the same values. A new
loader, or firmware that starts other applications before it, changes PCR
4, and a firmware update of the Secure Boot databases changes PCR 7; the
TPM then refuses the secret, and the shell asks for the disk recovery code
on every boot, which opens the disk and leaves the accounts unavailable,
until an update seals to the new loader. This relies on the firmware
measuring each application it starts, as the TCG PC client profile requires.
The `keeps_users_encrypted_with_a_tpm` scenario boots the sealed disk with a
loader whose PE time stamp differs and expects `tpm changed, type the
recovery code`, then with the boot option `unused` and expects `boot options
keep the tpm secret: remove them or type the recovery code`, then with
options that are only whitespace and expects the disk to open.
After unsealing it, `users` extends PCR 15 and checks that a second unseal
fails, so no later program can get the secret before a reboot. Without a TPM
the machine secret is zero and only the password protects the keys.

When `users` seals the disk to a TPM that does not hold its key yet, at
setup or when the disk is sealed again to a new or cleared TPM, it creates
the machine's [Secure Boot](../secure-boot.md) key: an RSA-2048 key that signs
with RSASSA and SHA-256, under the storage primary of the seal's profile,
whose only authorization is a value derived from the volume key
(`derive(volume key, "adkos secure boot")`) and which does not
count towards the TPM's lockout. The value is stored nowhere: `users` holds
the volume key at setup, at a reseal and when it opens the disk, and keeps
only the derived value. With it, `users` defines the TPM's release index
again, written only with this key, writes the key list version and floor the
loader enforced (read from `/sys/release`), and then seals. The volume
header keeps the key's blob, pinned to that primary as a sealed blob is,
beside the name of the writer it records and under the same MAC, so the key
cannot be lost apart from the seal that needs it. The TPM also keeps the key
as a persistent object at `0x8102ad01`: on every boot `users` reads its
public area, and when the name it hashes to is the writer's it raises the
release index, signs and certifies with that object without the blob;
otherwise it loads the blob and makes it persistent again, and a TPM that
refuses (`users secure boot key not persistent reason=...`) is used with
the blob alone ([rollback](../tpm.md#rollback)). A reseal with the recovery code keeps that key
when the TPM's storage primary is still the one the old seal pins and the
TPM holds the release index written with the key the header records: it
reads the index through an HMAC session salted to that primary, seals the
new machine secret to the values the index holds and records the same key
in the new header. A changed primary (a new or cleared TPM), a missing index
or a read the TPM refuses as for another writer gets a new key; any other
failure, such as a busy TPM, fails the reseal, which the next boot tries
again. `users` prints a
fingerprint of it, the first eight bytes of the SHA-256 of its modulus
(`users secure boot key 0123456789abcdef certified`), and the TPM scenarios
check that it stays the same on the same TPM and changes with a new one.
When `/users/.secure-boot-certificate` does not hold this key's self-signed
certificate yet ([Secure Boot](../secure-boot.md)), the key signs one
(`TPM2_Sign` through a salted HMAC session, as the release index is
written; the signature is taken only with the TPM's HMAC over its answer)
and `users` keeps it there; a new key gets a new certificate. A kept
certificate is checked to be byte for byte this key's, not its signature,
since only `users` writes the authenticated volume. The key also signs the
loader and the `PK`, `KEK` and `db` writes of
[enrolment](../secure-boot.md#enrolment), and nothing else. A TPM may take many seconds to make an
RSA key; it happens at setup and when the disk is sealed to a new or
cleared TPM.

Each sealed blob records a profile: the hash of its PCR bank, policy, session
and names, and the AES key size of the storage primary that wraps it. When
sealing, `users` asks the TPM for its allocated banks (`GetCapability`) and
takes SHA-384 when a SHA-384 bank holds PCRs 4, 7, 12, 13, 14 and 15 and the loader's
measurement reached it (PCR 12 is not zero there), otherwise SHA-256, which
is all many PC TPMs allocate. The loader needs no choice of its own: it
measures through the firmware's `HashLogExtendEvent`, which extends every
active bank. The policy digest, the sealed object's and the primary's name
algorithm, the session's salt (`KDFe`), key, HMACs and XOR mask (`KDFa`) all
use that hash. The primary wraps with AES-256-CFB when `TestParms` accepts it;
otherwise `users` keeps AES-128-CFB, which the TPM 2.0 PC profile requires
of every TPM. The principle allows it because the key is fixed by the
hardware and is never the only guard: the sealed secret is one factor of each
disk slot and account, next to a password through Argon2id. `users` prints
the choice on the console (`users sealed bank=sha384 aes=256`, or `aes=128`).
On release `users` takes the profile from the blob and never asks the TPM
again, so a device that answers for the TPM on a later boot cannot steer the
release to a weaker bank or key. Changing the profile in the blob does not
help either: the primary it names has another name than the one pinned, and
the TPM checks the sealed object's policy digest and its parent's key. Only
the first seal follows the TPM's answers, and a device answering for the TPM
at that moment can offer a primary of its own and read the new secret
(below). PCR 15 is capped in
every bank among SHA-256 and SHA-384 that holds those five PCRs. The
session's nonces are as long as its hash's digest. The boot counter's NV
index keeps its SHA-256 name: it guards no secret, and changing it would
refuse counters already defined. `users` reads it through a salted HMAC
session to the primary the seal pins, after checking that primary's name,
and keeps the value only when the answer's HMAC proves it came from the TPM,
so a device answering for the TPM cannot give an older value without the
machine secret (which an active attacker on the bus can still unseal, see
[TPM hardening](../tpm.md#the-tpm-bus)).

The secret crosses the bus encrypted. `users` unseals through a policy session
salted with an ephemeral P-256 ECDH share against the storage primary
(`KDFe`, then the session key by `KDFa`), with the encrypt attribute set, so
the TPM masks its answer with a `KDFa` stream over the session key and both
nonces (XOR parameter encryption, which the TPM 2.0 library recommends; a TPM
without it refuses the session and the volume stays closed). The policy
also requires `PolicyAuthValue`, so the TPM checks an HMAC of the unseal
command under the session key, which covers the request to encrypt, and
`users` checks the HMAC of the answer before decrypting it. When sealing,
`users` appends the primary's name to the blob; before every unseal it refuses
a blob without one or a primary whose name differs, so a device on the bus
cannot stand in for the TPM's key. This closes passive sniffing of the bus and
a device that answers for the TPM.

The sealed object also has an auth value: a key derived from the disk
secret (the password, or a server's secret), which `PolicyAuthValue`
requires. `users` proves it by the HMAC of the unseal command, keyed with
the session key and the auth value, so it never crosses the bus, and asks
the TPM for the machine secret only once the secret is typed at the disk
prompt; until then it checks only what it can without it (the boot has no
options, and the TPM's primary is the pinned one). An active attacker on the
bus of a discrete TPM, who can send commands of their own, therefore needs
the disk secret too, and each wrong guess counts towards the TPM's
dictionary-attack lockout (`TPM_RC_AUTH_FAIL`, which the shell shows as a
wrong password). Each time it seals or releases, `users` checks that lockout:
while the lockout hierarchy has no auth value, it sets the limit to 32 wrong
values, one forgiven every ten minutes of TPM uptime. Setup, a reseal, or
an open whose header the disk stores, then gives the hierarchy a random
auth value that the volume header keeps
([the TPM's lockout auth](../volume.md#the-tpms-lockout-auth)), taking the change as done only
with the TPM's HMAC over its answer, so only who opens the volume can reset
the count or raise the limits (`users lockout open reason=...` when that
fails, `users lockout set` when it is done); a TPM whose
lockout hierarchy already has an auth value keeps its own limits
(`users lockout open reason=held by another value` when the header keeps
no value of its own). The auth
value keys the HMAC without its trailing zero bytes, as the TPM uses it. A TPM that was not
shut down in order counts its next boot as one wrong value, which the limit
leaves room for. `users` sends a command again when the TPM answers
`TPM_RC_RETRY`, as it may while it records a failure. A recovery code typed
at the disk prompt opens its slot without the TPM, so on that boot the
machine secret stays sealed and the accounts unavailable (`users
unavailable reason=opened by recovery code`). A seal that
does not parse is refused as a corrupt seal; the disk still opens with its
recovery code (the shell asks for it as for a changed TPM, `tpm changed,
type the recovery code`), and its accounts, bound to the machine secret it
held, stay unavailable (`users unavailable reason=corrupt seal`). The session's ECDH
secret comes from the kernel's generator, which without `RDSEED` and `RDRAND`
waits for timing jitter (see Clock and entropy). Sealing goes through a
salted HMAC session of the same kind with the decrypt attribute, so the new
secret, the first parameter of `TPM2_Create`, crosses the bus masked with a
`KDFa` stream over the session key and both nonces; the HMAC authorizes the
primary's empty auth value, and `users` keeps the created object only when the
answer's HMAC proves it came from the TPM. The Secure Boot key's auth value is
sent the same way. A passive probe on the bus therefore sees neither; a device
answering for the TPM when the primary is first created still can (the TPM
bus row of [Known debt](../debt.md#known-debt)). The design for the rest of the
bus and for rollback is in [TPM hardening](../tpm.md).

P-256 is classical cryptography, which the [principles](../FOUNDATIONS.md#principles) treat as
broken and accept only as an extra layer beside a post-quantum one: the salted
session is such a layer, against probes on the bus, and not what keeps the
disk safe. That guarantee comes from the disk key's slots, below: none opens
with the TPM alone, so the disk needs a secret typed at boot as well.

Volume key slots (`libs/vault`, `header`; [the final volume](../volume.md)
gives every byte): the header lists slots, each wrapping the same 512-bit
volume key under one factor, so factors can be added or removed without
encrypting the volume again. `users` makes three kinds today, a password with
the TPM, a password on a machine without a TPM and the recovery code (which
works without the TPM); the others the document fixes wait for the changes
that use them. No kind opens the volume with the TPM alone, passwords
follow the rule of `disk_secret::strong_pin` below, with at least fourteen
characters without a TPM, and each goes through
Argon2id (64 MiB and three passes, or up to sixteen when they fit in about a
second on the machine that sets the password) outside the TPM, so a TPM whose attempt limit is
bypassed still leaves an offline search. A reader
refuses a cost below that floor or above its ceiling, and an HMAC-SHA512 under
a key derived from the volume key covers the whole header: a changed, added or
removed slot opens nothing. An older header of the same volume still
verifies, but its TPM slots open no more once the disk was sealed again, since
they need the revocation index the TPM held before
([revoking a slot](../volume.md#revoking-a-slot)). A slot that works without
the TPM is revoked only by a new volume key.
Slots of an unknown kind or version are skipped and kept, so a later kind,
such as one for a post-quantum TPM, needs no new format.

`files` asks `users` for the volume key before mounting, with one call of the
`volume` protocol of `idl/volume.adl` (`new` or `open`, then
`reseal` when the person has the disk sealed again, and
`advance` once the volume recorded the boot, answered 0 when the boot counter
is not checked, below). `users`
makes and reads the header, and `files` stores it. A header can take almost
1 MiB, more than a message, so it goes in shared memory lent for the call
(`user/src/headers.rs`): the receiver copies it once into its own memory and
reads only that copy, so the sender cannot change it after it was checked.
`new` takes the partition's length and answers the key, the epoch and two
headers, one for while the volume is made and one for once it is finished;
`open` takes both copies as the disk holds them, and answers the key, the
epoch and, when the header has to change, the new header and the copy to
write it over.

- a disk whose first sector starts with `adkos-scratch` is formatted
  encrypted: `users` makes and seals a new machine secret, draws a random
  volume key and builds a header with two slots, one for the disk secret
  (with the TPM secret, or alone without a TPM) and one for a recovery code;
  `files` writes that header in state "being made", formats the file system,
  records its first epoch and then writes both copies as finished
  ([the header](../volume.md#the-header)), flushing after each step. A power
  loss before the end leaves the scratch mark or a header being made, which
  holds no data yet: the next boot says `files found an unfinished setup,
  starting it again` and asks for a new setup. The file system lives from
  2 MiB on, in [`adkfs` 7](../volume/adkfs.md): every block encrypted with
  AES-256-XTS, with its number as the tweak, and checked by a tree of keyed
  tags, each under its own key derived from the volume key;
- an encrypted disk is opened by sending both copies of the header
  to `users`, which reads the newest whole one, which answers the key once a secret typed at the
  shell opens one of its slots, and mounts only a volume whose superblock is
  genuine: one that holds an older `adkfs` is refused as damaged, and never
  read unauthenticated;
- a disk in an older format is refused (`files refused an encrypted volume
  of an older format`) and left as it is, to be installed again:
  `adkos-crypt4`, whose header took eight sectors, `adkos-crypt3`, whose
  volume header does not name its sealer,
  `adkos-crypt2`, with one copy of the header, and the first, `adkos-crypt`,
  whose key came from the TPM alone. Each magic ends with a NUL, so none is
  a prefix of another;
- any other disk, a plain `adkfs` volume included, is skipped: every volume
  is encrypted, so a disk swapped in, or a block driver that forges one,
  cannot stand in for the encrypted disk. When no disk holds a volume,
  `files` prints `files found no file system` and ends, which closes its
  channel to `users`; `users` then leaves the disk closed (`users
  unavailable reason=no storage`). Without the memory to
  open the channel to a disk, and no volume on those before it, it ends the
  same way and says that instead (`files failed at memory: NoMemory`);
- a volume that does not open once its key is asked for ends `files` the
  same way, after one line that says why: it is damaged (`files cannot
  mount the volume: it is damaged`), the disk failed to read or write it,
  `users` refused the key, the disk could not be formatted, or the boot
  counter could not be recorded or moved. `users` opens the disk only
  once `files` serves the volume, so the shell answers the secret with
  `error: no storage: the files service has ended; its last line says why`,
  never `disk open`, and every later file command with that same line;
- a `files` that crashes, as when its memory runs out, is started again and asks
  for the key again. Before the secret is typed it changes nothing. While the
  volume opens, `users` says `users waits for the disk's secret again: files
  started again` and the shell asks for it once more: as after a power loss, what
  the disk holds says how far the crashed one got, and the boot counter moves
  once (`user/src/volume_desk/tests/crashes.rs`). Once it was told that the
  counter moved, or while it makes a new volume, `users` no longer has the key
  and refuses, which ends `files`: the disk stays closed until the next boot,
  which opens it or sets it up again.

While `files` waits for its answer, `users` serves the shell, which asks
`disk` (`idl/account.adl`) once before it prints `shell ready`: `open` and
`failed` need nothing.

- `new`: the shell prints `new disk: type the first user's name`, the same
  on every machine, and refuses an empty one. The person types a name and a
  password, twice; the password is the disk secret (one secret, as FileVault does)
  and must pass `disk_secret::strong_pin` (eight characters with letters and
  digits, or fourteen with letters, at least three characters from the first
  letter to the last that do not just repeat, and not a common password in other capitals, with digits
  or signs around it or with them in place of letters: `password`, `P4ssw0rd!`
  and `Password2026` are one), and without a TPM have fourteen characters in any case, since a
  copy of the disk is then all that a search for it takes. Every new password of an account must pass
  `strong_pin` too. `setup` makes and seals the volume in memory and the shell prints
  the disk recovery code, which nothing shows again, and asks for its last nine
  characters. `confirm` takes them: only then does `files` get the volume and
  write the disk, so a power loss while the code is on the screen leaves a new
  disk, never one in use whose code nobody has. It creates that first account
  with the password, already claimed since its own user typed it, and the shell
  prints the account's recovery key. A power loss after the disk is written and
  before the account is whole leaves an open disk without it, where
  `new user <name>` makes it again. `users` also sets up a
  server, with an empty name: it makes a random 256-bit disk secret and
  creates no account; the shell does not offer it, which the advanced
  install will, with a disk PIN apart from the first user's password
  ([installer](../installer.md#the-installer)).
- `locked`: the shell prints `disk locked: type its password or recovery
  code, or forgot to set a new password` and sends what is typed with `start`. `users` tries the PIN slot with
  the TPM's secret, which it released when `files` asked, and, when the text
  parses as a recovery code, the recovery slot; a server's secret is typed
  the same way, in either case. A wrong secret answers `wrong password` and
  the shell asks again; after three wrong attempts each one waits, doubling
  from a second up to an hour, as account passwords do, counted in memory
  since the disk is not open yet. When the TPM refuses the secret because it
  changed (a new or cleared TPM, whose primary has another name, or whose
  PCRs no longer match), the disk is in the current format and this boot is
  the one the seal recorded, `start` answers `reseal` to whatever is typed.
  Each seal records the bank and the values of PCRs 4 and 7 in the header,
  authenticated with the volume key; `users` compares them with the current
  values before it offers, and again after the recovery code opens the key,
  so a new loader, other firmware or a forged record never leads to a new
  seal. The one exception is the first boot after enrolling the machine's
  own Secure Boot key: PCR 4 must still match, and the TPM-checked event
  log must show Secure Boot on with that key's certificate as `PK`
  ([Secure Boot](../secure-boot.md#enrolment)). A record made before PCR 4 was
  kept apart has another length and never matches. The shell
  then asks for the disk recovery code (`tpm changed: type the disk recovery
  code; each user may then need their recovery key`) and a new disk password,
  twice, refusing an empty one, and sends them with `reseal`. `users` opens
  the recovery slot (a wrong code counts as a wrong disk secret) and answers
  `open` with the volume key alone; `files` mounts the volume, refuses a header
  older than it (the TPM is as it was, and so are the accounts) and asks
  `reseal`. `users` then seals a new
  machine secret to the TPM, builds a header with the same volume key, a slot
  for the new password (or, for an empty one, a new server secret)
  with that secret, and the recovery slot, and answers `reseal` with it. The
  old password's slot is dropped. When the TPM
  still holds the boot counter, the volume is checked against it as on any
  boot, so an older copy of the disk asks for the recovery code again (below); a new or cleared TPM, or one
  that refuses the seal and lost its counter too, defines a new one, and the
  volume adopts its value (`adopt`). A TPM that releases the secret but whose
  counter is missing or never moved on answers `reseal` too, once the disk
  password is right: the reseal keeps that secret, so every account keeps its
  password, and only the counter is new (when the released secret is not the
  one of the proved header, a new one is made as above). A counter that is there but cannot be
  read is left where it is and fails the open or the reseal, to be tried again
  on the next boot. `files` records the adopted epoch, then writes
  the header over the older copy of the header (`files replaced
  the volume header`), so a power loss before it leaves the old header,
  which is sealed again on the next boot, or, when only the counter was lost
  and the volume recorded the new one, opens with the old password (before that
  record it is out of step, and asks for the recovery code). The shell prints `disk open and sealed again`. A disk that refuses the
  header can only be read on that boot (`files cannot seal the disk again: the
  disk refused its header`). A
  seal that is corrupt or from an earlier release, or a disk in the previous
  format, which cannot take a new header, is not sealed again: the shell
  prints `tpm changed, type the recovery code`, the recovery code opens the
  disk unchecked against the boot counter, and the accounts stay unavailable
  (`users unavailable reason=...`), as before. So whoever can only write the disk
  cannot make its owner seal it again and drop every account's binding; it
  takes the boot counter gone too, as when another system deleted it.

  Each account records a tag of the machine secret it is bound to (`machine`
  in its directory, a key derived from the secret, which reveals nothing of
  it), and its recovery key wraps its key alone, without the machine secret:
  a recovery key is 160 random bits, so the machine secret adds nothing
  against guessing it offline. An account whose tag names another machine
  secret answers `tpm changed, type the recovery code` to its password, and
  `recover` with its recovery key binds it to the new secret with a new
  password. Accounts made before accounts recorded their tag keep a
  recovery key bound to the old secret, and are lost when it changes.
- `out_of_step`: the disk opened, but it is not as this machine left it: the
  shell says what that means and asks for the recovery code, which `start`
  sends (below). After a reseal of a server, `reseal` sends it again and
  answers the new secret.
- `only_read`: the disk opened, but it takes no writes, so its volume cannot
  record the boot counter ([a disk that takes no
  writes](../volume.md#an-older-disk)), or it refused the header it was sealed
  again with. `files` asks `users` (`only_read` of
  `idl/volume.adl`) instead of asking it to move the counter, and the shell says
  what that means and asks for the recovery code, as for `out_of_step`; when the counter is not
  checked, as without a TPM, it asks for none and the state is `open`, which the
  shell says is only to be read. Then
  the files can be read, every change answers `read_only`, and accounts
  whose password or recovery key opens them unlock to read their items: `users` then keeps the counts of wrong passwords in
  memory, going on from those on the disk.
- `failed`: the disk could not be set up or opened (a refused volume, a TPM
  error once the secret was right, or a TPM that does not start beside a new
  disk or one it did not seal); the shell goes on without it. A disk it sealed
  stays `locked` then, and only the recovery code opens it. When `files`
  refuses a volume that `users` opened before the boot counter moves (not sealed, or with a header
  older than its file system), it ends without sending `advance`, which closes its channel and
  ends the wait of `users`, so neither waits for the other.

Recovery codes and a server's secret are 32 random bytes shown as eight
groups of eight lowercase hex digits, each followed by a check digit (Luhn
mod 16 over the group, which catches any one wrong digit and any two swapped
neighbours but `0` and `f`), joined by `-`: 79 characters. `disk_secret::parse_code`
accepts either case and refuses a code whose groups do not check; the
recovery slot wraps the 32 bytes, so the code opens it however it is typed.
Users created later get no disk slot, and changing the first user's password
does not change the disk password ([Known debt](../debt.md#known-debt)).
`set disk password` changes the disk's own, proved by the one it has or the
recovery code, and leaves every user's as it is
([revoking a slot](../volume.md#revoking-a-slot)). `scenario
survives_a_power_cut_changing_the_disk_password` cuts the power on both sides
of the moment the disk has the new one, and puts a copy of the disk from
before back: the old password is refused, and the recovery code opens it after
the warning that it is an older copy.
A disk password that nobody knows is replaced at the disk prompt: `forgot`
there, once the person confirms it, takes the recovery code and a new password
through `reseal`, as after a change of TPM and under the same condition, that
the boot is the one the header records. What the TPM keeps for the forgotten
password is never released, so the disk gets a new machine secret and each
account opens next with its own recovery key. After many wrong passwords the
TPM first makes everyone wait: the disk is sealed again and opens with the
recovery code, and its accounts and the new password answer `too many
attempts, wait` until the count goes down
(`user/src/volume_desk/tests/renewing.rs::a_forgotten_password_is_replaced_with_the_recovery_code`).

With a TPM, a sealed volume is also checked against a boot counter, so a
whole copy of the disk put back from an earlier boot opens only with the
recovery code, after a warning. `users`
keeps the counter at NV index `0x0180ad00`, defined under the owner
hierarchy (with its empty password) when a volume is created: a TPM counter
only grows, is read and moved with the index's empty password, and is never
orderly, so a power loss cannot make it jump. Before using the index `users`
reads its public area and refuses one with other attributes, which someone
could have defined in its place; an index deleted and defined again starts
above every value the old one held. `new` and `open` answer the counter's
value (0 without a TPM), and a new volume records it as its epoch. On `open`,
`files` does not go on with a volume whose epoch is neither the counter nor
one more (`files found a volume out of step with the boot counter`) but asks
`users` whether it may `adopt` the counter's value ([an older
disk](../volume.md#an-older-disk)). `users` then says the disk is
`out_of_step`, and answers once the shell gives the recovery code.
`files` records that value and goes on as with a volume in step: it records one more if
it is not there yet, and only then asks `users` to `advance` the counter to
it, so a power loss between the two leaves a volume one ahead, which the next
boot accepts.

The counter also moves during the boot, so that a copy of the disk taken in it
does not open at the next one either. `users` reads the counter again, has
`files` record one more with a flush (`anchor` of `idl/sealed.adl`), and then
moves the counter: `users anchored the disk`. A power loss or a TPM that fails
in between leaves the volume one ahead, which opens, and `users` finishes that
anchor at a later look, with one more if the disk was written in between. It
anchors right after a password or a recovery key, the disk's too, is replaced, a one-use code
is spent or an account is removed, and otherwise looks every 10 minutes
whether anything was written. The counter is in the TPM's NV memory, which
wears, so there are at most 4 anchors in a row, the last 2 only for those
changes, and then one every 2 hours: some 44,000 in ten years of writing
without rest. After 4 such changes in a row ordinary writes wait up to 6
hours, and a fifth change up to 2. A volume not checked against the counter is
not anchored (`user/src/volume_desk/anchor.rs`). What was written since the
last anchor can still be taken back ([Known debt](../debt.md#known-debt)).

The shell talks to `users` over the `account` protocol of `idl/account.adl`,
whose failures are a typed code that the shell prints as a short reason
(`wrong password`, `locked`, `not found`), while `users` keeps the detailed
one to itself:
`new user <name>`, `unlock user <name>`, `lock user <name>`, `set user
<name> password`, `unlock user <name> recovery`, `new user <name> recovery`
(a new recovery key, proved by the password, replacing the old one) and
`rm user <name>`, which asks for the name typed back first. The files of the
user unlocked are below `~`: `set ~/<file> text=<text>` (class "only while
unlocked": unreadable after `lock`), the same with `--keep` (class "after
first unlock": its key stays in `users` until the user is removed or the
system restarts, for background work, which has no reader yet), `get
~/<file>` and `rm ~/<file>`. Unlocking (and `recover` and `claim`, which unlock)
answers a session: a new channel to `users` on which alone that user's files
are read and written, by item name and with no user name, so who asks is the
handle, not text anyone can type. The shell keeps one session at a time:
unlocking another user, `lock` or removing the user closes it, and `users`
then wipes that user's "only while unlocked" key. A file of any other user
answers `locked`, whatever its class. Each file has a key
of its own and an encrypted name, in a directory that has one too ([what a
file's key encrypts](../volume/adkfs.md#what-a-files-key-encrypts)), so the volume
key alone opens neither the name nor the content. The keys held and the files live in
`adkos_vault::keyring` and `adkos_vault::home`, apart from the
service's system calls, so host tests check them. Setting up the disk leaves the first
user locked. Secrets never go on the command line: after
`unlock`, `password` or `recover` the shell asks for the password, the old
one or the recovery key, and every new password is asked for twice and
refused when the two differ. Nothing typed at these prompts is echoed, and a
line on a user is echoed only up to its action, so a password typed after it,
or in its place, by mistake is not shown. `create` takes the owner's proof
and nothing else: `users` makes the account with no password and no key,
only a `pending` record that wraps a throwaway key under a one-use code
(with the machine secret, as a password is), and the shell prints that
code once (`first unlock code`). The owner gives it to the user, who types
it at their first `unlock`; `users` answers `first unlock`, the shell asks
the user for their own password, twice, and `claim` makes the account's
key, wraps it under that password and a new recovery key, removes the
`pending` record and unlocks. The shell prints that recovery key once, to
the user alone, so the owner who created the account can neither open it
nor read what it seals, and the one-use code opens nothing afterwards.
Each of the three records that wrap an account's key (`key`, `recovery`,
`pending`) starts with a format version byte (1), and its wrapping key is
derived from the account's name and the record's kind
(`<name>/<kind>/1`), so a copy of one record put in place of another, or
under another account, opens nothing; a record of another version or size,
as a cut write leaves it, answers `tampered` before any password is tried
and counts no attempt (`adkos_vault::account`).
`recover` uses the recovery key to set a new password; on a disk only read it
only opens the account. On an account whose key is in words, which nothing makes
yet, words with a mistake, or those of the device phrase, are told apart from a
wrong key and count no attempt. Every boot scenario without a TPM that mounts the scratch disk types its
password and
expects `users ok tpm=no`; the
`keeps_users_encrypted_with_a_tpm` scenario (skipped without swtpm and
`swtpm_setup`, except in
CI, where every skipped scenario fails the run) attaches a
`tpm-tis` backed by swtpm with SHA-256 and SHA-384 banks (allocated by
`swtpm_setup` when the TPM is new) and boots one installed disk
([installer](../installer.md)) in place of the ESP drive and scratch disk: the
ESP image, base slot A holding the base and confirmed, an empty slot B, an
empty staging partition and a blank data partition. A kept disk gets the ESP
and base slot of the ESP directory again before each boot, so a scenario
changes what boots as it did with the ESP drive. The scenario expects the
measurement and a seal with `bank=sha384 aes=256`,
answers the first boot's questions (a weak password is refused, then the
first user is created with a strong one), expects an encrypted format and
`users ok tpm=yes`, stores a note,
locks, fails with a wrong password, unlocks, reads the note back, checks that
the shell cannot read `/users`, hits the attempt limit, changes the
password and unlocks with the new one, and checks that neither the note, the
file system magic, the names, the passwords nor the disk recovery code reach
the disk, nor the passwords the console, in clear text. It then boots the
same disk again, where a wrong disk password is refused and the right one
opens it, puts back a copy taken in that boot, before a password was changed,
and expects it to ask for the recovery code, and boots with a new TPM (`reseals_to_a_new_tpm`),
where the password is answered by the recovery prompt, which refuses the
old password, the recovery code and a new password seal the disk to the new
TPM, the account `dan`, made in the
boot before, answers `tpm changed` until his recovery key binds it, and the
next boot opens with the new password and unlocks `dan` with his. `users` creates each user's attempt counter with the user, records
each attempt before it checks the password, and refuses the attempt when the
counter cannot be written; `throttles_passwords_on_a_full_volume` fills the
volume and still expects the attempt limit, and the right password afterwards.
The time of the last failure is kept in memory for the last eight accounts
that failed. Every other account waits from the latest time dropped from
that list, or from the start of `users`, so failing on other accounts or
restarting `users` never cuts a wait short (`adkos_vault::attempts`). This
order lives in `adkos_vault::account`, apart from the service's system
calls, so host tests check it on files in memory. So does the order in which
an account's records are written and removed (`adkos_vault::account::manage`):
host tests cut the power at each write of making, claiming, recovering and
removing an account, and a removal cut short leaves no recovery key that would open the
next user of that name.

### Sessions, the powerbox and confirmations

The shell is the session: it holds the only channels to `files` and `users`,
and every program it starts gets just the console and a channel back to the
shell (handle 1). `run <program> [number] with <path>` is the powerbox: the
person picks one file, by its path or under `~`, and the child asks the shell
for it with `lent` of the `program` protocol, which gives it once. For a file
outside `~` that is a channel to `files`, which the shell opened, for that file
alone. For one under `~` it is a channel to the shell, which answers `open_file`
there with the `account` calls `get`, `write` and `set` on the session of the
user unlocked when the program started (at most 256 bytes in all), and `users`
opens the sealed file and seals it again: in the same class when a part of it is
written, and as readable only while the account is unlocked when it is replaced
or cut. A child given no file, or
that asks for anything else but the [time](services.md#time-of-day), is told that
there is none. `shout`, a test program
of the scenarios build, asks for another file and for a directory, then for the date, reads its
file, puts it back in capitals and appends `!`; the boot scenarios run it on
`/shout.txt`, and the TPM scenario on an encrypted note.

Creating and removing a user need a proof that `users` checks, not the
shell: creating one takes the disk password or the disk recovery code (the
machine's owner), and removing one also takes that user's own password. A
server's disk secret, typed at every boot, is not enough. The shell asks
for the proof without echoing it, reading it from the key channel, which only the keyboard
and serial drivers can write, after the keys it kept from there while a program ran. Wrong proofs are delayed like wrong passwords,
and `users` logs each proof it checks as `users create|remove <name> proof
accepted` or `refused reason=...`. `rm user <name>` deletes the user's files, key
and counter and frees their blocks, which stay encrypted, and `rm ~/<file>` erases one
file of the user unlocked; it asks first, and so does `set` before replacing one.

`users` lists the accounts to the shell without a proof (`ls user`): their
names, and whether each is unlocked, locked, waits for its first unlock, is
broken or could not be read. A session learns nothing of the other accounts.

Not done yet: disk slots for users created after the first, a server's disk
secret that can be changed for another, a recovery key that can be printed, per-user sessions outside the shell, a graphical picker, and Adiantum for CPUs without AES instructions. A killed `users`
is not restarted, so its accounts stay closed until a reboot.
