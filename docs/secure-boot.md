# Secure Boot

How adkos signs its loader for UEFI Secure Boot, built in the steps of the
order of work below on the measured boot and the TPM seal that
[boot](boot/encrypted-users.md#encrypted-users-and-the-tpm) describes. What is left is in
the boot chain rows of [Known debt](debt.md#known-debt).

## Why

The TPM seal already keeps the machine secret from any other loader: the
firmware measures every UEFI application into PCR 4 before it runs it. What
the seal cannot stop is a loader that never asks for the secret. With the
machine in hand, anyone can put such a loader on the ESP, show a password
prompt like ours and keep what the owner types. Secure Boot closes that: the
firmware runs only a loader signed by a key in its `db`.

Secure Boot does not stop someone who can open the firmware's setup menu and
turn it off; a firmware password does. A phrase shown at boot from the
machine secret would not help: anyone who can boot the machine can read it,
then show it from their own loader.

## One key per machine

Each machine signs its own loader with its own key. There is no project
key that every adkos machine trusts, nothing for anyone to guard offline, and
no company in the chain. A machine without a TPM has no such key and no
Secure Boot; the TPM is a [hardware minimum](FOUNDATIONS.md#hardware-target).

- **Where it lives.** `users` creates an RSA-2048 signing key inside the
  TPM, under the storage primary it already uses for the seal, when it
  seals the disk to a TPM that does not hold the key yet (at setup, or with
  the recovery code on a new or cleared TPM); the key also writes the TPM's
  release index ([TPM hardening](tpm.md#rollback)). The private half never
  leaves the TPM. Its blob, which only this TPM can load, is kept in the
  encrypted volume.
- **Who can use it.** Its only authorization is a value derived from the
  volume key (`derive(volume key, "adkos secure boot")`), proved through a
  salted HMAC session, so the value never crosses the bus; it is stored
  nowhere, as [secrets are never kept in plain files](FOUNDATIONS.md#security-model).
  `users` signs only on a boot the TPM released the machine secret to,
  that is this loader, this Secure Boot state and no boot options. But
  whoever opens the volume can derive the value: with the disk password, or
  with the recovery code alone, even from another system started on this
  machine, and so can a compromised `files` service, which holds the volume
  key. A stolen disk alone cannot sign, since only this TPM loads the blob.
  The value is not derived from the machine secret because the key must
  outlive it: enrolment changes PCR 7, so the old machine secret is never
  released again, and a reseal with the recovery code seals a new one while
  keeping the key the firmware now trusts. The wider reach is a row of
  [Known debt](debt.md#known-debt), until predicting PCR 7 binds the key to
  a measured boot again.
- **Why RSA-2048.** It is the only key type every UEFI firmware verifies,
  and it alone decides which loader runs. The principle allows it only as
  an exception the firmware fixes: a forged signature lets a loader run but
  not reach the machine secret, which stays sealed to PCR 4 and PCR 7.
- **One key, three roles.** The same key is the platform key (`PK`), the key
  exchange key (`KEK`) and our `db` entry, in a self-signed X.509
  certificate. Separate keys would all live in the same TPM behind the same
  authorization, so they would add nothing.

## Enrolment

The owner does one thing by hand: put the firmware in setup mode (often
"clear Secure Boot keys" or "reset to setup mode") and turn Secure Boot on.
Everything else is automatic. Until it is done, every boot that opens the
disk says so (`users`, `warn_of_secure_boot`). With Secure Boot off it tells
the owner to clear the keys and turn it on, which holds once the line before
it says the enrolment is staged (`users secure boot staged`). With Secure Boot
on under keys other than the staged ones (`measured::enrolled_key`), it warns
that another loader can run. Such keys change PCR 7, so the TPM keeps the
machine secret and the disk opens with its recovery code alone; the check
needs no secret of the TPM. Clearing the keys then enrols the staged key, as
long as the TPM, the loader and the option ROMs are the ones it was staged
for; the boot cannot promise that, so it gives no advice. When the keys cannot
be checked, because the machine has no TPM, the event log does not match it,
or the staging partition is missing, damaged or not authentic under the
volume's key, or when they are the staged ones but a new or cleared TPM made
the machine another key since, the boot says why (`secure boot unverified
reason=...`). A boot under the machine's own key says only that (`users secure
boot on own key`), which is worth as much as `files`: it holds the volume key
and serves the header and the partition.

1. On every boot with Secure Boot off, `users` keeps ready, in a staging
   partition the loader can read: a signed copy of the loader, and signed
   `db`, `KEK` and `PK` updates (`EFI_VARIABLE_AUTHENTICATION_2`). This has
   to happen before the owner clears the keys, since clearing them changes
   PCR 7 and the signing key is then out of reach until the disk is sealed
   again.
   - It signs only the loader whose Authenticode hash is the PCR 4 event of
     this boot in the TPM event log, which the loader passes in the boot
     information. A file someone put on the ESP is never signed.
   - The Authenticode hash leaves out the PE certificate table, where the
     signature goes, so the signed copy gives the same PCR 4.
   - The staging partition is a GPT partition of our own type, written
     through the block service; the running system has no FAT driver. It
     lies outside the encrypted volume, so its header carries a MAC under a
     key derived from the volume key ([installer](installer.md#staging)).
2. When the firmware is in setup mode, the loader, still in boot services,
   replaces itself on the ESP with the signed copy, then sets `db`, `KEK`
   and `PK`, in that order. Setting `PK` ends setup mode. The variables are
   signed, so the loader only passes them on. The signed copy is the old
   file with a certificate table appended, so the loader writes the table
   after itself, then the entry that names it, and a power loss between
   the two leaves a loader that boots in setup mode
   ([installer](installer.md#staging)). Whoever controls `users` chooses
   the keys it stages, as it already holds the machine secret; the loader
   only checks that they name one certificate.
3. From then on the firmware runs only a loader this machine signed.

`db` holds our certificate. When the event log shows option ROMs (drivers in
PCR 2, such as a graphics card's), it also holds their Authenticode hashes,
or the screen would stay dark. It never holds Microsoft's CA, which would let
any loader it signed run and show a fake prompt. A new graphics card, or a
firmware update of one, then needs Secure Boot off for one boot, which
stages new updates. Clearing the keys usually empties `dbx` too; the
firmware's own updates restore it.

Clearing the keys and turning Secure Boot on change PCR 7, so the first boot
after enrolment needs the disk recovery code once. A changed PCR 7 otherwise
refuses a new seal ([boot](boot/encrypted-users.md#encrypted-users-and-the-tpm)); the one
exception is a boot under exactly the keys enrolment staged, and only when
all of these hold (`users`, `boot_under_staged_keys`):

- PCR 4 is the one the header's boot record holds, which keeps PCRs 4 and 7
  apart for this check;
- the kernel saw Secure Boot on (`/sys/secureboot` `enabled=1`);
- the event log, which the TPM's SHA-256 PCR 7 vouches for once its PCR 7
  entries replay to it, shows `SecureBoot` as 1, `PK` and `KEK` as exactly
  the signature list enrolment writes (one certificate made as ours is, of
  the key whose name the header records as the release index's writer),
  and `KEK` and `db` as exactly the values the newest staging header's
  writes set (`measured::enrolled_key`).

`db` must be the staged one, not one rebuilt from this boot's option ROMs:
the device path that marks a PCR 2 driver as an option ROM is not covered
by its digest, so a driver a forged `db` allowed could pass for one. Who
sets `db` and `KEK` in setup mode chooses them, and our `PK` write is
public, so without this check someone with the machine could enrol their
own `db` beside our `PK` and run their driver before the loader.

The event log is checked whatever type each entry claims, since the type is
not measured: every PCR 7 entry that extends must hold the data its SHA-256
digest covers (the TCG PC Client Platform Firmware Profile measures each
PCR 7 event, variables, separator, actions and authorities alike, as the
digest of its data), and every one is read as a variable when it parses as
one. `SecureBoot`, `PK`, `KEK` and `db` must each be measured exactly once
before the separator (data `00000000`), and only `db`, which then names the
database an image's certificate came from (`EV_EFI_VARIABLE_AUTHORITY`),
may follow it. Before the separator, an entry that claims to be a variable,
by its type (`EV_EFI_VARIABLE_DRIVER_CONFIG`) or by data that starts with
the vendor of a Secure Boot variable, must parse as a `UEFI_VARIABLE_DATA`
whose lengths account for every byte and whose name holds no NUL; other
entries, such as the `EV_EFI_ACTION` "UEFI Debug Mode" of an OVMF debug
build, and variables that parse but are not read, such as `dbx`, pass. A
driver the firmware runs later can extend more entries, but cannot change
or hide the firmware's own: each genuine variable is either read, so a
forged copy is a second one and refused, or does not parse, and then the
log is refused. A firmware that measures otherwise, or ends PCR 7 with the
error separator, never gets the exception: the recovery code still opens
the disk.

`users` checks this before it offers the reseal, reading the staging
partition without its MAC (`files` serves it while the volume is asked
for), and again once the recovery code opens the volume key: then the
staging header's MAC must hold under the key derived from it, so someone
with the disk cannot stage their own `db`. `dbx` is not read: with `db`
exactly ours, `dbx` can only refuse more images. So a later boot is
accepted only while `PK`, `KEK` and `db` are still the staged ones, and
whatever `dbx` holds, as after a firmware update that adds to it, and only
with the recovery code. A boot with Secure Boot off, with any other keys,
or with another loader never gets a new seal. The MAC shows only that
`users` wrote a header under this volume's key at some time, not that it is
the newest: every header ever staged under it stays authentic, so an older
one put back, such as one whose `db` still holds option ROM hashes a later
staging dropped, is still accepted for the reseal, while `PK` and `KEK`
must still be the current key. Refusing it would need monotonic state, such
as a TPM counter ([Known debt](debt.md#known-debt)). Predicting PCR 7 from
the event log, so no code is needed, comes later. A reseal keeps the Secure
Boot key, which the header records as the release index's writer, when the
TPM's storage primary is the one the old seal pins and this TPM still holds
that index: it seals the new machine secret to the index as it
stands, and the new header records the same key, so the enrolled key keeps
signing and keeps raising the index. Only a new or cleared TPM, or a
deleted index, gets a new key. So the reseal on the first boot after
enrolment keeps the enrolled key: the
`enrols_its_own_secure_boot_key_with_a_tpm` scenario reseals on that boot
with the recovery code, sees the same key fingerprint, and opens the disk
with the password alone on the next boot.

## Updates

Planned, with the updater (item 11 of the [roadmap](roadmap.md); a row of
[Known debt](debt.md#known-debt) until then). An update that brings a new
loader will be checked against the project's keys as every image is
([updates](updates.md)). Before it replaces the loader, the running system
will sign the new one with the machine key, stage it, and seal the machine
secret again to the PCR 4 the new loader will produce (the Authenticode hash
of the new file, the digest the firmware measures). The loader will swap it
in on the next boot, which then opens without a code. PCR 7 does not change,
since the firmware records the same certificate as the authority for both
loaders. Until then, the first boot of a new loader needs the disk recovery
code.

## Order of work

1. The signing key in the TPM, created and used by `users` (`libs/tpm`).
2. The TPM event log and the Secure Boot state in the boot information.
   Done: boot information version 9 and `/sys/secureboot`; version 10
   passes the loader, and `users` reads it and the log and checks that the
   loader is the last application measured into PCR 4 ([boot.md](boot.md)).
   The log is only the loader's copy: its PCR 7 entries are replayed
   against the TPM before the Secure Boot state and keys are read from it
   (`measured::enrolled_key`), while the loader's PCR 4 entry is not, so
   `users` checks it only once the TPM released the machine secret to this
   boot's PCR 4, and a log that names another loader cannot get that one
   signed.
3. The Authenticode hash, the self-signed certificate, the signature over
   the loader, the signed variable updates, and the staging partition.
   Started: `libs/secure-boot` computes the SHA-256 Authenticode hash of a
   PE32+ image whose certificate table, if any, ends the file, and builds the
   key's self-signed certificate (`CN=adkos Secure Boot`, a CA that never
   expires, with critical basic constraints and key usage and a subject
   key identifier, its serial from the key's modulus) and the Authenticode
   signature (PKCS #7 `SignedData`) it appends to the image in a new
   certificate table. The TPM signs a SHA-256 digest for each
   (`SecureBootKey::certificate_digest`, `image_digest`); an image that
   already has a certificate table or does not end on 8 bytes is refused
   before the TPM signs, so the signed copy keeps its hash. The PE checksum
   is left as it was, since UEFI does not check it. `users` has the TPM
   sign the certificate (`TPM2_Sign`) and keeps it ([boot](boot.md)).
   It also builds the authenticated writes
   of `PK`, `KEK` and `db` (`EFI_VARIABLE_AUTHENTICATION_2`, time-based,
   with a detached PKCS #7 `SignedData` and no signed attributes, as
   `sign-efi-sig-list` makes them): an X.509 signature list for the
   certificate and a SHA-256 list for option ROM hashes, each entry owned
   by adkos's GUID, with `Update::digest` for the TPM to sign; a time
   stamp outside `EFI_TIME`'s ranges or an empty list is refused. All of it
   is meant to be the same on AArch64, whose loader is not built yet. Done on x86-64: on every boot with Secure
   Boot off, once its key is ready and the loader is the one measured,
   `users` has the TPM sign the loader and the writes (`enrol::payloads`:
   `db` holds the certificate and the option ROMs of PCR 2, those drivers
   whose device path is a PCI card's ROM, never a file) and writes them to
   the staging partition, which `files` serves it alone, sharing no memory
   with it (`users secure boot staged generation=N`). Each write is stamped
   with the firmware clock at boot (`/sys/time` `boot=`), never earlier than
   the write staged before it, if that is readable, or than 2026-01-01. A
   boot that finds them staged already that same day writes nothing; one on
   a later day stages them again. So, while the clock is right, they are
   later than a `db` or `KEK` signed before the last day they were staged,
   which firmware may still hold, and compare, when the owner clears only
   `PK`. That cannot wait until the keys are cleared, which changes PCR 7,
   so the TPM signs nothing more.
4. The loader swapping in the signed copy and setting the variables in
   setup mode. Done: a scenario boots OVMF's Secure Boot firmware in setup
   mode, checks that a later boot runs the signed loader with Secure Boot
   on, and that an unsigned loader is refused.
5. The reseal after enrolment, and the reseal before a loader update.
   Started: the key's auth value is derived from the volume key, and a
   reseal with the recovery code keeps the key while the TPM holds the
   release index the header records.

The staging partition (step 3) is laid out by the
[installer](installer.md#staging), and `cargo xtask` lays it out the same way
in the installed disks the scenarios boot. One step needs a part of the
[roadmap](roadmap.md) that does not exist yet: the signature, staging and
reseal before a loader update (step 5, [Updates](#updates)) are run by the
updater (item 11), which brings the new loader.
