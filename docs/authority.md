# Device authority

Who may administer a machine when there is no root. This is a design for
stage 2 (roadmap item 10). What is built today is in the
[roadmap](roadmap.md#done) and [boot](boot/encrypted-users.md#encrypted-users-and-the-tpm).

Authority over a machine is not an account. It has three parts:

- **The device phrase**: 24 words shown once at setup (a server installed
  without a screen [writes them encrypted to its
  administrator](#the-phrase-of-a-server) instead), written on paper and
  kept away from the machine. It recovers authority; it is not used to
  administer, and it never opens a user's files.
- **Owners**: people, or an administrator's hybrid key, each holding
  one narrow capability, "manage the device". An owner creates and removes
  accounts, changes the profile and resets the machine, and reads no one's
  data. An account the owner creates waits for its first unlock, where its
  user types a one-use code the owner was given and sets their own password
  (built, see [shell](shell/status.md#status)).
- **Users**: each logs in with a name and a strong password, which is their
  master key and keeps their own recovery key, apart from the phrase. Day to
  day they unlock with a short unlock PIN, or a pattern in its place, rate-limited
  by the TPM; it only reopens a session whose key `users` still holds in memory, and
  never opens a disk slot or an account key. With a reader, a
  [fingerprint](#a-fingerprint) does part of what the PIN does.

Losing the phrase costs no data: users keep their accounts and files, and an
active owner can make a new phrase.

Erasing follows Apple and Android: it destroys keys rather than overwriting
data, which flash storage cannot do reliably. Removing an account revokes its
disk slot, if it has one, and frees and discards its wrapped keys; a copy of
the disk made before still opens with the phrase and that account's recovery
key or password. A reset removes the TPM index that every seal needs,
overwrites both copies of the disk's header
([the final volume](volume.md#resetting-the-machine)) and asks the disk to
discard its blocks, since the phrase and
the users' recovery keys work without the TPM: they recover a machine whose
board or TPM broke, and would open the old data too if the header were still
there. So after a reset nothing opens what is left on the disk, the phrase
included. One case stays out of reach: someone who copied the disk before the
reset can open that copy with the phrase and then try users' passwords on it
without a limit, or open an account with its recovery key.

## The phrase

- 256 random bits and an 8-bit checksum, written as 24 words of the English
  BIP39 word list, whose first four letters tell each word apart. Only the
  word list is used: the checksum is taken from SHA-384 rather than SHA-256 and
  only catches typing errors, and neither the BIP39 seed derivation nor BIP32,
  which rests on classical elliptic curves, is used. The first word is the 11
  highest bits of the first byte and the next, and so on; the first byte of the
  SHA-384 of the 32 bytes follows them. So 32 zeros are 23 times `abandon` and then
  `behave`. What is on paper cannot change, so 24 words of this list with this
  checksum always mean this. Those with the checksum of [a user's recovery
  key](#a-users-recovery-key) are that, and another scheme would have another number of
  words.
  In `libs/vault/src/phrase.rs`, which nothing shows yet: the code is still in
  hexadecimal.
- It is typed whole, and only on the trusted path, on the machine itself. Capitals, numbers
  and signs between words do not matter, and four letters of a word are enough. A word
  that is not in the list is told by its place. One mistaken for another of the list
  is only told by the checksum, which misses one in 256: then the phrase opens
  nothing.
  Setup asks for three words at random to check that it was written down, as it
  asks today for the end of the hexadecimal code; no
  later step accepts part of it, since a few words carry too few bits and
  checking them would mean storing hints.
- Its 256 bits are the disk's recovery code written as words: the `Recovery`
  slot takes them as it takes today's hexadecimal code.
  HKDF-SHA-512 derives the rest, each under its own domain string:
  1. the **device key**, ML-DSA-65 + Ed25519 + SLH-DSA-SHAKE-192s generated
     from seeds (FIPS 204 and 205), of which the machine keeps only the public
     half. The seeds are the 32 bytes of Ed25519, then ξ of ML-DSA, 32, then
     `SK.seed`, `SK.prf` and `PK.seed` of SLH-DSA, 24 each: the first 136 of three
     times 64, HKDF-SHA-512 of the 256 bits, no
     salt, with info `adkos-crypt5 device key ‖ volume id ‖ n`, `n` a byte of 0, 1
     and 2. The label ends in a zero byte and stays the same
     whatever the format of the volume;
  2. a slot that wraps the TPM's machine secret, so that after a board or TPM
     change each user recovers their account with the phrase and their own
     password. Someone who holds both the disk and the phrase can try weak
     passwords offline; the password rules make that search fail.
- It is asked for only to:
  1. open the disk when the TPM changed or no disk password is known;
  2. name an owner when none is left, or remove an owner;
  3. replace the phrase at once;
  4. lower the base's security without wiping it (developer mode, another
     root signing key); wiping the machine is the other way;
  5. act as the owner of a machine that has none, such as a server or a
     device without users.
- Splitting it into shares (two of three, as in SLIP-39) is an option for a
  family or a company, never the default.

## The phrase of a server

A server that is installed without a screen shows its phrase to nobody. It writes it in
a file that only its administrator opens. It is a prototype:
`libs/vault/src/sealed_phrase.rs` makes and reads the file from the secrets of both key
exchanges, which the base cannot do yet, and nothing calls it.

- **What it is for.** A key of the administrator, made on another machine: a suite
  (`u16`, 1), the public key of X25519 (32 bytes) and that of ML-KEM-768 (1184). Its
  identifier is the SHA-512 of `adkos-kem-key-1`, a zero byte and those 1218 bytes. With
  several such keys there is a file for each.
- **The file** has 1407 bytes: `adkos-phrase-1` and a zero byte, the identifier of the
  key (64), the identity of the signed document that the machine was installed from
  (64), the volume id (32), the installation id (32), an X25519 public key drawn for
  this file alone (32), the ML-KEM-768 ciphertext (1088), a random nonce (16), the 32
  bytes of the phrase encrypted and a tag (32).
- **The key that wraps it** is HKDF-SHA-512, no salt, of both shared secrets, that of
  X25519 and that of ML-KEM, then the public key drawn and the ciphertext, with info
  `adkos-crypt5 sealed phrase`, a zero byte, and the two identifiers and the two ids as
  they are in the file. So neither exchange alone opens it, and nothing in the file can
  be changed. An exchange of X25519 that gives zeros, and a public key that FIPS 203
  refuses, are refused before.
- **Order.** The volume, its phrase and the installation id are made at the first start,
  as on any machine, and each file is written, flushed and read back before the volume
  is. If one cannot be, there is no volume: a machine whose phrase nobody has is worse
  than none. The phrase is never shown, on the serial port neither.
- **Its name** has the installation id, so the file of one machine never takes the place
  of another's, and one that is there already is never replaced.
- **Who wrote it** is not in it, since anybody can encrypt to a public key. So the
  administrator's tool opens it, sees that the document it names is the one that they
  signed, with no other owner in it, makes the public device key from the phrase and the
  volume id, and says that the phrase is good only once the machine itself shows that
  key. That says that the phrase works, not that nobody else has it: somebody who
  changed the whole install image could.
- The administrator's tool writes the phrase as its 24 words, which open the machine as
  any other.

## A user's recovery key

Each user keeps a key of their own that opens their account without the password and
without the TPM. It is a prototype: `libs/vault/src/account.rs` reads its record, and
nothing makes one yet: today's is a code of 160 bits in hexadecimal.

- 256 random bits, written and typed as [the phrase](#the-phrase) is: 24 words of the
  same list. Only the checksum is another, the first byte of the SHA-384 of
  `adkos-crypt5 user key`, a zero byte and the 32 bytes, so whoever types one in the
  place of the other is told which it is, but for one in 256, which opens nothing.
- **In the disk** it is the account's `recovery` record: the version 2, 16 random bytes
  of salt, 16 of nonce, the account's key encrypted and a tag of 32, as version 1. The
  key that wraps it is made as with a password, Argon2id with 4 MiB, 4 passes and 1
  lane, from the 32 bytes in its place, no machine secret and `<name>/recovery/2`. That
  cost stays with version 2, whatever a password's becomes. Version 1, wrapped under the
  text of the code, still opens, and a new key replaces it.
- Something typed that is not a key, or is the phrase, is no attempt: it says nothing of
  the right one. A key that is not the account's counts as a wrong password does.
- A recovery with the words leaves the record as it is, so they open it again and again.
  The name of the account is part of what wraps it: an account that changes its name
  needs its words typed, or a new key.
- **On paper** it goes with the name of the account and of the machine, the date, the
  number of each word, and that it opens that user's files to anyone who has it and can
  open the disk. It is shown on the trusted path, once; printing it will be a choice
  there, given to the printer and to no app.
- The user replaces it with their password whenever they want, and `users` then takes
  only the new one. The record before it, in a copy of the disk, in what a flash disk
  keeps or put back by a taken over `files`, still opens with its own paper, and gives
  the account's key as it is now. So a paper that others may have seen asks for a new
  account, not only for a new key.
- An old release reads only version 1, so version 2 is written once the release before
  the current one reads it from end to end. This one does: the 24 words can be typed
  whole after `unlock user <name> recovery`, and what is not a key, or is the phrase, is told
  apart from a wrong one once the record is of version 2.
- **It outlives the TPM, and so does what it opens.** After an account is removed, a
  flash disk may still hold its record, which opens with the disk's secret and any paper
  that the account ever had. Making it need a key in the TPM too, as a password does,
  would close that and lose every account with a broken board. So the recovery key stays
  apart from the TPM, and an account is surely gone once its papers are burnt or the
  machine is reset.

## Owners

- The first user is the owner of a personal machine. A server or a device set
  up without users has no owner and the phrase acts as one; setup offers to
  register an administrator's key (ML-DSA-65 + Ed25519, both verified) when
  the machine is administered often. A FIDO2 key signs with classical curves
  only, so it confirms an owner together with that owner's password, never
  alone.
- `users` keeps the list of owners, with a version that never goes back (a TPM
  counter, like the boot counter) and authenticated by a key derived from the
  volume key. It replaces the single device owner key of
  [capsules](capsules.md#profiles) and [scripts](shell/scripts.md#scripts). Each owner
  has a signing key (ML-DSA-65 + Ed25519) held by `users` under that owner's
  account key and used only after the owner types their password on the trusted
  path, since the PIN opens no account key; once the volume is open, `users`
  checks a profile or script signature (a script's
  covers its hash and the machines it may run on) against the
  list before the profile is applied and measured. The device key stands above
  them all.
- Authority is a handle, not an identity. An owner confirms on the trusted
  path with their PIN, and their session gets from `users` a handle narrowed to
  the action (accounts, profile or reset), which expires within minutes or when
  the session is locked, and is written to the audit log. No app ever gets one.
- An owner may add another owner but not remove one, nor remove an owner's
  account, so one owner cannot take the machine from another; both need the
  phrase.
- Without the old phrase, an owner can replace it after 72 hours, with every
  owner told; the old phrase cancels the change during that time, as Apple's
  security delay does for stolen devices. Replacing it rewraps the recovery
  slot and the machine-secret slot, derives a new device key and replaces its
  public half; a copy of the old header still opens with the old
  phrase, so after a theft a new volume key is offered too. The installation
  id that profiles and scripts name their machines by is random and kept by
  `users`, so it outlives a new phrase and device key; only a reset of the
  machine draws a new one.
- Removing an account that holds data waits seven days by default, a period
  the profile may change: the account stays locked and its user cancels by
  logging in.

## A fingerprint

A finger, or a face, is easier to use than a PIN and weaker: it cannot be
changed, it can be copied, and somebody can press the finger of a person who
sleeps. The sensor only says yes, and no key can be made from a yes. So, none of
it built yet:

- It is off until the user turns it on. That, and each finger added, asks for the
  password. Only a finger added here for that user counts, and removing the account
  or resetting the machine deletes it from the sensor.
- The sensor compares inside and tells only the result, over a channel on which
  it proves which sensor it is. What it knows of a finger never leaves it. A
  sensor that cannot do so is not used.
- It only reopens a session that its user opened since the machine started, as
  the PIN does. It never opens a disk slot or an account key, nor lets in a device
  plugged in while the machine was locked, nor stops the removal of an account.
- It does not bring back the "only while unlocked" keys, which locking wipes:
  their files stay closed until the password is typed, or the PIN if the TPM comes
  to keep them behind it. So on a machine stolen while it runs, a copied finger opens
  the "after first unlock" files and what programs had open, and no more.
- The PIN or the password is asked for again after five fingers that do not match,
  72 hours after either was last typed, and when the user says so as they lock.
- It never confirms what an owner does, nor anything that cannot be undone, such
  as erasing or changing a password.

## Each user's files

The key of a user is reached only through that user's session. `unlock`
answers a session handle, a channel to `users`, and every read, write and
erase of the user's files and every file lent from `~` goes
through it, never by name. While the shell
acts as the session it holds one such handle at a time; with the session of
item 14 each user's session holds its own, and the protocol stays the same. Someone sitting at an
unlocked console still sees that user's files; locking, by hand or when idle,
is the answer.

## When the phrase is lost

| Situation | Effect | Way out |
|---|---|---|
| An owner is active | Nothing changes day to day | The owner makes a new phrase, after the 72-hour delay |
| No owner is left | Users keep their accounts and files; no account can be created or removed and no owner named | Each user copies their data out and the machine is set up again; there is no back door |
| A server with no owner | It keeps booting with its secret or network key; its profile cannot change | Set it up again from a backup, or register an owner, keep the phrase in a vault or split it |
| A new board or TPM | The disk does not open: its password slot needs the old TPM | A backup |

A yearly reminder, which can be turned off, asks for the whole phrase on the
trusted path, so that a lost phrase is noticed while an owner can still
replace it.

## Machines from a manufacturer

A manufacturer that sells machines with its own edition of adkos installs it
and leaves each machine waiting for its first boot, with no phrase, owner,
user or key: the disk is written as the [installer](installer.md#the-installer)
writes any disk, without the installer's questions, and the phrase, the
disk key and the TPM seal are made only when the buyer turns the machine on
and answers those questions on its first boot. Nobody before the buyer, the
manufacturer included, ever holds a secret of the machine:

- no owner, administrator or profile key ships with it, and the edition's
  images and updates are signed only by keys the buyer can see and remove on
  the trusted path;
- the firmware's Secure Boot keys are left for the machine to enroll its own
  ([Secure Boot](secure-boot.md)), and the buyer can clear any firmware
  password or set their own.

An owner can then replace the phrase, after the 72-hour delay when the old
one is not at hand, as [Owners](#owners) says.

The buyer can always erase the machine and install adkos as the project
releases it, from the same install image as any other machine, which the
firmware accepts unchanged. Files come back after that only from the buyer's
own backup, opened with their own password, recovery key or phrase, never
through anything the manufacturer kept. An edition is
[adkos-compatible](naming.md#adkos-compatible) only if it keeps both rules.

## What history taught

| Source | Kept | Avoided |
|---|---|---|
| Unix root, sudo, setuid | Separating everyday use from administration | One account that can do everything, including reading every user's data; sudo flaws that grant root to anyone (CVE-2021-3156) |
| Windows UAC | Confirmation on a secure screen | Consent by habit, prompts apps imitate, and many bypasses: owners confirm with a PIN, only for what matters |
| ChromeOS | The first user is the owner, who decides who may log in and reads no one's data | Tying the owner to a cloud account |
| Android and iOS | One owner, security delays for critical changes | Recovery that depends on a company's cloud |
| Windows Hello, passkeys | A short PIN bound to hardware with an attempt limit | Trusting the TPM's limit alone: the unlock PIN only reopens a session already in memory, and disk slots need eight characters, fourteen without a TPM, through Argon2id |
| Face ID, Touch ID, Android's fingerprint | Comparing in hardware that never gives out the finger, the PIN again after a few failures or some days, and never a finger to erase or to add another | Leaving it to each app what a finger is enough for |
| Bitcoin, BIP39 | A word list with a checksum, written by hand, working offline | Losing the phrase meaning losing everything, phrases photographed or typed into fake sites |
| Mirai, the EU Cyber Resilience Act | — | Default passwords: every machine makes its own phrase, secure by default |
