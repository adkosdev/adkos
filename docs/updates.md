# Updates

How adkos updates itself and its apps. This is a design: nothing here is built
yet beyond what [boot](boot.md) describes (signed images with a base version
and security floor, the versioned key list with revocations, measured boot). It is item 11 of the
[roadmap](roadmap.md#roadmap).

The goal is an update that is efficient, safe and boring: for the people who
publish software, for the people who use it, and above all against attackers.
Every rule below answers a real failure of another system; the
[lessons](#lessons-from-other-systems) section lists them.

## Two units, nothing more

- **The base**: loader, kernel, system services and the drivers by standard,
  built together as one signed, versioned image. Drivers live in the base
  because they are generic and our own; testing them together removes the
  combinations that break other systems. Planned (item 15): each base driver
  becomes a signed package of the release, and a base slot holds the release
  with only the drivers its machine keeps
  ([capsules](capsules.md#how-a-machine-gets-its-drivers)); they are still
  built, tested, signed and updated together as one release. A driver for one
  vendor's chip, ours or a third party's, ships as a capsule
  ([capsules](capsules.md#drivers-as-capsules)).
- **Packages**: apps, and later whole environments such as a desktop. A
  package is a signed manifest that lists its blobs by hash, as in Fuchsia.
  Only blobs a machine does not have are downloaded, so deltas come for free
  and a static dependency that did not change is never fetched again.
- **Where packages are kept**: a source stores its signed manifests and blobs
  in any registry that follows the [OCI distribution
  specification](https://github.com/opencontainers/distribution-spec), or in
  an OCI layout directory, such as a USB stick for a machine without a
  network. A registry is only a mirror: trust comes from the signatures, TUF
  and the transparency log, never from the registry, its tags or its JSON.
  The client fetches each blob by the hash its signed manifest names, a hash
  of at least 384 bits, and parses nothing the registry wrote. Downloads
  need no account and carry nothing that identifies the machine: the release
  index, the proofs of the transparency log and the blobs are the same files
  for every machine that asks for them.

## Atomicity and rollback

- **Base, A/B**: two slots, each a GPT partition whose attribute bits keep its
  priority, tries left and success, as in ChromeOS. Only our own code reads and
  writes them, in the loader and in the running system; no file system and no
  firmware call after boot are involved. The update writes only the inactive slot; the loader tries it a
  limited number of times and falls back unless the new system confirms a
  healthy boot (started, see [boot](boot/loader.md#base-slots-ab)). The active slot is never touched while it runs. The boot path
  never depends on a writable file system being consistent.
- **Packages, generations**: blobs are written first, then one pointer moves to
  the new manifest. The previous generation stays until the next one is
  confirmed, so going back is moving the pointer back.
- **Data survives rollback**: a service reads the data format of the previous
  release, so returning to it never leaves data unreadable. (started: the
  [feature flags](volume/adkfs.md#feature-flags) of `adkfs` tell a release
  which volumes it may write, read or not open.)
- **Security floor**: every signed release carries its version and a floor,
  the lowest version allowed to run after it. A release that closes a
  vulnerability raises the floor; one that does not keeps it, so the previous
  release can still boot. The loader refuses any version below the highest
  floor it has seen, kept in a boot-only UEFI variable and in the TPM's
  release index, the higher of the two in force. (started: the release
  record, the floor and the release index, see
  [boot](boot/loader.md#signed-images).)

## Signatures, keys and revocation

The model is [TUF](https://theupdateframework.io/security/), as hardened for
fleets by [Uptane](https://uptane.org/learn-more/design), on top of the key
list that already exists.

- **Roles**: root (offline, hybrid ML-DSA-65 + Ed25519 plus SLH-DSA, threshold 2
  of 3) signs the key list; targets keys sign the base and each package source;
  snapshot ties all manifests of one release together; timestamp is the only
  online key and its signature expires in hours.
- **What that stops**: one stolen key cannot sign a release (threshold); a
  mirror or network attacker cannot serve old versions (version and rollback
  checks), freeze a machine on an old release (expiry), or mix files of
  different releases (snapshot). Mirrors are untrusted by design.
- **Revocation works**: a revoked key is in the next key list and every
  verifier refuses it from then on; signatures carry no "valid at signing time"
  escape hatch.
- **Updates do not lock users out**: user secrets are sealed to the *root
  key* that signs the key list, measured in PCR 12, not to the hash of an image, so a new base unseals
  the same secrets and an image signed by anyone else does not. They are
  also sealed to the loader the firmware measured (PCR 4), so an update that
  replaces the loader must seal them again for the new one before it
  restarts (see [Known debt](debt.md#known-debt)).

## Supply chain

- **Reproducible builds from git**: base releases and open source packages
  are built from the commit that a signed tag names, fetched by its hash,
  never from release tarballs or from the publisher's own CI, and are signed
  only when two independent builders produce identical bytes. Attestations
  made elsewhere are not trusted in their place. A closed source package is
  signed as its publisher built it and labelled so.
  (started: `cargo xtask release --root-public <file>` builds the base
  release's payload, the loader, the kernel, the initrd and the release
  record before any signature, into `target/payload/` with its SHA-512 sums
  in `target/payload.sha512`. Cargo runs with a clean environment and its own
  target directory, the paths of the checkout and of Cargo's home are
  rewritten to `/adkos` and `/cargo` and the toolchain's `rust-src` to
  `/rustc/<commit>`, and the loader is linked with no time stamp and no debug
  file. It refuses a checkout with changes, a Cargo configuration that git
  does not track, and a `rustc` built from another commit than the
  pinned release's. Two checkouts of one commit at different paths
  build the same bytes. A profile of a run of the base, kept in `pgo/base.bin`
  once there is one, is an input like the sources: `rustc` optimises the
  kernel and the programs of every release build with it, and a release
  refuses one that git does not track or `rustc` cannot read. `cargo xtask
  reproduce`, run every night, builds the payload with a toy profile and
  without, here and in a second checkout at another path, and fails unless the
  bytes match; a second machine, with another system image, then builds it
  again and must get the same bytes. [Releases](releases.md) says how anyone
  checks a payload and how it will be signed outside CI, which is not done
  yet; see the Release builds row of
  [Known debt](debt.md#known-debt).)
- **Transparency log**: every base image and package manifest is published in
  an append-only public log, as Android does for Pixel images. A machine
  refuses an update without a proof of inclusion, so a malicious update aimed
  at a few machines is visible to everyone. The proof a machine fetches
  covers a whole release or catalog, never one package, and is the same file
  for everyone, so fetching it reveals nothing about what is installed.
- **Staged rollout with a stop button**: every release goes out in waves and
  can be halted. Nothing skips the waves, including configuration and data
  files. Each machine draws its own wave at random and keeps it; the release
  index says which waves may install, so no server assigns or learns a
  machine's wave.

## The update client

- An isolated process whose only rights are reading the network service and
  writing the inactive slot or the blob store. It cannot run what it downloads.
- It checks signatures and declared sizes before it parses anything, and every
  structure has a fixed maximum, as in the [wire format](wire.md): an endless
  or malformed download cannot exhaust memory.
- It is a background-class task: it waits for an unmetered network, enough
  battery and an idle machine.

## Protocol compatibility

- API levels from the IDL ([wire format](wire.md#levels)) are the contract.
  A base keeps every released level for at least five years after the
  level that replaces it, and retires one only after a published notice, so
  an app built today keeps running.
- A package declares `min_level` and `target_level`; a base that does not offer
  `min_level` refuses to install it, with a clear message.
- CI replays recorded messages of every supported level against the new
  servers, so an old app keeps working.

## Without a restart

- Packages update without a restart: when the app is closed, or at once if it
  is not running.
- The base restarts into the new slot in this first design: it is the robust
  choice, Fuchsia does the same, and it takes seconds.
- Later: services and drivers already restart in isolation when they fail, so
  one can be replaced live by its new version. A port of the network stays open
  meanwhile ([the network](network.md#starting-a-service-again)).

## For developers

- **Publish**: `cargo adkos sign` builds a manifest with the hash of every blob and the
  levels the app needs. The developer signs every version with their own
  hybrid key and the source adds its signature on top. The developer keeps the
  key; there is no custody by the store, and no long-lived publishing token
  or password that phishing or a stolen CI secret could use.
- **Rotate a key**: a signed lineage (old key signs new key), as in APK
  signature scheme v3, so a lost or retired key does not orphan an app. A
  stolen key is revoked by the source.
- **Test levels**: the SDK only exposes what exists at `min_level`, because
  every method carries `@since`, so the compiler catches a call that is too
  new. `cargo adkos test` boots the app against each declared level in QEMU.
- **Deltas**: nothing to do. Reproducible builds keep the set of new blobs
  small.
- **Review**: checks are automatic and fast: `cargo adkos build` and `cargo adkos test`, plus
  `cargo deny`, the reproducible build and a fixed time of fuzzing the
  protocols the app offers. A person reviews only the first publication of an
  app, any update that asks for a new capability, and any change of
  publisher, such as an app handed to someone else, which counts as a first
  publication. A new key with no lineage to the old one makes a new capsule,
  not an update ([names](naming.md#capsules)).
- **Advisories**: when a new security advisory names a dependency, every
  published package built with it is checked again; its publisher is told,
  and its listing is marked until a fixed version ships.

## For users

- **Security is automatic** and on by default, and carries no visible changes;
  releases that change the interface are separate.
- **No interruptions**: downloads and installs run in the background. The base
  is ready in the other slot and applies at the next restart the user makes,
  with a discreet notice. The system never restarts without permission: an
  urgent security fix left waiting for days only makes the notice more
  insistent. Servers restart only at the hour their administrator sets; with
  no hour set, they follow the same rule.
- **Installing runs nothing**: a package is signed data. Installing checks it,
  writes the blobs and moves one pointer; no script of the package ever runs.
  A WebAssembly module is compiled there by a base service, which runs none
  of its code; a package never carries compiled code (roadmap stage 3).
- **No dependencies between apps**: every package is complete, so removing
  one never breaks another, and a blob two apps share is downloaded once. A
  package may name only a runtime the project ships, with its lowest version:
  the WebAssembly runtime of
  [stage 3](roadmap.md#stage-3-servers-and-virtual-machines) or the reference
  monitor, each a package of its own, or a guest image of
  [item 28](roadmap.md#on-top-of-the-base), built and signed outside the base; the runtime stays while any installed package names it.
- **Permissions never grow silently**: an update that asks for a new
  capability asks the user, through the trusted path.
- **Going back**: automatic if the new base does not confirm a healthy boot,
  and a "return to the previous version" option for the base and for each app.
- **One line of "what changed"**, never a wall of text.

## Lessons from other systems

| Failure | What it teaches | Rule above |
|---|---|---|
| [Nvidia](https://www.bleepingcomputer.com/news/security/malware-now-using-nvidias-stolen-code-signing-certificates/) certificates stolen and still accepted; Microsoft signing key stolen (Storm-0558) | One key must not be enough, and revocation must work | Threshold roles, revocation |
| [ShadowHammer](https://securelist.com/operation-shadowhammer-a-high-profile-supply-chain-attack/90380/): ASUS updater shipped a legitimately signed backdoor to targeted machines | Signed does not mean legitimate | Transparency log |
| SolarWinds and CCleaner build servers compromised; [xz](https://tag-security.cncf.io/community/catalog/compromises/2024/xz/) tarball differed from git | The build machine is a target | Reproducible builds from git, two builders |
| [CrowdStrike](https://newsletter.pragmaticengineer.com/p/the-biggest-ever-global-outage-lessons) "content" file skipped staged rollout | Nothing skips the waves | Staged rollout with a stop button |
| [Snap Store](https://itsfoss.com/news/snap-store-under-siege/) scam wallet apps | A signature proves who, not what | Review of first publication; powerbox |
| [Flatpak](https://www.linuxjournal.com/content/when-flatpaks-sandbox-cracks-real-life-security-issues-beyond-ideal) apps asking for the whole home folder | Broad permissions void the sandbox | No broad capabilities exist |
| Users avoid updates for fear of interruptions and broken features ([study](https://arxiv.org/pdf/1805.04594)) | Separate security from change, never interrupt | Automatic security, user-chosen restart |

Fuchsia (packages and blob store), ChromeOS and Android ([A/B](https://source.android.com/docs/core/ota/ab)),
OSTree and NixOS (generations) were compared. Putting the base in shared blobs
as Fuchsia does, or using generations on one file system as OSTree and NixOS
do, saves space but makes boot and rollback depend on the file system and on
garbage collection; A/B slots for the base keep that path simple.
