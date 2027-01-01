# Names and versions

How the parts of adkos are named and how each one is versioned. Most of it is
a rule for the first public release; what already exists is marked as such.

## One public number

A release is called **adkos N**, and N is also its API level: "needs
adkos 3" means `min_level = 3`. Android ties each major version to a new level
in the same way, and Fuchsia names its releases by API level. There are no
code names, only numbers.

- **Patch releases** are `N.p`. They fix bugs and security holes and never add
  API, so a level is the same in every `N.p`. Android had to add minor levels
  such as 36.1 when it started adding API mid-year; adkos avoids that.
- The signed release record ([boot](boot/loader.md#signed-images)) keeps the base
  version, a counter that only goes up, and the security floor; `N.p` is how a
  person reads that version.
- Level 0 is the unstable level until the first public release, which is
  adkos 1. Today everything is at level 0.

## API levels

Levels are integers that only go up ([wire format](wire.md#levels)). From
adkos 1 on, what is added after a release is marked `@since(next)`, as
Fuchsia marks it `NEXT`, and becomes `@since(N)` when release N ships; a
released level never changes. A level is retired only as
[updates](updates.md#protocol-compatibility) says.

## System calls

`libs/abi::VERSION` (today 41) is an internal counter that goes up with every
change while everything is at level 0. From adkos 1 on, system calls belong to
the level: calls, numbers, rights and errors are only added, never renumbered
or changed, and a level's calls keep working while the level is supported.

## adkos-compatible

An edition, a build of adkos that a company or anyone else changes and
ships, may call itself adkos-compatible only if every key of the machine is
made on the buyer's first boot and never before, with no key preloaded that
could reach the machine afterwards, and its firmware boots an adkos install
image unchanged, so its owner can always erase it and
install adkos as the project releases it
([authority](authority.md#machines-from-a-manufacturer)). Who grants the name,
and how it is checked, which includes inspecting the image for any preloaded
key, is decided with the first edition that asks for it.

## On-disk and signed formats

Every format carries its own number in its magic or domain string, independent
of the release: `adkfs` format 7, its journal format 3, `adkos-keys-2`,
`adkos-boot-3`, `adkos-slot-2`, `adkos-program-1`, the envelope of capsule,
profile, catalog and script records `adkos-signed-1` (planned,
[capsules](capsules.md#encoding)), the USB stick's boot reports
`adkos-report-1`, the phrase of a server for its administrator `adkos-phrase-1`
([a prototype](authority.md#the-phrase-of-a-server)), the encrypted disk `adkos-crypt5`, and the standard `GPT`
that holds the base slots. A format is named by that number alone. A change
that an older reader would misread takes a new number; a reader accepts the
current and the previous format and does not convert a volume in place, so a
volume made before an update is still read by the previous release, which a
rollback may return to. A volume made in the new format is not readable there.
The exceptions are a format that breaks a principle, such as the first
encrypted disk, `adkos-crypt`, whose key came from the TPM alone, and the
encrypted disks made before the final volume (`adkos-crypt2`, `adkos-crypt3`
and `adkos-crypt4`, and those with a file system older than `adkfs` 7, none of
which held real data): all of them are refused, and such a disk is installed
again.

So are the account records made before they carried a version byte
(`key`, `recovery` and `pending`, now version 1, bound to their kind):
`users` answers `older account format` for them, logged as tampered, and
such an account is made again, since no volume made then holds real data.

Each format names, in `xtask/src/power_cuts.rs`, the host tests that
cut power while it is rewritten in place, under a disk whose unflushed writes
land in any subset, or why it is never rewritten in place; `cargo xtask
ci-fast` fails for a format listed here without one.

## Capsules

- **Identifier**: a reverse domain name, such as `org.example.calc`, as on
  Android, Apple systems, Flatpak and D-Bus: lowercase letters, digits and
  `_`, 3 to 5 parts. A publisher without a domain uses its code host, such as
  `io.github.<user>.<app>`, as Flathub does, on a host whose user names never
  hold `_`. A `-` in a domain or such a user name is written `_`, so two names
  never map to one identifier; the last part is the publisher's own choice.
- **Identity** is the pair (publisher key, identifier), as Apple prefixes the
  team and MSIX adds the publisher to the name. A package with a known
  identifier and an unrelated key is a different capsule and never updates the
  installed one; a key rotated through a signed lineage
  ([updates](updates.md#for-developers)) keeps the identity. No domain check is needed
  offline; a store may also check the domain, as Flathub does with a file
  under `.well-known`.
- `adkos.*` is reserved: only the adkos release keys sign it.
- **Short name**: the unique name a source lists a capsule under, such as
  `nginx`, used to find and install it. It is never part of the identity: an
  installed capsule is updated by its identifier and key, never by its name.
- **Version**: semver for people (`1.4.2`) and a `build` integer that only
  goes up, which the anti-rollback of [updates](updates.md) compares, as
  Android separates `versionName` from `versionCode`.

## Update channels

A device follows one **update channel**: `stable`, `beta` or `nightly`, as in
Rust and Firefox. Chrome, ChromeOS, Windows (which renamed its rings to
channels in 2020), Snap and Fuchsia use the same word. Fuchsia also calls its
IPC object a channel, as adkos does, so documents always say "update channel"
in full. Waves of the staged rollout happen inside `stable`.

## Parts of the system

| Name | What it is |
|------|------------|
| base | the signed A/B image: kernel, drivers and system services ([updates](updates.md)) |
| capsule | a running unit above the base; kind `app`, `launcher`, `service`, `driver` or `vm` ([capsules](capsules.md)) |
| package | how a capsule is distributed: a signed manifest listing blobs by hash |
| profile | the signed configuration that decides which capsules run and how they connect |
| route, session | who serves each protocol to whom, and the tree a login starts |
| protocol | an IDL interface, a lowercase name (`directory`, `power_source`) with an identifier in `idl/registry` that is never reused; third-party protocols take the publisher's reverse domain as prefix |
| level | an API level, as above |
| `cargo adkos` | the developer tool ([developing](developers.md)) |
| `adkos-*` | the Rust crates of the repository, except the `xtask` build tool |

## Lessons

| System | What happened | What adkos takes |
|--------|---------------|------------------|
| [Android 10](https://9to5google.com/2019/08/22/android-10-dessert-name/) | Dropped dessert names because they "are not universally understood in different cultures and different languages" | Numbers only |
| [Apple](https://tidbits.com/2025/05/28/apple-operating-systems-jump-to-26/) | Moved every system to year numbers in 2025 so the versions match | One number for everything; no years until there is a fixed cadence |
| [Android 16 QPR2](https://developer.android.com/blog/posts/android-16-qpr-2-is-released) | Added minor SDK levels to ship API mid-year | Patch releases never add API |
| [Fuchsia](https://fuchsia.dev/docs/concepts/versioning/api_levels) | Integer API levels with a `NEXT` level for what is not released | `@since(next)` |
| [Flathub](https://docs.flathub.org/docs/for-app-authors/requirements) | Requires a reverse domain and checks that the author controls it | Reverse domain identifiers, code host prefixes |
| [MSIX](https://learn.microsoft.com/windows/apps/desktop/modernize/package-identity-overview) | Identity is the name plus the publisher, so two publishers never collide | Identity is the publisher key and the identifier |
| [Snap](https://snapcraft.io/docs/explanation/how-snaps-work/channels-and-tracks/) | Uses "track" for a line of versions inside a channel | "Update channel", not "track" |
