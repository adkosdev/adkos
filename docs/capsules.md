# Capsules and profiles

How everything above the base is built, started and confined: apps, desktops,
services and drivers. This is a design: nothing here is built yet beyond what
the [roadmap](roadmap.md#done) lists as done (handles with rights, quotas lent by
the parent, the powerbox, the trusted confirmation, isolated drivers that
restart). It covers the profile of roadmap item 10, the manifest of
item 14, the lifecycle of item 24, the compositor of item 25 and the device manager of item 15.

adkos is a sealed base: one signed A/B image ([updates](updates.md)). Above it
there are only **capsules**, and one signed **profile** decides which capsules
run, who may talk to whom and how much each may spend. A desktop, a headless
server and a cash machine are the same base with different profiles. Four
concepts, no more: capsule, profile, route and session.

## Capsules

A capsule is a running unit; a package is how it is distributed. Every package
of [updates](updates.md) (a signed manifest listing blobs by hash) carries one
capsule manifest:

- **Identity**: a reverse domain identifier, the publisher key, a semver
  version with a `build` number that only goes up, `min_level` and
  `target_level` ([names and versions](naming.md#capsules)).
- **Needs**: the IDL protocols it uses, each with a level and the rights it
  wants on the handle, such as `screen.surface` or `socket.connect`. Never a
  category such as "storage" or "network". Planned: the name
  `energy-counters` is reserved for the right to read the CPU's energy and
  performance counters at a coarse resolution, the capability the
  [performance path](architecture.md#performance-path) exposes them through;
  until it exists no program reads them.
- **Offers**: the protocols it serves.
- **Resources**: pages, handles, messages and programs (the `Quota` that already
  exists), a scheduling class (real time, interactive, normal, background or
  idle) and its own storage.
- **Lifecycle**: on demand (started at the first connection to what it offers
  and stopped when idle), persistent, or a task the system schedules; how often
  to restart it and what to do when it keeps failing. A capsule may offer
  `health` (`idl/health.adl`), and a driver or service must: a protocol
  through which the supervisor asks whether it is ready, degraded or failing,
  as often and with as much time to start and to answer as the manifest says,
  within limits the base sets: connections to it wait until it is ready, and repeated
  failures restart it under the same policy. Native, WebAssembly and `vm`
  capsules answer it alike; a guest answers through its agent.
- **Runtime**: `native` (the program image), `wasm` (a component built for
  WASI, run in the capsule's own process by the project's signed WebAssembly
  runtime, a package outside the base,
  [roadmap](roadmap.md#stage-3-servers-and-virtual-machines)) or `vm` (a
  guest image, for a capsule of kind `vm`). WebAssembly is a runtime of an
  ordinary capsule, not a kind: the kernel knows nothing of it beyond mapping
  code that a base service compiled and tagged, a right the profile grants.
- **Kind**: `app`, `launcher`, `service`, `driver` or `vm`. The kind only
  limits what may be asked for (only a driver, or a `vm` for its guest, may
  need a device, and only a `vm` may create virtual machines, planned for
  [stage 3](roadmap.md#stage-3-servers-and-virtual-machines)); it adds no
  mechanism.

The manifest is a ceiling, not a grant. A capsule receives the intersection of
its manifest, its profile and what the user picks in the powerbox, as handles
in its namespace and nothing else. Rights can only narrow on the way, as for
every handle.

## Profiles

A profile is the signed, declarative configuration of roadmap item 10: the whole
system above the base, the same format on a server, a laptop and a kiosk.

- **Capsules**: which packages (identifier, publisher and lowest version) and which
  one is the session root.
- **Routes**: who serves each protocol to whom. A protocol that is not routed
  to a capsule does not exist in its namespace, so nothing is reached by a
  global name.
- **Quotas**: what each capsule is lent out of the session's own budget, so the
  whole tree is bounded by what the profile was given (until item 14 applies a
  profile, the services started at boot get fixed quotas from the kernel). A
  profile may also bind memory to a NUMA node and grant isolated cores, which
  are capabilities like any other ([performance path](architecture.md#performance-path)).
- **Tasks**: scheduled [scripts](shell/scripts.md#scripts), each with its handles,
  period and time limit.
- **Publishers**: the keys accepted for third-party capsules beyond the
  system's sources, when sources are a fixed list.
- **Sources**: the stores a machine installs from. Any user installs apps for
  themselves from the machine's sources; another user sees the app only after
  installing it too, and the blobs are stored once. A source is one or more
  mirror addresses and its root key, as a package repository is. Adding one is
  an owner's action, by a command or by opening a source file, a record signed
  by that key; the trusted path then shows who maintains it, the key's
  fingerprint and whether the maintainer's domain publishes the same key, and
  the owner confirms it there, which makes a new generation of the profile.
  Security comes from the base, not from the source: every capsule is isolated
  whatever its source, its permissions are shown in plain words before it is
  installed, every source signs with TUF roles and publishes in a transparency
  log, a package whose release or catalog lacks a proof of inclusion is refused
  ([updates](updates.md)), and an update must carry the publisher's key or its
  signed lineage. A source installs only its own capsules: never the base, nor
  another source's capsules. All sources form one catalogue, the same in the
  shell and on screen, and every package is marked with the source it comes
  from and whether that source is the official one. The official source adds
  trust on top, with verified publishers and review (roadmap item 27). A
  profile may fix the list instead, for a managed device, or narrow it per
  user, as below. Drivers stay with the owner, as
  [below](#drivers-as-capsules). Software built for another system that the
  user opens from outside any source, such as a `.deb` or an OCI image
  ([item 28](roadmap.md#on-top-of-the-base)), is a local package: signed by a
  key of that machine, used only there and run only inside a guest of its
  own. It skips the transparency log because it is never published; a source
  that republishes such software ships ordinary packages.
- **Users**: a section per user may narrow, never widen, the rest of the
  profile: which capsules may run, which protocols and rights each may
  receive (so a tool loses only the parts it reaches through them, such as
  the network, printing or a folder), the network, and whether the user may
  install. The session enforces it when it grants handles and starts
  capsules, so no capsule can skip it. Rules that only some uses need, such
  as the hours a child may use the machine, are extensions of this section,
  each enforced by a rules capsule; the session checks that a running
  capsule declares every extension marked critical, and stops otherwise, so
  such a rule fails closed. One
  mechanism serves a family, a company and a kiosk; the screens to set it up
  are a capsule on top that others build, none installed by default, which only
  drafts the change: an owner confirms and signs it on the trusted path
  ([authority](authority.md)). Whoever sets the rules reads none of that
  user's data.
- **Target**: the machines the profile applies to, each named by an
  installation id drawn at random at setup and kept by `users`, independent
  of the device phrase and the device key, so a new phrase leaves every
  profile valid. The id leaves the machine only inside profiles its owners
  sign.
- **Policy**: powerbox (open, a fixed list or none), updates (update channel and
  the hour the system may restart; with none set, only the user restarts it) and what happens when the session root fails.

The profile is signed by a **device owner** ([authority](authority.md)), a role
separate from the adkos release keys, as TUF separates roles. It carries a version that never goes
back, is measured into the TPM like the boot stages, and is installed like a
package: a new generation, confirmed by a healthy start, otherwise the previous
one returns. A personal machine runs a default profile signed by its owner at
setup; a fleet signs one profile and rolls it out in waves with a stop button,
since nothing skips the waves, configuration included, and a fleet profile
fixes the list of sources.

## Encoding

Manifests and profiles use the [wire format](wire.md) and are described in
`idl/`, so the base gains no new parser and their decoders are the generated ones,
fuzzed and resting on the Kani-checked `libs/wire`. Every record fits one 4080-byte body; a profile is a
signed list of records addressed by hash, as a package manifest lists blobs,
so its size is bounded by its entries, not by one message. Both carry an API
level, and new fields are added at the end with a higher `@since`. A list
that could overflow one body is a reference to records of its own. Every
signed record of a capsule, profile, catalog or script travels in one signed
envelope, `adkos-signed-1`, with a kind ([below](#signed-documents)); only the signed formats checked
before any wire decoder runs (`adkos-boot-3`, `adkos-keys-2`, `adkos-slot-2`
and `adkos-program-1`) keep their own, with the same signature suites and a
domain string of their own before the signed bytes
([names and versions](naming.md#on-disk-and-signed-formats)). Disk and report
formats are not signed records and are outside this rule. What a
store shows about a capsule (icon, screenshots, categories) is an optional
record that the base never requires.

## Signed documents

Every signed document the base reads after boot (a package, a profile, the
roles of a store's index, a key's lineage, an advisory and a script) travels
in one envelope, `adkos-signed-1`, which `libs/signed` reads. All integers
are little-endian:

| Bytes | Field |
|---|---|
| 0..15 | `adkos-signed-1` and a 0 |
| 15..17 | kind, `u16`: 1 package, 2 profile, 4 to 7 the index's root, targets, snapshot and timestamp, 8 lineage, 9 advisory, 10 script; 3 was withdrawn and is never given again |
| 17..21 | level of the document's records, `u32` |
| 21..25 | length of the root record, `u32`, at most 4080 |
| then | the root record |
| 1 byte | number of signatures, 1 to 16 |
| per signature | suite `u16`, key identifier (64 bytes), length `u32`, then the signatures of the suite's algorithms in the order Ed25519, ML-DSA-65, SLH-DSA |

- **Identity.** A document's identity is the digest of its root record
  ([records](wire.md#records)), so another document can name it by `ref`. It
  says the format, the struct and the level of the root record, which names
  everything else by digest at that same level. The envelope's own hash is not
  an identity, since signatures differ each time.
- **Domains.** A signature covers `domain ‖ 0x00 ‖ key identifier ‖ identity`,
  the domain being the kind's: `adkos-package-1`, `adkos-profile-1`,
  `adkos-index-root-1`, `adkos-index-targets-1`, `adkos-index-snapshot-1`,
  `adkos-index-timestamp-1`, `adkos-lineage-1`, `adkos-advisory-1` and
  `adkos-script-1`. A reader asks for the struct it expects, which has one
  kind, so a document is never taken for another, and a signature never counts
  for another kind, format, struct or level, nor for another key: signatures
  of two signers do not make one of a third key that has a part of each. It
  does not cover the envelope's own number: another layout may carry the same
  signatures.
- **Levels.** A base refuses a document at a level it does not know. The
  index's roles, a key's lineage and advisories are what an old base needs to
  update, so they stay at the lowest level that every base still supported
  reads.
- **Suites.** 1 is Ed25519 and ML-DSA-65 with context `adkos`, as boot and
  programs; 2 adds SLH-DSA-SHAKE-192s, for root keys. Every algorithm of a
  suite must verify. A key is named by the SHA-512 of
  `adkos-key-1 ‖ 0x00 ‖ key record`, the key record being its suite (`u16`)
  and the public keys of its algorithms, in the same order.
- **Rules.** The envelope is refused whole when anything is missing or left
  over, when it is larger than 1 MiB (three times what sixteen
  signatures of suite 2 take, for later and larger suites),
  when its signatures are not in ascending byte order of key identifier or
  repeat one, or when
  a signature of a known suite has another length. A signature of an unknown
  suite is skipped and never counts, so a new suite can be added beside the
  current ones. A signature counts only for the key its identifier names, in
  that key's own suite, so a root key is never accepted with fewer
  algorithms, and only for keys the policy names (a role, the owners, the
  publisher); each counts once towards a threshold. A policy whose keys share
  the key of any algorithm is refused, since otherwise one signer would
  count twice, with a root key and a hybrid key made of its hybrid part. The
  document is handed over only once the policy's threshold is met and its root
  record is one the reader knows; one that
  names its own keys, as the index's root, is read apart and by name
  (`unverified`) before that.

The loader and the kernel verify the boot image, the key list, base slots and
programs before any wire decoder runs, so those keep their own fixed layouts,
with the same suites and domains of their own (`adkos-boot-3`, which a slot's
signature uses too, `adkos-keys-2` and `adkos-program-1`), followed by the
same 0.

## Session and launcher

- The **session** is part of the base and trusted. `users` starts it at login
  (a kiosk has a device session without login). It holds the session's handles,
  applies the profile and starts capsules.
- A **launcher** is an ordinary capsule with no privilege. It asks the session
  to start a capsule through the [`launch`](launch.md) protocol and never receives that
  capsule's handles. It places the windows of what it started, but cannot read
  their contents or their input; it sees a title and an icon. It may propose
  an object for the capsule it starts, but the session grants it only after the
  person confirms it on the trusted path. Changing the
  desktop is changing the launcher capsule. The current shell becomes the first
  launcher, a text one.

## Compositor and input

- The compositor and the input service are small base services, because window
  isolation and the trusted path are security rather than a desktop; the
  desktop itself stays a capsule. The display driver is separate and serves
  the `Display` class.
- Each capsule opens its windows through [`surfaces`](surfaces.md). Buffers are lent
  shared memory, so a frame is never copied.
- Only damaged rectangles are composed, at the display's refresh. A hidden
  surface is sent no frame requests, so it does no work. A single full-screen
  surface is scanned out directly, without composition.
- No global screen or input: input goes only to the focused surface; no
  capsule draws over another except its parent in the view tree and the
  [menus](surfaces.md#what-the-base-keeps-to-itself) that the person just opened,
  so there are no overlays; screen capture and accessibility are separate capabilities that
  the profile or the user grants, with an indicator that stays visible.
- **Trusted path**: a reserved key combination never reaches a capsule and opens
  the system screen (administration, powerbox, new permissions), which no
  capsule can draw or imitate.

## Kiosk

A kiosk is not a mode: it is a profile with one capsule as the session root and
no launcher.

- Nothing to escape to: no shell, no system dialogs beyond those the profile
  allows, a closed powerbox. The kiosk is an allowlist by construction, not a
  desktop with parts hidden.
- Direct start: the loader, the base services the profile's routes reach, and
  the capsule. Nothing else starts, which saves memory and boot time.
- Failure: the capsule restarts with a growing delay; if it keeps failing, the
  base shows a fixed out-of-service screen, never a desktop.
- Administration: through the trusted path, with the administrator's key
  registered at setup or, without one, the device phrase, which acts as owner
  ([authority](authority.md#owners)); or by a new signed profile.
- **Attestation**: a TPM quote over the measurements of the loader, the base,
  the profile and the capsule manifests lets a remote server, such as a bank's,
  check exactly what runs before it accepts a transaction.

## Drivers as capsules

- A driver capsule needs a device. The device manager hands it only that
  device's registers, interrupts and an IOMMU DMA domain, and only when the
  profile routes the device to it. A failed driver is restarted with its DMA
  stopped, as drivers already are.
- It serves only device classes defined in `idl/`, such as those of the
  [standards table](architecture.md#drivers-by-standard-not-by-product); a new
  kind of device, such as a card reader, first gets its class there. The
  profile routes it only to who needs it: the card reader only to the cash
  machine capsule. Class protocols follow API levels, so a base update does not
  break a driver built for an earlier level.
- Drivers outside the base, ours for one vendor's chips or a third party's,
  are allowed only under these conditions:
  - never in the kernel or the base, which ships only its own drivers by
    standard;
  - only on machines with an IOMMU: without one they are not loaded;
  - with quotas, like every capsule;
  - signed, in the transparency log and rolled out in waves, like any package
    (a development profile may run an unpublished build on its own machine,
    as [developing](developers.md#development-profile) describes);
  - installed only from a source the owner added, with the owner's consent,
    through the profile.
- "Foreign drivers are never run" still means no code from other systems in
  any form: no driver VM, compatibility layer or binary module
  ([policy](architecture.md#drivers-by-standard-not-by-product));
  a native adkos driver from a third party is one more isolated capsule, and a
  bad one loses only its device.

### How a machine gets its drivers

Planned ([roadmap](roadmap.md#roadmap), item 15); today every base driver is
inside the one base image.

- Every base driver is a signed package of the base release, built, signed and
  updated with it. The install medium carries all of them.
- The installer keeps on the disk the base drivers that match a device of the
  machine, plus a reserve set that every machine keeps: the storage, USB host,
  HID, mass storage, framebuffer and network classes of the
  [standards table](architecture.md#drivers-by-standard-not-by-product). So a
  machine still boots, types and reaches the network after a part changes.
  The kept drivers are written into the base slot beside the release they
  belong to, so an update writes the new release and the same set of drivers
  into the inactive slot, and a rollback returns to both at once.
- When a device appears that no kept driver matches, the device manager looks
  in the driver index of the current base release and then in the catalogs of
  the sources the owner added, which list every driver's match keys. When
  several drivers match, the base decides which identifier wins, never a
  driver, and a profile may narrow the devices a driver may claim. The first time, the person is asked on screen whether to look
  online, and the answer becomes a setting of the profile. The whole index is
  downloaded and matched on the machine, so no source learns which devices it
  has ([connections](architecture.md#connections-the-base-makes)).
- A machine whose only network card has no kept driver gets one from the
  install medium or from a source on a USB stick, the same signed package.

## Updates and stability

- Capsules update as packages: blobs by hash, TUF roles, the transparency log
  and staged rollout of [updates](updates.md). A capsule declares `min_level`
  and `target_level`; a built capsule keeps running because each channel
  negotiates its level and the base keeps released levels
  ([protocol compatibility](updates.md#protocol-compatibility)), and the
  generated types are `#[non_exhaustive]`, so rebuilding against a newer level
  does not break its source.
- **Permissions never grow silently**: an update whose manifest asks for more
  than the installed one waits for the user's consent through the trusted path,
  or, on a managed device, for a new profile signed by the owner.
- A capsule's data stays readable by its previous version, so going back never
  loses it.
- A capsule that fails restarts under its policy; the base falls back to its
  other slot, packages and profiles to their previous generation.

## Verification

- Manifest and profile decoding use the generated wire decoders, already fuzzed
  and covered by Kani on hostile bodies.
- Route resolution (manifest ∩ profile ∩ powerbox) is a pure function of
  bounded inputs: property tests check that a capsule never receives a
  protocol, a right or a quota it was not routed, and a Kani proof covers it on
  small graphs.
- Boot scenarios in CI: a kiosk profile that starts one capsule, one that
  crashes until the out-of-service screen, and a profile that asks for an
  unrouted protocol and is refused.

## Lessons from other systems

| System | Failure | Rule above |
|---|---|---|
| Windows [Assigned Access](https://learn.microsoft.com/windows/configuration/assigned-access/overview) | Kiosks are a full desktop locked down and are escaped through system dialogs and the browser ([NVISO](https://blog.nviso.eu/2022/05/24/breaking-out-of-windows-kiosks-using-only-microsoft-edge/), [TrustedSec](https://trustedsec.com/blog/kioskpos-breakout-keys-in-windows)) | Kiosk is an allowlist by construction |
| Windows, CrowdStrike 2024 | Third-party drivers in the kernel take the whole system down ([Microsoft](https://www.microsoft.com/security/blog/2024/07/27/windows-security-best-practices-for-integrating-and-managing-security-tools/)) | Drivers as capsules in user space |
| Android | Permissions by category; overlays and accessibility give full control of the interface ([Cloak & Dagger](https://www.blackhat.com/docs/us-17/thursday/us-17-Fratantonio-Cloak-And-Dagger-From-Two-Permissions-To-Complete-Control-Of-The-UI-Feedback-Loop.pdf)) | Needs by protocol, no overlays, capture and accessibility as visible capabilities |
| Android [Treble](https://source.android.com/docs/core/architecture/aidl/stable-aidl) | Vendor code broke on every system update until the interface was versioned | Class protocols by API level |
| ChromeOS | The kiosk app format was retired and every kiosk had to migrate ([end of Chrome apps](https://support.google.com/chrome/a/answer/15950395)) | Capsules depend only on versioned levels |
| iOS [single app mode](https://developer.apple.com/documentation/devicemanagement/autonomoussingleappmode) | Only the vendor signs entitlements and only its device management enables a kiosk | The owner signs the profile |
| Fuchsia [sessions](https://fuchsia.dev/docs/contribute/governance/rfcs/0194_addendum_sessions) and [drivers](https://fuchsia.googlesource.com/fuchsia/+/main/docs/concepts/drivers/comparison_between_dfv1_and_dfv2.md) | A large component framework with repeated rewrites (views, drivers); the session is fixed when the product is built | Four concepts; drivers are capsules from the start; the session comes from a signed profile |
| Genode [init](https://genode.org/documentation/genode-foundations/25.05/system_configuration/The_init_component.html) | Routes and lent quotas work, but large hand-written XML is fragile | Same routes and quotas, in the checked wire format |
| seL4 [CAmkES to Microkit](https://www.trustworthy.systems/projects/microkit) | The static component framework was replaced for its complexity | Small model, resolved at start |
| Qubes [GUI](https://doc.qubes-os.org/en/r4.3/developer/system/gui.html) | A virtual machine per domain costs memory, battery and graphics acceleration | Isolation by process, IOMMU and capabilities; the trusted indicator is kept |

From Fuchsia's view system ([RFC-0147](https://fuchsia.googlesource.com/fuchsia/+/HEAD/docs/contribute/governance/rfcs/0147_view_system.md))
comes the parent that places a child's view without reading it; from Genode's
Nitpicker and Qubes the trusted screen that no program can imitate.

## Order of work

These steps order only the capsule work. The profile belongs to item 10 and
steps 1 to 3 to item 14, both in stage 2 of the [roadmap](roadmap.md#roadmap);
the device manager is item 15, in stage 3; the rest comes on top of the base.

1. Manifest and profile schemas in `idl/`, and the owner key role that signs
   profiles (the profile schema and the key role with item 10).
2. The session applies a profile's routes and quotas to test capsules.
3. The `launch` protocol, with the shell as the first launcher.
4. The compositor with surfaces and focus (item 25), and the kiosk boot
   scenario in CI.
5. A first driver shipped as a separate signed capsule, through the device
   manager.
