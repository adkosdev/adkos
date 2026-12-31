# Releases

How a release of the base is made, who can sign it and how anyone checks it.
No release has been signed yet. Building the payload and comparing it work
today; what is marked *planned* is a design (item 11 of the
[roadmap](roadmap.md#roadmap)). [Updates](updates.md) says how a machine
receives a release.

## What a release is

| File | What it is | Signed |
|---|---|---|
| `EFI/BOOT/BOOTX64.EFI`, `adkos/kernel`, `adkos/initrd` | the loader, the kernel and the programs | yes |
| `adkos/release` | the version, and the lowest version that may run after it | yes |
| `payload.sha512` | the SHA-512 of those four files, as `sha512sum` writes it | no: anyone can compute it again |
| `adkos/keys` | the keys that may sign, and the revoked ones | by the root |
| `adkos/signature` | the signature over the four files of the payload | - |

The first four are the payload: the same commit gives the same bytes on any
machine. The signature is not part of it, since it needs a private key.

## Check a build

It takes a clean checkout of the release's commit and the root public key the
loader trusts:

```sh
cargo xtask release --root-public <file>
cd <the published payload>
sha512sum --check <the checkout>/target/payload.sha512
```

If the four files pass, they hold what the source says and nothing else, whoever
built them, as long as the compiler is honest: the
Release builds row of [Known debt](debt.md#known-debt) says what this does not
show. The build refuses a changed checkout, a Cargo configuration from outside
it and another compiler than the pinned one.

`cargo xtask reproduce` builds the payload in two places of one machine and
compares them. The nightly run does so, and builds it once more on another
machine. A release build downloads its packages from crates.io; it cannot take
them from the [sources archive](dependencies.md#sources-archive) yet, since it
refuses the Cargo configuration that would name it.

## The keys

*Planned*: today every checkout makes keys of its own in `target/keys/`, which
only the machines started from its images trust. They must never sign a release.

- **The root** signs only the list of keys. It is hybrid, ML-DSA-65, Ed25519
  and SLH-DSA-SHAKE-192s, and two of three holders must sign. A machine ties its
  secrets to the root, so losing it costs every machine its seal.
- **The release keys** sign each release, with ML-DSA-65 and Ed25519. The root
  can revoke one: the next list of keys names it, and the loader then refuses
  whatever it signed.
- **Where they are**: the Ed25519 half is made inside a hardware key, which
  never lets it out. No hardware key on sale holds the other two algorithms for
  real use yet, so their seeds are on an encrypted medium that is opened only on
  the signing machine. A thief needs both, since the loader asks for every half.

No key is ever in the CI, whose workflows a test of `xtask` keeps free of
secrets.

## Sign a release

*Planned*, as `cargo xtask sign-release`, on a machine without a network:

1. Tag the commit. The CI builds the payload and publishes its
   `payload.sha512`.
2. On the signing machine, take the commit and its packages from the sources
   archive on a medium, and build the payload again, which needs a release
   build that can read the archive.
3. Compare the two sums. If they differ, nothing is signed: one of the two
   machines, or the build, is not to be trusted until the difference is explained.
4. Sign with the seed on the encrypted medium and with the hardware key, which
   asks for its PIN and a touch.
5. Publish the signature and the list of keys beside the payload.

## When something goes wrong

*Planned*, except for what the loader does with the release record and the list
of keys ([signed images](boot/loader.md#signed-images)).

- **A release has a flaw**: publish a newer one. If an attacker can use the
  flaw, raise the lowest version in the new release's record, so that the loader
  no longer starts the old one.
- **A release key is lost or stolen**: the root signs a new list that revokes it
  and names another. The list must reach a machine together with a release signed
  with the new key: once the loader has seen the list it starts nothing that the
  revoked key signed, not even the release already installed.
- **One holder of the root loses their part**: the other two are enough to go on
  signing lists of keys. Replacing the root itself is not designed yet: the
  loader carries it, and machines seal their secrets to it.
