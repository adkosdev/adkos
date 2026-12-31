# Audited code

Part of the [foundations](FOUNDATIONS.md).

The base uses proven code wherever it exists, in every part, not only in
cryptography. We do not write a part that a `no_std` crate meeting the rules
below already does, and a part we already wrote switches to such a crate.
Our code stays only where no such crate exists, where the part defines one of
our own formats, where it is the small trusted core that the kernel's proofs
will cover, or where the crate fails rules 2 to 4 below. Code
written and checked by one author is the riskiest code in a system, and the
costliest to keep working for decades. Code of ours that stays is the first
the paid human audit reads.

## Which crate is accepted

A crate compiled into an image must meet every rule below. A crate that misses
one is not used, and the part stays in our code.

1. **Assurance**, the first step that a crate for the part reaches:
   1. A formal proof of the code itself (as HACL\* and libcrux give), a
      public independent audit of the version used or a later diff of it,
      or a `safe-to-deploy` audit imported by `cargo vet` from one of the
      organizations in
      [what each tool covers](FOUNDATIONS.md#what-each-tool-covers).
   2. When no crate reaches step 1: a crate in wide use and actively
      maintained by a recognized organization of the Rust ecosystem
      (RustCrypto, rust-osdev, rustls, smoltcp-rs and the like: more than
      one maintainer, a security policy, a release or fix in the last year).
      It is exempted in `cargo vet` with the reason, the version used is
      read by us before it ships (above all its `unsafe` and what it does
      with input), and it passes the same official vectors, fuzz targets
      and timing tests our code did. It moves to step 1 when an audit
      appears.
   3. Our own code, only when no crate reaches step 2, or one that does
      fails rules 2 to 4, with the reason in [kept as ours](#kept-as-ours).
2. **No format changes.** It reads and writes exactly what our code did:
   official vectors and our existing tests pass before and after the switch,
   so no key, signature, sealed blob, disk, wire message or boot image
   changes. A switch that would change a format is asked of the project owner
   first.
3. **Fits the image.** `no_std`, without `alloc` where the loader or kernel
   uses it, builds for `x86_64-unknown-none` without SSE, default features off
   and only the portable backend unless a vector backend is checked too.
4. **Our checks still apply.** The timing tests run against a cryptographic
   crate as they ran against our code, and the fuzz targets, proofs and boot
   scenarios of the part it replaces keep running against it.
5. **Pinned and reviewed.** Only a version out on crates.io for seven days
   is chosen (`global-min-publish-age` in `.cargo/config.toml`, and the same
   wait for Dependabot), so a hijacked release is usually yanked before it
   reaches us. One version in `Cargo.lock`, accepted by
   `cargo deny`, with its `unsafe` counted in the trusted code it adds and its
   reason stated in the pull request that brings it. Each `cargo vet`
   exemption a step 2 crate needs is its own `[[exemptions.<crate>]]` entry in
   `supply-chain/config.toml`, which the supply chain row of
   [Known debt](debt.md#known-debt) points to without naming the crates.

Each crate sits behind the module of ours that used to hold the code, so the rest of the
base does not change when a crate is switched, and one that later loses its
footing can be replaced in one place.

## Building offline

A build script or a procedural macro runs on the machine that builds, so a
hostile one could download a payload or send out what it finds. In CI,
downloading and running are separate steps. `.github/scripts/fetch.sh`, with
the network, downloads every crate the lock files of the workspace, `fuzz/`
and `loom/` name, each checked against its SHA-256 there, and with
`advisories` cargo-deny's advisory database and crates.io index; it runs no
crate's code. Then `.github/scripts/offline.sh` runs `cargo xtask ci-fast`,
and in `ci-full` the scenarios, coverage, loom, timing, fuzz and mutants, in
namespaces of the runner's kernel: only the loopback interface, no process
of the runner in sight, a read-only system, an empty `/run` that hides the
local sockets that could still reach out (systemd-resolved's DNS, D-Bus,
Docker), a `/tmp` and shared memory of its own, the runner's own user with no supplementary
group and no way to gain privileges (so no `sudo`), only a short list of
environment variables, and `CARGO_NET_OFFLINE=true`, so cargo-deny reads the
database it was given. The checkout, `.git` included, and the home directory,
with the toolchains and the fetched crates, are copies whose changes are
thrown away when the command ends, so it cannot change what later steps run;
only the build directories, the fuzz corpus and the fuzz findings are kept.
`.github/scripts/offline-test.sh`, a step of `ci-fast`, checks this.

What it does not cover: the build can still send out what it finds through
its own output, which the job's log, artifacts and caches carry. `target/`
and the other directories that are kept stay writable, and the
steps that follow, the public API check (`cargo xtask semver`, which
resolves the newest compatible crate versions and compiles with the network)
and the lock's age check (`cargo xtask age`, which reads the lock files),
start from them. The KASAN, Miri (big-endian run included) and Kani jobs of `ci-full`, which build the
standard library or fetch their own tools, and the `nightly` and
`dependencies` workflows still compile with the network (see the Supply
chain row of [Known debt](debt.md#known-debt)). On a Linux machine,
`fetch.sh` (with `advisories` for `cargo xtask ci-fast`, whose cargo-deny
reads the database) and then `offline.sh cargo xtask …` build the same way;
Cargo's `--offline` alone only stops Cargo's own downloads, not a build
script's.

## Sources archive

Every crates.io package that a lock file of the workspace, `fuzz/` or `loom/`
has named in any commit of `main` is kept outside git, so that any commit of
`main` still builds if crates.io withdraws a version. On each change of a
lock file in `main`, the `sources` workflow downloads the original `.crate`
of each package not yet kept, checks it against the SHA-256 in the lock file,
and uploads it to the release `sources-<year>` (then `sources-<year>-2` and
so on, past GitHub's 1000 assets a release). The lock file's checksum vouches
for every byte, so the archive needs no signature of its own.

To build without crates.io, `.github/scripts/restore-sources.sh <directory>`
downloads from those releases every package the checkout's lock files name,
checks each against its lock file's SHA-256, and unpacks it. Then point Cargo
at that directory and pass `--offline` (or set `net.offline = true`):

```toml
# $CARGO_HOME/config.toml
[source.crates-io]
replace-with = "archive"

[source.archive]
directory = "/path/to/that/directory"
```

The KASAN build and Miri also compile the standard library with
`-Zbuild-std`, whose own crates.io dependencies (from the toolchain's
`library/Cargo.lock`) the archive does not keep yet.

## Inventory

Every part that does cryptography or parses untrusted input, and the other
parts a crate could take, with the crate and whether it does.
Each switch is one pull request, in the order of the first table: the code
that guards the most, or faces the most hostile input, first.

### Switched or to switch, in this order

| Part | Faces | Replacement | Assurance |
|------|-------|-------------|-----------|
| ML-DSA-65 and SHAKE (`libs/sign`), switched | images and key lists at boot | `libcrux-ml-dsa`, `libcrux-sha3` | arithmetic, NTT and encoding proved with hax and F\* ([libcrux](https://lib.rs/crates/libcrux-ml-dsa)); adds `unsafe` in `libcrux-secrets`, `libcrux-traits` and `libcrux-platform`; built for x86-64 that is the CPUID and `xgetbv` calls of `libcrux-platform` (`xgetbv` only once CPUID reports OSXSAVE), the 4 sites of `libcrux-traits` and 2 of `libcrux-secrets` (the volatile write that wipes secrets on drop, and a zeroed constant), the rest being for aarch64, behind a feature we leave off, or in tests, and verification takes about 68 KiB of stack, so kernel threads have 96 KiB |
| Ed25519 (`libs/sign`), switched | images and key lists at boot | `ed25519-dalek` 2.2, `curve25519-dalek` 4.1 | an earlier version [audited by Quarkslab](https://blog.quarkslab.com/security-audit-of-dalek-libraries.html), and the 4.1.0 to 4.1.3 changes reviewed by Zcash; widely used; built on its portable `serial` backend, which xtask checks, with strict verification; adds about 5 `unsafe` sites, and `sha2` for its own SHA-512, beside the one of the SHA row; both held on their line, `ed25519-dalek` 2 and `sha2` 0.10, until an auditor we import covers the next, and looked at again in March 2027 |
| ChaCha20 (kernel random pool), switched | every key drawn | `chacha20` 0.10.2, its generator (`rng` feature) without `cipher` | [reviewed by NCC Group](https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/) in 2020 with RustCrypto's ChaCha20-Poly1305; 0.10.0 audited by ISRG and the changes to 0.10.2 by Mozilla, both `safe-to-deploy` and imported by `cargo vet`, as are `rand_core` 0.10.1 and `cpufeatures` 0.3.1; built on its portable backend through `--cfg chacha20_backend="soft"`, which the kernel refuses to build without, so it adds no `unsafe` site (its `unsafe` is all in the SSE2 and AVX2 backends); the `cipher` feature would bring `cipher`, `inout`, `block-buffer` and `hybrid-array`, which have no such audit |
| SHA-256, SHA-384, SHA-512 (`libs/crypto`, `libs/sign`), switched | measured boot, TPM, tags | `libcrux-sha2` 0.0.11, `libcrux-hacl-rs` 0.0.8 | generated from HACL\* code proved in F\* correct, memory safe and free of secret-dependent timing; our modules call the generated streaming functions rather than the hand-written wrappers around them; portable code only, as these crates have no vector backend; adds no `unsafe` of its own, and wipes its working blocks through `libcrux-secrets` (counted with ML-DSA above), but not the hash state, which only the wrappers wipe on drop; `sha2` stays inside `ed25519-dalek` only, so the images hold two SHA-512s, as a proof outranks wide use |
| BLAKE2b (`libs/crypto`), switched | sealed `adkfs` tags | `libcrux-blake2` 0.0.11, on the same `libcrux-hacl-rs` 0.0.8 | generated from HACL\* code proved in F\* correct, memory safe and free of secret-dependent timing; the crate keeps the generated code private, so our module goes through its thin wrapper, whose errors (a digest length outside 1 to 64, an output shorter than the digest, a piece of 4 GiB or more, 2^64 bytes in all) our calls cannot reach, and stops rather than return a wrong tag if one ever came; portable code only, with no vector backend and no build script; adds no `unsafe` site; `blake2` has neither a proof nor an audit, and ships only inside Argon2id (below) |
| HMAC-SHA256, -384 and -512 (`libs/crypto`, and through it `libs/tpm`), switched | disk and volume keys, the volume and staging headers, TPM sessions | `libcrux-hmac` 0.0.11, its single-call functions over the generated code | generated from HACL\* code proved in F\* correct, memory safe and free of secret-dependent timing; our module joins the parts, calls the generated one-shot HMAC, not the crate's hand-written streaming wrapper, and wipes the joined copy with `libcrux-secrets`; no `unsafe` of its own; the TPM's own HMAC is gone |
| P-256 ECDH (`libs/crypto`, for the TPM's salted sessions), switched | the TPM's public key, read from its bus | `libcrux-p256` 0.0.11, through its ECDH interface | generated from HACL\* code proved in F\* correct, memory safe and free of secret-dependent timing; it refuses secrets outside `1..n` and points off the curve or with a coordinate not below the prime, as RFC 5903 and our tests check; no `unsafe` of its own. RustCrypto's `p256` was set aside: its audit covers neither ECDH nor the 64-bit code |
| X.509 chains of the TPM's endorsement key certificate (`libs/tpm`), new | the certificate and CAs a TPM, or a device on its bus, presents | `rustls-webpki` 0.103.17, `rustls-pki-types` 1.16.0 and `untrusted` 0.9.0, default features off, `alloc` on, with no cryptography backend of their own | the path builder rustls uses; `rustls-webpki` 0.103.16 was the first release that refuses distrusted intermediates (RUSTSEC-2026-0382); `cargo vet` passes both crates through adkos's trust in the rustls maintainers who publish them (`supply-chain/audits.toml`) and imports Mozilla's audit of `untrusted`; the only `unsafe` among them is one byte-array transmute in `rustls-pki-types`' IPv6 parser, which the chain check never calls. Their signatures are checked by the two rows below |
| ECDSA P-256 and RSA signature checks (`libs/crypto`, for the chain above), new | signatures on certificates a TPM presents | `libcrux-p256` 0.0.11, through its exposed HACL\* ECDSA functions; for RSA, the proved bignum exponentiation of `libcrux-hacl-rs` 0.0.8 | HACL\* code proved in F\* correct and memory safe. The RSA functions used are marked by libcrux as public but internal, so a version change is checked by our RSA vectors before it is taken. The PKCS #1 v1.5 padding around them is ours (below) |
| ECDSA P-384 and P-521 signature checks (`libs/crypto::unproven`, for the chain above), new, `no-iommu` and `unproven-tpm` only | signatures on certificates a TPM presents | `p384` 0.14.0 and `p521` 0.14.1 (RustCrypto), `ecdsa` feature only, default features off (the only one that gives verification, so the unused signing code of `rfc6979` and `hmac` is built too) | neither proved nor audited: field arithmetic generated by fiat-crypto, the curve and ECDSA layers hand-written; no crate with a proof or an audit covers these curves (`libcrux` and HACL\* stop at P-256 for ECDSA). Only public values go through it, so the constant-time issues of earlier `crypto-bigint` releases do not apply. `strict` never calls it; `no-iommu` and `unproven-tpm`, which state what they cannot prove, do, and reports the chain as unproven. It is built only with `adkos-crypto`'s `unproven` feature, which only `adkos-tpm` turns on, so of the images only `users` holds it, and `selftest`, which runs it in test mode only to report whether the TPM's EK certificate chains (the loader's target cannot build the new `sha2`). The 27 crates it brings are exempted in `cargo vet`, and `digest`, `sha2` and `signature` are built in two versions until `ed25519-dalek` moves to the new ones |
| Constant-time comparison of tags and TPM proofs (`libs/crypto`, `libs/tpm`, `libs/fs`), switched | the sealed blob, volume header, staging header and `adkfs` tags, and the TPM's HMAC proofs | `subtle` 2.6.1, `ConstantTimeEq`, without default features | audited `safe-to-deploy` through `cargo vet`'s imports, and already in the image through `curve25519-dalek`; 2 `unsafe` sites of its own; replaces our two hand-written comparisons, and the plain `==` on `adkfs` tags, with one |
| Wiping secrets from memory (`core`, `kernel`, `libs/adkos`, `libs/console`, `libs/crypto`, `user`), new | queued messages, typed lines, message buffers, console lines, Argon2id's work area and the keys it gives | `zeroize` 1.9.2, default features off, `alloc` on | the RustCrypto crate that most Rust cryptography uses to wipe secrets; 1.8.1 audited by Mozilla and the changes to 1.9.1 by Bytecode Alliance and Mozilla, all `safe-to-deploy` and imported by `cargo vet`; on x86-64 and aarch64, 1.9.2 wipes slices and flat values with one bulk fill followed by an `asm!` barrier that the compiler must treat as reading the memory, so it cannot drop the fill as a dead store (other targets keep volatile writes); adds about 15 `unsafe` sites, the fill, the barrier and the pointer and view casts they need; the changes from 1.9.1 were reviewed by a separate agent and recorded as an adkos audit in `supply-chain/audits.toml` |
| Reading the RSA modulus out of the platform key's certificate (`libs/secure-boot`), switched | the `PK` variable the firmware returns | `der` 0.8.3, no feature | 0.8.3 exempted in `cargo vet`, as the version the P-384 and P-521 checks already used, so one copy of `der` ships instead of two (the Bytecode Alliance audit covers 0.7, not 0.8); `#![deny(unsafe_code)]` with four `unsafe` newtype casts, it pulls in `const-oid` and `zeroize`, and only its borrowing readers and its `DateTime` are used, so it allocates nothing. Unlike 0.7 it accepts tag numbers above 30 in the application, context and private classes; the rebuild check below still refuses any certificate that is not the one expected. Its strict reader refuses what ours let through (lengths that are not the shortest, trailing bytes, tags it does not know, integers that are not the shortest) and reads lengths of three and four bytes, which ours refused; the key is still accepted only when the certificate made again around it is byte for byte the one read, and a modulus must have its top bit set, as before. The encoders that build the certificate and the Authenticode signature stay ours: every `der` encoder returns a `Result`, which would carry an error our inputs cannot reach through every builder; instead a test reads their certificate and signature back with `der` (tags and lengths) and each kind of value with its typed reader |
| Dates to seconds since 1970 and back (`libs/bootinfo`, `libs/shell`), to turn the firmware clock to UTC and show the dates of files | the date the firmware's `GetTime` returns, with its time zone, and the dates a disk holds | `der` 0.8.3, no feature | the copy above, for its `DateTime` alone, which refuses a date that is not real or outside 1970 to 9999; the loader already links the crate, and it allocates nothing |
| CRC-32 of GPT headers and entries (`libs/gpt`), switched | partition tables read from disk | `crc32fast` 1.5.6, default features off | 1.4.2 audited in full by Google for Chromium, `safe-to-deploy` and imported by `cargo vet`, and the changes to 1.5.6 reviewed by a separate agent and recorded as an adkos audit; replaces two hand-written copies of the same table-driven CRC; on the image and loader targets its PCLMULQDQ and aarch64 backends are not compiled, so only its portable slicing-by-16 code builds and it adds no `unsafe`; the same check values as before (`123456789` gives `cbf43926`), so no partition table changes |
| Unicode normalization form C of new file names (`libs/serve`), new | the last name of a path to make | `unicode-normalization` 0.1.26, default features off, and its `tinyvec` 1.13.3 | every release accepted by Mozilla through its wildcard audit of the crate's maintainer, who wrote or reviewed them all, and `tinyvec` (`#![forbid(unsafe_code)]`) audited by the Bytecode Alliance, Google and Mozilla, all `safe-to-deploy` and imported by `cargo vet`; the Bytecode Alliance and Mozilla also audited 0.1.19 and the changes to 0.1.22; between 0.1.22 and 0.1.26 we read the code changes, which move constructors and add traits, and the tables were made again for newer versions of Unicode; four `unsafe` sites, all in the arithmetic of Hangul syllables; the same answers as `icu_normalizer` 2.4.0 for every character and for six million random strings; adds 128 KiB to `files`, nearly all of it Unicode's tables; `icu_normalizer` was not chosen because it brings some twenty more crates for the same work |
| SLH-DSA-SHAKE-192s (`libs/sign`), switched | the root of trust's key lists, which the loader checks at boot | `slh-dsa` 0.2.0 (RustCrypto), default features off, `zeroize` on, no `alloc`, step 2 | no SLH-DSA code has a proof or a public audit and none is imported by `cargo vet`, so it is exempted with that reason, as are what it adds: `shake` 0.1.0, `keccak` 0.2.2, `sponge-cursor` 0.1.0, `pkcs8` 0.11.0 and `spki` 0.8.1 (`zerocopy` 0.8.27 is audited by Mozilla; `slh-dsa` derives byte views of its address structures with it, which puts its `unsafe` in the loader's trusted code); read before it shipped: `slh-dsa` has no `unsafe`, `shake`, `pkcs8` and `spki` forbid it, and the calls made never run `pkcs8` or `spki`; `sponge-cursor` has five sites (byte views of the Keccak state and two unchecked branches its constructor makes unreachable); `keccak`'s are NEON code that runs only when `cpufeatures` finds SHA3, which it never does without an operating system, so the images run its portable code; it hashes with RustCrypto's Keccak rather than the proved `libcrux-sha3` our code used; no input, key, signature or context that verification reads made it panic; it gives byte for byte the keys and signatures our code gave, every NIST ACVP case for SHAKE-192s with the external, pure interface passes (10 key generations, 14 signature checks, 7 deterministic signatures), and it verifies as fast; verifying needs about 60 KiB of stack in a release build, within the 128 KiB UEFI gives the loader |
| Argon2id (`libs/crypto`), switched | the disk and account passwords, and what they become | `argon2` 0.6.0 (RustCrypto), default features off, `zeroize` on, no `alloc`, step 2 | no public audit and no imported `cargo vet` audit, so it and the two crates it adds, `blake2` 0.11.0 and `base64ct` 1.8.3, are exempted with that reason; it hashes with RustCrypto's `blake2` rather than the proved `libcrux-blake2`; it builds on `digest` 0.11 and `cpufeatures` 0.3, already in the tree, so `cargo deny` finds no new second version; it adds eight `unsafe` sites of its own as built, six in its segment views of the work area (each access checks its bounds and its segment first) and two in its AVX2 dispatch, which `cpufeatures` never takes on targets without an operating system, and one in `blake2` (a byte view of its words); `base64ct`'s are reached only by parsing parameters from text, which we never do; our module hands it a work area of its own, reserved fallibly so a lack of memory still answers `NoMemory`, and wipes it with `zeroize` before freeing it, and a test watches the freed blocks; it gave the same bytes as our former code over 600 random cases and the real cost, and as the reference implementation (`argon2-cffi`) over 336 cases (memory 8 to 80 KiB, 1 to 3 passes, outputs of 4 bytes to 1 KiB), when it was switched; the reference vectors in our tests pass as before, so no disk key changes; it refuses what RFC 9106 refuses (less than 8 KiB, salts under 8 bytes, outputs under 4 bytes), which our callers never pass, as `BadCost` |
| AES-256 (`libs/crypto`) and AES-128-CFB for the TPM (`libs/tpm` through `libs/crypto`), switched | disk and sealed keys, TPM sessions | `aes` 0.8.4 and `cfb-mode` 0.8.2 (RustCrypto), step 2, default features off, `zeroize` on | no whole-version audit of `aes` exists (NCC Group's 2020 review predates its fixsliced code); the imported audits cover the changes from 0.7.5 to 0.8.4, so `cargo vet` exempts 0.7.5 as their base, and we read the portable code of 0.8.4; `cfb-mode` (`#![forbid(unsafe_code)]`) is exempted with that reason; `cipher` and `inout` are audited; the images, and the timing check, build with `--cfg aes_force_soft`, so only its fixsliced portable code is compiled, which indexes no table and takes no branch on key or data and has no `unsafe` site; it wipes its key schedules when they are dropped, which ours did not; FIPS 197 and OpenSSL vectors pass as before, and the TPM's CFB matches its definition over every length up to three blocks, so no disk key or TPM blob changes; our XTS stays over it ([kept as ours](#kept-as-ours)); both are held on 0.8, by Dependabot and by `supply-chain/held-back.txt`, as none of the auditors we import covers `aes` 0.9 or the `cipher` 0.5 it needs: until one does, or at once if a security advisory names 0.8, and looked at again in March 2027 |
| Devicetree (`kernel/src/devicetree.rs`), new | the blob the firmware describes the machine with, which the loader copies | `dtoolkit` 0.6.0 (Google), default features off, no `alloc`, step 2 | no public audit and none imported; exempted in `cargo vet`, read before it shipped: `#![deny(unsafe_code)]` but for raw-pointer constructors the kernel does not call, up-front validation with limits on size and nesting; the kernel's reader over it is fuzzed (`fuzz devicetree_blob`) |

### Kept as ours

Every source file of `libs/crypto` and `libs/sign`, and every other source
file that names a primitive in a function or type or uses a block cipher or
a cryptography crate directly, says in a `//! Crypto:` line of its header
whose cryptography it is: `wraps <crate>` for a thin layer over a crate its
package depends on, one of this repository or one this page names, and
`ours: <part>` for code written here, where `<part>` is the first cell of a
row below, or of a row above marked "to switch", up to its place in
parentheses. The `xtask` test `every_piece_of_cryptography_says_whose_it_is`
refuses a file without that line, a crate its package does not use or this
page does not name, and a part with no row. A primitive under a neutral name
is not found, so the review of each change still looks for one.

| Part | Why |
|------|-----|
| PKCS #1 v1.5 padding (`libs/crypto`) | no audited crate checks the padding: `libcrux-rsa` does PSS only, and RustCrypto's `rsa` has no imported audit. The check builds the one padding a signature may have and compares it whole, as RFC 8017 recommends, so it parses nothing; it is tested with valid and malformed signatures |
| EK certificate DER (`libs/tpm/src/genuine/der.rs`): the two integers of a signature and of an RSA key, the parts of a certificate, the TPM maker in its `subjectAltName`, and a name written again in `UTF8String` | `rustls-webpki` exposes none of these, and a DER crate such as `der` or `x509-cert` would add a second certificate parser and more crates to vet; the reader takes only shortest lengths of at most two bytes, fails closed on anything it cannot read, and is fuzzed (`ek_chain`) and tested with hand-written and generated certificates |
| Secure Boot DER (`libs/secure-boot`): the encoders of a certificate and an Authenticode signature | each writes one whole element from values the build already holds, and parses nothing; the one value read back, the RSA modulus, is read with `der`'s strict reader. The `der` crate's encoders need a type per structure, more lines than these encoders; the image tests check what they write |
| XTS mode (`libs/crypto`) | a few lines over AES-256, checked against OpenSSL; `xts-mode`, the one XTS crate, is kept by one person rather than an organization, so it does not reach step 2 |
| Sealing and HKDF (`libs/crypto`) | AES-256 in counter mode with an HMAC-SHA-512 tag over the nonce and the text, and HKDF over HMAC (RFC 5869), a few lines each over `libcrux-hmac`, which is checked against RFC 4231; the tag is compared in constant time with `subtle` |
| TPM key derivations (`libs/tpm`) | `KDFa` and `KDFe`, the key derivations of TPM 2.0 (part 1, section 11.4), a few lines each over HMAC-SHA-256 or HMAC-SHA-384 from `libs/crypto`; no `no_std` crate offers them apart from a whole TPM stack, which `tss-esapi` is not (below). A wrong derivation fails the TPM's own check of the session or credential it keys |
| Devicetree reader (`kernel/src/devicetree.rs`) | the kernel reads the root's cells, `/chosen/stdout-path`, `/aliases` and the status, `compatible` and first `reg` of the nodes under the root, in passes that only move forward and compare a name only as far as the one sought, so a hostile blob costs time linear in its size; `dtoolkit` (Google, two maintainers) has no security policy and four dependent crates, so it misses step 2, and its validation scanned a property's name each time it was named, which took minutes on a 2 MiB blob; `fdt` is kept by one person |
| Random pool (`kernel/src/random.rs`) | the sources are hashed into two SHA-512 pools, as in Fortuna, that key `chacha20`'s generator; the pools are a few lines over `libs/sign`'s SHA-512, and no `no_std` crate gathers the processor's and the TPM's entropy for a kernel |
| Hybrid signature (`libs/sign`) | the combiner that accepts a signature only when every algorithm in it verifies, a few lines over the crates above |
| adkfs tag tree (`libs/fs`) | part of our own format: keyed BLAKE2b tags from `libs/crypto` in a tree over the blocks |
| Ethernet, ARP, IPv4, ICMP, UDP, TCP, DHCP, DNS (`libs/net`), until roadmap item 16 | `smoltcp` reaches step 2 and replaces ours when the network stack is completed ([roadmap](roadmap.md) item 16), not before; it has no public audit, and it draws TCP initial sequence numbers from a generator seeded once per boot, which a peer that opens a few connections can predict (RFC 6528 asks for one secret-keyed number per connection), so the switch waits until they are keyed per connection, in the crate or in the thin layer of ours around it |
| ELF (`libs/elf`) | `object` reaches step 2 but needs `alloc`, which the loader does not have (rule 3) |
| VT escape sequences and UTF-8 (`libs/console`), to study | `vte` reaches step 2; it switches if it keeps what ours keeps: `utf8parse`, which it builds on, drops the byte that cuts a character short, which may be an escape or a newline |
| UEFI calls (`boot`), to study | `uefi` reaches step 2 (rust-osdev; Google audits it only `safe-to-run`); it switches if it fits the loader's size and adds no `unsafe` the loader does not have today |
| Fixed layouts in parsers (`libs/fs`, `libs/gpt`, `libs/acpi`, `libs/bootinfo`, `libs/initrd`, `libs/secure-boot`, `libs/tpm`, `libs/wire`), read through `libs/bytes` (`libs/initrd` reads octal text) | each is safe Rust under `#![forbid(unsafe_code)]` and reads field by field with bounds-checked slices, so a mistake is a wrong value, never memory unsafety; `libs/bytes` is about 150 lines, forbids `unsafe` and has Kani proofs of its range checks and byte orders; `zerocopy` 0.8.27 is audited, and `slh-dsa` already brings it into the loader, but reading through it would put its `unsafe` (about 380 sites in its source, without tests and SIMD code) behind every parser, and tried on `libs/gpt` it made the parser longer, 528 lines against 481 |
| Kernel core: page tables, IOMMU, interrupts, scheduler, system calls, handles (`core`, `kernel`, `libs/iommu`, `libs/pci`) | the small trusted core; Kani covers its handle table and frame allocator today, and Verus will prove more ([roadmap](roadmap.md) item 13); the `x86_64` crate reaches step 2 but would add `unsafe` to it and stand outside those proofs. Its pieces that do not hold the core's state switch where a crate covers them |
| Reading CPUID (`core/src/arch/x86_64`, `boot`) | `raw-cpuid` (step 1) decodes the common feature bits but not the ones the kernel most relies on: the speculation controls of leaf 7 (EDX, and EDX of subleaf 2) and of leaf `0x8000_0008`, and those of `0x8000_0021` for VERW, SBPB and SRSO, or the scan for KVM's leaves past `0x4000_0000`. The boot report and the mitigation choice also keep the raw registers, so that their decoders in `kernel` and `libs/report` take plain words and are tested on the host. What it would cover is a dozen feature bits and the brand, topology and frequency leaves, against about 5,700 lines of code added to the core |
| The kernel's spin lock (`core/src/sync/lock.rs`) | `lock_api` (step 2) supplies the wrapper and the guard around a lock we would still write: its `RawMutex` is ours to implement, so the atomic loop and the interrupt state (saved in the raw lock while held) stay ours, and the guard and its `Deref` and `Drop` would be replaced by about as many lines of `unsafe impl RawMutex`. The trait asks for a `const INIT`, which Loom's atomics cannot be built in, so the three Loom models could no longer compile the kernel's own file as they do now. `spin` (step 2) has no interrupt guard. The lock is 66 code lines |
| Drivers: virtio, NVMe, AHCI, xHCI, PS/2, display | the base ships only its own drivers ([capsules](capsules.md#drivers-as-capsules)); `virtio-drivers` is unaudited too |
| ACPI tables (`libs/acpi`), and the AML interpreter to come | our table parser has Kani proofs; `acpi` (rust-osdev) reaches step 2, and the AML interpreter ([roadmap](roadmap.md) item 19) uses it rather than a new one of ours |
| GPT (`libs/gpt`) | no `no_std` crate |
| FAT32 image writer (`xtask/src/fat.rs`) | a host tool that writes the ESP image from our own build tree and parses nothing; `fatfs`, the common crate, is kept by one person, so it does not reach step 2 |
| TPM commands (`libs/tpm`) | `tss-esapi` needs the C TPM stack and `std` |
| HID and USB descriptors (`libs/hid`) | no `no_std` USB-host HID crate that meets the bar |
| NVMe capabilities, completions and `IDENTIFY`, ATA `IDENTIFY DEVICE` (`libs/disk`) | no `no_std` crate reads them apart from a whole driver, and the base ships only its own drivers |
| `adkfs`, the wire format, the IDL and generated protocols, initrd, boot information | our own formats; the IDL generates the protocol code |
| Heap allocators (`libs/heap`, `core/src/heap.rs`) | about 160 and 140 lines; `linked_list_allocator` (rust-osdev) reaches step 2 but searches a list on every allocation, slower than our size classes, and `talc` is kept by one person |
| Shell and terminal | not a parser of hostile input beyond the VT sequences above |

TLS ([roadmap](roadmap.md) item 9) is not written by hand when it comes: it
uses `rustls`, [audited by Cure53](https://cure53.de/pentest-report_rustls.pdf), with hybrid key exchange
(X25519MLKEM768) only and a provider that meets these rules.
