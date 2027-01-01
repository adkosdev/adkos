# adkos

A capability-based microkernel operating system, designed from scratch in Rust.

I have wanted to build my own operating system since I was a kid. It was always
too big for me; with AI, I finally am. More at [adkos.dev](https://adkos.dev).

> **Almost all of adkos was written by large language models**: its code, tests
> and documentation. Read [Why adkos](#why-adkos) before relying on any of it.

adkos keeps the kernel small and runs drivers and services as isolated user
programs. A process can only touch what it was explicitly handed, and a crash
in a driver takes down that driver, not the system.

adkos is a base to build on. It aims to provide the kernel, stable versioned
interfaces for every class of device and service, and a driver for every open,
documented hardware standard; today it has the kernel, the system protocols at
the unstable API level 0 and the drivers needed to boot, store, connect and
test it ([roadmap](docs/roadmap.md#roadmap)). Apps, services, a desktop and the drivers for one
vendor's chips are built on top as ordinary isolated programs, without changing
the kernel.

adkos has four pillars, which are our goals rather than promises: security,
so that nobody has to know how it works to stay safe; privacy, so that each
person's data is readable only by them, with no telemetry and no dependence on
any company; stability, so that nothing built on top can bring the base down
or weaken it; and performance, using modern techniques without the bottlenecks
of older systems. Making it easy for any developer to build on adkos serves those
pillars. What holds today is in the [guarantees](docs/guarantees.md), and every
gap is listed as [known debt](docs/debt.md)
([vision](docs/FOUNDATIONS.md#vision)).

## Help in ten minutes

adkos is an open experiment: can language models write a kernel that holds up?
The best way to find out is for people to try to break it.

- **Try it:** build and boot it in QEMU and tell us what got in the way
  ([issue 410](https://github.com/adkosdev/adkos/issues/410)).
- **Pick a first task:** issues labelled
  [good first issue](https://github.com/adkosdev/adkos/labels/good%20first%20issue)
  are small and self-contained, such as a fuzz target for one parser.
- **Review and attack:** read one crate and report what is wrong with it
  ([help wanted](https://github.com/adkosdev/adkos/labels/help%20wanted)).
- **Ask or propose:** [Discussions](https://github.com/adkosdev/adkos/discussions).

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## Principles

- **Capabilities, not ambient authority.** Every resource is reached through a
  handle with audited rights. Handles travel over channels like any other data,
  and a copy can carry fewer rights and an expiry.
- **No root.** There is no all-powerful user and no global namespace. Each
  process sees only what it was granted; administration is a time-limited,
  audited capability.
- **Rust, with `unsafe` fenced in.** `unsafe` code lives in a few small,
  audited places, and every block carries a `// SAFETY:` comment.
- **Verified where it matters.** The pieces that guard isolation (handle rights,
  rings, parsers) are checked with Kani proofs, fuzzing, Miri, Loom,
  sanitizers and mutation testing.
- **Post-quantum only.** Every secret, signature and key exchange must stay
  safe against a quantum computer: classical public-key cryptography may
  appear only combined with a post-quantum scheme, and symmetric keys are 256
  bits. This is the rule, not yet the whole of today's code: the TPM's unseal
  session is salted with classical P-256, as TPM 2.0 offers nothing else, a
  TPM without AES-256 or SHA-384 falls back to AES-128 or SHA-256, and sealed
  volumes still carry 128-bit tags until their final format. What the TPM
  forces is never the only guard, and every gap is listed as known debt with
  the stage that closes it.
- **Solidity before features.** Every shortcut and fixed limit is recorded as
  known debt; critical entries are closed before new features are added, and
  the rest carry the stage of the roadmap that removes them.

The design starts in [docs/FOUNDATIONS.md](docs/FOUNDATIONS.md), with the
[architecture decisions](docs/architecture.md), the [known debt](docs/debt.md)
and the [roadmap](docs/roadmap.md) in their own files.

## Status

adkos boots on `x86_64` through its own UEFI loader, with signed, measured boot.
It runs a preemptive SMP scheduler, a randomised kernel image, user processes
in their own randomised address spaces, and user-space drivers for display,
input (PS/2, USB keyboard, and serial in test mode), storage (virtio, AHCI, NVMe) and
networking, each confined by the IOMMU (Intel VT-d or AMD-Vi). On top come its
own journaled file system, TCP/IP stack, users encrypted with keys sealed in
the TPM, and a small shell.

Its hardware minimums are 64-bit UEFI, an IOMMU, a TPM 2.0 and current CPU
microcode ([hardware target](docs/FOUNDATIONS.md#hardware-target)). Without an
IOMMU no driver gets DMA, so disks, network and USB do not work, unless the
disk was installed in the `no-iommu` mode, which is always shown as not
secure; without a TPM
the disk still opens with its password alone, until roadmap item 11 refuses it.

A normal boot in the default `strict` mode keeps every security rule with no
exception, even if that leaves some hardware unused; the `no-iommu` install
mode ([modes](docs/installer.md#modes)) drops the IOMMU alone, and the
`unproven-tpm` mode keeps it but takes a TPM that cannot prove it is genuine,
such as Intel's before its 11th generation; both say so. The `selftest` boot option is test mode, for diagnosis
only: it warns that it is not secure, opens no disk or account, relaxes the DMA
rules to run on more machines and reports which devices needed it
([self-test](docs/boot/self-test.md#self-test)).

It is early work. It has booted in QEMU and on three physical machines (a
laptop, a tower and a mini PC), with screen and keyboard; on all three test
mode passes its six checks and saves the report to a USB stick. It still carries the
limits listed under [Known debt](docs/debt.md#known-debt). See the
[roadmap](docs/roadmap.md#roadmap) for what is done and what comes next.

## Why adkos

adkos is a personal project, with no commercial goal and no plan beyond making
it real.

- **A toy BASIC.** I started programming very young, on a VTech PC Prestige, a
  toy "computer" with a kind of BASIC.
- **A 386.** I kept learning, but an operating system of my own was something
  else: too big for what I could do alone.
- **Today, adkos.** With AI I can build the system I have in my head, held to
  the standard of a real one, not a demo.

Along the way it shows how far LLMs can go with real, complex software. An
operating system is a hard test, because mistakes in memory management,
concurrency or isolation do not stay hidden for long.

- **The code is written mostly by LLMs**, through small pull requests with one
  goal each, and I have not checked every line by hand.
- **Every pull request is reviewed** before it merges, and the debt it adds is
  fixed or recorded ([quality and verification](docs/FOUNDATIONS.md#quality-and-verification)).
- **Tools check what review cannot.** Every change goes through the tests,
  boot scenarios in QEMU, Clippy, Miri, Loom, fuzzing and Kani proofs, and every
  night through longer fuzzing, sanitizers and mutation testing; [what each tool covers](docs/FOUNDATIONS.md#what-each-tool-covers),
  and what it does not, is listed. They catch many mistakes, but not all.

What that means for you:

- **It has never had an external audit.** The security design is real, but
  nobody outside the project has reviewed it. Do not use adkos to protect
  anything that matters.
- **It has been tried on little hardware.** Mostly QEMU and three physical
  machines.
- **Its debt is public.** Known shortcuts and limits are listed in
  [Known debt](docs/debt.md#known-debt), and the list is kept current.

Bug reports are welcome, especially security ones. So is criticism of the
code: finding out where LLM-written code falls short is part of the point.

## How it got here

adkos was built in public pull requests, each one ending with a review:

1. **Phases 1 to 27** ([#1](https://github.com/adkosdev/adkos/pull/1) to
   [#39](https://github.com/adkosdev/adkos/pull/39)): our own UEFI loader,
   memory, SMP, a preemptive scheduler, user mode with handles, drivers in user
   space, `adkfs`, TCP/IP, VT-d, NVMe and AHCI.
2. **Security and direction** (#40 to #69): signed and measured boot, users
   encrypted with the TPM, the powerbox, the native app model, the first Kani
   proofs, and the rule of solidity before features.
3. **Going public** (#70 to #79): the quality tools and CI tiers, this README
   and an open repository. The git history starts at #70; earlier work is in
   the [closed pull requests](https://github.com/adkosdev/adkos/pulls?q=is%3Apr+is%3Aclosed).
4. **Hardening and the base** (#76 onwards, overlapping the end of step 3): the known debt paid phase by
   phase (quotas lent as capabilities, queued system calls, rings and lanes,
   large pages, IOMMU and KASLR), then the IDL that every system protocol is
   moving to.

## Build and run

You need `rustup` (the toolchain is pinned in `rust-toolchain.toml` and
installed automatically), QEMU and OVMF.

```sh
sudo apt install qemu-system-x86 ovmf swtpm swtpm-tools xz-utils   # Debian, Ubuntu
brew install qemu swtpm xz                                         # macOS, ships OVMF

cargo xtask build   # loader and kernel into target/esp/debug
cargo xtask run     # boot in QEMU on the host CPU: the terminal in a window, the serial console here (Ctrl-A X quits)
cargo xtask test    # host unit tests, then boot scenarios in QEMU
cargo xtask scenarios boots_without_acpi   # one boot scenario alone, by its name
cargo xtask chaos --seed 7                 # eight boots on machines drawn from the seed (CPUs, memory, CPU model, and a reset, a power cut, a second cut while the disk recovers, a stop of up to 30 s, a slow disk, a disk taken out, one that fills up, rotten bits or a failing sector or flush on it, rotten bits in the system it boots, the network cable out, a network that loses, doubles and reorders packets, the TPM lost or answering errors while the disk is made, power cuts at drawn places of a run of file changes or of a first setup, a boot, a new seal, a new disk password, a newer release or another account, less memory than the system is built for, or one page of memory refused once)
cargo xtask bench net                      # measure the network against the system's echo: round trips, transactions, throughput
```

A boot of `chaos` that fails keeps what it printed in
`target/chaos/failed-seed-<seed>.txt`. The files stay until they are removed,
so a loop of runs keeps every failure it met. A seed that found a failure is
kept as `xtask/chaos-seeds/<seed>.txt`, whose first line is the machine it
drew or a plainer one that fails alike. Each kind of machine has at least one
there, failed or not; `cargo xtask chaos --kept --release`
boots each of those machines again, even once later changes make the seed draw
another, and so do `ci-full`, also under KASAN, and the nightly.
`cargo xtask chaos --seed <n> --shrink` looks for a plainer machine that fails
with the same error, booting each eight times or as many as `--boots` says, and
prints the line to keep. A reset stops the machine and reads its console up to a mark written behind
QEMU's output before the new boot starts, so no line of the old boot reaches
the new boot's checks, however late a busy host delivers it. A wait for the
machine's output that runs out says whether QEMU runs it, where its first CPU
is and how often it was reset. The firmware's time does not count in a boot's:
the boot's time starts again when the firmware starts the loader. Before that,
a wait that runs out starts again if the firmware changed its variable store
since the last one, unless the machine was reset or QEMU has written four times
what rewriting the whole store costs (Linux only, which counts what a process
writes): after a reset in the middle of a variable write OVMF rewrites it,
which takes minutes on QEMU's emulated flash when the host is busy. A wait that
runs out before the loader's first line also says how much QEMU wrote.

Add `--release` to `build`, `run`, `test`, `chaos` or `bench` for an optimised build. If OVMF is
somewhere unusual, set `ADKOS_OVMF_CODE` and `ADKOS_OVMF_VARS`. Without
swtpm and its `swtpm_setup` the TPM scenarios are skipped, without `xz` the
one of a firmware update is, before QEMU 10.1 the AMD-Vi DMA
scenario is, and so is a scenario that needs a CPU feature the host lacks. In CI
(where `CI` is set), or with `ADKOS_REQUIRE_TOOLS=1`, every skipped scenario fails
the run instead. Without KVM half as many scenarios run at once, so that the
emulated guests do not wait for the host. Run
`cargo xtask` with no command to list them all, including `lint`, `verify`
(Kani), `deny`, `unused`, `vet`, `miri`, `loom`, `secret-flow`, `timing`, `sanitize`, `kasan`, `coverage`, `fuzz`, `mutants`,
`semver` and `report` (compares two test mode reports); `build --kasan` and `run --kasan` build or boot the kernel under KASAN.

## Continuous integration

CI runs in three tiers on GitHub-hosted runners, described in
[docs/runner.md](docs/runner.md).

| Tier      | When                                   | What it runs                                                      |
|-----------|----------------------------------------|-------------------------------------------------------------------|
| `ci-fast` | every pull request and the merge queue | no conflict markers or hidden characters left in, two clocks compared only through paired readings, no code compiled from a file other than a tracked `.rs` one (`#[path]`, `include!`, assembly outside the architecture layers, crate targets), modules named like test code (`tests`, `fuzz`, `proofs`, `arbitrary`) compiled only for what their name says, generated protocol code, size budget, guarantees tied to tests, limits tied to extreme tests, lint and documentation, dependency checks, host unit tests, public API check (`semver`), tests of the contribution gate |
| `ci-full` | the merge queue and every night (timing only at night); pull requests run only its boot scenarios (two again under KASAN), the kept chaos seeds, also under KASAN, short fuzzing, mutants of the changed lines, Miri and Kani over the packages they reach and the secret-flow check when they touch the primitives | boot scenarios, the kept chaos seeds, both again under KASAN, coverage, Miri, Loom, the secret-flow check, timing, short fuzzing, Kani and, on pull requests and in the queue, mutants of the changed lines, as parallel jobs (none when a pull request changes only Markdown) |
| `nightly` | every night                            | long fuzzing, long property tests, ASan and TSan on host tests, boot scenarios under KASAN, mutation testing, limits pushed far over and doubled in the code |

Both `ci-fast` and `ci-full` must pass before a pull request is merged; the
merge queue runs them in full on the pull request applied on top of `main`
and the entries ahead of it, with `semver` against the entry ahead.

GitHub's code scanning (CodeQL, default setup) also analyses the Rust code and
the workflows on every pull request and every week. `.github/codeql/config.yml`
leaves the test files out of it: their published test vectors read as
hard-coded keys. `.github/codeql/extensions` tells it that a secret made with
`Secret::unfilled` is zeros about to be overwritten, not a hard-coded key; a
buffer of zeros made any other way and used as a key is still reported.

Each tier is a single command, `cargo xtask <tier>`, plus `cargo xtask semver`
on pull requests and in the merge queue, `node --test .github/scripts/*.test.mjs` for the
contribution gate and `cargo xtask mutants --in-diff <diff>` for the pull requests' and merge queue's
mutants, so any run can be reproduced locally. The gate itself,
`contribution-gate`, closes a pull request from outside the project that
misses the minimum in [CONTRIBUTING.md](CONTRIBUTING.md).

## Repository

```
boot/     UEFI loader
core/     unsafe core: architecture, memory, interrupts, IOMMU; builds the kernel image
kernel/   safe kernel: objects, handles, scheduler, IPC
user/     the base's user programs: drivers, services, shell
libs/     shared no_std crates (adkos, abi, acpi, iommu, fs, net, crypto, wire, protocols, serve, ...)
idl/      every system protocol in the IDL, and their identifiers
xtask/    build, run in QEMU, tests, boot scenarios and the IDL generator
docs/     design and guides
```

Further reading: [boot](docs/boot.md), [writing a program](docs/programs.md),
[the shell](docs/shell.md), [protocols and the wire format](docs/wire.md),
[updates](docs/updates.md), [releases](docs/releases.md), [the terminal](docs/terminal.md), [windows](docs/surfaces.md), [accessibility](docs/accessibility.md), [starting programs](docs/launch.md), [files](docs/files.md), [the network](docs/network.md), [the time](docs/time.md), [the log](docs/log.md), [Secure Boot](docs/secure-boot.md), [installer](docs/installer.md), [the final volume](docs/volume.md), [TPM hardening](docs/tpm.md), [capsules and profiles](docs/capsules.md),
[device authority](docs/authority.md), [audited code](docs/dependencies.md),
[developing for adkos](docs/developers.md) and [names and versions](docs/naming.md).

## License

[Apache License, Version 2.0](LICENSE). Anyone may use, change and
redistribute adkos, in open or closed products, as long as they keep the
licence and the [NOTICE](NOTICE) file, which names the author and the sponsors
who make the project possible, and mark the files they change. The licence
grants no rights to the name "adkos" (section 6).

The crates for developers, `adkos`, `adkos-abi`, `adkos-bytes`, `adkos-wire`
and `adkos-protocols`, and the `adkos-heap` and `adkos-ring` they build on, are
under `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT) or [LICENSE](LICENSE)), as
is usual for Rust crates, so programs built on them can take either licence.

The terminal font in `libs/console` is a bitmap rendering of IBM Plex Mono,
under the SIL Open Font License 1.1
([FONT-LICENSE.txt](libs/console/FONT-LICENSE.txt)). The cryptographic crates
compiled into the images keep their own licences: Apache-2.0 for `libcrux`,
BSD-3-Clause for `curve25519-dalek`, `ed25519-dalek` and `subtle`, and ISC for
`rustls-webpki` and `untrusted`, in [LICENSES](LICENSES). So do the Unicode
tables of `unicode-normalization`, under Unicode-3.0, and two lists in
`libs/vault`: the common passwords, from `zxcvbn` under MIT, and the words of the
device phrase, from BIP39 under MIT.
