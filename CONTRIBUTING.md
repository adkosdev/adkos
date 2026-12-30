# Contributing

adkos is a personal project built with LLMs (see
[Why adkos](README.md#why-adkos)). Most of the code is written by models, so the
most useful contributions are the ones that test how well that works:

- **Bug reports**, above all crashes, isolation breaks and security issues
  (report security issues privately, see [SECURITY.md](SECURITY.md)).
- **Review and criticism** of existing code and design.
- **Small, focused pull requests.** Larger changes are best discussed in an
  issue first, since they must fit [the design](docs/FOUNDATIONS.md).

## Where to start

- Issues labelled
  [good first issue](https://github.com/adkosdev/adkos/labels/good%20first%20issue)
  need no kernel knowledge: a fuzz target, a host test, a fresh build report.
- Issues labelled
  [help wanted](https://github.com/adkosdev/adkos/labels/help%20wanted)
  ask for review and attacks on existing code.
- Say on the issue that you are taking it, so two people do not do the same
  work. Questions and ideas go to
  [Discussions](https://github.com/adkosdev/adkos/discussions).

## Before opening a pull request

```sh
cargo xtask ci-fast   # check of the generated protocol code, size budget, lint and documentation, host unit tests and, last, the dependency checks (they need cargo-deny, cargo-machete and cargo-vet, and fail without them)
cargo xtask test      # also boots the scenarios in QEMU
cargo xtask size --since origin/main   # what the change adds to the kernel's and the programs' lines and the unsafe sites
```

A change that adds kernel lines says why in a line `Size: <why>`, one that
adds lines to the programs of `user/src/bin` in a line `Programs: <why>`, and
one that adds `unsafe` sites in a line `Unsafe: <why>`, in the body of one of its
commit messages (not the subject); nothing else has to change for it. `ci-fast` checks this only
when `ADKOS_SIZE_SINCE` names the base, as CI does.

Follow the rules in [docs/FOUNDATIONS.md](docs/FOUNDATIONS.md):

- One goal per pull request, kept small, with its own documentation updated.
- Code a person can follow: clear names, short functions, a simple structure
  and no needless tricks. Comments only for documentation (`///`, `//!`) and
  `// SAFETY:`.
- `unsafe` only in the fenced crates and always with a `// SAFETY:` comment.
- Tests for every change. All new code that reads outside input or writes to
  disk lands with an automatic attack, named in the file's own
  `//! Attack:` line (see `xtask/src/attack_map.rs`): the fuzz target and
  the power-cut test are written with the first line of the piece, not
  after it. A new parser of untrusted input brings its fuzz target in
  `fuzz/fuzz_targets/`, its `[[bin]]` in `fuzz/Cargo.toml` in name order,
  and some seeds in `fuzz/seeds/<target>/`; `cargo xtask fuzz` finds the
  target on its own;
  a crash the fuzzer finds is minimized (`cargo fuzz tmin`) and saved in
  `fuzz/regressions/<target>/` by the pull request that fixes it.
- No new fixed limit, shortcut or temporary code without its file in
  `docs/debt/`, a row of [Known debt](docs/debt.md#known-debt) that gives the
  reason and the stage that removes it.
- Post-quantum cryptography only: classical public-key algorithms never
  protect anything alone, keys are 256 bits and new hashes at least 384.
- A new external crate is proposed in an issue first: say what it does, why
  no crate already used does it, and link its repository. The project checks
  that it is the real crate and not a look-alike name, how long it has been
  published, who maintains it and its audits, and adds it itself.
  Inside the project, a new external crate or version needs an imported audit, a
  trusted publisher, an audit of ours of what changed since an audited version
  (`cargo vet certify`), or an exemption with its reason in its workspace's
  `supply-chain/config.toml`; one compiled into an image gets an exemption only
  by step 2 of [audited code](docs/dependencies.md).
  The audits imported from other organizations are kept, without their
  authors' email addresses, in `supply-chain/imports.lock`, so `cargo xtask vet`
  needs no network; `cargo xtask vet --update` fetches them again, which a
  pull request that adds or bumps a crate runs to see new audits and revocations.
  A crate whose code runs on the build host (a build script, a procedural
  macro, a build dependency, or what those depend on) is also added to
  `supply-chain/build-time.txt` with what that code does.
  A crate compiled into an image must meet the rules of
  [audited code](docs/dependencies.md), and is preferred to writing the same
  work by hand.

- No private details of any machine or person: local paths, host or device
  names, IP addresses, user names, email addresses, tokens or keys.
- Work that fits [the roadmap](docs/roadmap.md). adkos is a base for others to
  build on, so applications, desktops and vendor drivers belong in capsules
  outside it.

Pull requests are squash-merged: the title becomes the commit's title, and
every commit message, sign-offs included, its body.

## A person signs off every commit

Using an LLM is expected here, not a problem. Say in the description which
parts it wrote. But a person always answers for the code. When you send a
change from outside the project, that is you: you have read all of it, you
understand it, and you may submit it under the project's licence.

The project's own changes are mostly written by LLMs under the direction of the
maintainer, who answers for them, and an agent that took no part in writing
the code audits each one before it is merged.

Whoever answers for a change signs it off under the
[Developer Certificate of Origin](https://developercertificate.org/). From
outside the project, every commit ends with a `Signed-off-by` line with your
real name and the same address as the commit's author.

```sh
git commit -s                   # adds: Signed-off-by: Your Name <you@example.org>
git rebase --signoff origin/main  # signs off commits you already made
```

A sign-off from a bot or a coding assistant's address does not count. A pull
request from outside the project with a commit that is not signed off this
way, merges included, is closed automatically (see below), so bring your
branch up to date with `git rebase --signoff` rather than GitHub's "Update
branch" button, whose merge commit carries no sign-off. In the project's own
pull requests, `ci-fast` checks that at least one commit carries a person's
sign-off; the project signs them off as its maintainer.

## How contributions are triaged

The project is run by one person, so contributions are filtered before anyone
reads them in full.

- Within about 15 minutes, a pull request from outside the project is closed
  automatically, with a comment that says why, when its "What and why"
  section is missing or shorter than 40 characters, when it changes more than
  500 lines or 50 files, when it has more than 250 commits, when a commit is
  not signed off by its author, or
  when it changes what decides how the code is checked, built or which crates
  it trusts: `.github/`, `xtask/`, any `.cargo/` or `supply-chain/`
  directory, `Cargo.toml`, `Cargo.lock`, build script, linker script,
  `rust-toolchain` or `deny`, `clippy` or `rustfmt` settings, `.config/`,
  any `.gitattributes`, and the documents the checks read
  (`docs/FOUNDATIONS.md`, `docs/guarantees.md`, `docs/guarantees/`,
  `docs/limits.md`, `docs/naming.md`). Split it, or open an issue first;
  when your change needs one of these, such as a row in
  `xtask/src/attack_map.rs` or `docs/limits.md`, say so in the issue and the
  project adds it. Drafts are checked once they are marked ready.
- Pull requests and issues are then reviewed every few hours. Those that add
  nothing to the code or the design, such as cosmetic churn, untested changes,
  work outside the roadmap, or reports without a way to reproduce them, are
  closed with a short note. The rest go to the maintainer, who decides.
- A pull request whose checks still fail a week after it was opened is closed.

By contributing you agree that your work is released under the
[Apache License, Version 2.0](LICENSE), and, in the crates for developers that
declare `MIT OR Apache-2.0` in their `Cargo.toml`, under both licences.
