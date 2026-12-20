# Guarantees and their tests

Part of the [foundations](FOUNDATIONS.md). Each guarantee is an entry, one
file in [`guarantees/`](guarantees/) named after its heading. Every bullet of
the [security model](FOUNDATIONS.md#security-model) links to one entry, and
each entry lists its claims with the tests that show them. `cargo xtask
guarantees`, part of `ci-fast`, finds the entries by itself and fails when a
bullet links to no entry, an entry is linked from no bullet, a file is not
named after its heading, a test named in an entry does not exist, or a claim
names no test without saying why. A new guarantee is a new file.

A test is named in one of three ways:

- `path::function`: a host unit test (`#[test]`, property tests included) or
  a Kani proof (`#[kani::proof]`) in that file, or a check function of
  `xtask/src/scenarios.rs` that a boot scenario runs;
- `scenario name`: a boot scenario in QEMU, from `xtask/src/scenarios.rs`;
- `fuzz name`: a fuzz target in `fuzz/fuzz_targets/`.

A claim with no test starts with `Planned:` and links to the roadmap or to
its row of [Known debt](debt.md#known-debt), or with `Not tested:` and links
to its row of Known debt. An entry needs at least one tested claim, unless
every claim in it is planned. Where the tests run (`ci-fast`, `ci-full`,
`nightly`) is in [what each tool covers](FOUNDATIONS.md#what-each-tool-covers).

Every boot scenario that starts the base (`scenario boots_to_kernel_with_128_mib`
and the others that call `xtask/src/scenarios.rs::boots_with`) also runs the
kernel's own checks of user mode and the shell's commands, so a claim names
the shared check once instead of every scenario.
