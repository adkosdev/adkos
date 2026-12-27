# Mutants without doctests

Mutants: cargo-nextest runs the tests of each mutant and runs no doctests, so a mutant that only a doctest catches counts as missed; today the only doctests of the kernel and the libraries are those of `libs/crypto/src/secret.rs`.

- Class: Minor
- Why: Stopping at the first failing test needs one process per test, which cargo-nextest gives and `cargo test` does not; without it every kernel mutant waited for the kernel fuzzer and the night did not fit
- Stage: When cargo-mutants runs doctests beside cargo-nextest, or a change to that file meets a mutant only its doctests catch
