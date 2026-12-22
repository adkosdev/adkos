#![allow(clippy::disallowed_methods, reason = "moving to adkos-bytes")]
//! What the system services answer, without system calls: each module takes
//! a decoded request and the service's state and returns the answer, which
//! the service then sends. Kept apart so that host tests and the IDL-guided
//! fuzzers in `fuzz/` drive the same code the services run.
//!
//! Attack: none, declares modules and re-exports, with no logic
#![no_std]
#![forbid(unsafe_code)]

#[expect(
    unused_imports,
    reason = "`vec!` is for cargo-mutants, which replaces a body that returns a `Vec` with one"
)]
#[macro_use]
extern crate alloc;

pub mod block;
pub mod file;
pub mod socket;

#[cfg(test)]
mod tests;
