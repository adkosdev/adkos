#![allow(clippy::disallowed_methods, reason = "moving to adkos-bytes")]
//! What the system services answer, without system calls: each module takes
//! a decoded request and the service's state and returns the answer, which
//! the service then sends. Kept apart so that host tests and the IDL-guided
//! fuzzers in `fuzz/` drive the same code the services run.
//!
//! Attack: none, declares modules and re-exports, with no logic
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod block;
pub mod file;
pub mod socket;

/// The wire format fills a message the kernel carries whole, never more.
const _: () = assert!(adkos_wire::MAX_MESSAGE == adkos_abi::MAX_MESSAGE);

#[cfg(test)]
mod tests;
