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
pub mod block_queue;
pub mod channels;
pub mod directory;
pub mod internet;
mod names;
pub mod network;
pub mod network_queue;
pub mod open_file;
pub mod regions;
pub mod resolver;
pub mod sealed;
pub mod socket;
pub mod tcp;
pub mod time;
pub mod udp;

/// The date of a change when nobody tells the time.
pub const NO_DATE: u64 = 0;

#[cfg(test)]
mod block_queue_tests;
#[cfg(test)]
mod directory_tests;
#[cfg(test)]
mod internet_tests;
#[cfg(test)]
mod network_queue_tests;
#[cfg(test)]
mod network_tests;
#[cfg(test)]
mod open_file_tests;
#[cfg(test)]
mod outgoing_tests;
#[cfg(test)]
mod resolver_tests;
#[cfg(test)]
mod sealed_tests;
#[cfg(test)]
mod tcp_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod time_tests;
