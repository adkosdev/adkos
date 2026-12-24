//! The base's own services and drivers, on top of the [`adkos`] library that
//! every program uses.
//!
//! Attack: none, declares modules and re-exports, with no logic

#![allow(clippy::disallowed_methods, reason = "moving to adkos-bytes")]
#![expect(clippy::let_underscore_must_use, reason = "drops not yet reasoned")]
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub use adkos::*;

pub mod account;
pub mod account_line;
pub mod block;
pub mod checks;
pub mod driver;
pub mod headers;
pub mod install;
pub mod measure;
pub mod refusal;
pub mod report;
pub mod seal;
pub mod tpm;
pub mod virtio;

/// Does `work`, and then wipes three quarters of the 128 KiB of stack a
/// program has, which leaves room for the buffers of its own loop: for each
/// request of a service that holds secrets.
pub fn then_wiped<T>(work: impl FnOnce() -> T) -> T {
    adkos_crypto::then_wiped::<{ 12 * 1024 }, _>(work)
}

#[cfg(test)]
mod tests;
