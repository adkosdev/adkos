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
pub mod block;
pub mod checks;
pub mod driver;
pub mod install;
pub mod measure;
pub mod report;
pub mod tpm;
pub mod virtio;

/// How much of its stack a service that holds secrets wipes after each
/// request: three quarters of the 128 KiB it has, which leaves room for the
/// buffers of its own loop.
pub const WORKED_STACK: usize = 96 * 1024;

#[cfg(test)]
mod tests;
