//! The base's own services and drivers, on top of the [`adkos`] library that
//! every program uses.
//!
//! Attack: none, declares modules and re-exports, with no logic

#![no_std]
#![forbid(unsafe_code)]

#[macro_use]
extern crate alloc;

pub use adkos::*;

pub mod account;
pub mod account_answers;
pub mod account_desk;
pub mod account_line;
pub mod account_steps;
pub mod block;
pub mod block_queue;
pub mod boot_records;
pub mod checks;
pub mod chip;
pub mod client;
pub mod disk_parts;
pub mod dma_memory;
pub mod driver;
pub mod handles;
pub mod headers;
pub mod install;
pub mod install_steps;
pub mod keyboard_controller;
pub mod keys;
pub mod lending;
pub mod lent_files;
pub mod lent_item;
pub mod lent_sockets;
pub mod lent_time;
pub mod measure;
pub mod net_steps;
pub mod network_card;
pub mod network_client;
pub mod own_key;
pub mod prompt;
pub mod refusal;
pub mod report;
pub mod run_steps;
pub mod seal;
pub mod shell_loop;
pub mod storage;
pub mod terminal;
pub mod tpm;
pub mod tpm_chip;
pub mod vectors;
pub mod virtio;
pub mod volume_desk;
pub mod volume_mount;

/// The bytes of stack that a program has.
const STACK: usize = 128 << 10;
/// The words of it that [`then_wiped`] wipes.
const WIPED: usize = 12 << 10;
const _: () = assert!(WIPED * size_of::<u64>() == STACK / 4 * 3);

/// Does `work`, and then wipes three quarters of the stack of a program, which
/// leaves room for the buffers of its own loop: for each request of a service
/// that holds secrets.
pub fn then_wiped<T>(work: impl FnOnce() -> T) -> T {
    adkos_crypto::then_wiped::<WIPED, _>(work)
}

#[cfg(test)]
mod tests;
