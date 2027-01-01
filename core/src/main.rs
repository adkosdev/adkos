//! The kernel image: the architecture layer and the start of the kernel on each architecture.
//!
//! Attack: none, declares modules and re-exports, with no logic

#![no_std]
#![no_main]
#![cfg_attr(kasan, feature(sanitize))]
#![cfg_attr(
    target_arch = "x86_64",
    expect(
        clippy::cast_possible_truncation,
        reason = "adkos only targets 64-bit CPUs"
    )
)]

extern crate alloc;

mod arch;
#[cfg(target_arch = "aarch64")]
mod board;
mod boot_info;
#[cfg(target_arch = "x86_64")]
mod console;
#[cfg(target_arch = "x86_64")]
mod entropy;
#[cfg(target_arch = "x86_64")]
mod fadt;
#[cfg(target_arch = "x86_64")]
mod heap;
#[cfg(target_arch = "x86_64")]
mod iommu;
#[cfg(kasan)]
#[sanitize(address = "off")]
mod kasan;
#[cfg(target_arch = "x86_64")]
mod log;
#[cfg(target_arch = "x86_64")]
mod pc;
#[cfg(target_arch = "x86_64")]
mod pci;
mod registers;
#[cfg(target_arch = "x86_64")]
mod scheduler;
#[cfg(target_arch = "x86_64")]
mod screen;
#[cfg(target_arch = "x86_64")]
mod stop;
#[cfg(target_arch = "x86_64")]
mod sync;
#[cfg(target_arch = "x86_64")]
mod user;

#[cfg(target_arch = "aarch64")]
use board::start;
#[cfg(target_arch = "x86_64")]
use pc::{
    PAGE, STACK_SCALE, allocate_contiguous, allocate_frame, allocate_kernel_frame,
    allocate_kernel_table, allocate_large, allocate_table, clock, free_frame, free_frames, lies_in,
    map_register_page, refusal, refused, room_for, start,
};
