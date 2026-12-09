//! What the user runtime needs from the CPU: the system call instruction
//! and the faults test programs raise on purpose.

#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{NAME, enter, privileged, read_kernel, write_code};
