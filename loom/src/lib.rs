//! Loom explores every interleaving of the threads in each model below, under
//! the C11 memory model, so an ordering that is too weak shows up as a failed
//! assertion instead of a rare hang on real hardware.
//!
//! The code under test is the real source file, compiled here with Loom's
//! atomics in place of `core`'s: the message ring of `libs/ring`, the
//! kernel's spin lock, the scheduler's halted-CPU marks and the boot log's
//! writer.

#[cfg(test)]
use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[cfg(test)]
#[path = "../../core/src/scheduler/halted.rs"]
mod halted;

#[cfg(test)]
#[path = "../../libs/ring/src/ring.rs"]
mod ring;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod sync;

#[cfg(test)]
mod lock_tests;

#[cfg(test)]
mod halted_tests;

#[cfg(test)]
mod log;

#[cfg(test)]
mod log_tests;
