//! What every architecture's layer gives the rest of the kernel: one trait
//! for each part of the CPU, implemented by the [`Arch`](super::Arch) of the
//! architecture the kernel is built for. Common code reaches a part that has
//! a trait only through it; the parts without one yet are still free
//! functions of the `x86_64` layer (`docs/debt.md`). The traits stay thin:
//! logic that can be tested on the host goes into the `kernel` crate behind
//! its own traits, and each method has a name no other trait uses, so a
//! call reads `Arch::name()`.
//!
//! Attack: none, declares the traits each architecture implements, with no
//! logic

/// The CPU's own sources of randomness, which feed the kernel's pools.
pub trait Entropy {
    /// A word from the CPU's random number generator, or `None` when it has
    /// none or the generator failed.
    fn random() -> Option<u64>;

    /// A word straight from the CPU's entropy source, which may run dry, or
    /// `None` when it has none or it is dry.
    fn seed() -> Option<u64>;

    /// Counter ticks taken by a short walk over memory, whose timing varies
    /// with caches, pipelines and interrupts.
    fn jitter() -> u64;
}
