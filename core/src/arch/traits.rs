//! What every architecture's layer gives the rest of the kernel: one trait
//! for each part of the CPU, implemented by the [`Arch`](super::Arch) of the
//! architecture the kernel is built for. Common code reaches a part that has
//! a trait only through it; the parts without one yet are still free
//! functions of the `x86_64` layer (`docs/debt.md`). The traits stay thin:
//! logic that can be tested on the host goes into the `kernel` crate behind
//! its own traits, and each method has a name no other trait of this layer
//! uses, so a call reads `Arch::name()`.
//!
//! Attack: none, declares the traits each architecture implements, with no
//! logic

use adkos_acpi::spcr::Uart;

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

/// The CPU's clocks: the counter that runs at a steady rate, the time since
/// boot and the periodic tick each CPU takes.
pub trait Timer {
    /// The CPU's free-running counter, in counts whose rate the layer may
    /// not know; meant for short spans, which read alike on every CPU only
    /// where the counters run in step.
    fn timestamp() -> u64;

    /// Milliseconds since the clock started, never going back, or `None`
    /// when the clock has not started or cannot keep the time.
    fn milliseconds() -> Option<u64>;

    /// The periodic ticks the boot CPU has taken.
    fn ticks() -> u64;

    /// How many CPUs have taken at least one tick.
    fn ticking_cpus() -> u64;

    /// The milliseconds all CPUs were busy and idle, in that order, leaving
    /// out time a hypervisor took from them where the layer can tell.
    fn usage() -> (u64, u64);
}

/// The CPU itself: starting the boot CPU, which CPU runs the code, masking
/// its interrupts and stopping it.
pub trait Cpu {
    /// Sets up the boot CPU before the kernel uses memory or interrupts:
    /// its descriptor and interrupt tables, its number, the kernel's page
    /// tables and attributes, and the CPU's protections and mitigations.
    /// `physical_offset` is where the loader mapped all physical memory.
    fn start_boot_cpu(physical_offset: u64);

    /// The number of the CPU running the call, from 0 to `MAX_CPUS - 1`.
    fn cpu() -> usize;

    /// Masks this CPU's interrupts and says whether they were unmasked.
    fn disable_interrupts() -> bool;

    /// Unmasks this CPU's interrupts if `enabled`, undoing the matching
    /// [`Cpu::disable_interrupts`].
    fn restore_interrupts(enabled: bool);

    /// Unmasks this CPU's interrupts, once its handlers are in place.
    fn enable_interrupts();

    /// Sleeps until an interrupt arrives, called and returning with
    /// interrupts masked: an interrupt that arrives after the call wakes it
    /// and is never lost, and its handler runs before the call returns.
    fn wait_for_interrupt();

    /// Stops this CPU for good, with its interrupts masked.
    fn halt() -> !;
}

/// The console the kernel writes its log to from the first lines of boot,
/// before any driver runs.
pub trait EarlyConsole {
    /// Uses `uart`, the firmware's console UART that the kernel accepted,
    /// as the console from now on, or a fallback the layer may keep for
    /// test images; returns the UART used, if it answers.
    /// `physical_offset` is where the loader mapped all physical memory,
    /// for a UART whose registers are memory.
    fn start_console(uart: Option<Uart>, physical_offset: u64) -> Option<Uart>;

    /// Sends `bytes` to the console, or nothing when none answered; never
    /// waits for long on a console that stopped.
    fn write_console(bytes: &[u8]);
}
