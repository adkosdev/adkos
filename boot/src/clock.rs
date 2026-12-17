//! Measures the CPU's free-running counter, so that the kernel can time itself on a machine
//! without an ACPI timer and without the legacy PIT.
//!
//! With an ACPI PM timer it counts against it from readings taken in pairs
//! ([`adkos_bootinfo::rate`]), so a virtual CPU its host pauses measures the same as one that
//! runs. Without one it times three 5 ms waits of the firmware's `Stall` service and keeps the
//! shortest: `Stall` may wait longer than asked but never shorter, yet a pause at either end of
//! every wait still makes the rate too high (see Known debt).
//!
//! Attack: none, times the firmware's own timers against the CPU's counter before the kernel runs

use core::fmt::Write;

use adkos_acpi::PmTimer;
use adkos_bootinfo::rate;

use crate::iommu::Tables;
use crate::uefi::Firmware;
use crate::{Console, arch};

/// Each wait, long enough that a counter of 1 MHz still gives five thousand ticks.
const WAIT_MICROSECONDS: usize = 5_000;
const WAITS_PER_SECOND: u64 = 200;
const ROUNDS: usize = 3;
const PM_FREQUENCY: u64 = 3_579_545;
/// The span counted against the PM timer: a hundredth of a second.
const PM_SPAN: u64 = PM_FREQUENCY / 100;
const PM_NARROW_MASK: u64 = 0x00ff_ffff;
/// The most reads of a PM timer the span may take: a hundred per tick it counts, far more than
/// a timer that runs needs, so one that stopped falls back to `Stall` within seconds.
const PM_MOST_READS: u64 = PM_SPAN * 100;

/// Ticks per second of the counter, which it logs with what it was counted against, or 0 when
/// neither timer gave a rate.
pub fn counter_hz(firmware: &Firmware) -> u64 {
    let timer = adkos_acpi::pm_timer(&Tables, firmware.acpi_rsdp())
        .ok()
        .flatten();
    let (hz, against) = match timer.and_then(against_pm_timer) {
        Some(hz) => (hz, "pm-timer"),
        None => (against_stall(firmware), "stall"),
    };
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: counter hz={hz} against={against}"
    );
    hz
}

fn against_pm_timer(timer: PmTimer) -> Option<u64> {
    let mask = if timer.wide {
        u64::from(u32::MAX)
    } else {
        PM_NARROW_MASK
    };
    let mut reference = || u64::from(arch::read_port(timer.port));
    let gap = (PM_SPAN / rate::PAIR_SHARE).max(1);
    let start = rate::read_pair(arch::counter, &mut reference, mask, gap)?;
    (0..PM_MOST_READS).find(|_| reference().wrapping_sub(start.reference) & mask >= PM_SPAN)?;
    let end = rate::read_pair(arch::counter, &mut reference, mask, gap)?;
    rate::per_second(start, end, PM_FREQUENCY, mask).filter(|&hz| hz > 0)
}

fn against_stall(firmware: &Firmware) -> u64 {
    let mut shortest = u64::MAX;
    for _ in 0..ROUNDS {
        let start = arch::counter();
        if !firmware.stall(WAIT_MICROSECONDS) {
            return 0;
        }
        shortest = shortest.min(arch::counter().wrapping_sub(start));
    }
    shortest.saturating_mul(WAITS_PER_SECOND)
}
