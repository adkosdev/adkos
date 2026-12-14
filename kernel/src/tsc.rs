//! The rate of the `x86_64` time stamp counter (TSC), from what the CPU or its
//! hypervisor reports, checked against a clock the kernel measures it with.
//! `core` reads the registers and times the counter; this decides.
//!
//! Attack: none, reads the rate from the processor's own registers

/// The hypervisor's timing leaf, whose EAX gives the TSC rate in kHz.
pub const HYPERVISOR_TIMING_LEAF: u32 = 0x4000_0010;
/// The core crystal leaf on Intel: EAX and EBX give the ratio of the TSC to
/// the crystal, ECX the crystal's rate in Hz, 0 when not reported.
pub const CRYSTAL_LEAF: u32 = 0x15;
/// AMD's hardware configuration register, whose bit 24 (`TscFreqSel`) says
/// the TSC runs at the P0 state's rate.
pub const HARDWARE_CONFIGURATION: u32 = 0xc001_0015;
pub const TSC_AT_P0: u64 = 1 << 24;
/// AMD's definition of the P0 state.
pub const P0_DEFINITION: u32 = 0xc001_0064;
const P_STATE_ENABLED: u64 = 1 << 63;
/// The largest difference allowed between the reported and the measured rate,
/// in parts per million: 1 %, the difference at which Linux stops trusting
/// its first calibration of the TSC.
pub const MAX_DIFFERENCE_PPM: u64 = 10_000;
use core::fmt;

const HZ_PER_KHZ: u64 = 1_000;
const HZ_PER_MHZ: u64 = 1_000_000;

/// A TSC rate the hardware reports, and who reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reported {
    pub hz: u64,
    pub source: &'static str,
}

/// The rate the hypervisor's timing leaf gives, when the hypervisor's
/// highest leaf (`max_leaf`) includes it.
#[must_use]
pub fn from_hypervisor(max_leaf: u32, eax: u32) -> Option<Reported> {
    (max_leaf >= HYPERVISOR_TIMING_LEAF && eax != 0).then(|| Reported {
        hz: u64::from(eax).saturating_mul(HZ_PER_KHZ),
        source: "hypervisor",
    })
}

/// The rate Intel's crystal leaf gives (`eax`, `ebx`, `ecx`): the crystal's
/// rate times EBX over EAX. A CPU that gives the ratio but not its crystal
/// (ECX 0, as Skylake and Kaby Lake do) runs its TSC at the base frequency
/// that leaf 0x16 gives in MHz (`base_mhz`, 0 without it), as Linux reads it.
#[must_use]
pub fn from_crystal(eax: u32, ebx: u32, ecx: u32, base_mhz: u32) -> Option<Reported> {
    if eax == 0 || ebx == 0 {
        return None;
    }
    let (hz, source) = if ecx == 0 {
        (u64::from(base_mhz).saturating_mul(HZ_PER_MHZ), "cpuid-16")
    } else {
        let hz = u64::from(ecx)
            .saturating_mul(u64::from(ebx))
            .checked_div(u64::from(eax))?;
        (hz, "cpuid-15")
    };
    (hz != 0).then_some(Reported { hz, source })
}

/// The rate of the P0 state on AMD families 17h to 1Ah, when `hardware`
/// (the hardware configuration register) says the TSC runs at it and `p0`
/// (its definition) is enabled: on 17h to 19h the core frequency ID (bits 7
/// to 0) times 200 MHz over the divisor ID (bits 13 to 8), on 1Ah the
/// frequency ID (bits 11 to 0) times 5 MHz (AMD's processor programming
/// references).
#[must_use]
pub fn from_amd_p0(family: u32, hardware: u64, p0: u64) -> Option<Reported> {
    if hardware & TSC_AT_P0 == 0 || p0 & P_STATE_ENABLED == 0 {
        return None;
    }
    let mhz = match family {
        0x17..=0x19 => (p0 & 0xff)
            .saturating_mul(200)
            .checked_div(p0 >> 8 & 0x3f)?,
        0x1a => (p0 & 0xfff).saturating_mul(5),
        _ => return None,
    };
    (mhz != 0).then(|| Reported {
        hz: mhz.saturating_mul(HZ_PER_MHZ),
        source: "amd-p0",
    })
}

/// The rate of a counter that moved `cycles` while a clock of `clock_hz` moved
/// `ticks`.
#[must_use]
pub fn measured_hz(cycles: u64, ticks: u64, clock_hz: u64) -> Option<u64> {
    let hz = u128::from(cycles)
        .saturating_mul(u128::from(clock_hz))
        .checked_div(u128::from(ticks))?;
    u64::try_from(hz).ok().filter(|&hz| hz != 0)
}

/// The difference between `reported` and `measured` in parts per million of
/// the measured rate, or `None` without a measure.
#[must_use]
pub fn difference_ppm(reported: u64, measured: u64) -> Option<u64> {
    reported
        .abs_diff(measured)
        .saturating_mul(HZ_PER_MHZ)
        .checked_div(measured)
}

/// The rate to use: the reported one when nothing measured it or the measure
/// agrees within [`MAX_DIFFERENCE_PPM`], otherwise the measure, since a
/// reported rate can be wrong and a measured one only imprecise.
#[must_use]
pub fn choose(reported: Option<Reported>, measured: Option<Reported>) -> Option<Reported> {
    match (reported, measured) {
        (Some(reported), Some(measured)) => {
            let agrees = difference_ppm(reported.hz, measured.hz)
                .is_some_and(|ppm| ppm <= MAX_DIFFERENCE_PPM);
            Some(if agrees { reported } else { measured })
        }
        (reported, measured) => reported.or(measured),
    }
}

/// What the kernel learned of the TSC's rate: what the hardware reports, what
/// the kernel or the loader measured, and the rate it chose; none of them
/// when the counter does not keep one rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub steady: bool,
    pub reported: Option<Reported>,
    pub measured: Option<Reported>,
    pub chosen: Option<Reported>,
}

impl Rate {
    #[must_use]
    pub fn new(reported: Option<Reported>, measured: Option<Reported>) -> Self {
        Self {
            steady: true,
            reported,
            measured,
            chosen: choose(reported, measured),
        }
    }

    /// A counter whose rate changes with the CPU's, so no rate is kept.
    #[must_use]
    pub const fn unsteady() -> Self {
        Self {
            steady: false,
            reported: None,
            measured: None,
            chosen: None,
        }
    }
}

/// `hz=<chosen> source=<who> reported=<who>:<hz> measured=<by>:<hz>
/// difference-ppm=<n>`, with `none` for what is missing and `unsteady` as the
/// source of a counter without one rate.
impl fmt::Display for Rate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source = match self.chosen {
            Some(chosen) => chosen.source,
            None if self.steady => "none",
            None => "unsteady",
        };
        write!(f, "hz=")?;
        write_hz(f, self.chosen.map(|rate| rate.hz))?;
        write!(f, " source={source} reported=")?;
        write_rate(f, self.reported)?;
        write!(f, " measured=")?;
        write_rate(f, self.measured)?;
        write!(f, " difference-ppm=")?;
        let difference = self
            .reported
            .zip(self.measured)
            .and_then(|(reported, measured)| difference_ppm(reported.hz, measured.hz));
        write_hz(f, difference)
    }
}

fn write_rate(f: &mut fmt::Formatter<'_>, rate: Option<Reported>) -> fmt::Result {
    match rate {
        Some(rate) => write!(f, "{}:{}", rate.source, rate.hz),
        None => write!(f, "none"),
    }
}

fn write_hz(f: &mut fmt::Formatter<'_>, value: Option<u64>) -> fmt::Result {
    match value {
        Some(value) => write!(f, "{value}"),
        None => write!(f, "none"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn the_hypervisor_reports_in_khz_when_its_leaf_exists() {
        let rate = from_hypervisor(HYPERVISOR_TIMING_LEAF, 2_400_000).unwrap();
        assert_eq!(rate.hz, 2_400_000_000);
        assert_eq!(from_hypervisor(HYPERVISOR_TIMING_LEAF - 1, 2_400_000), None);
        assert_eq!(from_hypervisor(HYPERVISOR_TIMING_LEAF, 0), None);
    }

    #[test]
    fn the_crystal_leaf_gives_the_ratio_times_the_crystal() {
        assert_eq!(
            from_crystal(2, 176, 24_000_000, 0).unwrap().hz,
            2_112_000_000
        );
        assert_eq!(
            from_crystal(3, 250, 19_200_000, 0).unwrap().hz,
            1_600_000_000
        );
        assert_eq!(from_crystal(0, 176, 24_000_000, 2_100), None);
        assert_eq!(from_crystal(2, 0, 24_000_000, 2_100), None);
        assert_eq!(from_crystal(u32::MAX, 1, 1, 0), None);
        assert!(from_crystal(1, u32::MAX, u32::MAX, 0).is_some());
    }

    #[test]
    fn without_the_crystal_the_base_frequency_gives_the_rate() {
        let skylake = from_crystal(2, 300, 0, 3_400).unwrap();
        assert_eq!((skylake.hz, skylake.source), (3_400_000_000, "cpuid-16"));
        assert_eq!(from_crystal(2, 300, 0, 0), None);
        assert!(from_crystal(2, 300, 0, u32::MAX).is_some());
    }

    #[test]
    fn a_measure_scales_the_cycles_by_the_clock() {
        assert_eq!(
            measured_hz(200_000_000, 357_954, 3_579_545),
            Some(2_000_002_793)
        );
        assert_eq!(measured_hz(1, 0, 3_579_545), None);
        assert_eq!(measured_hz(0, 35_795, 3_579_545), None);
        assert_eq!(measured_hz(u64::MAX, 1, 3_579_545), None);
    }

    #[test]
    fn the_log_line_names_every_rate_and_their_difference() {
        let reported = Some(Reported {
            hz: 2_002_000_000,
            source: "cpuid-15",
        });
        let measured = Some(Reported {
            hz: 2_000_000_000,
            source: "acpi-pm",
        });
        assert_eq!(
            Rate::new(reported, measured).to_string(),
            "hz=2002000000 source=cpuid-15 reported=cpuid-15:2002000000 \
             measured=acpi-pm:2000000000 difference-ppm=1000"
        );
        assert_eq!(
            Rate::new(None, None).to_string(),
            "hz=none source=none reported=none measured=none difference-ppm=none"
        );
        assert_eq!(
            Rate::unsteady().to_string(),
            "hz=none source=unsteady reported=none measured=none difference-ppm=none"
        );
    }

    #[test]
    fn amd_p0_follows_each_family_formula() {
        let zen = P_STATE_ENABLED | 8 << 8 | 0x88;
        assert_eq!(from_amd_p0(0x17, TSC_AT_P0, zen).unwrap().hz, 3_400_000_000);
        let quarter = P_STATE_ENABLED | 10 << 8 | 0x88;
        assert_eq!(
            from_amd_p0(0x19, TSC_AT_P0, quarter).unwrap().hz,
            2_720_000_000
        );
        let zen5 = P_STATE_ENABLED | 0x2a8;
        assert_eq!(
            from_amd_p0(0x1a, TSC_AT_P0, zen5).unwrap().hz,
            3_400_000_000
        );
        assert_eq!(from_amd_p0(0x17, 0, zen), None, "TSC not at P0");
        assert_eq!(from_amd_p0(0x17, TSC_AT_P0, zen & !P_STATE_ENABLED), None);
        assert_eq!(
            from_amd_p0(0x17, TSC_AT_P0, P_STATE_ENABLED | 0x88),
            None,
            "divisor 0"
        );
        assert_eq!(from_amd_p0(0x15, TSC_AT_P0, zen), None);
        assert_eq!(from_amd_p0(0x1a, TSC_AT_P0, P_STATE_ENABLED), None);
        assert!(from_amd_p0(0x17, u64::MAX, u64::MAX).is_some());
    }

    #[test]
    fn a_report_is_kept_only_when_the_measure_agrees() {
        let reported = |hz| {
            Some(Reported {
                hz,
                source: "cpuid-15",
            })
        };
        let measured = Some(Reported {
            hz: 2_000_000_000,
            source: "acpi-pm",
        });
        assert_eq!(
            choose(reported(2_020_000_000), measured),
            reported(2_020_000_000)
        );
        assert_eq!(choose(reported(2_020_002_000), measured), measured);
        assert_eq!(
            choose(reported(1_980_000_000), measured),
            reported(1_980_000_000)
        );
        assert_eq!(choose(reported(1_979_998_000), measured), measured);
        assert_eq!(
            choose(reported(2_000_000_000), None),
            reported(2_000_000_000)
        );
        assert_eq!(choose(None, measured), measured);
        assert_eq!(choose(None, None), None);
        assert_eq!(difference_ppm(1, 0), None);
        assert_eq!(difference_ppm(u64::MAX, 1), Some(u64::MAX));
    }
}
