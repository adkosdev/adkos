//! The boot options that take effect once the boot is done, or not at all.
//!
//! Attack: none, matches the options against the few names the kernel knows

use core::fmt;

use crate::{
    ECHO_OPTION, Fault, Mode, Platform, SELFTEST_OPTION, STRESS_OPTION, say, soak, testing,
};

/// Followed by a number, refuses one page or page table that programs take.
const REFUSED_FRAME: &str = "refuse-frame=";
/// Whether this image is built for the boot scenarios.
const FOR_SCENARIOS: bool = cfg!(feature = "scenarios");

/// Raises the fault that `command_line` asks for, and says which of its
/// options are unknown or of no use in `mode`.
pub(crate) fn take_the_rest(
    platform: &mut impl Platform,
    command_line: &str,
    mode: Mode,
) -> fmt::Result {
    let known = [STRESS_OPTION, SELFTEST_OPTION, ECHO_OPTION];
    for option in command_line
        .split_whitespace()
        .filter(|option| !known.contains(option) && refused_frame(option, FOR_SCENARIOS).is_none())
    {
        if needs_selftest(option) {
            if mode != Mode::SelfTest {
                writeln!(platform, "adkos: {option} needs test mode")?;
            }
            continue;
        }
        match option.strip_prefix("fault=").and_then(Fault::parse) {
            Some(_) if !testing(mode) => writeln!(platform, "adkos: {option} needs test mode")?,
            Some(fault) => {
                writeln!(platform, "adkos: injecting {option}")?;
                platform.inject(fault);
            }
            None => writeln!(platform, "adkos: unknown boot option {option:.64}")?,
        }
    }
    Ok(())
}

/// Says how much memory the drivers find free, and counts from here to the page
/// that `command_line` asks to refuse.
pub(crate) fn count_the_memory(platform: &mut impl Platform, command_line: &str) {
    let free = platform.free_frames().kib();
    say!(platform, "adkos: memory free={free} KiB before drivers");
    if let Some(number) = refused_frame(command_line, FOR_SCENARIOS) {
        platform.refuse_frame(number);
    }
}

/// The allocation that `command_line` asks to refuse, which only an image built
/// `for_scenarios` takes.
fn refused_frame(command_line: &str, for_scenarios: bool) -> Option<u64> {
    let mut options = command_line.split_whitespace();
    options
        .find_map(|option| option.strip_prefix(REFUSED_FRAME))?
        .parse()
        .ok()
        .filter(|&number| for_scenarios && number > 0)
}

/// Whether `option` is one that only a `selftest` boot takes.
fn needs_selftest(option: &str) -> bool {
    soak::minutes(option)
        .or_else(|| adkos_report::boots(option))
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_build_for_the_boot_scenarios_refuses_a_page() {
        for asked in ["refuse-frame=7", "stress refuse-frame=7 echo"] {
            assert_eq!(refused_frame(asked, true), Some(7));
            assert_eq!(refused_frame(asked, false), None);
        }
        assert_eq!(refused_frame("refuse-frame=1", true), Some(1));
        for other in [
            "",
            "refuse-frame",
            "refuse-frame=",
            "refuse-frame=0",
            "refuse-frame=-1",
            "refuse-frame=x",
        ] {
            assert_eq!(refused_frame(other, true), None, "{other}");
        }
    }
}
