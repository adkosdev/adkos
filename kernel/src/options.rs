//! The boot options that take effect once the boot is done, or not at all.
//!
//! Attack: none, matches the options against the few names the kernel knows

use core::fmt;

use crate::{ECHO_OPTION, Fault, Mode, Platform, SELFTEST_OPTION, STRESS_OPTION, soak, testing};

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
        .filter(|option| !known.contains(option))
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

/// Whether `option` is one that only a `selftest` boot takes.
fn needs_selftest(option: &str) -> bool {
    soak::minutes(option)
        .or_else(|| adkos_report::boots(option))
        .is_some()
}
