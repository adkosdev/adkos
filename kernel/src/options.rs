//! The boot options, the mode they choose and who may use them.
//!
//! Attack: none, matches the options against the few names the kernel knows

use core::fmt;

use crate::{Fault, Platform, say, soak};

/// The boot option that runs [`crate::stress::check`] while [`testing`]; the boot
/// scenarios set it.
const STRESS_OPTION: &str = "stress";
/// The boot option that runs every check, [`crate::stress::check`] among them, keeps
/// the boot log and starts `selftest`, which shows the results.
const SELFTEST_OPTION: &str = "selftest";
/// The boot option that starts `echo` on TCP and UDP port 7 when there is a
/// network card, in an image built for the boot scenarios
/// ([`serves_echo`]); they set it to test the network.
const ECHO_OPTION: &str = "echo";
/// The boot option that leaves the other CPUs stopped while [`testing`], to measure what one CPU
/// does alone.
const ONE_CPU_OPTION: &str = "one-cpu";
/// Followed by a number, refuses one page or page table that programs take.
const REFUSED_FRAME: &str = "refuse-frame=";
/// Whether this image is built for the boot scenarios.
const FOR_SCENARIOS: bool = cfg!(feature = "scenarios");

/// What a boot starts besides the drivers, chosen by its boot options.
/// Its value is the shell's argument, which tells the shell what to wait for
/// before it is ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `files` and `users`, which open the disk and the accounts.
    Normal = 0,
    /// `selftest`, which shows every check; no disk is driven.
    SelfTest = 1,
    /// `install`, on an install image: no volume is opened and no account
    /// exists ([installer](../../docs/installer.md)).
    Install = 2,
    /// A disk installed in a mode this kernel does not know: no volume is
    /// opened and no account exists.
    Closed = 3,
}

/// The self-test when the boot options in `command_line` ask for it, else
/// install mode when the loader booted an install image, else a closed boot
/// when the disk's `install_mode` is unknown, else a normal boot.
#[must_use]
pub fn mode(command_line: &str, install_image: bool, install_mode: Option<u32>) -> Mode {
    if selftest(command_line) {
        Mode::SelfTest
    } else if install_image {
        Mode::Install
    } else if install_mode.is_none() {
        Mode::Closed
    } else {
        Mode::Normal
    }
}

/// Whether the boot options in `command_line` ask for the self-test.
#[must_use]
pub fn selftest(command_line: &str) -> bool {
    has_option(command_line, SELFTEST_OPTION)
}

fn has_option(command_line: &str, option: &str) -> bool {
    command_line.split_whitespace().any(|given| given == option)
}

/// Whether the boot options in `command_line` ask for one CPU, in a boot that takes test options.
#[must_use]
pub fn one_cpu(command_line: &str) -> bool {
    let mode = mode(command_line, false, None);
    testing(mode) && has_option(command_line, ONE_CPU_OPTION)
}

/// Whether `echo` starts: only in an image built for the boot scenarios
/// (`scenarios`), whose boot archive alone carries it, on a machine with a
/// network card and with the option. The image that ships opens no network
/// port, test mode included.
pub(crate) fn serves_echo(scenarios: bool, net: bool, command_line: &str) -> bool {
    scenarios && net && has_option(command_line, ECHO_OPTION)
}

/// Whether this boot is for testing: test mode, or an image built with the
/// `scenarios` feature, which boot scenarios drive. Only then is the serial
/// port a full console, showing what programs write and taking keys, can
/// the shell run the test programs of the boot archive, and are the test
/// options (`stress`, `one-cpu`, `fault=`) taken; `echo` only in the scenarios build
/// ([`serves_echo`]). Otherwise the
/// serial port shows the kernel's own messages alone, so no secret, account
/// or file a program shows leaves the machine through it, and no one types
/// through it.
pub(crate) fn testing(mode: Mode) -> bool {
    mode == Mode::SelfTest || cfg!(feature = "scenarios")
}

/// Whether the kernel sleeps and checks itself under load before the drivers
/// start.
pub(crate) fn checks_under_load(mode: Mode, command_line: &str) -> bool {
    mode == Mode::SelfTest || (testing(mode) && has_option(command_line, STRESS_OPTION))
}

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
        if option == ONE_CPU_OPTION {
            if !testing(mode) {
                writeln!(platform, "adkos: {option} needs test mode")?;
            }
            continue;
        }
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
    fn only_the_scenarios_build_serves_echo() {
        assert!(serves_echo(true, true, "selftest echo"));
        assert!(serves_echo(true, true, "echo"));
        assert!(!serves_echo(false, true, "selftest echo"));
        assert!(!serves_echo(true, false, "selftest echo"));
        assert!(!serves_echo(true, true, "selftest"));
    }

    #[test]
    fn the_self_test_starts_only_when_asked_by_its_name() {
        assert!(selftest("stress selftest"));
        for line in ["", "stress", "selftests"] {
            assert!(!selftest(line), "{line}");
        }
    }

    #[test]
    fn one_cpu_needs_a_boot_for_testing() {
        assert!(one_cpu("selftest one-cpu"));
        assert!(!one_cpu("selftest"));
        assert!(!one_cpu("selftest one-cpus"));
        assert_eq!(one_cpu("one-cpu"), cfg!(feature = "scenarios"));
    }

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
