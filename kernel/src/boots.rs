//! A run of boots of a `selftest` boot, one after another, for the
//! `loop=<boots>` option: once `selftest` saved how this boot went and says
//! that boots are left, the kernel restarts the machine.
//!
//! Attack: none, reads the boot options and how the program the kernel itself
//! started for the check ended

use core::fmt;

use crate::{Mode, Platform, SELFTEST, UserOutcome, UserRun};

/// Says that this boot, in `mode`, is one of a run when `command_line` asks
/// for it, and watches how `selftest` ends, which has not started. Answers
/// whether it did.
pub(crate) fn watch(
    platform: &mut impl Platform,
    command_line: &str,
    mode: Mode,
) -> Result<bool, fmt::Error> {
    let boots = command_line
        .split_whitespace()
        .find_map(adkos_report::boots);
    let Some(boots) = boots.filter(|_| mode == Mode::SelfTest) else {
        return Ok(false);
    };
    writeln!(platform, "adkos: loop boots={boots}")?;
    platform.system(&mut |system| system.watch(SELFTEST));
    Ok(true)
}

/// Waits until `selftest`, which the kernel watches, ends, and restarts the
/// machine if it asks for the next boot of the run; else says how it ended.
pub(crate) fn restart(platform: &mut impl Platform) -> fmt::Result {
    let run = loop {
        let mut ended = None;
        platform.system(&mut |system| ended = system.finished(SELFTEST));
        match ended {
            Some(run) => break run,
            None => platform.yield_now(),
        }
    };
    if asks_for_the_next(&run) {
        platform.restart();
        return Ok(());
    }
    run.report(SELFTEST, true, platform)?;
    writeln!(platform, "adkos: loop ended")
}

fn asks_for_the_next(run: &UserRun) -> bool {
    run.outcome == Some(UserOutcome::Exited(adkos_report::RESTART))
}
