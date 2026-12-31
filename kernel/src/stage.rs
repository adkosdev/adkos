//! How long the boot takes, in lines of the log: each stage on its own, and the whole from the
//! start of the loader.
//!
//! Attack: none, reads the clock of the platform

use core::fmt;

use crate::Platform;

/// Times the boot stages that run once the timer ticks.
pub struct Stage {
    started: u64,
}

impl Stage {
    pub fn start(platform: &impl Platform) -> Self {
        Self {
            started: platform.milliseconds(),
        }
    }

    /// Logs `adkos: time <name> ms=<n>`, how long the stage since the last
    /// one took, and starts the next.
    pub fn done(&mut self, platform: &mut impl Platform, name: &str) -> fmt::Result {
        let now = platform.milliseconds();
        let ms = now.saturating_sub(self.started);
        self.started = now;
        writeln!(platform, "adkos: time {name} ms={ms}")
    }
}

/// Logs `adkos: loader to <mark> ms=<n>`, how long the boot took from the
/// loader's start to here, where the platform can tell.
pub fn log_since_loader(platform: &mut impl Platform, mark: &str) -> fmt::Result {
    let Some(ms) = platform.since_loader() else {
        return Ok(());
    };
    writeln!(platform, "adkos: loader to {mark} ms={ms}")
}
