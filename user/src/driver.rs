//! Start-up failures of device drivers, named by the step that failed, so a
//! boot log says why a device was left unused and not only that it was.
//!
//! Attack: none, a driver's start-up handshake with the kernel

use core::fmt;

use crate::{Error, Text, write};

/// The step of a driver's start-up that failed, and the error it returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub step: &'static str,
    pub error: Error,
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "failed at {}: {:?}", self.step, self.error)
    }
}

/// Names the start-up step a fallible call belongs to.
pub trait Step<T> {
    fn step(self, name: &'static str) -> Result<T, Failure>;
}

impl<T> Step<T> for Result<T, Error> {
    fn step(self, name: &'static str) -> Result<T, Failure> {
        self.map_err(|error| Failure { step: name, error })
    }
}

/// Writes `<driver> failed at <step>: <error>` to `console`.
pub fn report(console: u64, driver: &str, failure: Failure) {
    let mut line = Text::<96>::new();
    if fmt::Write::write_fmt(&mut line, format_args!("{driver} {failure}")).is_ok() {
        let _ = write(console, line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::ToString;

    use super::*;

    #[test]
    fn names_the_step_and_the_error() {
        let failure = Err::<(), _>(Error::WouldBlock).step("reset").unwrap_err();
        assert_eq!(failure.to_string(), "failed at reset: WouldBlock");
    }
}
