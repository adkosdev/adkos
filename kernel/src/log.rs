//! Text the kernel writes whose loss changes nothing it does.
//!
//! Attack: none, drops results and reads nothing

use core::fmt;

/// Writes a line to the console or to a string.
#[macro_export]
macro_rules! say {
    ($($line:tt)*) => {
        $crate::logged(writeln!($($line)*))
    };
}

/// Takes the result of writing to the console or to a string: a lost console
/// line changes nothing the kernel does, and a string never fails.
pub const fn logged(_: fmt::Result) {}
