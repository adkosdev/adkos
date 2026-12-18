//! The screen that the `display` service describes in a boot log.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::string::String;
use alloc::vec::Vec;

/// The keys of the display section.
pub const DISPLAY_KEYS: [&str; 7] = [
    "mode",
    "format",
    "text",
    "scale",
    "paint-ms",
    "redraw-ms",
    "scroll-16-ms",
];

/// The kernel's line that names the `display` process, before its id.
const NAMED: &str = "adkos: driver display process=";

/// The screen's mode, pixel format, text grid and scale, and in test mode
/// how many milliseconds painting it, drawing every cell and writing 16
/// lines on a full grid took, from the lines of the process the kernel names as `display`.
/// Only the keys of `DISPLAY_KEYS` are kept.
#[must_use]
pub fn display(log: &str) -> Vec<(&'static str, String)> {
    let Some(prefix) = log
        .lines()
        .find_map(|line| crate::said_by(line.strip_prefix(NAMED)?, "display"))
    else {
        return Vec::new();
    };
    let mut fields = Vec::new();
    for said in log
        .lines()
        .filter_map(|line| line.strip_prefix(prefix.as_str()))
    {
        if let Some(rest) = said.strip_prefix("ok ") {
            let mut words = rest.split(' ');
            for key in ["mode", "format"] {
                if let Some(value) = words.next() {
                    fields.push((key, String::from(value)));
                }
            }
            fields.extend(words.filter_map(|word| keyed(word, &["text", "scale"])));
        } else if let Some(rest) = said.strip_prefix("timing ") {
            let times = ["paint-ms", "redraw-ms", "scroll-16-ms"];
            fields.extend(rest.split(' ').filter_map(|word| keyed(word, &times)));
        }
    }
    fields
}

/// `word` as a field when it is `<key>=<value>` with one of `keys`.
fn keyed(word: &str, keys: &[&'static str]) -> Option<(&'static str, String)> {
    let (key, value) = word.split_once('=')?;
    let key = keys.iter().find(|known| **known == key)?;
    Some((key, String::from(value)))
}
