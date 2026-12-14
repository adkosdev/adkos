//! Any text as a shell line: parsing never panics, and a line that parses
//! reads back the same from its canonical form. The unit parsers get the
//! same text.
#![no_main]

use adkos_shell::{grammar::Line, units};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let _ = (units::size(text), units::duration(text), units::date(text));
    let Ok(line) = Line::parse(text) else {
        return;
    };
    let written = line.to_string();
    assert_eq!(
        Line::parse(&written),
        Ok(line),
        "{text:?} was written back as {written:?}"
    );
});
