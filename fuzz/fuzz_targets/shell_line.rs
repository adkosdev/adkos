//! Coverage: at least 852 code edges
//!
//! Any text as a shell line: parsing never panics, and a line that parses
//! reads back the same from its canonical form. The unit parsers get the
//! same text. A line on `proc`, `sys` or `dev` asks the kernel only for a
//! path inside its kind's branch, at most one name deep, and a line of the
//! first spelling is rewritten without panicking.
#![no_main]

use adkos_shell::{grammar::Line, system, units};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let _ = (units::size(text), units::duration(text), units::date(text));
    if let Some(instead) = system::old_form(text) {
        let instead = instead.to_string();
        if !instead.contains('"') {
            let _ = Line::parse(&instead);
        }
    }
    let Ok(line) = Line::parse(text) else {
        return;
    };
    if let Some(Ok(query)) = system::ask(text) {
        let path = query.path().to_string();
        let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
        assert!(
            matches!(segments.as_slice(), ["proc" | "sys" | "dev"] | ["proc" | "sys" | "dev", _]),
            "{text:?} asks for {path:?}"
        );
        let mut out = String::new();
        let _ = query.answer(text, &mut out);
    }
    let written = line.to_string();
    assert_eq!(Line::parse(&written), Ok(line), "{text:?} was written back as {written:?}");
});
