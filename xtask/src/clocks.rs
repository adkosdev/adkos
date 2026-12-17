//! A source file that reads two different clocks measures one against the other, and does so
//! through `rate::read_pair`, which reads them in pairs so that a paused CPU cannot skew the
//! rate. A file that cannot, because one clock cannot be read beside the other, says why in a
//! `//! Clocks: unpaired, <reason>` line. Comments do not count either way. A new clock, or a
//! new function that wraps a read of one, adds its text to `CLOCKS`.

use std::path::Path;

use crate::Result;

const PAIRED: &str = "rate::read_pair(";
const UNPAIRED: &str = "//! Clocks: unpaired, ";

/// Each clock, by a name, and the text that reads it.
const CLOCKS: [(&str, &[&str]); 6] = [
    (
        "time stamp counter",
        &["rdtsc", "timestamp()", "arch::counter"],
    ),
    ("ACPI PM timer", &["read_wide()", "read_pm_timer("]),
    ("local APIC timer", &["CURRENT_COUNT"]),
    ("firmware Stall", &[".stall("]),
    ("firmware clock", &[".get_time("]),
    ("generic timer", &["cntvct_el0", "cntpct_el0"]),
];

/// Fails with each Rust file of `texts`, pairs of path and contents, outside `xtask` that reads
/// two clocks without pairing them or saying why not.
pub fn check(texts: &[(String, String)]) -> Result {
    let found: Vec<String> = texts
        .iter()
        .filter(|(path, _)| is_rust(path) && !path.starts_with("xtask/"))
        .filter_map(|(path, text)| unpaired(text).map(|clocks| format!("{path}: {clocks}")))
        .collect();
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "files read two clocks without `{PAIRED}` or a `{UNPAIRED}<reason>` line:\n{}",
            found.join("\n")
        )
        .into())
    }
}

fn is_rust(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
}

/// The clocks `text` reads outside comments, joined, when there are two or more and it neither
/// pairs them nor says why not.
fn unpaired(text: &str) -> Option<String> {
    let code: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect();
    let reads = |token: &str| code.iter().any(|line| line.contains(token));
    let read: Vec<&str> = CLOCKS
        .iter()
        .filter(|(_, tokens)| tokens.iter().any(|token| reads(token)))
        .map(|(name, _)| *name)
        .collect();
    let reason = |line: &str| {
        line.strip_prefix(UNPAIRED)
            .is_some_and(|why| !why.trim().is_empty())
    };
    let excused = code.iter().any(|line| line.contains(PAIRED)) || text.lines().any(reason);
    (read.len() > 1 && !excused).then(|| read.join(" and "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_a_wait_on_one_clock_then_a_read_of_another() {
        let text = "while port.read_wide() < end {}\nlet now = arch::timestamp();\n";
        assert_eq!(
            unpaired(text).as_deref(),
            Some("time stamp counter and ACPI PM timer")
        );
    }

    #[test]
    fn accepts_paired_readings_one_clock_or_a_reason() {
        let paired = "rate::read_pair(arch::counter, || u64::from(read_pm_timer(port)), mask)";
        assert_eq!(unpaired(paired), None);
        assert_eq!(unpaired("let a = timestamp(); let b = timestamp();"), None);
        let excused =
            "//! Clocks: unpaired, Stall has no reading\narch::counter(); firmware.stall(5);";
        assert_eq!(unpaired(excused), None);
    }

    #[test]
    fn a_comment_or_an_empty_reason_excuses_nothing() {
        let reads = "arch::counter(); firmware.stall(5);";
        for excuse in ["// rate::read_pair(a, b, c)", "//! Clocks: unpaired,  "] {
            assert!(
                unpaired(&format!("{excuse}\n{reads}")).is_some(),
                "{excuse}"
            );
        }
        assert_eq!(unpaired("// _rdtsc() and read(CURRENT_COUNT)"), None);
    }

    #[test]
    fn lists_each_file_that_reads_two_clocks_unpaired() {
        let texts = [
            (
                "core/a.rs".to_owned(),
                "_rdtsc(); read(CURRENT_COUNT);".to_owned(),
            ),
            (
                "xtask/src/b.rs".to_owned(),
                "_rdtsc(); read(CURRENT_COUNT);".to_owned(),
            ),
            (
                "docs/c.md".to_owned(),
                "_rdtsc(); read(CURRENT_COUNT);".to_owned(),
            ),
        ];
        let error = check(&texts).unwrap_err().to_string();
        assert!(error.contains("core/a.rs: time stamp counter and local APIC timer"));
        assert!(!error.contains("xtask/") && !error.contains("docs/"));
    }
}
