//! The checks a boot reports in its log, one per line, as `adkos: check
//! <name> ok <details>` or `adkos: check <name> failed: <error>`.
//!
//! Attack: none, assertions a program makes on its own state

/// The checks a boot with the `selftest` option reports, in order.
pub const EXPECTED: &[&str] = &[
    "page-tables",
    "locks",
    "cpu-state",
    "memory",
    "heap",
    "threads",
    "user-mode",
    "stress",
    "wakes",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Check<'a> {
    pub name: &'a str,
    pub passed: bool,
}

/// The check `line` reports, if it reports one.
#[must_use]
pub fn parse(line: &str) -> Option<Check<'_>> {
    let (name, outcome) = line.strip_prefix("adkos: check ")?.split_once(' ')?;
    let passed = match outcome.split([' ', ':']).next()? {
        "ok" => true,
        "failed" => false,
        _ => return None,
    };
    Some(Check { name, passed })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_passed_and_failed_checks_and_ignores_other_lines() {
        let check = |name, passed| Some(Check { name, passed });
        assert_eq!(
            parse("adkos: check memory ok frames=8"),
            check("memory", true)
        );
        assert_eq!(
            parse("adkos: check page-tables ok"),
            check("page-tables", true)
        );
        assert_eq!(
            parse("adkos: check threads failed: TimedOut { finished: 3 }"),
            check("threads", false)
        );
        assert_eq!(
            parse("adkos: check page-tables failed"),
            check("page-tables", false)
        );
        assert_eq!(parse("adkos: check heap okay"), None);
        assert_eq!(parse("adkos: process 9 says adkos: check heap ok"), None);
        assert_eq!(parse("adkos: drivers started display=yes"), None);
    }
}
