//! No Markdown file the repository tracks grows past `DEFAULT_LIMIT` lines,
//! so documentation is split by topic before it becomes hard to read.
//!
//! A file already past the default caps itself with a first line of the form
//! `<!-- line-limit: N -->`. The cap may not leave more than `SLACK` lines
//! unused, so it falls as the file is split and never climbs back unnoticed.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::Result;

const DEFAULT_LIMIT: usize = 800;
const SLACK: usize = 50;
const CAP_PREFIX: &str = "<!-- line-limit: ";
const CAP_SUFFIX: &str = " -->";

pub fn check(workspace: &Path) -> Result {
    let mut problems = Vec::new();
    for path in tracked_markdown(workspace)? {
        let text = fs::read_to_string(workspace.join(&path))
            .map_err(|error| format!("{path}: {error}"))?;
        if let Err(problem) = check_text(&text) {
            problems.push(format!("{path}: {problem}"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("documentation size:\n{}", problems.join("\n")).into())
    }
}

fn tracked_markdown(workspace: &Path) -> Result<Vec<String>> {
    let listed = Command::new("git")
        .args(["ls-files", "-z", "*.md"])
        .current_dir(workspace)
        .output()
        .map_err(|error| format!("git ls-files: {error}"))?;
    if !listed.status.success() {
        let reason = String::from_utf8_lossy(&listed.stderr);
        return Err(format!("git ls-files failed: {}", reason.trim()).into());
    }
    Ok(String::from_utf8_lossy(&listed.stdout)
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Checks one file's line count against its cap, or the default.
fn check_text(text: &str) -> std::result::Result<(), String> {
    let lines = text.lines().count();
    let first = text.lines().next().unwrap_or("");
    let Some(cap) = declared_cap(first)? else {
        if lines > DEFAULT_LIMIT {
            return Err(format!(
                "{lines} lines, over the limit of {DEFAULT_LIMIT}: split it by topic"
            ));
        }
        return Ok(());
    };
    if cap <= DEFAULT_LIMIT {
        return Err(format!(
            "caps itself at {cap}, within the default of {DEFAULT_LIMIT}: remove the cap"
        ));
    }
    if lines > cap {
        return Err(format!(
            "{lines} lines, over its cap of {cap}: split it by topic"
        ));
    }
    if cap - lines > SLACK {
        return Err(format!(
            "{lines} lines under a cap of {cap}: lower the cap to {lines}"
        ));
    }
    Ok(())
}

/// The cap a first line declares, `None` when it declares none.
fn declared_cap(first: &str) -> std::result::Result<Option<usize>, String> {
    let Some(rest) = first.trim_end().strip_prefix(CAP_PREFIX) else {
        return Ok(None);
    };
    let number = rest
        .strip_suffix(CAP_SUFFIX)
        .ok_or_else(|| format!("first line `{first}` does not end with `{CAP_SUFFIX}`"))?;
    number
        .parse()
        .map(Some)
        .map_err(|_| format!("first line `{first}` does not name a number of lines"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(first: &str, total: usize) -> String {
        let mut text = format!("{first}\n");
        for _ in 1..total {
            text.push_str("line\n");
        }
        text
    }

    #[test]
    fn accepts_a_file_at_the_default_limit() {
        assert!(check_text(&text_of("# Title", DEFAULT_LIMIT)).is_ok());
    }

    #[test]
    fn refuses_a_file_past_the_default_limit() {
        assert!(check_text(&text_of("# Title", DEFAULT_LIMIT + 1)).is_err());
    }

    #[test]
    fn accepts_a_file_within_its_cap() {
        assert!(check_text(&text_of("<!-- line-limit: 1000 -->", 1000)).is_ok());
        assert!(check_text(&text_of("<!-- line-limit: 1000 -->", 1000 - SLACK)).is_ok());
    }

    #[test]
    fn refuses_a_file_past_its_cap() {
        assert!(check_text(&text_of("<!-- line-limit: 1000 -->", 1001)).is_err());
    }

    #[test]
    fn refuses_a_cap_with_too_much_room() {
        assert!(check_text(&text_of("<!-- line-limit: 1000 -->", 1000 - SLACK - 1)).is_err());
    }

    #[test]
    fn refuses_a_cap_within_the_default() {
        assert!(check_text(&text_of("<!-- line-limit: 800 -->", 10)).is_err());
    }

    #[test]
    fn refuses_a_malformed_cap() {
        assert!(check_text(&text_of("<!-- line-limit: many -->", 10)).is_err());
        assert!(check_text(&text_of("<!-- line-limit: 1000", 10)).is_err());
        assert!(check_text(&text_of(&format!("<!-- line-limit: {} -->", u128::MAX), 10)).is_err());
    }

    #[test]
    fn counts_an_empty_file_as_within_the_limit() {
        assert!(check_text("").is_ok());
    }
}
