//! No Markdown file the repository tracks grows past `DEFAULT_LIMIT` lines,
//! so documentation is split by topic before it becomes hard to read.
//!
//! A file already past the default caps itself with a first line of the form
//! `<!-- line-limit: N -->`. The cap may not leave more than `SLACK` lines
//! unused, so it falls as the file is split, and against a base revision it
//! may only fall: a change cannot add a cap or raise one to let a file grow.
//! A file that uses 90 % of its limit or more draws a warning, so it is split
//! before it fills.

use std::path::Path;
use std::process::Command;

use crate::{Result, size};

const DEFAULT_LIMIT: usize = 800;
const SLACK: usize = 50;
/// A file warns once it uses this many percent of its limit.
const WARN_PERCENT: usize = 90;
const CAP_PREFIX: &str = "<!-- line-limit: ";
const CAP_SUFFIX: &str = " -->";

pub fn check(texts: &[(String, String)]) -> Result {
    let problems: Vec<String> = texts
        .iter()
        .filter(|(path, _)| is_markdown(path))
        .filter_map(|(path, text)| {
            let problem = check_text(text).err()?;
            Some(format!("{path}: {problem}"))
        })
        .collect();
    for (path, text) in texts.iter().filter(|(path, _)| is_markdown(path)) {
        if let Some(warning) = near_limit(text) {
            println!("::warning file={path}::{warning}");
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("documentation size:\n{}", problems.join("\n")).into())
    }
}

/// Fails with each Markdown file of `texts` whose cap is new or higher than
/// at the `base` revision, read from the repository at `workspace`. A file
/// absent at the base, renamed ones included, has no cap there.
pub fn check_against(workspace: &Path, texts: &[(String, String)], base: &str) -> Result {
    size::git(
        workspace,
        &["rev-parse", "--verify", &format!("{base}^{{commit}}")],
    )?;
    let mut problems = Vec::new();
    for (path, text) in texts.iter().filter(|(path, _)| is_markdown(path)) {
        let Some(cap) = first_cap(text) else {
            continue;
        };
        let before = text_at(workspace, base, path)?;
        if let Some(problem) = raised(cap, before.as_deref().and_then(first_cap)) {
            problems.push(format!("{path}: {problem}"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "documentation size against {base}:\n{}",
            problems.join("\n")
        )
        .into())
    }
}

/// The text of `path` at `revision`, untrimmed, or `None` when it is absent.
fn text_at(workspace: &Path, revision: &str, path: &str) -> Result<Option<String>> {
    let object = format!("{revision}:{path}");
    if size::git(workspace, &["cat-file", "-e", &object]).is_err() {
        return Ok(None);
    }
    let output = Command::new("git")
        .current_dir(workspace)
        .args(["show", &object])
        .output()?;
    if !output.status.success() {
        return Err(format!("git show {object} failed").into());
    }
    Ok(Some(String::from_utf8(output.stdout)?))
}

/// The cap a text's first line declares, if it declares a well-formed one.
fn first_cap(text: &str) -> Option<usize> {
    declared_cap(text.lines().next().unwrap_or(""))
        .ok()
        .flatten()
}

/// Why a file's `cap` is not allowed against its cap at the base, if it is not.
fn raised(cap: usize, base: Option<usize>) -> Option<String> {
    match base {
        None => Some(format!(
            "adds a cap of {cap}: split it by topic to {DEFAULT_LIMIT} lines instead"
        )),
        Some(base) if cap > base => Some(format!(
            "raises its cap from {base} to {cap}: split it by topic instead"
        )),
        Some(_) => None,
    }
}

fn is_markdown(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("md"))
}

/// A warning when a file within its limit uses `WARN_PERCENT` of it, so it is
/// split before one more line makes the merge queue refuse it.
fn near_limit(text: &str) -> Option<String> {
    let lines = text.lines().count();
    let limit = first_cap(text).unwrap_or(DEFAULT_LIMIT);
    (lines <= limit && lines * 100 >= limit * WARN_PERCENT)
        .then(|| format!("{lines} of {limit} lines: split it by topic before it fills"))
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
    if lines <= DEFAULT_LIMIT {
        return Err(format!(
            "{lines} lines, within the default of {DEFAULT_LIMIT}: remove the cap"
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
    let first = first.trim_start_matches('\u{feff}').trim();
    let Some(rest) = first.strip_prefix(CAP_PREFIX) else {
        return Ok(None);
    };
    let number = rest
        .strip_suffix(CAP_SUFFIX)
        .ok_or_else(|| format!("first line `{first}` does not end with `{CAP_SUFFIX}`"))?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "first line `{first}` does not name a number of lines"
        ));
    }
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
    fn a_cap_may_only_fall_against_the_base() {
        assert!(raised(1000, Some(1000)).is_none());
        assert!(raised(900, Some(1000)).is_none());
        assert!(raised(1001, Some(1000)).is_some());
        assert!(raised(1000, None).is_some());
        assert_eq!(first_cap("\n<!-- line-limit: 900 -->\n"), None);
        assert_eq!(first_cap("<!-- line-limit: 900 -->\n"), Some(900));
    }

    #[test]
    fn refuses_a_malformed_cap() {
        assert!(check_text(&text_of("<!-- line-limit: many -->", 10)).is_err());
        assert!(check_text(&text_of("<!-- line-limit: 1000", 10)).is_err());
        assert!(check_text(&text_of(&format!("<!-- line-limit: {} -->", u128::MAX), 10)).is_err());
    }

    #[test]
    fn refuses_a_cap_on_a_file_back_under_the_default() {
        let problem = check_text(&text_of("<!-- line-limit: 1000 -->", 100)).unwrap_err();
        assert!(problem.contains("remove the cap"), "{problem}");
    }

    #[test]
    fn reads_a_cap_after_a_byte_order_mark_or_with_crlf() {
        let text = text_of("\u{feff}<!-- line-limit: 1000 -->", 1000).replace('\n', "\r\n");
        assert!(check_text(&text).is_ok());
    }

    #[test]
    fn counts_a_last_line_without_a_newline() {
        let mut text = text_of("# Title", DEFAULT_LIMIT);
        text.push_str("one more");
        assert!(check_text(&text).is_err());
    }

    #[test]
    fn refuses_a_signed_or_oversized_cap() {
        assert!(check_text(&text_of("<!-- line-limit: +900 -->", 900)).is_err());
        let huge = format!("<!-- line-limit: {}0 -->", usize::MAX);
        assert!(check_text(&text_of(&huge, 900)).is_err());
    }

    #[test]
    fn warns_from_ninety_percent_of_the_limit() {
        let near = DEFAULT_LIMIT * WARN_PERCENT / 100;
        assert!(near_limit(&text_of("# Title", near - 1)).is_none());
        assert!(near_limit(&text_of("# Title", near)).is_some());
        assert!(near_limit(&text_of("# Title", DEFAULT_LIMIT)).is_some());
        assert!(near_limit(&text_of("# Title", DEFAULT_LIMIT + 1)).is_none());
        assert!(near_limit(&text_of("<!-- line-limit: 1000 -->", 1000)).is_some());
    }

    #[test]
    fn counts_an_empty_file_as_within_the_limit() {
        assert!(check_text("").is_ok());
    }
}
