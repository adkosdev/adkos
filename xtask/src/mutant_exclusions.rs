//! `.cargo/mutants.toml` leaves out mutants that no test can catch, each by a
//! pattern that names the file, the column and the function. Renaming one of
//! them or editing the line leaves such a pattern without a mutant, and the mutant it
//! left out alive. A pull request tests only the mutants on the lines it
//! changes, so without this check a renamed function would show only at
//! night. It runs before every run of the mutants and fails while a pattern
//! matches none of the workspace. Not seen: a pattern with several columns
//! of which only some still match, and one whose mutant tests now catch.

use std::io::Write;
use std::process::{Command, Stdio};

use crate::{Result, build};

pub fn check() -> Result {
    let config = std::fs::read_to_string(build::workspace().join(".cargo/mutants.toml"))?;
    let listed = Command::new("cargo")
        .current_dir(build::workspace())
        .args(["mutants", "--list", "--no-config", "--workspace"])
        .args(["--colors", "never"])
        .output()?;
    if !listed.status.success() {
        let error = String::from_utf8_lossy(&listed.stderr);
        return Err(format!("cargo mutants --list failed: {error}").into());
    }
    let stale = stale(&patterns(&config)?, &String::from_utf8(listed.stdout)?)?;
    if stale.is_empty() {
        return Ok(());
    }
    Err(format!(
        "these patterns of exclude_re in .cargo/mutants.toml match no mutant any more: \
         correct each for the code as it is now, or remove it:\n{}",
        stale.join("\n")
    )
    .into())
}

/// The patterns of `exclude_re` in `config`, which holds one on each line. A
/// TOML string with no escape but `\\` and `\"` reads the same as JSON.
fn patterns(config: &str) -> Result<Vec<String>> {
    let patterns = config
        .lines()
        .skip_while(|line| *line != "exclude_re = [")
        .skip(1)
        .take_while(|line| *line != "]")
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| serde_json::from_str(line.trim_end_matches(',')))
        .collect::<std::result::Result<Vec<String>, _>>()?;
    if patterns.is_empty() {
        return Err("no exclude_re list found in .cargo/mutants.toml".into());
    }
    Ok(patterns)
}

/// The `patterns` that match no line of `mutants`.
fn stale(patterns: &[String], mutants: &str) -> Result<Vec<String>> {
    let mut stale = Vec::new();
    for pattern in patterns {
        if !matches(pattern, mutants)? {
            stale.push(pattern.clone());
        }
    }
    Ok(stale)
}

/// Whether `pattern` matches a line of `mutants`, by `grep`, which spells
/// the two classes the list uses, `\d` and `\S`, in another way. A class
/// it does not know leaves the pattern without a match, and the check fails.
/// `grep` ends without reading its input when it cannot read the pattern, so
/// only how it ended counts.
fn matches(pattern: &str, mutants: &str) -> Result<bool> {
    let pattern = pattern
        .replace(r"\d", "[0-9]")
        .replace(r"\S", "[^[:space:]]");
    let mut grep = Command::new("grep")
        .args(["-cE", "-e", &pattern])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    if let Some(mut input) = grep.stdin.take() {
        let _ = input.write_all(mutants.as_bytes());
    }
    match grep.wait()?.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(format!("grep cannot read the pattern {pattern}").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"
examine_globs = [
    "a.rs",
]
exclude_re = [
    # Why.
    "^a\\.rs:\\d+:20: replace < with <= in System(<L>)?::submit$",

    "(replace|in) (\\S+::)?proofs::",
]
other = []
"#;

    #[test]
    fn a_pattern_whose_function_was_renamed_is_stale() {
        let patterns = patterns(CONFIG).unwrap();
        assert_eq!(patterns.len(), 2);
        let proof = "b.rs:1:1: replace proofs::holds with ()";
        let before = format!("a.rs:7:20: replace < with <= in System<L>::submit\n{proof}");
        assert!(stale(&patterns, &before).unwrap().is_empty());
        let after = format!("a.rs:7:20: replace < with <= in Queue::submit\n{proof}");
        assert_eq!(stale(&patterns, &after).unwrap(), patterns[..1]);
    }

    #[test]
    fn a_config_without_the_list_or_with_a_broken_pattern_fails() {
        assert!(patterns("examine_globs = [\n]\n").is_err());
        assert!(patterns("exclude_re = [\n    'literal',\n]\n").is_err());
        let long = "a line\n".repeat(100_000);
        let error = stale(&["(".into()], &long).unwrap_err().to_string();
        assert!(error.starts_with("grep cannot read"), "{error}");
    }

    #[test]
    fn the_real_list_is_read_whole() {
        let config =
            std::fs::read_to_string(build::workspace().join(".cargo/mutants.toml")).unwrap();
        for pattern in patterns(&config).unwrap() {
            assert!(matches(&pattern, "").is_ok(), "{pattern}");
        }
    }
}
