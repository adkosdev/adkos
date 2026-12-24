//! Numbers are read from bytes only through `adkos-bytes`: `clippy.toml`
//! refuses the raw `from_*_bytes` conversions, and this check refuses any way
//! around that refusal except in the reader itself.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::size::rust_files;

/// The reader, the one place the raw conversions belong.
const READER: &str = "libs/bytes/src/lib.rs";

/// The reader names the lint once for each of its two raw modules, `be`
/// and `le`.
const READER_NAMES: usize = 2;

/// This check, which names the lint it guards.
const THIS_CHECK: &str = "xtask/src/raw_bytes.rs";

/// Every directory clippy lints with the workspace's `clippy.toml`.
const SOURCE_ROOTS: &[&str] = &["boot", "core", "kernel", "libs", "user", "xtask"];

/// The lint's name, old and new; any text naming it outside the allowed
/// files is refused, wherever it stands.
const LINT: &str = "disallowed_method";

/// Lints that are not the rule's but switch it off with them.
const GROUPS: &[&str] = &["clippy::style", "clippy::all", "warnings"];

pub fn check(workspace: &Path) -> Result {
    let mut wrong = Vec::new();
    for root in SOURCE_ROOTS {
        wrong.extend(second_configs(&workspace.join(root))?);
        for file in rust_files(&workspace.join(root))? {
            let path = file.strip_prefix(workspace)?.to_string_lossy().into_owned();
            if !keeps_the_rule(&path, &fs::read_to_string(&file)?) {
                wrong.push(path);
            }
        }
    }
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!(
        "raw byte reads: {}; numbers are read through adkos-bytes, and only {READER} \
         may name clippy::{LINT}s, twice",
        wrong.join(", ")
    )
    .into())
}

/// A `clippy.toml` below the workspace's, which would replace its rules for
/// every crate under it.
fn second_configs(directory: &Path) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            found.extend(second_configs(&path)?);
        } else if path
            .file_name()
            .is_some_and(|name| name == "clippy.toml" || name == ".clippy.toml")
        {
            found.push(format!("{} (a second clippy.toml)", path.display()));
        }
    }
    Ok(found)
}

fn keeps_the_rule(path: &str, source: &str) -> bool {
    if path == THIS_CHECK {
        return true;
    }
    let allowed = if path == READER { READER_NAMES } else { 0 };
    source.matches(LINT).count() == allowed && !allows_a_group(source)
}

/// Whether an `allow` or `expect` attribute of `source` names a lint group
/// that holds the rule. Comments and spaces are dropped, so
/// `clippy :: all` and `/* x */ clippy::all` are caught too.
pub fn allows_a_group(source: &str) -> bool {
    let code: String = without_comments(source)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    ["allow(", "expect("].iter().any(|level| {
        code.split(level).skip(1).any(|rest| {
            let lints = rest.split(')').next().unwrap_or_default();
            lints.split(',').any(|lint| GROUPS.contains(&lint))
        })
    })
}

/// `source` without its `//` and `/* */` comments, which an attribute may
/// hold between its lints. A comment marker inside a string is taken as a
/// comment too, which only makes the check stricter.
pub fn without_comments(source: &str) -> String {
    let mut code = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(start) = rest.find("//").into_iter().chain(rest.find("/*")).min() {
        code.push_str(&rest[..start]);
        let (close, skip) = if rest[start..].starts_with("//") {
            ("\n", 0)
        } else {
            ("*/", 2)
        };
        rest = rest[start..]
            .find(close)
            .map_or("", |end| &rest[start + end + skip..]);
    }
    code.push_str(rest);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lint_may_be_named_only_where_it_is_allowed() {
        let once = format!("#![allow(clippy::{LINT}s, reason = \"moving\")]");
        assert!(!keeps_the_rule("libs/acpi/src/lib.rs", &once));
        let twice = format!("{once}\nmacro_rules! m {{ () => {{ #[allow(clippy::{LINT})] }} }}");
        assert!(keeps_the_rule(READER, &twice));
        assert!(!keeps_the_rule(READER, &once));
        assert!(!keeps_the_rule(READER, &format!("{twice}\n{once}")));
    }

    #[test]
    fn groups_that_hold_the_lint_may_not_be_allowed() {
        for source in [
            "#[allow(warnings)]",
            "#[allow(clippy :: style)]",
            "#[cfg_attr(test, expect(dead_code, clippy::all))]",
            "#![allow(/* moving */ clippy::style)]",
            "#![allow(// moving\n clippy::all)]",
        ] {
            assert!(allows_a_group(source), "{source}");
        }
        for source in [
            "#![deny(clippy::all)]",
            "#[allow(clippy::alloc_instead_of_core)]",
            "#[allow(clippy::allow_attributes)]",
        ] {
            assert!(!allows_a_group(source), "{source}");
        }
    }

    #[test]
    fn the_workspace_keeps_the_rule() -> Result {
        check(&crate::build::workspace())
    }
}
