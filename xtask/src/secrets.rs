//! Secrets are held in `adkos_crypto::Secret`, which cannot be printed:
//! `clippy.toml` refuses `zeroize::Zeroizing`, which can, and this check
//! refuses any way around that refusal except once in each file of
//! `NOT_YET_MOVED`. That list only shrinks: a file leaves it when its
//! secrets move to `Secret`, an entry whose file no longer uses `Zeroizing`
//! fails, and none joins it.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::raw_bytes::allows_a_group;
use crate::size::rust_files;

/// This check, which names the lint it guards, and the one whose test names
/// the lint groups it refuses.
const THIS_CHECK: &str = "xtask/src/secrets.rs";
const GROUP_CHECK: &str = "xtask/src/raw_bytes.rs";

/// Files still holding a secret in `Zeroizing`, each allowing the lint once.
const NOT_YET_MOVED: &[&str] = &["user/src/bin/shell.rs", "user/src/bin/users.rs"];

/// Files that keep `Zeroizing` for good, each allowing the lint once: the
/// kernel's message copies, which it wipes but never reads as secrets.
const KEPT: &[&str] = &["kernel/src/process.rs"];

/// Every directory clippy lints with the workspace's `clippy.toml`.
const SOURCE_ROOTS: &[&str] = &["boot", "core", "kernel", "libs", "user", "xtask"];

/// The lint's name, old and new; any text naming it outside the allowed
/// files is refused, wherever it stands.
const LINT: &str = "disallowed_type";

const OLD_WAY: &str = "Zeroizing";

pub fn check(workspace: &Path) -> Result {
    let mut wrong = Vec::new();
    for root in SOURCE_ROOTS {
        for file in rust_files(&workspace.join(root))? {
            let path = file.strip_prefix(workspace)?.to_string_lossy().into_owned();
            if !keeps_the_rule(&path, &fs::read_to_string(&file)?) {
                wrong.push(path);
            }
        }
    }
    for file in lint_settings(workspace)? {
        if fs::read_to_string(workspace.join(&file))?.contains(LINT) {
            wrong.push(format!("{file} (turns the lint off for a whole crate)"));
        }
    }
    for file in NOT_YET_MOVED {
        if !fs::read_to_string(workspace.join(file))?.contains(OLD_WAY) {
            wrong.push(format!("{file} (moved: drop it from NOT_YET_MOVED)"));
        }
    }
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!(
        "secrets outside Secret: {}; only each file of NOT_YET_MOVED in {THIS_CHECK} \
         may name clippy::{LINT}s, once, and that list only shrinks",
        wrong.join(", ")
    )
    .into())
}

fn keeps_the_rule(path: &str, source: &str) -> bool {
    if path == THIS_CHECK || path == GROUP_CHECK {
        return true;
    }
    let allowed = usize::from(NOT_YET_MOVED.contains(&path) || KEPT.contains(&path));
    source.matches(LINT).count() == allowed && !allows_a_group(source)
}

/// The files that can set lint levels for whole crates: every `Cargo.toml`
/// and Cargo's own configuration.
fn lint_settings(workspace: &Path) -> Result<Vec<String>> {
    let mut files = vec![
        String::from("Cargo.toml"),
        String::from(".cargo/config.toml"),
    ];
    for root in SOURCE_ROOTS {
        manifests(&workspace.join(root), workspace, &mut files)?;
    }
    files.retain(|file| workspace.join(file).exists());
    Ok(files)
}

fn manifests(directory: &Path, workspace: &Path, found: &mut Vec<String>) -> Result {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() && !crate::size::is_build_output(&path) {
            manifests(&path, workspace, found)?;
        } else if path.file_name().is_some_and(|name| name == "Cargo.toml") {
            found.push(path.strip_prefix(workspace)?.to_string_lossy().into_owned());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lint_may_be_named_only_where_it_is_allowed() {
        let allowing = format!("#![allow(clippy::{LINT}s, reason = \"moving\")]");
        assert!(keeps_the_rule("user/src/bin/users.rs", &allowing));
        assert!(!keeps_the_rule("libs/vault/src/lib.rs", &allowing));
        assert!(!keeps_the_rule(
            "user/src/bin/users.rs",
            &format!("{allowing}\n{allowing}")
        ));
        assert!(!keeps_the_rule(
            "user/src/bin/users.rs",
            &format!("{allowing}\n#[allow({group})]", group = "warnings")
        ));
    }

    #[test]
    fn the_workspace_keeps_the_rule() -> Result {
        check(&crate::build::workspace())
    }
}
