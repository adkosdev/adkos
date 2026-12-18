//! A result is dropped with `let _ =` only with a stated reason: the
//! workspace denies `clippy::let_underscore_must_use`, each `expect` of it
//! must give a `reason`, and a whole crate may `allow` it only if its root is
//! in `NOT_YET_REASONED`. That list only shrinks: an entry whose crate no
//! longer drops a result fails, and none joins it.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::raw_bytes::without_comments;
use crate::size::rust_files;

/// This check, which names the lint it guards.
const THIS_CHECK: &str = "xtask/src/discarded.rs";

/// Crate roots that still drop results without a reason for each, allowing
/// the lint for the whole crate. `xtask` stays: a host tool whose drops are
/// writes to strings and best-effort cleanup.
const NOT_YET_REASONED: [&str; 10] = [
    "core/src/main.rs",
    "kernel/src/lib.rs",
    "user/src/bin/files.rs",
    "user/src/bin/net.rs",
    "user/src/bin/selftest.rs",
    "user/src/bin/shell.rs",
    "user/src/bin/users.rs",
    "user/src/bin/xhci.rs",
    "user/src/lib.rs",
    "xtask/src/main.rs",
];

/// Every directory clippy lints with the workspace's lints.
const SOURCE_ROOTS: [&str; 6] = ["boot", "core", "kernel", "libs", "user", "xtask"];

const LINT: &str = "clippy::let_underscore_must_use";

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
    for root in NOT_YET_REASONED {
        if !crate_drops_a_result(&workspace.join(root))? {
            wrong.push(format!("{root} (done: drop it from NOT_YET_REASONED)"));
        }
    }
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!(
        "dropped results: {}; each `let _ =` of a must-use value takes \
         #[expect({LINT}, reason = \"...\")], and only the crate roots of \
         NOT_YET_REASONED in {THIS_CHECK} may allow it, once; that list only shrinks",
        wrong.join(", ")
    )
    .into())
}

fn keeps_the_rule(path: &str, source: &str) -> bool {
    if path == THIS_CHECK {
        return true;
    }
    let attributes = naming_the_lint(source);
    let allows = attributes
        .iter()
        .filter(|(level, _)| *level == "allow")
        .count();
    let allowed = usize::from(NOT_YET_REASONED.contains(&path));
    allows == allowed
        && attributes
            .iter()
            .all(|(_, attribute)| attribute.contains("reason="))
}

/// The `allow` and `expect` attributes of `source` that name the lint, each
/// as its level and its text without spaces or comments.
fn naming_the_lint(source: &str) -> Vec<(&'static str, String)> {
    let code: String = without_comments(source)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let mut found = Vec::new();
    for level in ["allow", "expect"] {
        for rest in code.split(&format!("{level}(")).skip(1) {
            let attribute = rest.split(")]").next().unwrap_or_default();
            if attribute.contains(LINT) {
                found.push((level, attribute.to_owned()));
            }
        }
    }
    found
}

/// Whether the crate whose root is `root` still holds a `let _ =`: in the
/// root's own file for a binary, in its directory for a library.
fn crate_drops_a_result(root: &Path) -> Result<bool> {
    let is_binary = root.parent().is_some_and(|parent| parent.ends_with("bin"));
    let files = if is_binary {
        vec![root.to_path_buf()]
    } else {
        rust_files(root.parent().ok_or("a crate root has a directory")?)?
    };
    for file in files {
        if fs::read_to_string(&file)?.contains("let _ =") {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crate_wide_allow_stands_only_in_a_listed_root() {
        let allowing = format!("#![allow(\n    {LINT},\n    reason = \"moving\"\n)]");
        assert!(keeps_the_rule("kernel/src/lib.rs", &allowing));
        assert!(!keeps_the_rule("libs/vault/src/lib.rs", &allowing));
        assert!(!keeps_the_rule(
            "kernel/src/lib.rs",
            &format!("{allowing}\n{allowing}")
        ));
        assert!(!keeps_the_rule("kernel/src/lib.rs", ""));
    }

    #[test]
    fn every_expect_gives_a_reason() {
        let reasoned = format!("#[expect({LINT}, reason = \"never fails\")]\nlet _ = f();");
        assert!(keeps_the_rule("libs/vault/src/lib.rs", &reasoned));
        let bare = format!("#[expect({LINT})]\nlet _ = f();");
        assert!(!keeps_the_rule("libs/vault/src/lib.rs", &bare));
        let hidden = format!("#[expect(/* x */ {LINT} /* reason= */)]");
        assert!(!keeps_the_rule("libs/vault/src/lib.rs", &hidden));
    }

    #[test]
    fn this_check_may_name_the_lint() {
        assert!(keeps_the_rule(
            THIS_CHECK,
            "#[allow(clippy::let_underscore_must_use)]"
        ));
    }
}
