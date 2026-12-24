//! A must-use result is dropped only with a stated reason: the workspace
//! denies `clippy::let_underscore_must_use`, and this check refuses every
//! way around that refusal. Each `#[expect]` of the lint gives a reason and
//! stands on the `let _ =` it excuses; nothing `allow`s it or a group that
//! holds it; and a whole crate may `#![expect]` it only if its root is in
//! `NOT_YET_REASONED`. That list only shrinks: once a listed crate drops no
//! result without its own reason, rustc finds the crate-wide expectation
//! unfulfilled and `xtask lint` fails until the entry goes. `_ = value;`
//! escapes the lint, so it is refused too.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::raw_bytes::without_comments;
use crate::size::rust_files;

/// This check, which names the lint it guards.
const THIS_CHECK: &str = "xtask/src/discarded.rs";

/// The raw-byte check, whose tests name the groups that hold the lint.
const RAW_BYTES_CHECK: &str = "xtask/src/raw_bytes.rs";

/// Crate roots that still drop results without a reason for each. `xtask`
/// stays: a host tool whose drops are writes to strings, best-effort
/// cleanup and reads it checks at the next step.
const NOT_YET_REASONED: &[&str] = &[
    "core/src/main.rs",
    "kernel/src/lib.rs",
    "libs/adkos/src/lib.rs",
    "user/src/bin/files.rs",
    "user/src/bin/net.rs",
    "user/src/bin/selftest.rs",
    "user/src/bin/shell.rs",
    "user/src/bin/users/main.rs",
    "user/src/bin/xhci.rs",
    "user/src/lib.rs",
    "xtask/src/main.rs",
];

/// Every directory clippy lints with the workspace's lints.
const SOURCE_ROOTS: &[&str] = &["boot", "core", "kernel", "libs", "user", "xtask"];

const LINT: &str = "clippy::let_underscore_must_use";

/// Groups that hold the lint and would switch it off with them.
const GROUPS: &[&str] = &["clippy::restriction", "clippy::all"];

pub fn check(workspace: &Path) -> Result {
    let mut wrong = Vec::new();
    for root in SOURCE_ROOTS {
        for file in rust_files(&workspace.join(root))? {
            let path = file.strip_prefix(workspace)?.to_string_lossy().into_owned();
            if let Some(fault) = fault(&path, &fs::read_to_string(&file)?) {
                wrong.push(format!("{path} ({fault})"));
            }
        }
    }
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!(
        "dropped results: {}; each `let _ =` of a must-use value takes \
         #[expect({LINT}, reason = \"...\")] right above it, and only the crate \
         roots of NOT_YET_REASONED in {THIS_CHECK} expect it crate-wide",
        wrong.join(", ")
    )
    .into())
}

/// What in `source`, the file at `path`, breaks the rule, if anything.
fn fault(path: &str, source: &str) -> Option<&'static str> {
    if path == THIS_CHECK || path == RAW_BYTES_CHECK {
        return None;
    }
    let code: String = without_comments(source)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let listed = NOT_YET_REASONED.contains(&path);
    if source
        .lines()
        .any(|line| line.trim_start().starts_with("_ = "))
    {
        Some("`_ =` without `let`")
    } else if ["allow(", "warn("]
        .iter()
        .any(|level| attributes(&code, level).next().is_some())
    {
        Some("an allow or warn of the lint")
    } else if ["allow(", "expect("]
        .iter()
        .any(|level| names_a_group(&code, level))
    {
        Some("an allow or expect of a group that holds the lint")
    } else if attributes(&code, "#![expect(").count() != usize::from(listed) {
        Some("a crate-wide expect outside NOT_YET_REASONED, or none in it")
    } else if !reasons_each_drop(&code) {
        Some("an expect with no reason or not on a `let _ =`")
    } else {
        None
    }
}

/// The text after `level` of each attribute in `code` that names the lint,
/// up to the end of the attribute.
fn attributes<'a>(code: &'a str, level: &'a str) -> impl Iterator<Item = &'a str> {
    code.split(level)
        .skip(1)
        .map(|rest| rest.split(")]").next().unwrap_or_default())
        .filter(|attribute| attribute.contains(LINT))
}

fn names_a_group(code: &str, level: &str) -> bool {
    code.split(level).skip(1).any(|rest| {
        let lints = rest.split(')').next().unwrap_or_default();
        lints.split(',').any(|lint| GROUPS.contains(&lint))
    })
}

/// Whether every item-level `#[expect]` of the lint gives a reason that is
/// not empty and stands right above a `let _ =`. Crate-wide ones need only
/// the reason.
fn reasons_each_drop(code: &str) -> bool {
    let reasoned = |attribute: &str| {
        attribute
            .split_once("reason=\"")
            .is_some_and(|(_, reason)| !reason.starts_with('"'))
    };
    let item_level = code.split("#[expect(").skip(1).all(|rest| {
        let Some((attribute, after)) = rest.split_once(")]") else {
            return false;
        };
        !attribute.contains(LINT) || (reasoned(attribute) && after.starts_with("let_="))
    });
    item_level && attributes(code, "#![expect(").all(reasoned)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTED: &str = "kernel/src/lib.rs";
    const OTHER: &str = "libs/wire/src/lib.rs";

    fn crate_wide(reason: &str) -> String {
        format!("#![expect(\n    {LINT},\n    reason = \"{reason}\"\n)]")
    }

    #[test]
    fn a_crate_wide_expect_stands_only_in_a_listed_root() {
        assert_eq!(fault(LISTED, &crate_wide("moving")), None);
        assert!(fault(OTHER, &crate_wide("moving")).is_some());
        let twice = format!("{}\n{}", crate_wide("a"), crate_wide("b"));
        assert!(fault(LISTED, &twice).is_some());
        assert!(fault(LISTED, "").is_some());
        assert!(fault(LISTED, &crate_wide("")).is_some());
    }

    #[test]
    fn each_drop_has_its_reason_right_above_it() {
        let reasoned = format!("#[expect({LINT}, reason = \"never fails\")]\nlet _ = f();");
        assert_eq!(fault(OTHER, &reasoned), None);
        for source in [
            format!("#[expect({LINT})]\nlet _ = f();"),
            format!("#[expect({LINT}, reason = \"\")]\nlet _ = f();"),
            format!("#[expect(/* x */ {LINT} /* reason= */)]\nlet _ = f();"),
            format!("#[expect({LINT}, reason = \"wide\")]\nmod a {{ fn b() {{ let _ = f(); }} }}"),
        ] {
            assert!(fault(OTHER, &source).is_some(), "{source}");
        }
    }

    #[test]
    fn no_allow_group_or_bare_underscore_gets_around_the_lint() {
        for source in [
            format!("#![allow({LINT}, reason = \"x\")]"),
            format!("#[cfg_attr(all(), allow({LINT}))]"),
            format!("#[warn({LINT})]"),
            format!("#![allow({})]", GROUPS[0]),
            format!(
                "#[expect({}, reason = \"x\")]",
                GROUPS[1].replace("::", " :: ")
            ),
            "fn f() {\n    _ = g();\n}".to_owned(),
        ] {
            assert!(fault(OTHER, &source).is_some(), "{source}");
        }
    }

    #[test]
    fn this_check_may_name_the_lint() {
        assert_eq!(
            fault(THIS_CHECK, "#[allow(clippy::let_underscore_must_use)]"),
            None
        );
    }
}
