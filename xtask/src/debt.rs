//! The rows of Known debt are files of `docs/debt/`, one each, so that two
//! pull requests that record debt do not conflict: in one table, git takes
//! edits of neighbouring rows for edits of the same lines.
//!
//! No row lists crates. One that names every crate of a kind is a line each
//! pull request with a new crate edits; the crates are listed one entry each
//! where a tool reads them, such as the `[[exemptions.<crate>]]` entries of
//! `supply-chain/config.toml`.

use std::collections::BTreeSet;
use std::fs;

use crate::{build, guarantees};

/// The page that explains the rows, and holds none.
const PAGE: &str = "docs/debt.md";

/// The directory of the rows.
const ROWS: &str = "docs/debt";

/// The points a row ends with, in order.
const POINTS: [&str; 3] = ["- Class: ", "- Why: ", "- Stage: "];

/// The classes `PAGE` defines. A row may add when its class changes.
const CLASSES: [&str; 2] = ["Critical", "Minor"];

/// The most crates of the lock files one row may name.
const CRATES_PER_ROW: usize = 3;

/// The lock files whose packages count as crates.
const LOCKS: &[&str] = &["Cargo.lock", "fuzz/Cargo.lock", "loom/Cargo.lock"];

/// Every package name in `lock`, the text of a `Cargo.lock`.
fn packages(lock: &str) -> impl Iterator<Item = &str> {
    lock.lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
}

/// The code spans of `text` that name one of `crates`.
fn crates_named<'a>(text: &'a str, crates: &BTreeSet<&str>) -> BTreeSet<&'a str> {
    text.split('`')
        .skip(1)
        .step_by(2)
        .filter(|span| crates.contains(span))
        .collect()
}

/// What is wrong with the row `name`.md, whose text is `text`.
fn row_problems(name: &str, text: &str, crates: &BTreeSet<&str>) -> Vec<String> {
    let mut problems = Vec::new();
    let heading = text.lines().next().and_then(|line| line.strip_prefix("# "));
    if heading.map(guarantees::anchor).as_deref() != Some(name) {
        problems.push("is not named after its `# ` heading".to_owned());
    }
    let points: Vec<&str> = text.lines().filter(|line| line.starts_with("- ")).collect();
    let has_points = points.len() == POINTS.len()
        && points.iter().zip(POINTS).all(|(line, point)| {
            line.strip_prefix(point)
                .is_some_and(|rest| !rest.trim().is_empty())
        });
    if !has_points {
        problems.push(format!("does not end with the points {POINTS:?}"));
    } else if !CLASSES
        .iter()
        .any(|class| points[0].trim_start_matches(POINTS[0]).starts_with(class))
    {
        problems.push(format!("has a class other than {CLASSES:?}"));
    }
    let named = crates_named(text, crates).len();
    if named > CRATES_PER_ROW {
        problems.push(format!("lists {named} crates, so every new crate edits it"));
    }
    problems
}

#[test]
fn each_row_of_debt_is_a_file_of_its_own() {
    let workspace = build::workspace();
    let read = |path: &str| fs::read_to_string(workspace.join(path)).expect(path);
    let locks: Vec<String> = LOCKS.iter().map(|lock| read(lock)).collect();
    let crates: BTreeSet<&str> = locks.iter().flat_map(|lock| packages(lock)).collect();
    assert!(!crates.is_empty(), "the lock files list no crates");
    assert!(
        !read(PAGE).lines().any(|line| line.starts_with('|')),
        "{PAGE} holds a table: a row is a file in {ROWS}/"
    );
    let mut problems = Vec::new();
    for file in fs::read_dir(workspace.join(ROWS)).expect(ROWS) {
        let file = file.expect(ROWS).file_name();
        let file = file.to_str().expect("a file name in UTF-8");
        let name = file.strip_suffix(".md").expect("a Markdown file");
        let found = row_problems(name, &read(&format!("{ROWS}/{file}")), &crates);
        problems.extend(
            found
                .iter()
                .map(|problem| format!("{ROWS}/{file} {problem}")),
        );
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn a_row_without_its_parts_is_found() {
    let lock = "[[package]]\nname = \"a\"\n\n[[package]]\nname = \"b\"\nversion = \"1\"\nname = \"c\"\nname = \"d\"\n";
    let crates: BTreeSet<&str> = packages(lock).collect();
    assert_eq!(crates.len(), 4);
    let row =
        "# No `x` yet\n\nIt has `a`, `b`, `c` and `a`.\n\n- Class: Minor\n- Why: y\n- Stage: 2\n";
    assert!(row_problems("no-x-yet", row, &crates).is_empty());
    for (name, text) in [
        ("other", row.to_owned()),
        ("no-x-yet", row.replace("# ", "")),
        ("no-x-yet", row.replace("- Why: y\n", "")),
        ("no-x-yet", row.replace("- Why: y", "- Why: ")),
        ("no-x-yet", row.replace("Minor", "Small")),
        ("no-x-yet", row.replace("and `a`", "and `d`")),
    ] {
        assert_eq!(row_problems(name, &text, &crates).len(), 1, "{text}");
    }
}
