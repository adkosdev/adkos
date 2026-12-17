//! No row of `docs/debt.md` lists crates. A row that names every crate of a
//! kind is a line each pull request with a new crate edits, so two such pull
//! requests always conflict; the crates are listed one entry each where a tool
//! reads them, such as the `[[exemptions.<crate>]]` entries of
//! `supply-chain/config.toml`.

use std::collections::BTreeSet;

use crate::build;

/// The most crates of the lock files one row of the debt table may name.
const CRATES_PER_ROW: usize = 3;

/// The lock files whose packages count as crates.
const LOCKS: &[&str] = &["Cargo.lock", "fuzz/Cargo.lock", "loom/Cargo.lock"];

/// Every package name in `lock`, the text of a `Cargo.lock`.
fn packages(lock: &str) -> impl Iterator<Item = &str> {
    lock.lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
}

/// The code spans of `line` that name one of `crates`.
fn crates_named<'a>(line: &'a str, crates: &BTreeSet<&str>) -> BTreeSet<&'a str> {
    line.split('`')
        .skip(1)
        .step_by(2)
        .filter(|span| crates.contains(span))
        .collect()
}

/// Each `line: count` of a table row in `text` that names more than
/// `CRATES_PER_ROW` of `crates`.
fn crate_lists(text: &str, crates: &BTreeSet<&str>) -> Vec<String> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.starts_with('|'))
        .map(|(at, line)| (at + 1, crates_named(line, crates).len()))
        .filter(|&(_, count)| count > CRATES_PER_ROW)
        .map(|(line, count)| format!("{line}: {count} crates"))
        .collect()
}

#[test]
fn no_debt_row_lists_crates() {
    let workspace = build::workspace();
    let read = |path: &str| std::fs::read_to_string(workspace.join(path)).expect(path);
    let locks: Vec<String> = LOCKS.iter().map(|lock| read(lock)).collect();
    let crates: BTreeSet<&str> = locks.iter().flat_map(|lock| packages(lock)).collect();
    assert!(crates.contains("zeroize"), "the lock files list no crates");
    let found = crate_lists(&read("docs/debt.md"), &crates);
    assert!(
        found.is_empty(),
        "docs/debt.md rows that list crates, each a line every new crate edits; \
         keep one entry per crate where a tool reads it: {found:?}"
    );
}

#[test]
fn crate_lists_are_found() {
    let lock = "[[package]]\nname = \"a\"\n\n[[package]]\nname = \"b\"\nversion = \"1\"\nname = \"c\"\nname = \"d\"\n";
    let crates: BTreeSet<&str> = packages(lock).collect();
    assert_eq!(crates.len(), 4);
    let text = "| `a`, `b`, `c` and `a` | x |\n| `a` `b` `c` `d` |\nnot a row: `a` `b` `c` `d`\n";
    assert_eq!(crate_lists(text, &crates), ["2: 4 crates"]);
}
