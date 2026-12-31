//! Lines of production code that a rule allows only where a list gives the
//! reason: a new one fails until it is listed, once for each line, and an
//! entry whose line is gone fails too.

use std::fs;

use crate::build;
use crate::size::{is_test_file, production_lines, rust_files};

const SOURCE_ROOTS: &[&str] = &["boot", "core", "kernel", "libs", "user"];

/// A line the rule allows: its file, a part of it, and why.
pub type Listed = (&'static str, &'static str, &'static str);

/// Fails unless the production lines that `found` picks, outside the files
/// `free`, are those of `listed`; `rule` says what to do with a new one.
pub fn check(listed: &[Listed], free: &[&str], found: impl Fn(&str) -> bool, rule: &str) {
    let mut listed: Vec<Option<&Listed>> = listed.iter().map(Some).collect();
    let mut unlisted = Vec::new();
    for (file, line) in production(free).into_iter().filter(|(_, line)| found(line)) {
        let entry = listed.iter_mut().find(|entry| {
            entry.is_some_and(|(listed, part, _)| *listed == file && line.contains(part))
        });
        match entry {
            Some(entry) => *entry = None,
            None => unlisted.push(format!("{file}: {line}")),
        }
    }
    assert!(unlisted.is_empty(), "{rule}: {unlisted:?}");
    let gone: Vec<_> = listed.into_iter().flatten().collect();
    assert!(gone.is_empty(), "these listed lines are gone: {gone:?}");
}

/// Every line of production code outside the files `free`, with its file.
fn production(free: &[&str]) -> Vec<(String, String)> {
    let workspace = build::workspace();
    let mut lines = Vec::new();
    for root in SOURCE_ROOTS {
        for file in rust_files(&workspace.join(root)).expect(root) {
            let path = file.strip_prefix(&workspace).expect("inside the workspace");
            let name = path.to_string_lossy().replace('\\', "/");
            if is_test_file(path) || free.contains(&name.as_str()) {
                continue;
            }
            let source = fs::read_to_string(&file).expect("readable source");
            let production = production_lines(&source).into_iter();
            lines.extend(production.map(|line| (name.clone(), line.to_owned())));
        }
    }
    lines
}
