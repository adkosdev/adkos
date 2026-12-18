//! A wait looks once more after its deadline. Code that polls with
//! `while clock() < limit` gives up without that look when the clock jumps
//! past the limit while the wait sleeps, as it does after the machine stood
//! still for a while: a disk command that had already finished then counts
//! as lost and the driver stops serving its disk. Production code polls as
//! `loop { if done { .. } if clock() >= limit { .. } pause(..) }` instead.

use std::fs;

use crate::build;
use crate::size::{is_test_file, production_lines, rust_files};

const SOURCE_ROOTS: [&str; 5] = ["boot", "core", "kernel", "libs", "user"];

/// Whether `line` is a loop that checks the clock before what it waits for.
fn checks_the_clock_first(line: &str) -> bool {
    line.starts_with("while ") && line.contains("clock() <")
}

#[test]
fn every_wait_looks_once_more_after_its_deadline() {
    let workspace = build::workspace();
    let mut found = Vec::new();
    for root in SOURCE_ROOTS {
        for file in rust_files(&workspace.join(root)).expect(root) {
            let path = file.strip_prefix(&workspace).expect("inside the workspace");
            if is_test_file(path) {
                continue;
            }
            let source = fs::read_to_string(&file).expect("readable source");
            found.extend(
                production_lines(&source)
                    .into_iter()
                    .filter(|line| checks_the_clock_first(line))
                    .map(|line| format!("{}: {line}", path.display())),
            );
        }
    }
    assert!(
        found.is_empty(),
        "these waits give up without a last look when the clock jumps past their \
         deadline; poll the thing first and the clock after it: {found:?}"
    );
}

#[test]
fn finds_a_wait_that_checks_the_clock_first() {
    assert!(checks_the_clock_first("while clock() < limit {"));
    assert!(checks_the_clock_first(
        "while status & DONE == 0 && clock() < limit"
    ));
    assert!(!checks_the_clock_first("if clock() >= limit {"));
}
