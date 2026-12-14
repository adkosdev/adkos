//! Lists of names are registries that many pull requests extend.
//! A list typed with its length, such as `[&str; 21]`, makes every one of
//! them rewrite the same count, so two of them conflict on that line. Such a
//! list is a slice (`&[&str]`), and a count that depends on it is computed
//! from it, never written by hand.

use std::path::Path;

use crate::Result;
use crate::size::rust_files;

/// Where the workspace keeps its Rust sources.
const ROOTS: &[&str] = &["boot", "core", "kernel", "libs", "user", "fuzz", "xtask"];

/// Whether a line declares a constant or static list of names with a
/// length written in it: the type between `: [` and `] =` ends in
/// `; <digits>` and its elements hold a `str`.
fn counts_names_by_hand(line: &str) -> bool {
    let Some((head, rest)) = line.split_once(": [") else {
        return false;
    };
    let declares = head
        .split_whitespace()
        .any(|word| word == "const" || word == "static");
    let Some((element, length)) = rest
        .split_once("] =")
        .and_then(|(typed, _)| typed.rsplit_once(';'))
    else {
        return false;
    };
    let length = length.trim();
    declares
        && !head.contains("fn ")
        && !head.contains('"')
        && element.contains("str")
        && !length.is_empty()
        && length.chars().all(|c| c.is_ascii_digit() || c == '_')
}

#[test]
fn hand_counts_are_recognized() {
    assert!(counts_names_by_hand("const NAMES: [&str; 3] = ["));
    assert!(counts_names_by_hand(
        "pub const PAIRS: [(&str, Cover); 13] = ["
    ));
    assert!(counts_names_by_hand(
        "    const PASSES: [(&str, &str); 3] = ["
    ));
    assert!(!counts_names_by_hand("const NAMES: &[&str] = &["));
    assert!(!counts_names_by_hand("const KEY: [[u8; 16]; 5] = ["));
    assert!(!counts_names_by_hand("let attempts: [(u64, &str); 4] = ["));
}

#[test]
fn no_list_of_names_counts_itself() -> Result {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    for root in ROOTS {
        for file in rust_files(&workspace.join(root))? {
            for (number, line) in std::fs::read_to_string(&file)?.lines().enumerate() {
                if counts_names_by_hand(line) {
                    let path = file.strip_prefix(&workspace)?.display().to_string();
                    found.push(format!("{path}:{}: {}", number + 1, line.trim()));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "write these lists as slices (&[...]):\n{}",
        found.join("\n")
    );
    Ok(())
}
