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

/// Whether a declaration declares a constant or static list of names with
/// a length written in it: the type between `: [` and `] =` ends in
/// `; <digits>` and its elements hold a `str`. A length given by a named
/// constant is allowed, since that constant states something else.
fn counts_names_by_hand(declaration: &str) -> bool {
    if declaration.trim_start().starts_with("//") {
        return false;
    }
    let Some((head, rest)) = declaration.split_once(": [") else {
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
        && (element.contains("&str") || element.contains(" str"))
        && !length.is_empty()
        && length.chars().all(|c| c.is_ascii_digit() || c == '_')
}

/// The declarations of `source`, one per line, with a type that rustfmt
/// broke over several lines joined up to its `=`.
fn declarations(source: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut lines = source.lines().enumerate();
    while let Some((number, line)) = lines.next() {
        let mut declaration = line.trim().to_owned();
        if declaration.ends_with(": [(") {
            while !declaration.contains('=') {
                let Some((_, next)) = lines.next() else { break };
                declaration.push_str(next.trim());
            }
        }
        found.push((number + 1, declaration));
    }
    found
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
    assert!(counts_names_by_hand(
        r#"const ROOTS: [&str; 2] = ["a;b", "c"];"#
    ));
    assert!(counts_names_by_hand(
        "pub(crate) static KEYS: [&'static str; 1] = ["
    ));
    assert!(!counts_names_by_hand("const NAMES: &[&str] = &["));
    assert!(!counts_names_by_hand("const KEY: [[u8; 16]; 5] = ["));
    assert!(!counts_names_by_hand("let attempts: [(u64, &str); 4] = ["));
    assert!(!counts_names_by_hand("const fn pick() -> [&str; 2] = ["));
    assert!(!counts_names_by_hand("const OPS: [Instruction; 3] = ["));
    assert!(!counts_names_by_hand("const RULES: [Constraint; 2] = ["));
    assert!(!counts_names_by_hand("// const NAMES: [&str; 3] = ["));
    assert!(!counts_names_by_hand("const NAMES: [&str; PARTITIONS] = ["));
}

#[test]
fn a_type_broken_over_lines_is_read_whole() {
    let source = "const LONG: [(\n    &str,\n    Cover,\n); 3] = [\n    (\"a\", A),\n];\n";
    let found = declarations(source);
    assert!(counts_names_by_hand(&found[0].1));
}

#[test]
fn no_list_of_names_counts_itself() -> Result {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    for root in ROOTS {
        for file in rust_files(&workspace.join(root))? {
            for (number, declaration) in declarations(&std::fs::read_to_string(&file)?) {
                if counts_names_by_hand(&declaration) {
                    let path = file.strip_prefix(&workspace)?.display().to_string();
                    found.push(format!("{path}:{number}: {declaration}"));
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
