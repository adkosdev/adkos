//! Lists of names are registries that many pull requests extend.
//! A list typed with its length, such as `[&str; 21]`, makes every one of
//! them rewrite the same count, so two of them conflict on that line. Such a
//! list is a slice (`&[&str]`), and a count that depends on it is computed
//! from it, never written by hand.

use std::path::Path;

use crate::Result;
use crate::size::rust_files;

/// Where the workspace keeps its Rust sources.
const ROOTS: &[&str] = &[
    "boot", "core", "kernel", "libs", "user", "fuzz", "loom", "xtask",
];

/// Whether a declaration declares a constant or static list of names with
/// a length written in it, such as `[&str; 3]` or `&[(&str, u8); 3]`. A
/// length given by a named constant is allowed, since that constant states
/// something else. Lists of byte strings or of structs that hold names are
/// not read.
fn counts_names_by_hand(declaration: &str) -> bool {
    let Some((head, typed)) = declaration.split_once(':') else {
        return false;
    };
    declares_constant(head)
        && array_type(typed)
            .is_some_and(|(element, length)| holds_names(element) && is_number(length))
}

/// Whether the words before the `:` are a visibility, if any, then
/// `const` or `static` and a name.
fn declares_constant(head: &str) -> bool {
    let mut words = head
        .split_whitespace()
        .skip_while(|word| word.starts_with("pub"));
    matches!(words.next(), Some("const" | "static")) && words.count() == 1
}

/// The element type and the length of an array type, read up to the `=`,
/// with or without a leading `&` or `&'static`.
fn array_type(typed: &str) -> Option<(&str, &str)> {
    let (typed, _) = typed.split_once("] =")?;
    let typed = typed.trim_start();
    let typed = typed
        .strip_prefix("&'static ")
        .or_else(|| typed.strip_prefix('&'))
        .unwrap_or(typed);
    typed.strip_prefix('[')?.rsplit_once(';')
}

/// Whether an element type holds a name.
fn holds_names(element: &str) -> bool {
    element.contains("&str") || element.contains(" str")
}

/// Whether `length` is a number written by hand.
fn is_number(length: &str) -> bool {
    let length = length.trim();
    !length.is_empty() && length.chars().all(|c| c.is_ascii_digit() || c == '_')
}

/// The declarations of `source`, one per line, with a type that rustfmt
/// broke over several lines joined up to its `=`.
fn declarations(source: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut lines = source.lines().enumerate();
    while let Some((number, line)) = lines.next() {
        let mut declaration = line.trim().to_owned();
        if declaration.ends_with(": [(") || declaration.ends_with(": [") {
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
    assert!(counts_names_by_hand("const NAMES: &[&str; 3] = &["));
    assert!(counts_names_by_hand(
        "static NAMES: &'static [&str; 2] = &["
    ));
    assert!(!counts_names_by_hand(
        r#""pub const NAMES: [&str; 3] = [","#
    ));
    assert!(!counts_names_by_hand("const BYTES: [&[u8]; 2] = ["));
    assert!(!counts_names_by_hand("const MAX: usize = 3;"));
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
