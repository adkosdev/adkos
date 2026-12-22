//! The checks tell test code from the base's by name: a module named `tests`, `fuzz` or
//! `proofs`, as a block or as its own file or folder, is left out of the size and `unsafe`
//! counts, the fail-open check and mutation testing, and so is `arbitrary`, which only fuzzing
//! builds. So every such module must be compiled only for what its name says: its `mod` line
//! carries the gate of `MODULES`, on the line itself or among the attributes just above, with
//! no comment between. A file with such a name anywhere else, where no `mod` line gates it (a
//! binary, a crate of that name), is refused, as is a macro that declares modules from names
//! it is given.

use std::collections::BTreeSet;
use std::path::Path;

use crate::Result;

/// Each module name the checks take for test or fuzzing code, and the gates that keep it out
/// of the base.
const MODULES: &[(&str, &[&str])] = &[
    ("tests", &["#[cfg(test)]"]),
    ("fuzz", &["#[cfg(test)]"]),
    ("proofs", &["#[cfg(kani)]", "#[cfg(test)]"]),
    ("arbitrary", &["#[cfg(feature = \"arbitrary\")]"]),
];

/// The crates whose whole tree is test or fuzzing code.
const TEST_CRATES: &[&str] = &["fuzz/", "loom/"];

/// Fails with each Rust file of `texts`, pairs of path and contents, that declares a
/// test-named module without its gate, and each test-named file no gated `mod` line reaches.
pub fn check(texts: &[(String, String)]) -> Result {
    let tracked: BTreeSet<&str> = texts.iter().map(|(path, _)| path.as_str()).collect();
    let found: Vec<String> = texts
        .iter()
        .filter(|(path, _)| is_rust_file(path))
        .flat_map(|(path, text)| {
            let lines = ungated(text)
                .into_iter()
                .map(move |number| format!("{path}:{number}"));
            let place = misplaced(path, &tracked).map(|reason| format!("{path}: {reason}"));
            lines.chain(place)
        })
        .collect();
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "modules named like test code but compiled into the base; gate each with \
             `#[cfg(test)]` (`#[cfg(kani)]` for proofs, the `arbitrary` feature for `arbitrary`) \
             right on or above its `mod` line, with no comment between, or rename it:\n{}",
            found.join("\n")
        )
        .into())
    }
}

fn is_rust_file(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
}

/// The numbers, from 1, of the lines of `text` that declare a test-named module without its
/// gate, or a module from a macro's fragment.
fn ungated(text: &str) -> Vec<usize> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    (0..lines.len())
        .filter(|&index| {
            let (inline, item) = split_attributes(lines[index]);
            let Some(name) = declared_module(item) else {
                return false;
            };
            if name.starts_with('$') {
                return true;
            }
            let Some((_, gates)) = MODULES.iter().find(|(module, _)| *module == name) else {
                return false;
            };
            let mut attributes = inline.into_iter().chain(attributes_above(&lines, index));
            !attributes.any(|attribute| gates.contains(&attribute))
        })
        .map(|index| index + 1)
        .collect()
}

/// The attributes written at the start of `line`, and what follows them.
pub(crate) fn split_attributes(line: &str) -> (Vec<&str>, &str) {
    let mut attributes = Vec::new();
    let mut rest = line;
    while rest.starts_with("#[") {
        let Some(end) = attribute_end(rest) else {
            break;
        };
        attributes.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    (attributes, rest)
}

/// The length of the attribute that opens `text`, up to its closing bracket.
fn attribute_end(text: &str) -> Option<usize> {
    let mut depth = 0_usize;
    for (index, character) in text.char_indices() {
        match character {
            '[' => depth += 1,
            ']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// The name a `mod` item declares, public or not, without the `r#` of a raw identifier.
fn declared_module(item: &str) -> Option<String> {
    let mut rest = item;
    if let Some(after) = rest.strip_prefix("pub") {
        rest = after.trim_start();
        if rest.starts_with('(') {
            rest = rest
                .split_once(')')
                .map_or("", |(_, after)| after.trim_start());
        }
    }
    let rest = rest.strip_prefix("mod ")?.trim_start();
    let rest = rest.strip_prefix("r#").unwrap_or(rest);
    Some(
        rest.chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
            .collect(),
    )
}

/// The lines just above `index` that belong to its attributes: each opens with `#[`, closes
/// one with `]` or lies inside one; a blank line, a comment or code ends them.
pub(crate) fn attributes_above<'a>(
    lines: &'a [&'a str],
    index: usize,
) -> impl Iterator<Item = &'a str> {
    let mut unclosed = 0_usize;
    lines[..index]
        .iter()
        .rev()
        .take_while(move |line| {
            let belongs = !line.contains("//")
                && (unclosed > 0 || line.starts_with("#[") || line.ends_with(']'));
            unclosed =
                (unclosed + line.matches(']').count()).saturating_sub(line.matches('[').count());
            belongs
        })
        .copied()
}

/// Why a test-named file is out of reach of a gated `mod` line, if it is: only a file inside a
/// crate's `src` (outside `src/bin`), its own `tests` folder or a test crate is reached by one.
fn misplaced(path: &str, tracked: &BTreeSet<&str>) -> Option<&'static str> {
    if TEST_CRATES.iter().any(|root| path.starts_with(root)) {
        return None;
    }
    let parts: Vec<&str> = path.trim_end_matches(".rs").split('/').collect();
    let named = parts
        .iter()
        .position(|part| MODULES.iter().any(|(module, _)| module == part))?;
    let crate_tests = parts[named] == "tests"
        && tracked.contains(format!("{}/Cargo.toml", parts[..named].join("/")).as_str());
    let source = parts[..named].iter().position(|part| *part == "src");
    let in_source = source.is_some_and(|at| parts.get(at + 1) != Some(&"bin"));
    (!crate_tests && !in_source).then_some("a test-named file no gated `mod` line reaches")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> bool {
        !ungated(text).is_empty()
    }

    #[test]
    fn refuses_a_test_named_module_compiled_into_the_base() {
        assert!(refused("fn a() {}\nmod tests;\n"));
        assert!(refused("pub mod fuzz {\n    pub fn f() {}\n}\n"));
        assert!(refused(
            "#[cfg(feature = \"arbitrary\")]\npub(crate) mod fuzz;\n"
        ));
        assert!(refused("#[cfg(any(test, feature = \"x\"))]\nmod proofs;\n"));
        assert!(refused("#[cfg(test)]\nfn a() {}\nmod tests;\n"));
        assert!(refused("#[cfg(test)]\nfn a() {} // x\nmod tests;\n"));
        assert!(refused("pub(in crate::a) mod tests;\n"));
        assert!(refused("mod r#tests;\n"));
        assert!(refused("#[rustfmt::skip] #[cfg(not(test))] mod tests;\n"));
        assert!(refused(
            "macro_rules! m { ($n:ident) => {\n    mod $n;\n}; }\n"
        ));
        assert!(refused("pub mod arbitrary;\n"));
    }

    #[test]
    fn accepts_gated_modules_and_other_names() {
        assert!(!refused("#[cfg(test)]\nmod tests;\n"));
        assert!(!refused("#[cfg(test)] mod tests;\n"));
        assert!(!refused("#[cfg(kani)]\nmod proofs {\n}\n"));
        assert!(!refused(
            "#[cfg(feature = \"arbitrary\")]\npub mod arbitrary;\n"
        ));
        let expect =
            "#[cfg(test)]\n#[expect(\n    clippy::a,\n    reason = \"b\"\n)]\nmod tests {\n}\n";
        assert!(!refused(expect));
        assert!(!refused("mod testsuite;\nmod fuzzy;\n// mod tests;\n"));
        assert!(!refused("const S: &str = \"mod tests;\";\n"));
    }

    #[test]
    fn test_named_files_belong_where_a_mod_line_reaches_them() {
        let tracked = BTreeSet::from(["libs/a/Cargo.toml"]);
        let placed = |path| misplaced(path, &tracked).is_none();
        assert!(placed("libs/a/src/tests.rs"));
        assert!(placed("kernel/src/tests/pci_tests.rs"));
        assert!(placed("libs/a/tests/limits.rs"));
        assert!(placed("fuzz/fuzz_targets/wire.rs"));
        assert!(placed("libs/a/src/lib.rs"));
        assert!(!placed("user/src/bin/tests.rs"));
        assert!(!placed("user/src/bin/fuzz/main.rs"));
        assert!(!placed("libs/proofs/src/lib.rs"));
        assert!(!placed("libs/b/tests/x.rs"));
    }

    #[test]
    fn the_tree_gates_every_test_named_module() -> Result {
        check(&crate::tracked::texts(&crate::build::workspace())?)
    }
}
