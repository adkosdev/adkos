//! The ratchet on `unsafe` code: each crate's blocks, outside tests, may
//! only go down. A block here is every `unsafe` form that asserts something
//! is sound (`unsafe { }`, `unsafe impl`, `#[unsafe(..)]`, `unsafe extern`
//! blocks and `global_asm!`), as written in the source: a macro that writes
//! one block and expands to many counts once. A pull request that adds one
//! names the queue row that approved it in a commit message body line
//! `Unsafe-row: UNS-<n> <why>`. Declaring an `unsafe fn` or `unsafe trait`
//! moves the obligation to its callers and needs only the `Unsafe:` line of
//! the size budget.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::Result;
use crate::size::{is_test_file, production_lines, rust_files_if_any};

const KEY: &str = "Unsafe-row:";
const ROW_PREFIX: &str = "UNS-";

/// The `unsafe` blocks of each crate under `tree`, by crate directory.
pub fn blocks_by_crate(tree: &Path, roots: &[&str]) -> Result<BTreeMap<String, usize>> {
    let mut blocks = BTreeMap::new();
    for root in roots {
        for file in rust_files_if_any(&tree.join(root))? {
            let path = file.strip_prefix(tree)?;
            if is_test_file(path) {
                continue;
            }
            let count = blocks_in(&fs::read_to_string(&file)?);
            if count > 0 {
                *blocks.entry(crate_of(path)).or_insert(0) += count;
            }
        }
    }
    Ok(blocks)
}

/// The crate directory of a source path: `libs/<name>` or its first part.
fn crate_of(path: &Path) -> String {
    let parts: Vec<String> = path
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    let depth = if parts.first().is_some_and(|first| first == "libs") {
        2
    } else {
        1
    };
    parts
        .iter()
        .take(depth)
        .cloned()
        .collect::<Vec<_>>()
        .join("/")
}

fn blocks_in(source: &str) -> usize {
    production_lines(source)
        .into_iter()
        .filter(|line| !line.starts_with("//"))
        .map(|line| line.matches("global_asm!").count() + asserting_unsafe(line))
        .sum()
}

/// The `unsafe` keywords of `line` that are not an `unsafe fn` or `unsafe
/// trait` declaration, an `unsafe extern "abi" fn` pointer type, or the
/// `unsafe_code` lint.
fn asserting_unsafe(line: &str) -> usize {
    line.match_indices("unsafe")
        .filter(|&(at, _)| {
            let next = line[at + "unsafe".len()..].trim_start();
            let declaration = ["fn ", "fn(", "trait "]
                .iter()
                .any(|form| next.starts_with(form));
            let pointer_type = next.starts_with("extern") && !line.trim_end().ends_with('{');
            let whole_word = !line[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_')
                && !line[at + "unsafe".len()..]
                    .starts_with(|c: char| c.is_alphanumeric() || c == '_');
            whole_word && !declaration && !pointer_type
        })
        .count()
}

/// One line per crate whose blocks changed, or the crates that grew without
/// a row named in `log`.
pub fn verdict(
    before: &BTreeMap<String, usize>,
    now: &BTreeMap<String, usize>,
    log: &str,
) -> std::result::Result<Vec<String>, String> {
    let rows = rows(log);
    let mut changes = Vec::new();
    let mut grown = Vec::new();
    for name in before
        .keys()
        .chain(now.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        let (was, is) = (
            before.get(name).copied().unwrap_or(0),
            now.get(name).copied().unwrap_or(0),
        );
        if was == is {
            continue;
        }
        let change = format!(
            "unsafe blocks in {name}: {is} ({:+})",
            is.cast_signed() - was.cast_signed()
        );
        if is > was {
            grown.push(change.clone());
        }
        changes.push(change);
    }
    if !grown.is_empty() && rows.is_empty() {
        return Err(format!(
            "{}: unsafe blocks only go down; remove them, or name the approved queue row in a line `{KEY} <ID> <why>` in a commit message body",
            grown.join(", ")
        ));
    }
    if !grown.is_empty() {
        changes.push(format!("allowed by: {}", rows.join("; ")));
    }
    Ok(changes)
}

/// The lines of `log` that start with [`KEY`] (in any letter case) and name
/// a row id, such as `UNS-12`, before their reason.
fn rows(log: &str) -> Vec<&str> {
    log.lines()
        .map(str::trim)
        .filter_map(|line| {
            line.get(..KEY.len())
                .filter(|start| start.eq_ignore_ascii_case(KEY))
                .map(|_| line[KEY.len()..].trim())
        })
        .filter(|rest| rest.split_whitespace().next().is_some_and(is_row_id))
        .filter(|rest| rest.split_whitespace().nth(1).is_some())
        .collect()
}

/// Whether `word` is an id of the queue's `unsafe` rows: `UNS-` and a
/// number.
fn is_row_id(word: &str) -> bool {
    word.strip_prefix(ROW_PREFIX)
        .is_some_and(|number| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(entries: &[(&str, usize)]) -> BTreeMap<String, usize> {
        entries
            .iter()
            .map(|&(name, count)| (name.to_owned(), count))
            .collect()
    }

    #[test]
    fn blocks_count_bodies_and_impls_but_not_declarations_or_tests() {
        let source = "unsafe fn f() { unsafe { g() } }\nunsafe impl Send for T {}\nunsafe trait S {}\n// unsafe {\n#[cfg(test)]\nmod tests {\n    fn t() { unsafe { g() } }\n}\n";
        assert_eq!(blocks_in(source), 2);
        let more = "    $x = unsafe{ y };\n#[unsafe(no_mangle)]\nunsafe extern \"C\" {\nglobal_asm!(\"nop\");\n#![forbid(unsafe_code)]\n";
        assert_eq!(blocks_in(more), 4);
        let pointer =
            "    read: unsafe extern \"efiapi\" fn(*mut u8) -> Status,\n    f: unsafe fn(u8),\n";
        assert_eq!(blocks_in(pointer), 0);
    }

    #[test]
    fn a_crate_is_its_directory_or_its_library() {
        assert_eq!(crate_of(Path::new("core/src/arch/x86_64/mod.rs")), "core");
        assert_eq!(crate_of(Path::new("libs/heap/src/lib.rs")), "libs/heap");
    }

    #[test]
    fn blocks_only_grow_with_a_named_row() {
        let before = counts(&[("core", 10), ("user", 5)]);
        let grown = counts(&[("core", 11), ("user", 4)]);
        assert!(verdict(&before, &grown, "Add a driver\n").is_err());
        assert!(verdict(&before, &grown, "Unsafe-row: the ring\n").is_err());
        assert!(verdict(&before, &grown, "Unsafe-row: UNS-12\n").is_err());
        assert!(verdict(&before, &grown, "Unsafe-row: uns-12 the ring\n").is_err());
        assert!(verdict(&before, &grown, "Unsafe: UNS-12 the ring\n").is_err());
        assert!(verdict(&before, &grown, "Unsafe-row: SIZE-1 the ring\n").is_err());
        assert!(verdict(&before, &grown, "unsafe-row: UNS-12 the ring\n").is_ok());
        let allowed = verdict(&before, &grown, "x\n\nUnsafe-row: UNS-12 the ring\n");
        assert_eq!(
            allowed,
            Ok(vec![
                "unsafe blocks in core: 11 (+1)".to_owned(),
                "unsafe blocks in user: 4 (-1)".to_owned(),
                "allowed by: UNS-12 the ring".to_owned(),
            ])
        );
        assert_eq!(
            verdict(&before, &counts(&[("core", 9)]), ""),
            Ok(vec![
                "unsafe blocks in core: 9 (-1)".to_owned(),
                "unsafe blocks in user: 0 (-5)".to_owned(),
            ])
        );
        assert!(
            verdict(
                &before,
                &counts(&[("core", 10), ("user", 5), ("libs/new", 1)]),
                ""
            )
            .is_err()
        );
    }
}
