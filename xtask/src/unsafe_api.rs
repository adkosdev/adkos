//! Rules that keep the user runtime's safe API sound, so that a program
//! which forbids `unsafe` cannot reach undefined behaviour through it:
//!
//! - a public struct that holds a raw pointer has no public field, so safe
//!   code cannot change the length or address its `unsafe` blocks trust;
//! - no safe public function takes a raw system call's argument words
//!   (`[u64; 4]`), which could name memory the program's Rust code owns;
//! - every program forbids `unsafe`, unless the ledger lists it.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::size::{is_test_file, production_lines, rust_files};

const RUNTIME: &str = "user/src";
const PROGRAMS: &str = "user/src/bin";

/// The problems of the runtime's files and programs; `ledger` holds the
/// files allowed `unsafe`.
pub fn problems(workspace: &Path, ledger: &[&str]) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    for file in rust_files(&workspace.join(RUNTIME))? {
        let path = file.strip_prefix(workspace)?;
        if is_test_file(path) {
            continue;
        }
        let name = path.to_string_lossy().replace('\\', "/");
        let source = fs::read_to_string(&file)?;
        if name.starts_with(PROGRAMS) {
            if !ledger.contains(&name.as_str()) && !forbids_unsafe(&source) {
                problems.push(format!(
                    "{name} does not forbid unsafe: add #![forbid(unsafe_code)], or list it in the ledger"
                ));
            }
            continue;
        }
        let lines = production_lines(&source);
        problems.extend(
            open_pointer_structs(&lines)
                .into_iter()
                .map(|name_of| format!("{name}: struct {name_of} holds a raw pointer and has a public field: make its fields private")),
        );
        problems.extend(
            raw_call_functions(&lines)
                .into_iter()
                .map(|line| format!("{name}: `{line}` takes raw system call arguments: make it private or `unsafe fn` with a `# Safety` section")),
        );
    }
    Ok(problems)
}

fn forbids_unsafe(source: &str) -> bool {
    source
        .lines()
        .any(|line| line.trim() == "#![forbid(unsafe_code)]")
}

/// The public structs among `lines` with a raw pointer field and a public
/// field.
fn open_pointer_structs(lines: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    let mut open: Option<(String, bool, bool)> = None;
    for line in lines {
        if let Some((name, pointer, public)) = &mut open {
            if *line == "}" {
                if *pointer && *public {
                    found.push(name.clone());
                }
                open = None;
            } else {
                *pointer |= line.contains("*mut ") || line.contains("*const ");
                *public |= line.starts_with("pub ") || line.starts_with("pub(");
            }
        } else if let Some(rest) = line.strip_prefix("pub struct ")
            && line.ends_with('{')
        {
            let name = rest.split([' ', '<', '{']).next().unwrap_or_default();
            open = Some((name.to_owned(), false, false));
        }
    }
    found
}

/// The safe public functions among `lines` that take `[u64; 4]`.
fn raw_call_functions<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    lines
        .iter()
        .copied()
        .filter(|line| {
            (line.starts_with("pub fn ") || line.starts_with("pub const fn "))
                && line.contains("[u64; 4]")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pointer_struct_with_a_public_field_is_refused() {
        let open = ["pub struct Dma {", "base: *mut u8,", "pub len: usize,", "}"];
        let closed = ["pub struct Dma {", "base: *mut u8,", "len: usize,", "}"];
        let plain = ["pub struct Text {", "pub len: usize,", "}"];
        assert_eq!(open_pointer_structs(&open), ["Dma"]);
        assert!(open_pointer_structs(&closed).is_empty());
        assert!(open_pointer_structs(&plain).is_empty());
    }

    #[test]
    fn only_an_unsafe_public_function_takes_raw_call_arguments() {
        let lines = [
            "pub fn checked(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {",
            "pub unsafe fn raw_call(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {",
            "fn checked(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {",
        ];
        assert_eq!(raw_call_functions(&lines), [lines[0]]);
    }
}
