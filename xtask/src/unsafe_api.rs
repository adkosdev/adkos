//! Three rules that close known ways for a program that forbids `unsafe`
//! to reach the `adkos` library's `unsafe` blocks with values they trust:
//!
//! - a public struct that holds a raw pointer (or `NonNull`) has no public
//!   field, so safe code cannot change the length or address they trust;
//! - no safe public function takes a raw system call's argument words
//!   (`[u64; 4]`), which could name memory the program's Rust code owns;
//! - every program forbids `unsafe`, unless the ledger lists it.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::size::{is_test_file, production_lines, rust_files};

const LIBRARY: &str = "libs/adkos/src";
const PROGRAMS: &str = "user/src/bin";

/// The problems of the library's files and programs; `ledger` holds the
/// files allowed `unsafe`.
pub fn problems(workspace: &Path, ledger: &[&str]) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    let mut files = rust_files(&workspace.join(LIBRARY))?;
    files.extend(rust_files(&workspace.join(PROGRAMS))?);
    for file in files {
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
                .map(|signature| format!("{name}: `{signature}` takes raw system call arguments: make it private or `unsafe fn` with a `# Safety` section")),
        );
    }
    Ok(problems)
}

fn forbids_unsafe(source: &str) -> bool {
    source
        .lines()
        .any(|line| line.trim() == "#![forbid(unsafe_code)]")
}

/// The production code of `lines` on one line, without line comments, so
/// that a declaration rustfmt wraps reads as one.
fn joined(lines: &[&str]) -> String {
    lines
        .iter()
        .filter(|line| !line.starts_with("//"))
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Each declaration in `code` that starts with `head`, up to where `end`
/// says it ends in the text after `head`.
fn declarations<'a>(code: &'a str, head: &str, end: fn(&str) -> Option<usize>) -> Vec<&'a str> {
    code.match_indices(head)
        .map(|(at, _)| {
            let rest = &code[at..];
            end(rest).map_or(rest, |end| &rest[..end])
        })
        .collect()
}

/// Where a function's signature ends: at its body.
fn signature_end(rest: &str) -> Option<usize> {
    rest.find('{')
}

/// Where a struct ends: its closing brace, or for a tuple or unit struct its `;`
/// after the fields.
fn struct_end(rest: &str) -> Option<usize> {
    let open = rest.find(['{', '(', ';'])?;
    let close = match rest[open..].chars().next()? {
        '{' => rest[open..].find('}'),
        '(' => rest[open..].find(");"),
        _ => Some(0),
    }?;
    Some(open + close + 1)
}

/// The public structs among `lines` with a raw pointer field and a public
/// field, braced or tuple.
fn open_pointer_structs(lines: &[&str]) -> Vec<String> {
    let code = joined(lines);
    declarations(&code, "pub struct ", struct_end)
        .into_iter()
        .filter(|declaration| {
            let fields = &declaration["pub struct ".len()..];
            let pointer = ["*mut ", "*const ", "NonNull<"]
                .iter()
                .any(|form| fields.contains(form));
            pointer && (fields.contains("pub ") || fields.contains("pub("))
        })
        .map(|declaration| {
            let name = &declaration["pub struct ".len()..];
            name.split([' ', '<', '{', '('])
                .next()
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

/// The signatures of the safe public functions among `lines` that take
/// `[u64; 4]`.
fn raw_call_functions(lines: &[&str]) -> Vec<String> {
    let code = joined(lines);
    ["pub fn ", "pub const fn ", "pub extern "]
        .iter()
        .flat_map(|head| declarations(&code, head, signature_end))
        .filter(|signature| signature.contains("[u64; 4]"))
        .map(|signature| signature.trim().to_owned())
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
        let tuple = ["pub struct Raw(pub NonNull<u8>);"];
        let wrapped = [
            "pub struct Raw<T>",
            "where",
            "T: Copy,",
            "{",
            "base: *const T,",
            "pub len: usize,",
            "}",
        ];
        assert_eq!(open_pointer_structs(&tuple), ["Raw"]);
        let array = [
            "pub struct Raw {",
            "bytes: [u8; 4],",
            "base: *mut u8,",
            "pub len: usize,",
            "}",
        ];
        assert_eq!(open_pointer_structs(&array), ["Raw"]);
        assert_eq!(open_pointer_structs(&wrapped), ["Raw"]);
    }

    #[test]
    fn only_an_unsafe_public_function_takes_raw_call_arguments() {
        let lines = [
            "pub fn checked(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {",
            "pub unsafe fn raw_call(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {",
            "fn checked(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {",
        ];
        assert_eq!(
            raw_call_functions(&lines),
            ["pub fn checked(number: u64, arguments: [u64; 4]) -> Result<u64, Error>"]
        );
        let wrapped = [
            "pub fn call(",
            "number: u64,",
            "arguments: [u64; 4],",
            ") -> u64 {",
        ];
        assert_eq!(raw_call_functions(&wrapped).len(), 1);
    }
}
