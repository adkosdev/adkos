//! Every Rust file the base compiles is a `.rs` file of its own, reached by a plain `mod`
//! line, so that every check that walks the `.rs` files sees all the code. The ways to compile
//! code from a file of any other name, such as a `.bin`, are refused in every tracked Rust file
//! and manifest:
//! - the `include` macro, under any name or path, and the word `include` passed to a macro;
//! - a `path = ...` inside an attribute, `cfg_attr` included, and an attribute a macro builds;
//! - assembly read from a file (`include_str!` or `include_bytes!` inside an `asm!` form);
//! - a crate target or build script whose `path` or `build` is not a `.rs` file.
//!
//! The files are read as Rust tokens, so line breaks, comments and raw identifiers change
//! nothing. The tools (`xtask`, and `loom`, which compiles base files under its model) may name
//! a `.rs` file in `#[path]`: the checks read that file where it stands.

use std::path::Path;
use std::str::FromStr;

use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};

use crate::Result;

/// The tools, which never run in the base.
const TOOLS: &[&str] = &["xtask/", "loom/"];

/// The forms that assemble code.
const ASSEMBLY: &[&str] = &["asm", "global_asm", "naked_asm"];

/// The manifest tables whose `path` or `build` names a file the crate compiles.
const TARGETS: &[&str] = &[
    "[package]",
    "[lib]",
    "[[bin]]",
    "[[test]]",
    "[[bench]]",
    "[[example]]",
];

/// Fails with each tracked Rust file and manifest of `texts`, pairs of path and contents, that
/// compiles code from a file that is not a `.rs` file of its own.
pub fn check(texts: &[(String, String)]) -> Result {
    let found: Vec<String> = texts
        .iter()
        .flat_map(|(path, text)| problems(path, text))
        .collect();
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "code taken from another file; use a plain `mod` line and a `.rs` file:\n{}",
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

fn problems(path: &str, text: &str) -> Vec<String> {
    let found = if is_rust_file(path) {
        rust_problems(text, TOOLS.iter().any(|tool| path.starts_with(tool)))
    } else if Path::new(path)
        .file_name()
        .is_some_and(|file| file == "Cargo.toml")
    {
        manifest_problems(text)
    } else {
        Vec::new()
    };
    found
        .into_iter()
        .map(|problem| format!("{path}: {problem}"))
        .collect()
}

fn rust_problems(text: &str, is_tool: bool) -> Vec<String> {
    match TokenStream::from_str(text) {
        Ok(tokens) => {
            let mut found = Vec::new();
            walk(tokens, is_tool, &mut found);
            found
        }
        Err(error) => vec![format!("not Rust tokens: {error}")],
    }
}

/// Collects into `found` what in `tokens`, and in the groups within, takes code from a file.
fn walk(tokens: TokenStream, is_tool: bool, found: &mut Vec<String>) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    for (index, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Ident(ident) if word(ident) == "include" => {
                found.push(String::from("the word `include`"));
            }
            TokenTree::Ident(ident) if ASSEMBLY.contains(&word(ident).as_str()) => {
                if let Some(TokenTree::Group(body)) = tokens.get(index + 2)
                    && reads_a_file(body.stream())
                {
                    found.push(format!("`{ident}!` with code read from a file"));
                }
            }
            TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket => {
                if is_attribute(&tokens[..index]) {
                    attribute(group, is_tool, found);
                }
                walk(group.stream(), is_tool, found);
            }
            TokenTree::Group(group) => walk(group.stream(), is_tool, found),
            _ => {}
        }
    }
}

/// An identifier's word, without the `r#` of a raw identifier.
fn word(ident: &proc_macro2::Ident) -> String {
    let text = ident.to_string();
    text.strip_prefix("r#").map(String::from).unwrap_or(text)
}

/// Whether the tokens before a bracket group end in `#` or `#!`, making it an attribute.
fn is_attribute(before: &[TokenTree]) -> bool {
    let is_punct = |token: Option<&TokenTree>, mark: char| matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == mark);
    match before {
        [.., hash, bang] if is_punct(Some(bang), '!') => is_punct(Some(hash), '#'),
        [.., hash] => is_punct(Some(hash), '#'),
        [] => false,
    }
}

/// Collects into `found` an attribute that a macro builds, or that names a source file other
/// than a `.rs` one a tool may name.
fn attribute(group: &Group, is_tool: bool, found: &mut Vec<String>) {
    let tokens: Vec<TokenTree> = group.stream().into_iter().collect();
    if matches!(tokens.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '$') {
        found.push(String::from("an attribute a macro builds"));
    }
    if let Some(value) = path_value(group.stream()) {
        let rust_file = value.starts_with('"') && is_rust_file(value.trim_matches('"'));
        if !(is_tool && rust_file) {
            found.push(format!("`path = {value}` in an attribute"));
        }
    }
}

/// The value after the first `path =` in `tokens` or the groups within.
fn path_value(tokens: TokenStream) -> Option<String> {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    tokens
        .iter()
        .enumerate()
        .find_map(|(index, token)| match token {
            TokenTree::Ident(ident) if word(ident) == "path" => match &tokens[index + 1..] {
                [TokenTree::Punct(equals), value, ..] if equals.as_char() == '=' => {
                    Some(value.to_string())
                }
                _ => None,
            },
            TokenTree::Group(group) => path_value(group.stream()),
            _ => None,
        })
}

/// Whether `tokens` hold an `include_str` or `include_bytes`, at any depth.
fn reads_a_file(tokens: TokenStream) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Ident(ident) => word(&ident).starts_with("include_"),
        TokenTree::Group(group) => reads_a_file(group.stream()),
        _ => false,
    })
}

/// The `path` and `build` values of the target tables in a manifest that are not `.rs` files.
fn manifest_problems(text: &str) -> Vec<String> {
    let mut table = "";
    let mut found = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            table = line;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        let names_a_file = key == "path" || (key == "build" && value.starts_with('"'));
        if TARGETS.contains(&table) && names_a_file && !is_rust_file(value.trim_matches('"')) {
            found.push(format!("`{key} = {value}` in {table}"));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(path: &str, text: &str) -> bool {
        check(&[(String::from(path), String::from(text))]).is_err()
    }

    #[test]
    fn refuses_every_spelling_of_code_from_another_file() {
        for text in [
            "#[path = \"blob.bin\"]\nmod blob;\n",
            "#[path\n= \"blob.bin\"]\nmod blob;\n",
            "#[r#path = \"blob.bin\"]\nmod blob;\n",
            "#[path/**/= \"blob.bin\"]\nmod blob;\n",
            "#[cfg_attr(\n    all(),\n    path = \"x.bin\"\n)]\nmod arch;\n",
            "include!(\"code.bin\");\n",
            "include/**/!(\"code.bin\");\n",
            "core::include! { \"code.bin\" }\n",
            "use core::include as inc;\ninc!(\"code.bin\");\n",
            "macro_rules! m { ($i:ident) => { $i!(\"code.bin\"); } }\nm!(include);\n",
            "macro_rules! p { ($a:ident) => { #[$a = \"code.bin\"] mod b; } }\np!(path);\n",
            "core::arch::global_asm!(include_str!(\"code.s\"));\n",
            "fn f() { unsafe { core::arch::asm!(include_str!(\"code.s\")) } }\n",
        ] {
            assert!(refused("libs/a/src/lib.rs", text), "{text}");
        }
    }

    #[test]
    fn accepts_data_comments_strings_and_other_attributes() {
        for text in [
            "const KEY: &[u8] = include_bytes!(\"key.bin\");\n",
            "const TEXT: &str = include_str!(\"a.txt\");\n",
            "fn a() {} // include!(\"a.rs\")\n",
            "const S: &str = \"#[path = \\\"a.bin\\\"] include!()\";\n",
            "/// `#[path = \"a.bin\"]` hides code\nfn a() {}\n",
            "#[cfg_attr(test, allow(dead_code))]\nfn a() { let path = 1; }\n",
            "fn a() { foo_include!(1); }\n",
            "fn f() { unsafe { core::arch::asm!(\"nop\") } }\n",
        ] {
            assert!(!refused("libs/a/src/lib.rs", text), "{text}");
        }
    }

    #[test]
    fn tools_may_name_only_a_rust_file() {
        assert!(!refused(
            "loom/src/lib.rs",
            "#[path = \"../a.rs\"]\nmod a;\n"
        ));
        assert!(refused(
            "loom/src/lib.rs",
            "#[path = \"../a.bin\"]\nmod a;\n"
        ));
        assert!(refused("xtask/src/a.rs", "include!(\"a.rs\");\n"));
        assert!(refused(
            "libs/a/src/lib.rs",
            "#[path = \"../a.rs\"]\nmod a;\n"
        ));
    }

    #[test]
    fn refuses_a_crate_target_that_is_not_a_rust_file() {
        assert!(refused(
            "a/Cargo.toml",
            "[[bin]]\nname = \"a\"\npath = \"src/main.txt\"\n"
        ));
        assert!(refused("a/Cargo.toml", "[lib]\npath = \"lib.bin\"\n"));
        assert!(refused(
            "a/Cargo.toml",
            "[package]\nbuild = \"build.txt\"\n"
        ));
        let fine = "[package]\nbuild = false\n[lib]\npath = \"src/lib.rs\"\n\
                    [dependencies]\nb = { path = \"../b\" }\n[dependencies.c]\npath = \"../c\"\n";
        assert!(!refused("a/Cargo.toml", fine));
    }

    #[test]
    fn names_the_file_and_the_form() {
        let error = check(&[(
            String::from("libs/a/src/lib.rs"),
            String::from("include!(\"b\");"),
        )])
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("libs/a/src/lib.rs: the word `include`")
        );
    }
}
