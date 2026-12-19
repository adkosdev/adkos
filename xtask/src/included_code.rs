//! Every Rust file the base compiles is a tracked `.rs` file of its own, reached by a plain
//! `mod` line, so that every check that walks the `.rs` files sees all the code. The ways to
//! compile code from a file of any other name, such as a `.bin`, are refused:
//! - the word `include`, so the `include` macro under any name or path;
//! - `include_str`, except in a `doc` attribute, so text read from a file never reaches `asm!`;
//! - the assembler's `.incbin` and `.include` in any string outside a doc and the tools;
//! - `path = "..."` anywhere but after `let` or `mut`, so in an attribute, `cfg_attr` included,
//!   and in what a macro pastes into one; and an attribute or a `$name[...]` a macro builds;
//! - a crate target that is not a tracked `.rs` file, a procedural macro, and any build script
//!   but those in `BUILD_SCRIPTS`, which cargo reports for each workspace.
//!
//! Rust files are read as tokens, so line breaks, comments and raw identifiers change nothing.
//! The tools (`xtask`, and `loom`, which compiles base files under its model) may name a
//! relative `.rs` file in `#[path]`: the checks read that file where it stands.

use std::collections::BTreeSet;
use std::path::Path;
use std::str::FromStr;

use proc_macro2::{Delimiter, Group, Ident, TokenStream, TokenTree};

use crate::{Result, build};

/// The tools, which never run in the base.
const TOOLS: &[&str] = &["xtask/", "loom/"];

/// The workspaces whose crates cargo lists.
const WORKSPACES: &[&str] = &[".", "fuzz", "loom"];

/// The build scripts allowed, each read in review: `core`'s passes its linker script.
const BUILD_SCRIPTS: &[&str] = &["core/build.rs"];

/// Fails with each tracked Rust file of `texts`, pairs of path and contents, that takes code
/// from another file, and with each crate target that is not a tracked `.rs` file.
pub fn check(texts: &[(String, String)]) -> Result {
    let mut found: Vec<String> = texts
        .iter()
        .filter(|(path, _)| is_rust_file(path))
        .flat_map(|(path, text)| {
            let is_tool = TOOLS.iter().any(|tool| path.starts_with(tool));
            rust_problems(text, is_tool)
                .into_iter()
                .map(move |problem| format!("{path}: {problem}"))
        })
        .collect();
    let tracked: BTreeSet<&str> = texts.iter().map(|(path, _)| path.as_str()).collect();
    found.extend(target_problems(&tracked)?);
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "code taken from another file; use a plain `mod` line and a tracked `.rs` file:\n{}",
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

fn rust_problems(text: &str, is_tool: bool) -> Vec<String> {
    match TokenStream::from_str(text) {
        Ok(tokens) => {
            let mut found = Vec::new();
            walk(tokens, is_tool, false, &mut found);
            found
        }
        Err(error) => vec![format!("not Rust tokens: {error}")],
    }
}

/// Collects into `found` what in `tokens`, and in the groups within, takes code from a file.
/// `in_doc` holds inside a `doc` attribute.
fn walk(tokens: TokenStream, is_tool: bool, in_doc: bool, found: &mut Vec<String>) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    for (index, token) in tokens.iter().enumerate() {
        let before = &tokens[..index];
        let after = &tokens[index + 1..];
        match token {
            TokenTree::Ident(ident) => {
                if let Some(problem) = ident_problem(ident, before, after, is_tool, in_doc) {
                    found.push(problem);
                }
            }
            TokenTree::Literal(literal) => {
                let text = literal.to_string().to_lowercase();
                let directive = text.contains(".incbin") || text.contains(".include");
                if directive && !in_doc && !is_tool {
                    found.push(format!("assembler file directive in {literal}"));
                }
            }
            TokenTree::Group(group) => {
                let is_attribute =
                    group.delimiter() == Delimiter::Bracket && attribute_mark(before);
                if is_attribute && starts_with_dollar(group) {
                    found.push(String::from("an attribute a macro builds"));
                }
                let doc_attribute = is_attribute && first_word(group).as_deref() == Some("doc");
                walk(group.stream(), is_tool, in_doc || doc_attribute, found);
            }
            TokenTree::Punct(_) => {}
        }
    }
}

fn ident_problem(
    ident: &Ident,
    before: &[TokenTree],
    after: &[TokenTree],
    is_tool: bool,
    in_doc: bool,
) -> Option<String> {
    match word(ident).as_str() {
        "include" => Some(String::from("the word `include`")),
        "include_str" if !in_doc => Some(String::from("`include_str` outside a doc")),
        "path" => match after {
            [TokenTree::Punct(equals), TokenTree::Literal(value), ..]
                if equals.as_char() == '='
                    && !follows_let(before)
                    && !(is_tool && is_relative_rust_file(&value.to_string())) =>
            {
                Some(format!("`path = {value}`"))
            }
            _ => None,
        },
        _ if is_punct(before.last(), '$') && is_bracket(after.first()) => {
            Some(format!("`${ident}[...]`, an attribute a macro may build"))
        }
        _ => None,
    }
}

/// An identifier's word, without the `r#` of a raw identifier.
fn word(ident: &Ident) -> String {
    let text = ident.to_string();
    text.strip_prefix("r#").map(String::from).unwrap_or(text)
}

fn first_word(group: &Group) -> Option<String> {
    match group.stream().into_iter().next() {
        Some(TokenTree::Ident(ident)) => Some(word(&ident)),
        _ => None,
    }
}

fn is_punct(token: Option<&TokenTree>, mark: char) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == mark)
}

fn is_bracket(token: Option<&TokenTree>) -> bool {
    matches!(token, Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket)
}

/// Whether the tokens before a bracket group end in `#` or `#!`, making it an attribute.
fn attribute_mark(before: &[TokenTree]) -> bool {
    match before {
        [.., hash, bang] if is_punct(Some(bang), '!') => is_punct(Some(hash), '#'),
        [.., hash] => is_punct(Some(hash), '#'),
        [] => false,
    }
}

fn starts_with_dollar(group: &Group) -> bool {
    is_punct(group.stream().into_iter().next().as_ref(), '$')
}

/// Whether `path` is declared just before, as in `let path = ...` or `let mut path = ...`.
fn follows_let(before: &[TokenTree]) -> bool {
    matches!(before.last(), Some(TokenTree::Ident(ident)) if ident == "let" || ident == "mut")
}

fn is_relative_rust_file(literal: &str) -> bool {
    let Some(path) = literal
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return false;
    };
    is_rust_file(path) && Path::new(path).is_relative()
}

/// The crate targets of every workspace, as cargo reads the manifests, that are not tracked
/// `.rs` files of their own: a procedural macro, an unlisted build script, or a target file
/// with any other name or outside the tree.
fn target_problems(tracked: &BTreeSet<&str>) -> Result<Vec<String>> {
    let root = build::workspace();
    let mut found = Vec::new();
    for workspace in WORKSPACES {
        let output = build::cargo()
            .args([
                "metadata",
                "--no-deps",
                "--format-version",
                "1",
                "--offline",
            ])
            .current_dir(root.join(workspace))
            .output()?;
        if !output.status.success() {
            return Err(format!("cargo metadata in {workspace} failed").into());
        }
        let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        for target in metadata["packages"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|package| package["targets"].as_array().into_iter().flatten())
        {
            let source = target["src_path"].as_str().unwrap_or_default();
            let file = Path::new(source)
                .strip_prefix(&root)
                .ok()
                .map(|file| file.to_string_lossy().into_owned());
            let kinds = target["kind"].to_string();
            found.extend(target_problem(file.as_deref(), &kinds, tracked, source));
        }
    }
    Ok(found)
}

fn target_problem(
    file: Option<&str>,
    kinds: &str,
    tracked: &BTreeSet<&str>,
    source: &str,
) -> Option<String> {
    let Some(file) = file.filter(|file| is_rust_file(file) && tracked.contains(file)) else {
        return Some(format!("crate target {source} is not a tracked `.rs` file"));
    };
    if kinds.contains("proc-macro") {
        Some(format!("{file}: a procedural macro"))
    } else if kinds.contains("custom-build") && !BUILD_SCRIPTS.contains(&file) {
        Some(format!("{file}: a build script not in `BUILD_SCRIPTS`"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(path: &str, text: &str) -> bool {
        let is_tool = TOOLS.iter().any(|tool| path.starts_with(tool));
        !rust_problems(text, is_tool).is_empty()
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
            "macro_rules! a { ($($a:tt)*) => { #[cfg_attr(all(), $($a)*)] mod b; } }\na!(path = \"b.bin\");\n",
            "macro_rules! m { ($h:tt, $k:ident, $v:literal) => { $h[$k = $v] mod b; } }\n",
            "core::arch::global_asm!(include_str!(\"code.s\"));\n",
            "use core::include_str as t;\nconst S: &str = t!(\"code.s\");\n",
            "core::arch::global_asm!(\".incbin \\\"payload.bin\\\"\");\n",
            "core::arch::global_asm!(\".INCLUDE \\\"x.s\\\"\");\n",
        ] {
            assert!(refused("libs/a/src/lib.rs", text), "{text}");
        }
    }

    #[test]
    fn accepts_data_comments_strings_and_other_code() {
        for text in [
            "const KEY: &[u8] = include_bytes!(\"key.bin\");\n",
            "#![doc = include_str!(\"../README.md\")]\n",
            "fn a() {} // include!(\"a.rs\")\n",
            "/// `#[path = \"a.bin\"]` hides code\nfn a() {}\n",
            "#[cfg_attr(test, allow(dead_code))]\nfn a() { let path = \"a\"; }\n",
            "fn a() { let mut path = \"a\"; foo_include!(1); }\n",
            "fn f() { unsafe { core::arch::asm!(\"nop\") } }\n",
            "fn f() { let asm = (include_bytes!(\"a.bin\")); }\n",
        ] {
            assert!(!refused("libs/a/src/lib.rs", text), "{text}");
        }
    }

    #[test]
    fn tools_may_name_only_a_relative_rust_file() {
        assert!(!refused(
            "loom/src/lib.rs",
            "#[path = \"../a.rs\"]\nmod a;\n"
        ));
        assert!(refused(
            "loom/src/lib.rs",
            "#[path = \"../a.bin\"]\nmod a;\n"
        ));
        assert!(refused(
            "loom/src/lib.rs",
            "#[path = \"/opt/a.rs\"]\nmod a;\n"
        ));
        assert!(refused("xtask/src/a.rs", "include!(\"a.rs\");\n"));
        assert!(refused(
            "libs/a/src/lib.rs",
            "#[path = \"../a.rs\"]\nmod a;\n"
        ));
    }

    #[test]
    fn refuses_targets_that_are_not_tracked_rust_files() {
        let tracked = BTreeSet::from(["a/src/lib.rs", "a/build.rs", "core/build.rs"]);
        let problem = |file, kinds| target_problem(file, kinds, &tracked, "x").is_some();
        assert!(problem(Some("a/src/lib.txt"), "[\"lib\"]"));
        assert!(problem(Some("a/src/gen.rs"), "[\"lib\"]"));
        assert!(problem(None, "[\"lib\"]"));
        assert!(problem(Some("a/src/lib.rs"), "[\"proc-macro\"]"));
        assert!(problem(Some("a/build.rs"), "[\"custom-build\"]"));
        assert!(!problem(Some("core/build.rs"), "[\"custom-build\"]"));
        assert!(!problem(Some("a/src/lib.rs"), "[\"lib\"]"));
    }

    #[test]
    fn the_tree_takes_no_code_from_another_file() -> Result {
        check(&crate::tracked::texts(&build::workspace())?)
    }
}
