//! Every Rust file the base compiles is a `.rs` file of its own, reached by a plain `mod`
//! line, so that every check that walks the `.rs` files sees all the code. A `#[path]`
//! attribute or an `include!` could pull code from a file with any name, such as a `.bin`,
//! past every one of those checks. Neither may appear outside the tools: `xtask`, and `loom`,
//! which compiles base files under its model through `#[path]` while the checks read them
//! where they stand.

use std::path::Path;

use crate::Result;

/// The tools, which never run in the base.
const TOOLS: &[&str] = &["xtask/", "loom/"];

/// The forms that take code from another file, with the spaces taken out.
const FORMS: &[&str] = &["#[path=", "include!(", "include![", "include!{"];

/// The attribute that can apply `path` under a condition.
const CONDITIONAL: &str = "#[cfg_attr(";

/// Fails with each line of a Rust file of `texts`, pairs of path and contents, outside the
/// tools that takes code from another file.
pub fn check(texts: &[(String, String)]) -> Result {
    let found: Vec<String> = texts
        .iter()
        .filter(|(path, _)| is_rust(path) && !TOOLS.iter().any(|tool| path.starts_with(tool)))
        .flat_map(|(path, text)| {
            includes(text).map(move |(number, line)| format!("{path}:{number}: {}", line.trim()))
        })
        .collect();
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "code taken from another file with `#[path]` or `include!`; use a plain `mod` line:\n{}",
            found.join("\n")
        )
        .into())
    }
}

fn is_rust(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
}

/// The lines of `text`, numbered from 1, that take code from another file.
fn includes(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
        .filter(|(_, line)| takes_code(line))
        .map(|(index, line)| (index + 1, line))
}

fn takes_code(line: &str) -> bool {
    let tight: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    FORMS.iter().any(|form| tight.contains(form))
        || (tight.contains(CONDITIONAL) && tight.contains("path="))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_one(text: &str) -> Result {
        check(&[(String::from("libs/a/src/lib.rs"), String::from(text))])
    }

    #[test]
    fn refuses_each_form_that_takes_code_from_another_file() {
        for text in [
            "#[path = \"blob.bin\"]\nmod blob;\n",
            "#[cfg_attr(target_arch = \"x86_64\", path = \"x.bin\")]\nmod arch;\n",
            "include!(\"code.bin\");\n",
            "core::include! { \"code.bin\" }\n",
            "include ! [\"code.bin\"];\n",
        ] {
            assert!(check_one(text).is_err(), "{text}");
        }
    }

    #[test]
    fn accepts_data_includes_comments_and_the_tools() {
        assert!(check_one("const KEY: &[u8] = include_bytes!(\"key.bin\");\n").is_ok());
        assert!(check_one("const TEXT: &str = include_str!(\"a.txt\");\n").is_ok());
        assert!(check_one("// include!(\"a.rs\") would hide code\n").is_ok());
        let xtask = (
            String::from("xtask/src/a.rs"),
            String::from("include!(\"a\");\n"),
        );
        assert!(check(&[xtask]).is_ok());
    }

    #[test]
    fn names_the_line() {
        let error = check_one("fn a() {}\n#[path = \"b.bin\"]\nmod b;\n").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("libs/a/src/lib.rs:2: #[path = \"b.bin\"]")
        );
    }
}
