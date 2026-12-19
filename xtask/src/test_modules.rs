//! The checks tell test code from the base's by name: a module named `tests`, `fuzz` or
//! `proofs`, as a block or as its own file or folder, is left out of the size and `unsafe`
//! counts, the fail-open check and mutation testing. So every such module must be compiled
//! only for tests or proofs: its `mod` line carries `#[cfg(test)]` or `#[cfg(kani)]`, and code
//! of the base can never hide in a module that is only named like one.

use std::path::Path;

use crate::Result;

/// The module names the checks take for test code, as in `size::TEST_MODULES`.
const NAMES: &[&str] = &["tests", "fuzz", "proofs"];

/// The attributes that keep a module out of the base.
const GATES: &[&str] = &["#[cfg(test)]", "#[cfg(kani)]"];

/// Fails with each `mod` line of a Rust file of `texts`, pairs of path and contents, that
/// declares a module named like test code without compiling it only for tests or proofs.
pub fn check(texts: &[(String, String)]) -> Result {
    let found: Vec<String> = texts
        .iter()
        .filter(|(path, _)| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension == "rs")
        })
        .flat_map(|(path, text)| {
            ungated(text)
                .into_iter()
                .map(move |number| format!("{path}:{number}"))
        })
        .collect();
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "modules named `tests`, `fuzz` or `proofs` without `#[cfg(test)]` or `#[cfg(kani)]`; \
             gate them or rename them:\n{}",
            found.join("\n")
        )
        .into())
    }
}

/// The numbers, from 1, of the lines of `text` that declare a test-named module with no gate
/// among the attributes just above.
fn ungated(text: &str) -> Vec<usize> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    (0..lines.len())
        .filter(|&index| declares_test_module(lines[index]))
        .filter(|&index| !attributes_above(&lines, index).any(|line| GATES.contains(&line)))
        .map(|index| index + 1)
        .collect()
}

/// Whether `line` declares a module named like test code, public or not.
fn declares_test_module(line: &str) -> bool {
    let mut rest = line;
    if let Some(after) = rest.strip_prefix("pub") {
        rest = after.trim_start();
        if rest.starts_with('(') {
            rest = rest
                .split_once(')')
                .map_or("", |(_, after)| after.trim_start());
        }
    }
    let Some(rest) = rest.strip_prefix("mod ") else {
        return false;
    };
    let name: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    NAMES.contains(&name.as_str())
}

/// The lines just above `index` that belong to its attributes: everything up to a blank line,
/// a comment or the end of an earlier item.
fn attributes_above<'a>(lines: &'a [&'a str], index: usize) -> impl Iterator<Item = &'a str> {
    lines[..index]
        .iter()
        .rev()
        .take_while(|line| {
            !line.is_empty()
                && !line.starts_with("//")
                && !line.ends_with(';')
                && !line.ends_with('{')
                && !line.ends_with('}')
        })
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> bool {
        check(&[(String::from("libs/a/src/lib.rs"), String::from(text))]).is_err()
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
        assert!(refused("pub(in crate::a) mod tests;\n"));
    }

    #[test]
    fn accepts_gated_modules_and_other_names() {
        assert!(!refused("#[cfg(test)]\nmod tests;\n"));
        assert!(!refused("#[cfg(kani)]\nmod proofs {\n}\n"));
        let expect =
            "#[cfg(test)]\n#[expect(\n    clippy::a,\n    reason = \"b\"\n)]\nmod tests {\n}\n";
        assert!(!refused(expect));
        assert!(!refused("mod testsuite;\nmod fuzzy;\n// mod tests;\n"));
        assert!(!refused("const S: &str = \"mod tests;\";\n"));
    }

    #[test]
    fn the_tree_gates_every_test_named_module() -> Result {
        check(&crate::tracked::texts(&crate::build::workspace())?)
    }
}
