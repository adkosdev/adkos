//! cargo-mutants replaces the body of a function that returns a `Vec` with
//! `vec![]`, `vec![0]` and the like. In a `no_std` crate that takes `alloc`
//! without `#[macro_use]`, `vec!` is not in scope, so those mutants do not
//! compile, count as unviable, and no test is asked whether the function
//! matters. Every crate that cargo-mutants examines therefore brings `vec!`
//! into scope where it takes `alloc`. A crate that does not use `vec!` itself
//! says so with `#[expect(unused_imports)]`, which a mutant that uses it only
//! turns into a warning; denying all warnings in the mutants runs would make
//! those mutants unviable again.

use crate::test_modules::{attributes_above, split_attributes};

/// The directories of the crates whose files cargo-mutants examines: the
/// `examine_globs` of `.cargo/mutants.toml` and the `--file` patterns of the
/// `mutants` job in `ci-full.yml`.
const MUTATED: &[&str] = &["kernel/", "libs/", "user/src/"];

/// The programs under `user/src`, which `exclude_globs` leaves out.
const PROGRAMS: &str = "user/src/bin/";

/// Whether `item`, a line without its attributes, takes the `alloc` crate.
fn takes_alloc(item: &str) -> bool {
    let item = item.strip_prefix("pub ").unwrap_or(item);
    item.strip_prefix("extern crate alloc")
        .is_some_and(|rest| rest.starts_with(';') || rest.starts_with(" as "))
}

/// Whether `attribute` brings `vec!` into scope.
fn brings_vec(attribute: &str) -> bool {
    match attribute.split_once("macro_use") {
        Some((_, list)) if list.trim_start().starts_with('(') => list.contains("vec"),
        Some(_) => true,
        None => false,
    }
}

/// The 1-based lines of `text` that take `alloc` at the crate's top level,
/// where `#[macro_use]` is allowed, without bringing `vec!` into scope.
fn alloc_without_vec(text: &str) -> Vec<usize> {
    let lines: Vec<&str> = text.lines().collect();
    lines
        .iter()
        .enumerate()
        .filter(|&(index, line)| {
            let (inline, item) = split_attributes(line);
            takes_alloc(item)
                && !inline
                    .into_iter()
                    .chain(attributes_above(&lines, index))
                    .any(brings_vec)
        })
        .map(|(index, _)| index + 1)
        .collect()
}

#[test]
fn mutated_crates_bring_vec_into_scope() {
    let workspace = crate::build::workspace();
    let texts = crate::tracked::texts(&workspace).expect("tracked files");
    let found: Vec<String> = texts
        .iter()
        .filter(|(path, _)| {
            MUTATED.iter().any(|dir| path.starts_with(dir))
                && !path.starts_with(PROGRAMS)
                && std::path::Path::new(path)
                    .extension()
                    .is_some_and(|extension| extension == "rs")
        })
        .flat_map(|(path, text)| {
            alloc_without_vec(text)
                .into_iter()
                .map(move |line| format!("{path}:{line}"))
        })
        .collect();
    assert!(
        found.is_empty(),
        "`extern crate alloc;` without `#[macro_use]`, so cargo-mutants' `vec![]` \
         mutants cannot compile there: {found:?}"
    );
}

#[test]
fn alloc_without_vec_is_found() {
    let expect = "#[expect(\n    unused_imports,\n    reason = \"why\"\n)]\n";
    let found = |text: &str| alloc_without_vec(text);
    assert!(
        found(&format!(
            "#![no_std]\n\n{expect}#[macro_use]\nextern crate alloc;\n"
        ))
        .is_empty()
    );
    assert!(
        found(&format!(
            "#![no_std]\n\n#[macro_use]\n{expect}extern crate alloc;\n"
        ))
        .is_empty()
    );
    assert!(found("#[macro_use(vec, format)]\nextern crate alloc;\n").is_empty());
    assert!(found("#[macro_use] extern crate alloc;\n").is_empty());
    assert!(found("mod tests {\n    extern crate alloc;\n}\n").is_empty());
    assert_eq!(
        found(&format!("#![no_std]\n\n{expect}extern crate alloc;\n")),
        [7]
    );
    assert_eq!(found("pub extern crate alloc;\n"), [1]);
    assert_eq!(found("extern crate alloc as heap;\n"), [1]);
    assert_eq!(found("#[macro_use(format)]\nextern crate alloc;\n"), [2]);
    assert_eq!(
        found("#[macro_use]\nextern crate core;\nextern crate alloc;\n"),
        [3]
    );
}
