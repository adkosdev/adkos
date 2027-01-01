//! Mutants of the limits in `docs/limits.md`: where the code of the base
//! uses a limit with tests, it uses twice the limit instead, one limit at a
//! time, and the limit's tests must then fail. The tests still see the
//! limit itself, so a test that passes does not check that the code holds
//! to it. A compile-time check or an array type that refuses the mutant
//! also kills it; any other mutant that does not build, or runs no test,
//! proves nothing, and so does one whose tests already fail on the code as
//! it is. Only limits of the base's code (`limits::SOURCES`) are mutated,
//! and never in the modules kept for tests, which must see the limit
//! itself. The tests run with their heap capped, so that a test that fills
//! a doubled limit cannot take the machine's memory; one that stops at the
//! cap fails like any other, so a mutant whose only effect is to ask for
//! more memory than the cap counts as killed (see Known debt).
//!
//! Uses are found by name. Where another package declares a constant of the
//! same name, its package, the files that import it and the paths through
//! that crate (`adkos_wire::` or `wire::`) are left alone. Every changed
//! source is put back after each mutant, after an error or a panic too; a
//! run that is killed can leave one behind, which
//! `git checkout -- kernel core libs user boot` undoes.
//!
//! With `--since`, only the limits a change touches are mutated: the rows
//! that are new or differ from the merge base's, and the rows whose
//! constant or tests are in a file the change touches, or whose constant a
//! file it touches names. Of a file generated from the IDL, or one where the
//! change reaches only test functions, only the items that changed count: a
//! change of the generator, which writes every protocol again, would run them
//! all. The nightly, which runs every row, finds what an unchanged item loses
//! through a changed one. A change that touches none runs nothing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::limits::Row;
use crate::{Result, age, build, limits};

/// What became of one limit's mutant.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Killed,
    Survived,
    Inconclusive(&'static str),
}

pub fn run(workspace: &Path) -> Result {
    run_rows(workspace, |_| true)
}

/// `run`, for the limits that the changes since the merge base of HEAD and
/// `since` touch.
pub fn run_since(workspace: &Path, since: &str) -> Result {
    let base = age::merge_base(since)?;
    let before = limits::rows_at(&base)?;
    let names = age::git(&["diff", "--name-only", &base, "HEAD"])?;
    let now = |file: &str| fs::read_to_string(workspace.join(file)).unwrap_or_default();
    let then = |file: &str| age::git(&["show", &format!("{base}:{file}")]).unwrap_or_default();
    let changed: Vec<Changed> = names
        .lines()
        .map(|file| match Path::new(file).extension() {
            Some(kind) if kind == "rs" => Changed::new(file, &then(file), &now(file)),
            _ => Changed::new(file, "", ""),
        })
        .collect();
    run_rows(workspace, |row| touched(row, &before, &changed))
}

/// What a change reaches of a file.
struct Changed<'a> {
    file: &'a str,
    /// Its text, or only the items that changed unless `whole`.
    text: String,
    whole: bool,
}

impl<'a> Changed<'a> {
    fn new(file: &'a str, before: &str, after: &str) -> Self {
        let (old, new) = (items(before), items(after));
        let gone = old.iter().filter(|item| !new.contains(item));
        let added = new.iter().filter(|item| !old.contains(item));
        let differ: Vec<&str> = gone.chain(added).copied().collect();
        let is_test = |item: &&str| {
            item.starts_with("#[test]\n")
                && item.find("\n}") == item.len().checked_sub(2)
                && !item.contains("{}\n")
        };
        let generated =
            file.starts_with("libs/protocols/src/") && after.starts_with(crate::idl::MARK);
        let whole = !generated && (differ.is_empty() || !differ.iter().all(is_test));
        let text = if whole {
            after.to_owned()
        } else {
            differ.join("\n")
        };
        Self { file, text, whole }
    }

    fn names(&self, name: &str) -> bool {
        identifiers(&self.text).contains(&name)
    }
}

/// The items of `source`, formatted Rust: a blank line parts two where what
/// follows is not indented.
fn items(source: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0;
    for (at, _) in source.match_indices("\n\n") {
        if source[at + 2..].starts_with(|c: char| !c.is_whitespace()) {
            items.push(source[start..at].trim_end());
            start = at + 2;
        }
    }
    items.push(source[start..].trim_end());
    items
}

/// Whether `row` is new or differs from the rows `before`, or one of the
/// `changed` files holds its constant or one of its tests, or names the
/// constant.
fn touched(row: &Row, before: &[Row], changed: &[Changed<'_>]) -> bool {
    let places: Vec<(&str, &str)> = std::iter::once(&row.constant)
        .chain(row.tests.iter().flatten())
        .filter_map(|place| place.split_once("::"))
        .collect();
    let constant = row.constant.rsplit("::").next().unwrap_or_default();
    let reached = |change: &Changed<'_>| {
        change.names(constant)
            || places
                .iter()
                .filter(|(file, _)| *file == change.file)
                .any(|(_, name)| change.whole || change.text.contains(name))
    };
    !before.contains(row) || changed.iter().any(reached)
}

fn run_rows(workspace: &Path, chosen: impl Fn(&Row) -> bool) -> Result {
    let table = fs::read_to_string(workspace.join(limits::TABLE))?;
    let (rows, _) = limits::parse(&table);
    let in_base = |constant: &str| {
        limits::SOURCES
            .iter()
            .any(|directory| constant.starts_with(&format!("{directory}/")))
    };
    let tested: Vec<_> = rows
        .iter()
        .filter(|row| in_base(&row.constant))
        .filter(|row| chosen(row))
        .filter_map(|row| Some((&row.constant, row.tests.as_ref()?)))
        .collect();
    let mut problems = Vec::new();
    for (constant, tests) in &tested {
        match run_tests(workspace, tests)? {
            Outcome::Survived => {}
            Outcome::Killed => problems.push(format!("`{constant}`: its tests fail unmutated")),
            Outcome::Inconclusive(why) => problems.push(format!("`{constant}`: {why}")),
        }
    }
    if problems.is_empty() {
        for (constant, tests) in &tested {
            let outcome = mutate(workspace, constant, tests)?;
            println!("limits-mutants: `{constant}` {outcome:?}");
            match outcome {
                Outcome::Killed => {}
                Outcome::Survived => {
                    problems.push(format!("`{constant}` doubled and its tests still pass"));
                }
                Outcome::Inconclusive(why) => problems.push(format!("`{constant}`: {why}")),
            }
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!("limit mutants:\n  {}", problems.join("\n  ")).into())
}

/// The sources a mutant changed, with their text as it was; dropping it
/// writes them back.
struct Mutant(Vec<(PathBuf, String)>);

impl Drop for Mutant {
    fn drop(&mut self) {
        for (path, source) in &self.0 {
            if let Err(error) = fs::write(path, source) {
                eprintln!("limits-mutants: {} not put back: {error}", path.display());
            }
        }
    }
}

/// Makes the code use twice `constant` (`file::NAME`), runs `tests` and
/// puts every source back.
fn mutate(workspace: &Path, constant: &str, tests: &[String]) -> Result<Outcome> {
    let (file, name) = constant.split_once("::").ok_or("no `::` in the constant")?;
    let mut sources = Vec::new();
    for directory in limits::SOURCES {
        for path in limits::rust_files(&workspace.join(directory))? {
            let source = fs::read_to_string(&path)?;
            sources.push((package_of(&path)?, path, source));
        }
    }
    let test_only: Vec<PathBuf> = sources
        .iter()
        .flat_map(|(_, path, source)| test_modules(path, source))
        .collect();
    sources.retain(|(_, path, _)| !test_only.iter().any(|test| path.starts_with(test)));
    let home = package_of(&workspace.join(file))?;
    let others: Vec<String> = sources
        .iter()
        .filter(|(package, _, source)| *package != home && declares(source, name))
        .map(|(package, ..)| package.clone())
        .collect();
    let foreign: Vec<String> = others
        .iter()
        .flat_map(|package| crate_names(package))
        .collect();
    let mut mutant = Mutant(Vec::new());
    for (package, path, source) in sources {
        if others.contains(&package) {
            continue;
        }
        if let Some(changed) = doubled_uses(&source, name, &foreign) {
            mutant.0.push((path.clone(), source));
            fs::write(&path, changed)?;
        }
    }
    if mutant.0.is_empty() {
        return Ok(Outcome::Inconclusive("no code uses it"));
    }
    run_tests(workspace, tests)
}

/// The files and directories of the modules that `source`, at `path`,
/// declares only for tests (`#[cfg(test)] mod name;`), so that a mutant
/// never changes what the tests see.
fn test_modules(path: &Path, source: &str) -> Vec<PathBuf> {
    let parent = path.parent().unwrap_or(Path::new(""));
    let stem = path.file_stem().unwrap_or_default();
    let home = if ["lib", "main", "mod"].iter().any(|root| stem == *root) {
        parent.to_path_buf()
    } else {
        parent.join(stem)
    };
    let mut modules = Vec::new();
    let mut for_tests = false;
    for line in source.lines().map(str::trim) {
        let module = line
            .strip_prefix("mod ")
            .and_then(|rest| rest.strip_suffix(';'));
        if let Some(name) = module.filter(|_| for_tests) {
            modules.push(home.join(format!("{name}.rs")));
            modules.push(home.join(name));
        }
        for_tests = line == "#[cfg(test)]";
    }
    modules
}

/// Whether the code of `source`, outside tests, declares the constant `name`.
fn declares(source: &str, name: &str) -> bool {
    limits::non_test_lines(source)
        .into_iter()
        .any(|line| limits::declared_constant(line) == Some(name))
}

/// The names code gives the crate of `package`: `adkos_wire` and `wire`.
fn crate_names(package: &str) -> [String; 2] {
    let full = package.replace('-', "_");
    let short = full.rsplit('_').next().unwrap_or_default().to_owned();
    [full, short]
}

/// `source` with every use of `name` outside tests, `use` items, comments,
/// string literals, paths through a `foreign` crate and its own declaration
/// written `{ name * 2 }`, or `None` if none changed or a `use` item brings
/// `name` from a `foreign` crate.
fn doubled_uses(source: &str, name: &str, foreign: &[String]) -> Option<String> {
    let code = limits::non_test_lines(source).len();
    let mut in_use = false;
    let mut item = String::new();
    let mut changed = false;
    let mut lines = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let trimmed = line.trim_start();
        in_use = in_use || is_use(trimmed);
        if in_use {
            item.push_str(line);
            if line.contains(';') {
                in_use = false;
                let words = identifiers(&item);
                if words.contains(&name)
                    && words.iter().any(|word| foreign.iter().any(|f| f == word))
                {
                    return None;
                }
                item.clear();
            }
            lines.push(line.to_owned());
            continue;
        }
        let skipped = index >= code
            || trimmed.starts_with("//")
            || limits::declared_constant(line) == Some(name);
        let mutant = if skipped {
            line.to_owned()
        } else {
            replace_identifier(line, name, foreign)
        };
        changed |= mutant != line;
        lines.push(mutant);
    }
    changed.then(|| lines.join("\n") + "\n")
}

/// Whether `line` starts a `use` item, of any visibility.
fn is_use(line: &str) -> bool {
    let item = match line.strip_prefix("pub") {
        Some(rest) => rest.trim_start_matches(|c| c != ' ').trim_start(),
        None => line,
    };
    item.starts_with("use ")
}

fn is_identifier_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The identifiers of `text`.
fn identifiers(text: &str) -> Vec<&str> {
    text.split(|c| !is_identifier_char(c))
        .filter(|word| !word.is_empty())
        .collect()
}

/// `line` with each whole identifier `name`, and the path that leads to it,
/// written `{ path::name * 2 }`, unless it sits in a string literal or its
/// path goes through a `foreign` crate.
fn replace_identifier(line: &str, name: &str, foreign: &[String]) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(name) {
        let before = rest[..at].chars().next_back();
        let after = rest[at + name.len()..].chars().next();
        out.push_str(&rest[..at]);
        let path = path_before(&out);
        let path_start = out.len() - path.len();
        let through_foreign = path
            .split("::")
            .any(|segment| foreign.iter().any(|f| f == segment));
        let in_string = out.replace("\\\"", "").matches('"').count() % 2 == 1;
        if before.is_some_and(is_identifier_char)
            || after.is_some_and(is_identifier_char)
            || in_string
            || through_foreign
        {
            out.push_str(name);
        } else {
            out.insert_str(path_start, "{ ");
            out.push_str(name);
            out.push_str(" * 2 }");
        }
        rest = &rest[at + name.len()..];
    }
    out.push_str(rest);
    out
}

/// The `a::b::` path that ends `text`, if any.
fn path_before(text: &str) -> &str {
    let mut start = text.len();
    while text[..start].ends_with("::") {
        let segment = text[..start - 2].trim_end_matches(is_identifier_char);
        if segment.len() == start - 2 {
            break;
        }
        start = segment.len();
    }
    &text[start..]
}

/// Runs the host tests named `path::function`, package by package.
fn run_tests(workspace: &Path, tests: &[String]) -> Result<Outcome> {
    let mut ran = 0;
    for (package, functions) in by_package(workspace, tests)? {
        let mut command = build::cargo();
        command.args(["test", "--package", &package, "--no-run", "--quiet"]);
        let build = command.output()?;
        if !build.status.success() {
            return Ok(refused_build(&String::from_utf8_lossy(&build.stderr)));
        }
        let output = test_command(&package, &functions).output()?;
        if output.status.code().is_none() {
            return Ok(Outcome::Inconclusive("the tests were stopped by a signal"));
        }
        if !output.status.success() {
            return Ok(Outcome::Killed);
        }
        ran += passed(&String::from_utf8_lossy(&output.stdout));
    }
    Ok(if ran == 0 {
        Outcome::Inconclusive("no host test of it ran")
    } else {
        Outcome::Survived
    })
}

/// A build that a compile-time check of the limit (E0080) or the type of an
/// array the size of the limit (E0308) refuses kills the mutant; any other
/// build error proves nothing.
fn refused_build(errors: &str) -> Outcome {
    if errors.contains("error[E0080]") || errors.contains("error[E0308]") {
        Outcome::Killed
    } else {
        Outcome::Inconclusive("the code does not build")
    }
}

/// The tests of a row, with their heap capped: a test that fills a limit
/// asks for twice the memory once the limit is doubled, and fails at the cap.
fn test_command(package: &str, functions: &[String]) -> Command {
    let mut command = build::cargo_with_capped_heap();
    command
        .args(["test", "--package", package, "--"])
        .args(functions)
        .stderr(std::process::Stdio::null());
    command
}

/// The tests grouped by the package of their file; boot scenarios and fuzz
/// targets are left out.
fn by_package(workspace: &Path, tests: &[String]) -> Result<Vec<(String, Vec<String>)>> {
    let mut packages: Vec<(String, Vec<String>)> = Vec::new();
    for (file, function) in tests.iter().filter_map(|test| test.split_once("::")) {
        let package = package_of(&workspace.join(file))?;
        match packages.iter_mut().find(|(name, _)| *name == package) {
            Some((_, functions)) => functions.push(function.to_owned()),
            None => packages.push((package, vec![function.to_owned()])),
        }
    }
    Ok(packages)
}

/// The name of the package whose `Cargo.toml` is nearest above `file`.
fn package_of(file: &Path) -> Result<String> {
    let mut directory: Option<PathBuf> = file.parent().map(Path::to_path_buf);
    while let Some(current) = directory {
        if let Ok(manifest) = fs::read_to_string(current.join("Cargo.toml")) {
            let name = manifest
                .lines()
                .find_map(|line| line.strip_prefix("name = \""))
                .and_then(|rest| rest.strip_suffix('"'));
            if let Some(name) = name {
                return Ok(name.to_owned());
            }
        }
        directory = current.parent().map(Path::to_path_buf);
    }
    Err(format!("no package holds {}", file.display()).into())
}

/// How many tests a libtest report shows as passed.
fn passed(report: &str) -> usize {
    report
        .lines()
        .filter_map(|line| line.strip_prefix("test result: ok. "))
        .filter_map(|rest| rest.split(' ').next()?.parse::<usize>().ok())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_are_doubled_but_not_declarations_imports_comments_or_tests() {
        let source = "\
use crate::{MAX_A,
    MAX_AB};
const MAX_A: usize = 16;
/// At most [`MAX_A`].
fn full(n: usize) -> bool {
    n >= MAX_A && n < MAX_AB
}
#[cfg(test)]
mod tests {
    const _: usize = MAX_A;
}
";
        let mutant = doubled_uses(source, "MAX_A", &[]).unwrap();
        assert!(mutant.contains("    n >= { MAX_A * 2 } && n < MAX_AB\n"));
        assert_eq!(mutant.matches("{ MAX_A * 2 }").count(), 1);
        assert_eq!(doubled_uses("const MAX_A: u8 = 1;\n", "MAX_A", &[]), None);
        assert_eq!(
            replace_identifier("f(crate::a::MAX_A, x::MAX_A)", "MAX_A", &[]),
            "f({ crate::a::MAX_A * 2 }, { x::MAX_A * 2 })"
        );
    }

    #[test]
    fn strings_and_another_crates_constant_are_left_alone() {
        let foreign = crate_names("adkos-wire").to_vec();
        assert_eq!(foreign, ["adkos_wire", "wire"]);
        assert_eq!(
            replace_identifier(
                r#"f("MAX_A \" MAX_A", wire::MAX_A, MAX_A)"#,
                "MAX_A",
                &foreign
            ),
            r#"f("MAX_A \" MAX_A", wire::MAX_A, { MAX_A * 2 })"#
        );
        let imported = "pub(crate) use adkos_wire::{\n    MAX_A,\n};\nconst B: usize = MAX_A;\n";
        assert_eq!(doubled_uses(imported, "MAX_A", &foreign), None);
        let local = "pub(crate) use super::{\n    MAX_A,\n};\nconst B: usize = MAX_A;\n";
        assert_eq!(
            doubled_uses(local, "MAX_A", &foreign).unwrap(),
            local.replace("= MAX_A", "= { MAX_A * 2 }")
        );
    }

    #[test]
    fn modules_kept_for_tests_are_found_beside_their_parent() {
        let source = "mod a;\n#[cfg(test)]\nmod limits;\n#[cfg(test)]\nmod tests;\n";
        let found = test_modules(Path::new("libs/x/src/lib.rs"), source);
        assert!(found.contains(&PathBuf::from("libs/x/src/limits.rs")));
        assert!(found.contains(&PathBuf::from("libs/x/src/tests")));
        assert!(!found.iter().any(|path| path.ends_with("a.rs")));
        let nested = test_modules(Path::new("kernel/src/process.rs"), source);
        assert!(nested.contains(&PathBuf::from("kernel/src/process/limits.rs")));
    }

    #[test]
    fn a_change_touches_new_and_changed_rows_and_rows_of_the_files_it_changes() {
        let row = |constant: &str, test: &str| Row {
            constant: constant.to_owned(),
            tests: Some(vec![test.to_owned()]),
        };
        let kept = || {
            row(
                "libs/a/src/lib.rs::MAX_A",
                "libs/a/src/tests.rs::a_is_bounded",
            )
        };
        let before = [
            kept(),
            row("libs/b/src/lib.rs::MAX_B", "libs/b/src/lib.rs::old"),
        ];
        let file = |path: &'static str, text: &str| Changed::new(path, "", text);
        assert!(!touched(
            &kept(),
            &before,
            &[file("libs/c/src/lib.rs", "MAX_AB")]
        ));
        assert!(touched(&kept(), &before, &[file("libs/a/src/lib.rs", "")]));
        assert!(touched(
            &kept(),
            &before,
            &[file("libs/a/src/tests.rs", "")]
        ));
        assert!(touched(
            &kept(),
            &before,
            &[file("libs/c/src/lib.rs", "n < a::MAX_A")]
        ));
        let retested = row("libs/b/src/lib.rs::MAX_B", "libs/b/src/lib.rs::new");
        assert!(touched(&retested, &before, &[]));
        let added = row(
            "libs/c/src/lib.rs::MAX_C",
            "libs/c/src/lib.rs::c_is_bounded",
        );
        assert!(touched(&added, &before, &[]));
    }

    #[test]
    fn a_generated_file_or_a_test_alone_reaches_only_what_changed_in_it() {
        let row = Row {
            constant: "libs/protocols/src/a.rs::MAX_A".to_owned(),
            tests: Some(vec!["libs/a/src/tests.rs::a_is_bounded".to_owned()]),
        };
        let reaches = |file, before: &str, after: &str| {
            let rows = std::slice::from_ref(&row);
            touched(&row, rows, &[Changed::new(file, before, after)])
        };
        let bound = "pub fn full(n: usize) -> bool {\n    let _ = 0;\n\n    n >= MAX_A\n}\n";
        let written = format!("pub const MAX_A: usize = 1;\n\n{bound}");
        let generated = format!("{} from `a`.\n\n{written}", crate::idl::MARK);
        let more = "\npub const FLOOR: u32 = 0;\n";
        let lib = "libs/protocols/src/a.rs";
        assert!(reaches(lib, &written, &(written.clone() + more)));
        assert!(!reaches(lib, &generated, &(generated.clone() + more)));
        assert!(reaches(lib, &generated, &generated.replace(">=", ">")));
        assert!(reaches(lib, &generated, &generated.replace(bound, "")));
        let marked = generated.replace("MAX_A", "a_is_bounded");
        let tests = "libs/a/src/tests.rs";
        assert!(reaches(tests, &marked, &(marked.clone() + more)));

        let test = |name: &str, body: &str| format!("#[test]\nfn {name}() {{\n    {body};\n}}\n");
        let kept = test("a_is_bounded", "full(MAX_A)") + "\n";
        let tests = kept.clone() + &test("other", "one()");
        let file = "libs/a/src/tests.rs";
        assert!(!reaches(file, &tests, &tests.replace("one", "two")));
        assert!(reaches(file, &tests, &tests.replace("full", "fill")));
        assert!(reaches(file, &tests, &tests.replace(&kept, "")));
        assert!(reaches(file, &tests, &format!("fn one() {{}}\n\n{tests}")));
        let helped = tests.clone() + "fn one() {}\n";
        assert!(reaches(file, &tests, &helped));
        let glued = kept.clone() + "#[test]\nfn other() {}\nfn one() {\n    two();\n}\n";
        assert!(reaches(file, &glued, &glued.replace("two", "three")));
        let sibling = kept.clone() + &test("a_is_bounded_again", "one()");
        assert!(reaches(file, &sibling, &sibling.replace("one", "two")));
    }

    #[test]
    fn passed_tests_are_summed_over_every_binary() {
        let report = "test result: ok. 3 passed; 0 failed\nrunning 0 tests\ntest result: ok. 0 passed;\ntest result: ok. 2 passed; 1 ignored";
        assert_eq!(passed(report), 5);
    }
}
