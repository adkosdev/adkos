//! Mutants of the limits in `docs/limits.md`: where the code of the base
//! uses a limit with tests, it uses twice the limit instead, one limit at a
//! time, and the limit's tests must then fail. The tests still see the
//! limit itself, so a test that passes does not check that the code holds
//! to it. A compile-time check that refuses the mutant also kills it; any
//! other mutant that does not build, or runs no test, proves nothing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Result, build, limits};

/// What became of one limit's mutant.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Killed,
    Survived,
    Inconclusive(&'static str),
}

pub fn run(workspace: &Path) -> Result {
    let table = fs::read_to_string(workspace.join(limits::TABLE))?;
    let (rows, _) = limits::parse(&table);
    let mut problems = Vec::new();
    for row in &rows {
        let Some(tests) = &row.tests else { continue };
        let outcome = mutate(workspace, &row.constant, tests)?;
        println!("limits-mutants: `{}` {outcome:?}", row.constant);
        match outcome {
            Outcome::Killed => {}
            Outcome::Survived => problems.push(format!(
                "`{}` doubled and its tests still pass",
                row.constant
            )),
            Outcome::Inconclusive(why) => problems.push(format!("`{}`: {why}", row.constant)),
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!("limit mutants:\n  {}", problems.join("\n  ")).into())
}

/// Makes the code use twice `constant` (`path::NAME`), runs `tests` and
/// puts every source back.
fn mutate(workspace: &Path, constant: &str, tests: &[String]) -> Result<Outcome> {
    let (_, name) = constant.split_once("::").ok_or("no `::` in the constant")?;
    let mut originals = Vec::new();
    for directory in limits::SOURCES {
        for path in limits::rust_files(&workspace.join(directory))? {
            let is_test = path.to_string_lossy().ends_with("tests.rs");
            let source = fs::read_to_string(&path)?;
            if let Some(mutant) = doubled_uses(&source, name).filter(|_| !is_test) {
                fs::write(&path, mutant)?;
                originals.push((path, source));
            }
        }
    }
    let outcome = if originals.is_empty() {
        Ok(Outcome::Inconclusive("no code uses it"))
    } else {
        run_tests(workspace, tests)
    };
    for (path, source) in originals {
        fs::write(path, source)?;
    }
    outcome
}

/// `source` with every use of `name` outside tests, `use` items, comments
/// and its own declaration written `(name * 2)`, or `None` if none changed.
fn doubled_uses(source: &str, name: &str) -> Option<String> {
    let code = limits::non_test_lines(source).len();
    let mut in_use = false;
    let mut changed = false;
    let mut lines = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let trimmed = line.trim_start();
        in_use = in_use || trimmed.starts_with("use ") || trimmed.starts_with("pub use ");
        let skipped = index >= code
            || in_use
            || trimmed.starts_with("//")
            || limits::declared_constant(line) == Some(name);
        if in_use && line.contains(';') {
            in_use = false;
        }
        let mutant = if skipped {
            line.to_owned()
        } else {
            replace_identifier(line, name)
        };
        changed |= mutant != line;
        lines.push(mutant);
    }
    changed.then(|| lines.join("\n") + "\n")
}

/// `line` with each whole identifier `name` written `(name * 2)`.
fn replace_identifier(line: &str, name: &str) -> String {
    let is_identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(name) {
        let before = rest[..at].chars().next_back();
        let after = rest[at + name.len()..].chars().next();
        out.push_str(&rest[..at]);
        if before.is_some_and(is_identifier) || after.is_some_and(is_identifier) {
            out.push_str(name);
        } else {
            let path = out.len() - path_before(&out).len();
            out.insert(path, '(');
            out.push_str(name);
            out.push_str(" * 2)");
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
        let segment =
            text[..start - 2].trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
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

/// A build that a compile-time check of the limit refuses kills the
/// mutant; any other build error proves nothing.
fn refused_build(errors: &str) -> Outcome {
    if errors.contains("error[E0080]") {
        Outcome::Killed
    } else {
        Outcome::Inconclusive("the mutant does not build")
    }
}

fn test_command(package: &str, functions: &[String]) -> Command {
    let mut command = build::cargo();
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
        let mutant = doubled_uses(source, "MAX_A").unwrap();
        assert!(mutant.contains("    n >= (MAX_A * 2) && n < MAX_AB\n"));
        assert_eq!(mutant.matches("(MAX_A * 2)").count(), 1);
        assert_eq!(doubled_uses("const MAX_A: u8 = 1;\n", "MAX_A"), None);
        assert_eq!(
            replace_identifier("f(crate::a::MAX_A, x::MAX_A)", "MAX_A"),
            "f((crate::a::MAX_A * 2), (x::MAX_A * 2))"
        );
    }

    #[test]
    fn passed_tests_are_summed_over_every_binary() {
        let report = "test result: ok. 3 passed; 0 failed\nrunning 0 tests\ntest result: ok. 0 passed;\ntest result: ok. 2 passed; 1 ignored";
        assert_eq!(passed(report), 5);
    }
}
