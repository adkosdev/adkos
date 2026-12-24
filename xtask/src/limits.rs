//! The table of limits in `docs/limits.md`, kept in step with the code and
//! the tests. Every constant of the base whose name marks it as a limit is
//! listed there, as a limit or as no limit at all. Each limit names the
//! tests that drive it to the limit, ten times over it and to the largest
//! value of its type or millions of times; each of those tests names the
//! constant, and one of them a type's `MAX` or a count in millions. Limits
//! without such tests yet are marked `Not tested yet`, and a change may not
//! add one: with `--since`, every such row was already there and already so
//! marked at the merge base, in this file, in the one it was renamed from or
//! in the one it was split from.

use std::fs;
use std::path::Path;

use crate::{Result, age, guarantees};

pub(crate) const TABLE: &str = "docs/limits.md";
pub(crate) const SOURCES: &[&str] = &["kernel", "core", "libs", "user", "boot"];
const NOT_LIMITS: &str = "## Not limits";
const NOT_TESTED: &str = "Not tested yet";
/// What an absurd value looks like in a test: a type's largest value, or
/// a count in millions written with `_` separators.
const ABSURD: &[&str] = &["::MAX", "_000_000"];

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) constant: String,
    pub(crate) tests: Option<Vec<String>>,
}

pub fn check(workspace: &Path) -> Result {
    let table = fs::read_to_string(workspace.join(TABLE))?;
    let (rows, not_limits) = parse(&table);
    let mut problems = Vec::new();
    for row in &rows {
        problems.extend(row_problems(workspace, row));
    }
    let listed: Vec<&str> = rows
        .iter()
        .map(|row| row.constant.as_str())
        .chain(not_limits.iter().map(String::as_str))
        .collect();
    for constant in limit_constants(workspace)? {
        if !listed.contains(&constant.as_str()) {
            problems.push(format!("`{constant}` is not listed"));
        }
    }
    let untested = rows.iter().filter(|row| row.tests.is_none()).count();
    println!(
        "limits: {} listed, {untested} without extreme tests",
        rows.len()
    );
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!("{TABLE} is out of step:\n  {}", problems.join("\n  ")).into())
}

/// `check`, and then that no limit is `Not tested yet` here that was not
/// already so at the merge base of HEAD and `since`.
pub fn check_since(workspace: &Path, since: &str) -> Result {
    check(workspace)?;
    let before = rows_at(&age::merge_base(since)?)?;
    let now = fs::read_to_string(workspace.join(TABLE))?;
    let (rows, not_limits) = parse(&now);
    let added = newly_untested(&before, &rows, &not_limits);
    if added.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{TABLE} marks limits `{NOT_TESTED}` that the merge base with {since} does not; add their extreme tests:\n  {}",
        added.join("\n  ")
    )
    .into())
}

/// The rows of the table at commit `base`, each constant of a file renamed
/// since under the file's new path.
pub(crate) fn rows_at(base: &str) -> Result<Vec<Row>> {
    let before = age::git(&["show", &format!("{base}:{TABLE}")])?;
    let renames = age::git(&[
        "diff",
        "--name-status",
        "-M",
        "--diff-filter=R",
        base,
        "HEAD",
    ])?;
    Ok(moved(parse(&before).0, &renames))
}

/// `rows` with each constant of a renamed file under the file's new path;
/// `renames` is the output of `git diff --name-status -M --diff-filter=R`.
fn moved(mut rows: Vec<Row>, renames: &str) -> Vec<Row> {
    for line in renames.lines() {
        let mut fields = line.split('\t').skip(1);
        let (Some(from), Some(to)) = (fields.next(), fields.next()) else {
            continue;
        };
        let prefix = format!("{from}::");
        for row in &mut rows {
            if let Some(name) = row.constant.strip_prefix(&prefix) {
                row.constant = format!("{to}::{name}");
            }
        }
    }
    rows
}

/// The constants without tests in `now` that `before` does not list
/// without tests: new limits, and limits that lost their tests. A limit whose
/// constant moved as a file was split (see [`split_off`]) is not new: it takes
/// the place of one row of `before` that is in neither `now` nor
/// `not_limits`. So one limit removed can excuse one new one of its name
/// beside it.
fn newly_untested(before: &[Row], now: &[Row], not_limits: &[String]) -> Vec<String> {
    let listed = |constant: &String| {
        not_limits.contains(constant) || now.iter().any(|row| row.constant == *constant)
    };
    let mut gone: Vec<&str> = before
        .iter()
        .filter(|row| row.tests.is_none() && !listed(&row.constant))
        .map(|row| row.constant.as_str())
        .collect();
    now.iter()
        .filter(|row| row.tests.is_none())
        .filter(|row| {
            if let Some(old) = before.iter().find(|old| old.constant == row.constant) {
                return old.tests.is_some();
            }
            let place = gone.iter().position(|old| split_off(old, &row.constant));
            place.map(|at| gone.swap_remove(at)).is_none()
        })
        .map(|row| row.constant.clone())
        .collect()
}

/// Whether the constant `to` has the name of `from` and its file is in the
/// directory of `from`'s, or below it, where a file is split into modules.
fn split_off(from: &str, to: &str) -> bool {
    let place = |constant: &str| {
        let (file, name) = constant.split_once("::")?;
        Some((Path::new(file).parent()?.to_owned(), name.to_owned()))
    };
    match (place(from), place(to)) {
        (Some((old, name)), Some((new, same))) => name == same && new.starts_with(old),
        _ => false,
    }
}

/// The rows of the tables, and the constants listed as no limits.
pub(crate) fn parse(table: &str) -> (Vec<Row>, Vec<String>) {
    let mut rows = Vec::new();
    let mut not_limits = Vec::new();
    let mut in_not_limits = false;
    for line in table.lines() {
        if line.starts_with("## ") {
            in_not_limits = line == NOT_LIMITS;
        } else if in_not_limits && line.starts_with("- ") {
            not_limits.extend(code_spans(line).into_iter().next().map(str::to_owned));
        } else if let Some(row) = row(line) {
            rows.push(row);
        }
    }
    (rows, not_limits)
}

/// A table row: the limit, its constant as `path::NAME` in a code span,
/// then its tests.
fn row(line: &str) -> Option<Row> {
    let cells: Vec<&str> = line.strip_prefix('|')?.split('|').map(str::trim).collect();
    let [_, constant, tests, ..] = cells.as_slice() else {
        return None;
    };
    let constant = code_spans(constant).into_iter().next()?.to_owned();
    constant.contains("::").then_some(())?;
    let tests = (!tests.starts_with(NOT_TESTED))
        .then(|| code_spans(tests).into_iter().map(str::to_owned).collect());
    Some(Row { constant, tests })
}

fn code_spans(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

fn row_problems(workspace: &Path, row: &Row) -> Vec<String> {
    let mut problems = Vec::new();
    let Some((file, name)) = row.constant.split_once("::") else {
        return problems;
    };
    let source = fs::read_to_string(workspace.join(file)).unwrap_or_default();
    if !source
        .lines()
        .any(|line| declared_constant(line) == Some(name))
    {
        problems.push(format!("no such constant: `{}`", row.constant));
    }
    match &row.tests {
        None => {}
        Some(tests) if tests.is_empty() => problems.push(format!(
            "`{}` names no test and is not `{NOT_TESTED}`",
            row.constant
        )),
        Some(tests) => problems.extend(tests_problems(workspace, name, tests)),
    }
    problems
}

/// The tests must exist, each must name the limit, and one of them must
/// reach an absurd value.
fn tests_problems(workspace: &Path, name: &str, tests: &[String]) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    let mut absurd = false;
    for test in tests {
        if let Some(problem) = guarantees::test_problem(workspace, test) {
            problems.push(problem);
            continue;
        }
        let body = test_body(workspace, test).unwrap_or_default();
        if !mentions(&body, name) {
            problems.push(format!("`{test}` does not use `{name}`"));
        }
        absurd |= ABSURD.iter().any(|value| body.contains(value));
    }
    if !absurd {
        problems.push(format!(
            "no test of `{name}` reaches a type's `MAX` or millions"
        ));
    }
    problems
}

/// The text of the function `test` names, from its `fn` line to the brace
/// that closes it.
fn test_body(workspace: &Path, test: &str) -> Option<String> {
    let (file, function) = test.split_once("::")?;
    let source = fs::read_to_string(workspace.join(file)).ok()?;
    let lines: Vec<&str> = source.lines().collect();
    let start = guarantees::definitions(&lines, function).next()?;
    let mut depth = 0_i32;
    let mut body = Vec::new();
    for &line in &lines[start..] {
        body.push(line);
        depth += braces(line);
        if depth <= 0 && line.contains('}') {
            break;
        }
    }
    Some(body.join("\n"))
}

fn braces(line: &str) -> i32 {
    line.chars()
        .map(|c| match c {
            '{' => 1,
            '}' => -1,
            _ => 0,
        })
        .sum()
}

/// Whether `text` uses `name` as a whole identifier.
fn mentions(text: &str, name: &str) -> bool {
    let is_identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(is_identifier) && !after.is_some_and(is_identifier)
    })
}

/// Every `path::NAME` of the base's non-test code whose name marks a limit.
fn limit_constants(workspace: &Path) -> Result<Vec<String>> {
    let mut constants = Vec::new();
    for directory in SOURCES {
        for file in rust_files(&workspace.join(directory))? {
            let source = fs::read_to_string(&file)?;
            let path = file
                .strip_prefix(workspace)?
                .to_string_lossy()
                .replace('\\', "/");
            constants.extend(
                non_test_lines(&source)
                    .iter()
                    .filter_map(|line| declared_constant(line))
                    .filter(|name| is_limit_name(name))
                    .map(|name| format!("{path}::{name}")),
            );
        }
    }
    Ok(constants)
}

/// The lines of `source` before its inline test module: a `mod … {` at
/// column 0 whose attributes hold `#[cfg(test)]`.
pub(crate) fn non_test_lines(source: &str) -> Vec<&str> {
    let lines: Vec<&str> = source.lines().collect();
    let end = (0..lines.len())
        .find(|&index| {
            let line = lines[index];
            let line = line.strip_prefix("pub ").unwrap_or(line);
            line.starts_with("mod ")
                && line.ends_with('{')
                && lines[..index]
                    .iter()
                    .rev()
                    .take_while(|line| !line.is_empty() && !line.ends_with(['}', ';']))
                    .any(|line| line.starts_with("#[cfg(test)]"))
        })
        .unwrap_or(lines.len());
    lines[..end].to_vec()
}

/// The `.rs` files under `directory`, leaving out test files and folders.
pub(crate) fn rust_files(directory: &Path) -> Result<Vec<std::path::PathBuf>> {
    let is_test = |file: &std::path::PathBuf| {
        file.strip_prefix(directory)
            .unwrap_or(file)
            .iter()
            .any(|part| part == "tests" || part == "tests.rs")
    };
    let mut files = crate::size::rust_files(directory)?;
    files.retain(|file| !is_test(file));
    Ok(files)
}

/// The name a line declares as a constant, if it declares one.
pub(crate) fn declared_constant(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let line = match line.strip_prefix("pub") {
        Some(rest) => rest.trim_start_matches(|c| c != ' ').trim_start(),
        None => line,
    };
    let name = line.strip_prefix("const ")?.split(':').next()?.trim();
    (!name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
    .then_some(name)
}

/// Names that mark a limit: `MAX_*`, `*_MAX`, `*LIMIT*`, `*_DEPTH` and
/// `*CAPACITY`.
fn is_limit_name(name: &str) -> bool {
    name.starts_with("MAX_")
        || name.ends_with("_MAX")
        || name.contains("LIMIT")
        || name.ends_with("_DEPTH")
        || name.ends_with("CAPACITY")
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE_TEXT: &str = "\
# Limits

| Limit | Constant | Tests |
| --- | --- | --- |
| Messages in a channel | `kernel/src/a.rs::CHANNEL_DEPTH` | `kernel/src/a.rs::floods`, `kernel/src/a.rs::absurd` |
| Handles | `libs/wire/src/lib.rs::MAX_HANDLES` | Not tested yet (limit only: `x`) |

## Not limits

- `core/src/gdt.rs::TABLE_LIMIT`: a descriptor table's size less one.
";

    #[test]
    fn rows_hold_their_constant_and_tests() {
        let (rows, not_limits) = parse(TABLE_TEXT);
        assert_eq!(
            rows,
            [
                Row {
                    constant: "kernel/src/a.rs::CHANNEL_DEPTH".into(),
                    tests: Some(vec![
                        "kernel/src/a.rs::floods".into(),
                        "kernel/src/a.rs::absurd".into()
                    ]),
                },
                Row {
                    constant: "libs/wire/src/lib.rs::MAX_HANDLES".into(),
                    tests: None,
                },
            ]
        );
        assert_eq!(not_limits, ["core/src/gdt.rs::TABLE_LIMIT"]);
    }

    #[test]
    fn only_limits_untested_before_may_stay_untested() {
        let row = |constant: &str, tested: bool| Row {
            constant: constant.to_owned(),
            tests: tested.then(Vec::new),
        };
        let before = [row("a.rs::MAX_OLD", false), row("a.rs::MAX_DONE", true)];
        let now = [
            row("a.rs::MAX_OLD", false),
            row("a.rs::MAX_DONE", false),
            row("a.rs::MAX_NEW", false),
            row("a.rs::MAX_NEW_TESTED", true),
        ];
        assert_eq!(
            newly_untested(&before, &now, &[]),
            ["a.rs::MAX_DONE", "a.rs::MAX_NEW"]
        );
        assert!(newly_untested(&now, &before, &[]).is_empty());
    }

    #[test]
    fn an_untested_limit_keeps_its_place_when_its_file_moves() {
        let untested = |constant: &str| Row {
            constant: constant.to_owned(),
            tests: None,
        };
        let before = vec![untested("a/x.rs::MAX_A"), untested("a/xy.rs::MAX_B")];
        let moved = moved(before, "R098\ta/x.rs\tb/x.rs\n");
        let now = [untested("b/x.rs::MAX_A"), untested("a/xy.rs::MAX_B")];
        assert!(newly_untested(&moved, &now, &[]).is_empty());
        assert_eq!(
            newly_untested(&moved, &[untested("c/x.rs::MAX_A")], &[]),
            ["c/x.rs::MAX_A"]
        );
    }

    #[test]
    fn an_untested_limit_keeps_its_place_when_its_file_is_split() {
        let untested = |constant: &str| Row {
            constant: constant.to_owned(),
            tests: None,
        };
        let before = [untested("a/x.rs::MAX_A")];
        for split in ["a/y.rs::MAX_A", "a/x/y.rs::MAX_A"] {
            assert!(newly_untested(&before, &[untested(split)], &[]).is_empty());
        }
        for new in ["a/y.rs::MAX_B", "b/y.rs::MAX_A", "ab/y.rs::MAX_A"] {
            assert_eq!(newly_untested(&before, &[untested(new)], &[]), [new]);
        }
        let both = [untested("a/x.rs::MAX_A"), untested("a/y.rs::MAX_A")];
        assert_eq!(newly_untested(&before, &both, &[]), ["a/y.rs::MAX_A"]);
    }

    #[test]
    fn a_split_excuses_one_limit_that_never_had_tests() {
        let untested = |constant: &str| Row {
            constant: constant.to_owned(),
            tests: None,
        };
        let before = [untested("a/x.rs::MAX_A")];
        let two = [untested("a/y.rs::MAX_A"), untested("a/z.rs::MAX_A")];
        assert_eq!(newly_untested(&before, &two, &[]), ["a/z.rs::MAX_A"]);
        assert_eq!(
            newly_untested(&before, &two, &["a/x.rs::MAX_A".to_owned()]),
            ["a/y.rs::MAX_A", "a/z.rs::MAX_A"]
        );
        let tested = Row {
            constant: "a/y.rs::MAX_A".to_owned(),
            tests: Some(Vec::new()),
        };
        let before = [untested("a/x.rs::MAX_A"), tested];
        assert_eq!(newly_untested(&before, &two[..1], &[]), ["a/y.rs::MAX_A"]);
    }

    #[test]
    fn constants_are_read_whatever_their_visibility() {
        assert_eq!(declared_constant("const MAX_A: usize = 1;"), Some("MAX_A"));
        assert_eq!(
            declared_constant("    pub const MAX_B: u8 = 1;"),
            Some("MAX_B")
        );
        assert_eq!(
            declared_constant("pub(crate) const C_LIMIT: u64 = 2;"),
            Some("C_LIMIT")
        );
        assert_eq!(declared_constant("let max = MAX_A;"), None);
        assert_eq!(declared_constant("const fn max() {}"), None);
    }

    #[test]
    fn limit_names_follow_the_convention() {
        for name in [
            "MAX_A",
            "A_MAX",
            "FLUSH_LIMIT",
            "LIMIT",
            "CHANNEL_DEPTH",
            "READ_CAPACITY",
        ] {
            assert!(is_limit_name(name), "{name}");
        }
        for name in ["PAGE", "MAXIMUM", "DEPTHS", "SECTOR"] {
            assert!(!is_limit_name(name), "{name}");
        }
    }

    #[test]
    fn identifiers_match_whole() {
        assert!(mentions("assert!(n <= MAX_A);", "MAX_A"));
        assert!(mentions("wire::MAX_A + 1", "MAX_A"));
        assert!(!mentions("MAX_AB", "MAX_A"));
        assert!(!mentions("SOME_MAX_A", "MAX_A"));
    }

    #[test]
    fn only_the_inline_test_module_is_left_out() {
        let source = "#[cfg(test)]\nmod tests;\nconst MAX_A: u8 = 1;\n#[cfg(test)]\n#[expect(x)]\nmod tests {\n    const MAX_B: u8 = 1;\n}\n";
        let constants: Vec<&str> = non_test_lines(source)
            .into_iter()
            .filter_map(declared_constant)
            .collect();
        assert_eq!(constants, ["MAX_A"]);
    }

    #[test]
    fn a_body_runs_to_its_closing_brace() {
        let directory = std::env::temp_dir().join(format!("limits-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let source =
            "#[test]\nfn floods() {\n    if x { y(MAX_A) }\n}\n\nfn other() { u64::MAX }\n";
        fs::write(directory.join("a.rs"), source).unwrap();
        let body = test_body(&directory, "a.rs::floods").unwrap();
        fs::remove_dir_all(&directory).unwrap();
        assert!(mentions(&body, "MAX_A"));
        assert!(!ABSURD.iter().any(|value| body.contains(value)));
    }
}
