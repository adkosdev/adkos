//! The security guarantees in `docs/guarantees/`, one file per entry named
//! after its heading, kept in step with the foundations and the tests. Every
//! bullet of the security model in `docs/FOUNDATIONS.md` links to an entry,
//! and every entry is linked. Each claim of an entry names the tests that
//! show it, which must exist, or says that it is planned or not tested yet and links to the
//! roadmap or to its row of Known debt. An entry needs at least one tested
//! claim, unless all of its claims are planned and so is the bullet that
//! links to it.

use std::fs;
use std::path::Path;

use crate::{Result, scenarios};

const LIST: &str = "docs/guarantees";
const FOUNDATIONS: &str = "docs/FOUNDATIONS.md";
const SECURITY_MODEL: &str = "## Security model";
const LINK: &str = "(guarantees/";
const SCENARIOS_FILE: &str = "xtask/src/scenarios.rs";
const FUZZ_TARGETS: &str = "fuzz/fuzz_targets";
const PLANNED: &str = "Planned:";
const PLANNED_IN_FOUNDATIONS: &str = "(planned";
const NOT_TESTED: &str = "Not tested:";
/// A link from an entry, one folder down; a mention in plain text or in a
/// code span does not count.
const ROADMAP: &str = "](../roadmap.md#";
const DEBT: &str = "](../debt.md#";
const TEST_ATTRIBUTES: &[&str] = &["#[test]", "#[kani::proof]"];
const MIRI_IGNORE: &str = "#[cfg_attr(miri,ignore";

/// The commands of `cargo xtask` and the arguments they run tests with.
const COMMANDS: &str = include_str!("main.rs");

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    anchor: String,
    claims: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Claim<'a> {
    Tested(Vec<&'a str>),
    Planned,
    NotTested,
    Bare,
}

pub fn check(workspace: &Path) -> Result {
    let foundations = fs::read_to_string(workspace.join(FOUNDATIONS))?;
    let mut entries = Vec::new();
    let mut problems = Vec::new();
    for (name, text) in entry_files(workspace)? {
        let (entry, problem) = entry(&name, &text);
        entries.push(entry);
        problems.extend(problem);
    }
    problems.extend(link_problems(&foundations, &entries));
    let planned = planned_anchors(&foundations);
    for entry in &entries {
        let planned = planned.contains(&entry.anchor);
        problems.extend(entry_problems(entry, planned, &|test| {
            test_problem(workspace, test)
        }));
    }
    let tests: usize = entries
        .iter()
        .flat_map(|entry| &entry.claims)
        .map(|claim| match classify(claim) {
            Claim::Tested(tests) => tests.len(),
            _ => 0,
        })
        .sum();
    println!("guarantees: {} entries, {tests} tests", entries.len());
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!("{LIST}/ is out of step:\n  {}", problems.join("\n  ")).into())
}

/// The name and text of each Markdown file in `LIST`, sorted by name.
fn entry_files(workspace: &Path) -> Result<Vec<(String, String)>> {
    let mut files = Vec::new();
    for file in fs::read_dir(workspace.join(LIST))? {
        let path = file?.path();
        if let Some(name) = path.file_name().and_then(|name| name.to_str())
            && let Some(name) = name.strip_suffix(".md")
        {
            files.push((name.to_owned(), fs::read_to_string(&path)?));
        }
    }
    files.sort();
    Ok(files)
}

/// The entry of the file `name`.md: its list items are its claims. The
/// problem, if any, is a file not named after its `# ` heading.
fn entry(name: &str, text: &str) -> (Entry, Option<String>) {
    let heading = text.lines().next().and_then(|line| line.strip_prefix("# "));
    let second_heading = text
        .lines()
        .skip(1)
        .any(|line| line.starts_with("# ") || line.starts_with("## "));
    let problem = match heading.map(anchor) {
        None => Some(format!(
            "{LIST}/{name}.md: the first line is not a `# ` heading"
        )),
        Some(expected) if expected != name => Some(format!(
            "{LIST}/{name}.md: name it {expected}.md after its heading"
        )),
        Some(_) if second_heading => Some(format!(
            "{LIST}/{name}.md: holds a second heading; each entry is a file of its own"
        )),
        Some(_) => None,
    };
    let claims = items(text)
        .into_iter()
        .filter_map(|item| item.strip_prefix("- ").map(str::to_owned))
        .collect();
    let entry = Entry {
        anchor: name.to_owned(),
        claims,
    };
    (entry, problem)
}

/// The list items of `text`, each joined with the indented lines that
/// continue it.
fn items(text: &str) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    let mut in_item = false;
    for line in text.lines() {
        if line.starts_with("- ") {
            items.push(line.to_owned());
            in_item = true;
        } else if in_item && line.starts_with("  ") {
            if let Some(item) = items.last_mut() {
                item.push(' ');
                item.push_str(line.trim());
            }
        } else {
            in_item = false;
        }
    }
    items
}

/// The anchor GitHub gives a heading.
pub fn anchor(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter(|&character| character.is_alphanumeric() || " -_".contains(character))
        .map(|character| if character == ' ' { '-' } else { character })
        .collect()
}

fn classify(claim: &str) -> Claim<'_> {
    let prose: String = claim.split('`').step_by(2).collect();
    if claim.starts_with(PLANNED) && (prose.contains(ROADMAP) || prose.contains(DEBT)) {
        return Claim::Planned;
    }
    if claim.starts_with(NOT_TESTED) && prose.contains(DEBT) {
        return Claim::NotTested;
    }
    let tests: Vec<&str> = code_spans(claim)
        .into_iter()
        .filter(|span| is_test_reference(span))
        .collect();
    if tests.is_empty() {
        Claim::Bare
    } else {
        Claim::Tested(tests)
    }
}

fn code_spans(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

fn is_test_reference(span: &str) -> bool {
    span.starts_with("scenario ") || span.starts_with("fuzz ") || span.contains(".rs::")
}

/// Bullets of the security model that link to no entry, links to entries
/// that do not exist, and entries no bullet links to.
fn link_problems(foundations: &str, entries: &[Entry]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut linked = Vec::new();
    for bullet in security_bullets(foundations) {
        let anchors = linked_anchors(&bullet);
        if anchors.is_empty() {
            let start: String = bullet.chars().take(60).collect();
            problems.push(format!(
                "{FOUNDATIONS}: no link to {LIST} in \"{start}...\""
            ));
        }
        for anchor in anchors {
            if !entries.iter().any(|entry| entry.anchor == anchor) {
                problems.push(format!(
                    "{FOUNDATIONS}: links to a missing entry {LIST}/{anchor}.md"
                ));
            }
            linked.push(anchor);
        }
    }
    for entry in entries {
        if !linked.contains(&entry.anchor) {
            problems.push(format!(
                "{LIST}/{}.md is linked from no bullet of {FOUNDATIONS}",
                entry.anchor
            ));
        }
    }
    problems
}

/// The list items of the security model section, its subsections included.
fn security_bullets(foundations: &str) -> Vec<String> {
    let Some((_, after)) = foundations.split_once(SECURITY_MODEL) else {
        return Vec::new();
    };
    let section = after.split("\n## ").next().unwrap_or(after);
    items(section)
        .into_iter()
        .filter_map(|item| item.strip_prefix("- ").map(str::to_owned))
        .collect()
}

/// The entries linked from a bullet that says it is planned.
fn planned_anchors(foundations: &str) -> Vec<String> {
    security_bullets(foundations)
        .iter()
        .filter(|bullet| bullet.contains(PLANNED_IN_FOUNDATIONS))
        .flat_map(|bullet| linked_anchors(bullet))
        .collect()
}

fn linked_anchors(text: &str) -> Vec<String> {
    text.split(LINK)
        .skip(1)
        .filter_map(|rest| rest.split_once(".md)"))
        .map(|(anchor, _)| anchor.to_owned())
        .collect()
}

/// What is wrong with `entry`; `planned` tells whether the foundations say
/// it is planned, which lets it have no test.
fn entry_problems(
    entry: &Entry,
    planned_in_foundations: bool,
    test_problem: &dyn Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut tested = false;
    let mut planned = 0;
    for claim in &entry.claims {
        match classify(claim) {
            Claim::Tested(tests) => {
                tested = true;
                problems.extend(tests.into_iter().filter_map(test_problem));
            }
            Claim::Planned => planned += 1,
            Claim::NotTested => {}
            Claim::Bare => {
                let start: String = claim.chars().take(60).collect();
                problems.push(format!(
                    "{LIST}/{}.md: a claim names no test and is not marked \"{PLANNED}\" with a roadmap or debt link or \"{NOT_TESTED}\" with a debt link: \"{start}...\"",
                    entry.anchor
                ));
            }
        }
    }
    let all_planned = planned_in_foundations && planned > 0 && planned == entry.claims.len();
    if !tested && !all_planned {
        problems.push(format!("{LIST}/{}.md: no claim names a test", entry.anchor));
    }
    problems
}

/// Why `test` does not name a test of the repository, if it does not.
pub fn test_problem(workspace: &Path, test: &str) -> Option<String> {
    let found = if let Some(name) = test.strip_prefix("scenario ") {
        scenarios::names().any(|scenario| scenario == name)
    } else if let Some(name) = test.strip_prefix("fuzz ") {
        workspace
            .join(FUZZ_TARGETS)
            .join(format!("{name}.rs"))
            .is_file()
    } else if let Some((file, function)) = test.split_once("::") {
        fs::read_to_string(workspace.join(file)).is_ok_and(|source| {
            is_test(file, &source, function)
                || file == SCENARIOS_FILE && is_check(&source, function)
        })
    } else {
        false
    };
    (!found).then(|| {
        format!("no such test, or one ignored with no `cargo xtask` command that runs it: `{test}`")
    })
}

/// Whether `source`, the text of `file`, defines `function` as a test or a
/// Kani proof: one of the attributes written between the item before it
/// and its `fn` line marks it so, and, if it is ignored, a `cargo xtask`
/// command runs it.
fn is_test(file: &str, source: &str, function: &str) -> bool {
    let lines: Vec<&str> = source.lines().collect();
    definitions(&lines, function).any(|index| {
        let attributes = attributes_before(&lines, index);
        let marked = TEST_ATTRIBUTES
            .iter()
            .any(|attribute| attributes.contains(attribute));
        marked && (!is_ignored(&attributes) || runs_ignored(file, function))
    })
}

/// The attributes between the item before line `index` and it, with
/// comments and all spaces taken out.
fn attributes_before(lines: &[&str], index: usize) -> String {
    let code = |line: &&str| {
        line.split("//")
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    let mut attributes: Vec<String> = lines[..index]
        .iter()
        .rev()
        .map(code)
        .take_while(|line| !line.ends_with(['}', ';', '{']))
        .collect();
    attributes.reverse();
    attributes.concat().replace(char::is_whitespace, "")
}

/// Whether `attributes`, spaces taken out, ignore the test on a normal run:
/// only an ignore under Miri, a run of its own, leaves it running.
fn is_ignored(attributes: &str) -> bool {
    attributes.replace(MIRI_IGNORE, "").contains("ignore")
}

/// Whether a `cargo xtask` command runs the ignored tests of `file`'s
/// test target (`--test <stem> -- --ignored`) or those whose name starts
/// with its filter (`-- --ignored <prefix>`), `function` among them.
fn runs_ignored(file: &str, function: &str) -> bool {
    let commands = COMMANDS.replace(char::is_whitespace, "");
    let stem = Path::new(file)
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy();
    let by_target = format!("\"--test\",\"{stem}\",\"--\",\"--ignored\"");
    let by_prefix = commands.split("\"--ignored\",\"").skip(1).any(|rest| {
        let prefix = rest.split('"').next().unwrap_or_default();
        !prefix.is_empty() && !prefix.starts_with('-') && function.starts_with(prefix)
    });
    file.contains("/tests/") && (commands.contains(&by_target) || by_prefix)
}

/// Whether `source` defines `function` and calls it, as a boot scenario
/// runs the checks of `xtask/src/scenarios.rs`.
fn is_check(source: &str, function: &str) -> bool {
    let lines: Vec<&str> = source.lines().collect();
    let called = format!("{function}(");
    definitions(&lines, function).next().is_some() && source.matches(&called).count() > 1
}

/// The indices of the lines that define `function`.
pub fn definitions<'a>(lines: &'a [&str], function: &'a str) -> impl Iterator<Item = usize> + 'a {
    lines.iter().enumerate().filter_map(move |(index, line)| {
        let line = line.trim_start();
        let line = line.strip_prefix("pub ").unwrap_or(line);
        line.strip_prefix("fn ")
            .and_then(|rest| rest.strip_prefix(function))
            .is_some_and(|rest| rest.starts_with(['(', '<']))
            .then_some(index)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WRITABLE_CODE: &str = "\
# No writable code

Intro text, with `ignored` spans.

- Kernel code is read only: `scenario kernel_code_is_read_only`,
  `kernel/src/a.rs::code_is_read_only`.
- Not tested: user data, in [Known debt](../debt.md#known-debt).
";

    const CONTROL_FLOW: &str = "\
# Hardware control flow

- Planned: shadow stacks, [roadmap](../roadmap.md#roadmap) item 12.
";

    fn entries() -> Vec<Entry> {
        [
            ("no-writable-code", WRITABLE_CODE),
            ("hardware-control-flow", CONTROL_FLOW),
        ]
        .iter()
        .map(|(name, text)| entry(name, text).0)
        .collect()
    }

    #[test]
    fn entries_hold_their_claims_with_continuation_lines() {
        let entries = entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].anchor, "no-writable-code");
        assert_eq!(
            entries[0].claims[0],
            "Kernel code is read only: `scenario kernel_code_is_read_only`, `kernel/src/a.rs::code_is_read_only`."
        );
        assert_eq!(entries[1].claims.len(), 1);
    }

    #[test]
    fn a_file_is_named_after_its_heading() {
        assert_eq!(entry("no-writable-code", WRITABLE_CODE).1, None);
        let wrong = entry("writable", WRITABLE_CODE).1.unwrap();
        assert!(wrong.contains("name it no-writable-code.md"), "{wrong}");
        let two = entry("a", "# A\n\n- Claim.\n\n## B\n\n- Other.\n")
            .1
            .unwrap();
        assert!(two.contains("second heading"), "{two}");
        let headless = entry("a", "- Claim.\n").1.unwrap();
        assert!(headless.contains("not a `# ` heading"), "{headless}");
    }

    #[test]
    fn anchors_follow_github() {
        assert_eq!(anchor("W^X everywhere"), "wx-everywhere");
        assert_eq!(
            anchor("Signed boot, keys and the floor"),
            "signed-boot-keys-and-the-floor"
        );
        assert_eq!(anchor("Kani and fuzzing"), "kani-and-fuzzing");
    }

    #[test]
    fn claims_are_tested_planned_untested_or_bare() {
        assert_eq!(
            classify("Read only: `scenario x`, `fuzz y` and `a/b.rs::c`, not `users`."),
            Claim::Tested(vec!["scenario x", "fuzz y", "a/b.rs::c"])
        );
        assert_eq!(
            classify("Planned: CET, [roadmap](../roadmap.md#roadmap)."),
            Claim::Planned
        );
        assert_eq!(classify("Planned: CET, `roadmap.md#roadmap`."), Claim::Bare);
        assert_eq!(classify("Planned: CET, item 12."), Claim::Bare);
        assert_eq!(
            classify("Not tested: x, [debt](../debt.md#known-debt)."),
            Claim::NotTested
        );
        assert_eq!(
            classify("Not tested: x, see `[debt](../debt.md#known-debt)`."),
            Claim::Bare
        );
        assert_eq!(
            classify("Not tested: x, [roadmap](../roadmap.md#roadmap)."),
            Claim::Bare
        );
        assert_eq!(classify("Data is sealed with `users`."), Claim::Bare);
    }

    #[test]
    fn an_entry_needs_a_test_unless_all_of_it_is_planned() {
        let entries = entries();
        let exists = |_: &str| None;
        assert!(entry_problems(&entries[0], false, &exists).is_empty());
        assert!(entry_problems(&entries[1], true, &exists).is_empty());
        assert_eq!(
            entry_problems(&entries[1], false, &exists),
            [format!(
                "{LIST}/hardware-control-flow.md: no claim names a test"
            )]
        );
        let untested = Entry {
            anchor: "a".into(),
            claims: vec!["Not tested: x, [debt](../debt.md#known-debt).".into()],
        };
        assert_eq!(
            entry_problems(&untested, true, &exists),
            [format!("{LIST}/a.md: no claim names a test")]
        );
        let missing = |test: &str| {
            Some(format!(
                "no such test, or one ignored with no `cargo xtask` command that runs it: `{test}`"
            ))
        };
        assert_eq!(entry_problems(&entries[0], false, &missing).len(), 2);
        let bare = Entry {
            anchor: "b".into(),
            claims: vec!["Tested somewhere: `scenario x`.".into(), "Trust me.".into()],
        };
        assert_eq!(entry_problems(&bare, false, &exists).len(), 1);
    }

    #[test]
    fn every_bullet_links_an_entry_and_every_entry_is_linked() {
        let foundations = "\
## Security model

- W^X: no page is both. [Tests](guarantees/no-writable-code.md)
- Control flow, planned. [Tests](guarantees/hardware-control-flow.md)

### Users

- Unlinked bullet that goes on
  over two lines.
- Bad link. [Tests](guarantees/nothing.md)

## Native applications

- Not in the security model.
";
        let problems = link_problems(foundations, &entries());
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("\"Unlinked bullet that goes on over two lines....\""));
        assert!(problems[1].contains("nothing.md"));
        let only_one = "## Security model\n\n- W^X. [Tests](guarantees/no-writable-code.md)\n";
        let problems = link_problems(only_one, &entries());
        assert_eq!(
            problems,
            [format!(
                "{LIST}/hardware-control-flow.md is linked from no bullet of {FOUNDATIONS}"
            )]
        );
    }

    #[test]
    fn tests_are_functions_marked_as_tests_or_proofs() {
        let source = "\
#[test]
fn plain() {}

/// Proved.
#[kani::proof]
#[kani::unwind(3)]
fn proved() {}

#[test]
#[cfg_attr(
    miri,
    ignore = \"slow\"
)]
fn split_attribute() {}

#[test]
#[ignore = \"needs a release build; run by cargo xtask timing\"]
fn run_by_a_command() {}

#[test]
fn before() {}
fn helper() {}

fn check() {
    helper();
}
";
        assert!(is_test("libs/a/tests/timing.rs", source, "plain"));
        assert!(is_test("libs/a/tests/timing.rs", source, "proved"));
        assert!(is_test("libs/a/tests/timing.rs", source, "split_attribute"));
        assert!(is_test(
            "libs/a/tests/timing.rs",
            source,
            "run_by_a_command"
        ));
        let never_run = [
            "#[test]\n#[ignore]\nfn t() {}\n",
            "#[test] #[ignore]\nfn t() {}\n",
            "#[test]\n#[cfg_attr(not(miri), ignore)]\nfn t() {}\n",
            "#[test]\n# [ignore = \"x\"] // cargo xtask timing\nfn t() {}\n",
            "#[ignore]\n\n/// Runs.\n#[test]\nfn t() {}\n",
        ];
        for source in never_run {
            assert!(!is_test("libs/a/tests/other.rs", source, "t"), "{source}");
        }
        assert!(!is_test("libs/a/src/timing.rs", never_run[0], "t"));
        assert!(!is_test("libs/a/tests/timing.rs", source, "helper"));
        assert!(!is_test("libs/a/tests/timing.rs", source, "check"));
        assert!(!is_test("libs/a/tests/timing.rs", source, "plai"));
        assert!(is_check(source, "helper"));
        assert!(!is_check(source, "check"));
        assert!(!is_check(source, "absent"));
    }

    #[test]
    fn only_entries_of_planned_bullets_may_be_all_planned() {
        let foundations = "\
## Security model

- CET (planned: item 12). [Tests](guarantees/a.md)
- W^X. [Tests](guarantees/b.md)
";
        assert_eq!(planned_anchors(foundations), ["a"]);
    }

    #[test]
    fn references_resolve_against_the_repository() {
        let workspace = crate::build::workspace();
        assert_eq!(
            test_problem(&workspace, "scenario kernel_code_is_read_only"),
            None
        );
        assert_eq!(test_problem(&workspace, "fuzz ring_ops"), None);
        assert_eq!(
            test_problem(
                &workspace,
                "libs/ring/src/proofs.rs::a_pushed_message_pops_unchanged"
            ),
            None
        );
        assert_eq!(
            test_problem(&workspace, "xtask/src/scenarios.rs::runs_programs"),
            None
        );
        for missing in [
            "scenario no_such_scenario",
            "fuzz no_such_target",
            "libs/ring/src/proofs.rs::no_such_proof",
            "libs/ring/src/nothing.rs::a_pushed_message_pops_unchanged",
            "xtask/src/guarantees.rs::check",
        ] {
            assert!(test_problem(&workspace, missing).is_some(), "{missing}");
        }
    }
}
