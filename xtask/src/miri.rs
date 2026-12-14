//! `cargo xtask miri`: the unit tests of the kernel and the libraries under
//! Miri, with cargo-nextest running each test in its own Miri process, one
//! per core. `--shard <n>/<count>` runs one of `count` parts of the tests
//! for parallel runners. The parts are cut by the time each test took
//! (`xtask/miri-times.txt`), so that every runner ends at about the same
//! time; a test the file does not list counts as `DEFAULT_SECONDS`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::{Result, USAGE, build, nightly_cargo, nightly_toolchain, run};

/// Libraries whose unit tests run under Miri. Some take minutes each, even
/// where tests shrink their sizes with `cfg(miri)`.
const PACKAGES: [&str; 25] = [
    "adkos-abi",
    "adkos-acpi",
    "adkos-bootinfo",
    "adkos-console",
    "adkos-crypto",
    "adkos-elf",
    "adkos-fs",
    "adkos-heap",
    "adkos-hid",
    "adkos-initrd",
    "adkos-iommu",
    "adkos-kernel",
    "adkos-keys",
    "adkos-net",
    "adkos-protocols",
    "adkos-report",
    "adkos-ring",
    "adkos-secure-boot",
    "adkos-serve",
    "adkos-shell",
    "adkos-sign",
    "adkos-tpm",
    "adkos-user",
    "adkos-vault",
    "adkos-wire",
];

/// The time of a test `TIMES` does not list: about the mean of those under
/// `LISTED_SECONDS`.
const DEFAULT_SECONDS: u64 = 4;

/// `miri-times` keeps only tests that take at least this long.
const LISTED_SECONDS: f64 = 30.0;

const TIMES: &str = "xtask/miri-times.txt";

/// A test as cargo-nextest names it: its binary id and its name.
type Test = (String, String);

/// One of `count` parts of the Miri tests.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Shard {
    index: usize,
    count: usize,
}

impl Shard {
    pub fn parse(args: &[String]) -> Result<Option<Self>> {
        let [flag, value] = args else {
            return match args {
                [] => Ok(None),
                _ => Err(format!("miri takes only --shard <n>/<count>\n\n{USAGE}").into()),
            };
        };
        let parsed = value
            .split_once('/')
            .and_then(|(index, count)| Some((index.parse().ok()?, count.parse().ok()?)));
        match parsed {
            Some((index, count)) if flag == "--shard" && index < count => {
                Ok(Some(Self { index, count }))
            }
            _ => {
                Err(format!("bad shard {flag} {value}: want --shard <n>/<count>, n < count").into())
            }
        }
    }
}

/// Runs the Miri tests, or this shard's part of them. cargo-nextest runs no
/// doc tests, so the first shard runs those with Cargo.
pub fn miri(shard: Option<Shard>) -> Result {
    let toolchain = nightly_toolchain();
    let packages: Vec<&str> = PACKAGES
        .iter()
        .flat_map(|package| ["--package", package])
        .collect();
    let mut tests = nightly_cargo(&toolchain);
    tests
        .args(["miri", "nextest", "run", "--no-fail-fast"])
        .args(&packages);
    if let Some(shard) = shard {
        let times = read_times(&std::fs::read_to_string(build::workspace().join(TIMES))?)?;
        let parts = split(listed_tests(&toolchain, &packages)?, &times, shard.count);
        tests.args(["--filterset", &filterset(&parts[shard.index])]);
    }
    let tested = run(&mut tests).map_err(|error| {
        format!(
            "{error}\nif a tool is missing, miri needs cargo-nextest and: rustup toolchain install {toolchain} --component miri"
        )
        .into()
    });
    if shard.is_some_and(|shard| shard.index > 0) {
        return tested;
    }
    let mut doc_tests = nightly_cargo(&toolchain);
    doc_tests.args(["miri", "test", "--doc"]).args(&packages);
    tested.and(run(&mut doc_tests))
}

/// The tests cargo-nextest would run under Miri, without the ignored ones.
fn listed_tests(toolchain: &str, packages: &[&str]) -> Result<Vec<Test>> {
    let output = nightly_cargo(toolchain)
        .args(["miri", "nextest", "list", "--message-format", "json"])
        .args(packages)
        .stderr(std::process::Stdio::inherit())
        .output()?;
    if !output.status.success() {
        return Err(format!("cargo miri nextest list failed with {}", output.status).into());
    }
    tests_of_list(&serde_json::from_slice(&output.stdout)?)
}

fn tests_of_list(list: &serde_json::Value) -> Result<Vec<Test>> {
    let suites = list["rust-suites"]
        .as_object()
        .ok_or("cargo-nextest's list has no rust-suites")?;
    let mut tests = Vec::new();
    for (binary, suite) in suites {
        let cases = suite["testcases"]
            .as_object()
            .ok_or("a cargo-nextest suite has no testcases")?;
        for (name, case) in cases {
            if case["ignored"] == false {
                tests.push((binary.clone(), name.clone()));
            }
        }
    }
    Ok(tests)
}

/// The seconds of each test that `TIMES` lists.
fn read_times(text: &str) -> Result<BTreeMap<Test, u64>> {
    let mut times = BTreeMap::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let mut words = line.split(' ');
        let (Some(seconds), Some(binary), Some(name), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(
                format!("{TIMES}: want `<seconds> <binary id> <test>`, not {line:?}").into(),
            );
        };
        let named = (binary.to_owned(), name.to_owned());
        if times.insert(named, seconds.parse()?).is_some() {
            return Err(format!("{TIMES} lists {binary} {name} twice").into());
        }
    }
    Ok(times)
}

/// Splits the tests into `count` parts of about the same total time: the
/// longest test first, each to the part with the least time so far.
fn split(mut tests: Vec<Test>, times: &BTreeMap<Test, u64>, count: usize) -> Vec<Vec<Test>> {
    let seconds = |test: &Test| times.get(test).copied().unwrap_or(DEFAULT_SECONDS);
    tests.sort_by(|a, b| seconds(b).cmp(&seconds(a)).then_with(|| a.cmp(b)));
    let mut parts = vec![(0, Vec::new()); count];
    for test in tests {
        if let Some((total, part)) = parts.iter_mut().min_by_key(|(total, _)| *total) {
            *total += seconds(&test);
            part.push(test);
        }
    }
    parts.into_iter().map(|(_, part)| part).collect()
}

/// A cargo-nextest filterset that selects exactly these tests.
fn filterset(tests: &[Test]) -> String {
    let mut by_binary: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (binary, name) in tests {
        by_binary
            .entry(binary)
            .or_default()
            .push(format!("test(={name})"));
    }
    let terms: Vec<String> = by_binary
        .into_iter()
        .map(|(binary, names)| format!("(binary_id(={binary}) & ({}))", names.join(" | ")))
        .collect();
    if terms.is_empty() {
        "none()".into()
    } else {
        terms.join(" | ")
    }
}

/// `cargo xtask miri-times <junit.xml>...`: rewrites `TIMES` from the `JUnit`
/// reports of Miri runs, keeping each test's slowest time.
pub fn write_times(reports: &[String]) -> Result {
    if reports.is_empty() {
        return Err(format!("miri-times takes JUnit reports\n\n{USAGE}").into());
    }
    let mut slowest: BTreeMap<Test, f64> = BTreeMap::new();
    for report in reports {
        for (test, seconds) in junit_times(&std::fs::read_to_string(report)?)? {
            let time = slowest.entry(test).or_default();
            *time = time.max(seconds);
        }
    }
    let path = build::workspace().join(TIMES);
    let mut text = String::new();
    for line in std::fs::read_to_string(&path)?.lines() {
        if !line.starts_with('#') {
            break;
        }
        text.push_str(line);
        text.push('\n');
    }
    text.push_str(&times_lines(&slowest));
    std::fs::write(&path, text)?;
    Ok(())
}

fn times_lines(slowest: &BTreeMap<Test, f64>) -> String {
    let mut lines = String::new();
    for ((binary, name), seconds) in slowest {
        if *seconds >= LISTED_SECONDS {
            let _ = writeln!(lines, "{} {binary} {name}", seconds.round());
        }
    }
    lines
}

/// Each test case of a cargo-nextest `JUnit` report: its suite (the binary
/// id), its name and its seconds.
fn junit_times(report: &str) -> Result<Vec<(Test, f64)>> {
    let mut times = Vec::new();
    let mut suite = None;
    for tag in report.split('<').skip(1) {
        if tag.starts_with("testsuite ") {
            suite = attribute(tag, "name");
        } else if tag.starts_with("testcase ") {
            let (Some(binary), Some(name), Some(time)) = (
                suite.clone(),
                attribute(tag, "name"),
                attribute(tag, "time"),
            ) else {
                return Err(
                    format!("a JUnit test case without suite, name or time: <{tag}").into(),
                );
            };
            times.push(((binary, name), time.parse()?));
        }
    }
    Ok(times)
}

/// The value of `name="..."` in a tag. Test and binary names hold no
/// characters that XML escapes.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let start = tag.find(&format!(" {name}=\""))? + name.len() + 3;
    let length = tag[start..].find('"')?;
    Some(tag[start..start + length].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    fn test(binary: &str, name: &str) -> Test {
        (binary.to_owned(), name.to_owned())
    }

    #[test]
    fn shards_parse() -> Result {
        assert_eq!(Shard::parse(&[])?, None);
        assert_eq!(
            Shard::parse(&options("--shard 5/6"))?,
            Some(Shard { index: 5, count: 6 })
        );
        for bad in [
            "--shard",
            "--shard 6/6",
            "--shard 0/0",
            "--shard 1",
            "--shard -1/6",
            "--part 0/2",
            "--shard 0/2 x",
            "--release",
        ] {
            assert!(Shard::parse(&options(bad)).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn every_test_lands_in_one_part_and_the_parts_weigh_alike() {
        let tests: Vec<Test> = (0..40).map(|i| test("b", &format!("t{i}"))).collect();
        let times: BTreeMap<Test, u64> = [(test("b", "t0"), 100), (test("b", "t1"), 60)].into();
        let parts = split(tests.clone(), &times, 3);
        let mut all: Vec<Test> = parts.iter().flatten().cloned().collect();
        all.sort();
        let mut expected = tests;
        expected.sort();
        assert_eq!(all, expected);
        let totals: Vec<u64> = parts
            .iter()
            .map(|part| {
                part.iter()
                    .map(|test| times.get(test).copied().unwrap_or(DEFAULT_SECONDS))
                    .sum()
            })
            .collect();
        assert_eq!(totals, [104, 104, 104]);
    }

    #[test]
    fn a_filterset_names_each_test_in_its_binary() {
        let tests = [
            test("adkos-fs", "tests::a"),
            test("adkos-fs", "tests::b"),
            test("adkos-crypto::timing", "c"),
        ];
        assert_eq!(
            filterset(&tests),
            "(binary_id(=adkos-crypto::timing) & (test(=c))) | (binary_id(=adkos-fs) & (test(=tests::a) | test(=tests::b)))"
        );
        assert_eq!(filterset(&[]), "none()");
    }

    #[test]
    fn the_list_leaves_ignored_tests_out() -> Result {
        let list = serde_json::json!({"rust-suites": {"adkos-fs": {"testcases": {
            "tests::run": {"ignored": false},
            "tests::skip": {"ignored": true},
        }}}});
        assert_eq!(tests_of_list(&list)?, [test("adkos-fs", "tests::run")]);
        assert!(tests_of_list(&serde_json::json!({})).is_err());
        Ok(())
    }

    #[test]
    fn times_round_trip_through_a_junit_report() -> Result {
        let report = r#"<?xml version="1.0"?><testsuites><testsuite name="adkos-fs" tests="2"><testcase name="tests::slow" classname="adkos-fs" time="45.6"></testcase><testcase name="tests::fast" classname="adkos-fs" time="2.0"/></testsuite></testsuites>"#;
        let times = junit_times(report)?;
        assert_eq!(
            times,
            [
                (test("adkos-fs", "tests::slow"), 45.6),
                (test("adkos-fs", "tests::fast"), 2.0)
            ]
        );
        let lines = times_lines(&times.into_iter().collect());
        assert_eq!(lines, "46 adkos-fs tests::slow\n");
        assert_eq!(
            read_times(&lines)?,
            [(test("adkos-fs", "tests::slow"), 46)].into()
        );
        Ok(())
    }

    #[test]
    fn bad_times_are_refused() {
        for bad in [
            "x adkos-fs t",
            "1 adkos-fs",
            "1 adkos-fs t extra",
            "1 b t\n2 b t",
        ] {
            assert!(read_times(bad).is_err(), "{bad}");
        }
        assert!(junit_times(r#"<testcase name="t" time="1"/>"#).is_err());
    }

    #[test]
    fn the_times_file_reads_and_names_only_miri_packages() -> Result {
        let times = read_times(&std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("miri-times.txt"),
        )?)?;
        assert!(!times.is_empty());
        for (binary, _) in times.keys() {
            let package = binary.split("::").next().unwrap_or_default();
            assert!(PACKAGES.contains(&package), "{binary}");
        }
        Ok(())
    }
}
