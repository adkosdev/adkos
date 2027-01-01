//! `cargo xtask miri`: the unit tests of the kernel and the libraries under
//! Miri, with cargo-nextest running each test in its own Miri process, one
//! per core. `--shard <n>/<count>` runs one of `count` parts of the tests
//! for parallel runners. The parts are cut by the time each test took
//! (`xtask/miri-times.txt`), so that every runner ends at about the same
//! time; a test the file does not list counts as `DEFAULT_SECONDS`. Each
//! shard starts its listed tests longest first. `--since <rev>` keeps only
//! the packages the changes since `rev` reach, and `--added <rev>` only the
//! tests they add or change, to time them before their pull request opens.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use crate::{Result, USAGE, age, build, nightly_cargo, nightly_toolchain, run, size, touched};

/// Libraries whose unit tests run under Miri. Some take minutes each, even
/// where tests shrink their sizes with `cfg(miri)`.
const PACKAGES: &[&str] = &[
    "adkos",
    "adkos-abi",
    "adkos-acpi",
    "adkos-bootinfo",
    "adkos-console",
    "adkos-crypto",
    "adkos-disk",
    "adkos-elf",
    "adkos-fs",
    "adkos-heap",
    "adkos-hid",
    "adkos-initrd",
    "adkos-iommu",
    "adkos-kernel",
    "adkos-keys",
    "adkos-net",
    "adkos-pci",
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

/// The libraries of formats whose byte order is fixed by their
/// specification, which a program in another language, the firmware, a disk
/// or a network peer may write. `big_endian` runs their tests on a
/// big-endian target. `adkos-fs`, `adkos-gpt`, `adkos-tpm` and `adkos-vault`
/// are left out: their tests take far too long under Miri for one job.
const BIG_ENDIAN_PACKAGES: &[&str] = &[
    "adkos-abi",
    "adkos-acpi",
    "adkos-bytes",
    "adkos-elf",
    "adkos-initrd",
    "adkos-keys",
    "adkos-net",
    "adkos-protocols",
    "adkos-serve",
    "adkos-wire",
];

/// A big-endian target that Miri runs on any host.
const BIG_ENDIAN_TARGET: &str = "s390x-unknown-linux-gnu";

/// The time of a test `TIMES` does not list: about the mean of those under
/// `LISTED_SECONDS`.
const DEFAULT_SECONDS: u32 = 4;

/// `miri-times` keeps only tests that take at least this long.
const LISTED_SECONDS: f64 = 30.0;

const TIMES: &str = "xtask/miri-times.txt";

/// How many times its listed time a slow test may take before it fails,
/// for runners slower than the slowest one measured.
const LIMIT_FACTOR: u64 = 3;

/// How many times its listed time a test may take before a run whose tests
/// all passed warns and asks for its time to be measured again: under
/// `LIMIT_FACTOR`, so a test that slows down is named in the change that
/// slows it, not only when it reaches its limit in a later one. A test on a
/// busy runner may warn without having slowed down.
const DRIFT_FACTOR: f64 = 2.0;

/// The seconds a test `TIMES` does not list may take before the run warns
/// and asks for its time to be listed, and fails if it is a pull request's:
/// a third of `DEFAULT_LIMIT_MINUTES`, as `MAX_SECONDS` is of the longest
/// limit, since the same test has taken up to 2.4 times longer from one
/// runner to another. A listed test counts as taking at
/// least this long, so that short tests, whose times vary most, warn only
/// past twice this, still under `DEFAULT_LIMIT_MINUTES`.
const UNLISTED_DRIFT_SECONDS: f64 = 100.0;

/// The seconds a test a pull request adds may take before `TIMES` must list
/// it: `UNLISTED_DRIFT_SECONDS` over the 2.5 times longer it may take on a
/// slower runner, so that a new test gets its line in the pull request that
/// adds it, instead of failing a later one that did not touch it.
const NEW_TEST_SECONDS: f64 = 40.0;

/// The minutes any test may take, as `.config/nextest.toml` sets them.
const DEFAULT_LIMIT_MINUTES: u64 = 5;

/// The most minutes a test may take: below the Miri job's own limit, less
/// the time it spends setting up and building, so a test that hangs always
/// fails with its name before the job is cancelled.
const MAX_LIMIT_MINUTES: u64 = 30;

/// The minutes the Miri job of ci-full may take, as the workflow sets them.
const JOB_MINUTES: u64 = 45;

const _: () = assert!(
    MAX_LIMIT_MINUTES + 10 <= JOB_MINUTES,
    "leave the Miri job ten minutes to build"
);

/// A test as cargo-nextest names it: its binary id and its name.
type Test = (String, String);

/// One of `count` parts of the Miri tests.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Shard {
    index: usize,
    count: usize,
}

impl Shard {
    fn parse(value: &str) -> Result<Self> {
        let parsed = value
            .split_once('/')
            .and_then(|(index, count)| Some((index.parse().ok()?, count.parse().ok()?)));
        match parsed {
            Some((index, count)) if index < count => Ok(Self { index, count }),
            _ => Err(format!("bad shard {value}: want --shard <n>/<count>, n < count").into()),
        }
    }
}

/// The options of `cargo xtask miri`.
#[derive(Debug, Default, PartialEq)]
pub struct Options {
    shard: Option<Shard>,
    since: Option<String>,
    added: Option<String>,
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut options = Self::default();
        for pair in args.chunks(2) {
            match pair {
                [flag, value] if flag == "--shard" && options.shard.is_none() => {
                    options.shard = Some(Shard::parse(value)?);
                }
                [flag, value] if flag == "--since" && options.since.is_none() => {
                    options.since = Some(value.clone());
                }
                [flag, value] if flag == "--added" && args.len() == 2 => {
                    options.added = Some(value.clone());
                }
                _ => {
                    return Err(format!(
                        "miri takes only --shard <n>/<count> and --since <rev>, or --added <rev>\n\n{USAGE}"
                    )
                    .into());
                }
            }
        }
        Ok(options)
    }
}

/// Runs the Miri tests, or this shard's part of them. cargo-nextest runs no
/// doc tests, so the first shard runs those with Cargo.
pub fn miri(options: &Options) -> Result {
    if let Some(rev) = &options.added {
        return miri_added(rev);
    }
    let selected = match &options.since {
        Some(since) => touched::packages(since, PACKAGES)?,
        None => PACKAGES.to_vec(),
    };
    if selected.is_empty() {
        println!("miri: no change reaches a package with Miri tests");
        return Ok(());
    }
    println!("miri: {}", selected.join(" "));
    let toolchain = nightly_toolchain();
    let packages: Vec<&str> = selected
        .iter()
        .flat_map(|package| ["--package", *package])
        .collect();
    let times = read_times(&read(&build::workspace().join(TIMES))?)?;
    let listed = listed_tests(&toolchain, &packages)?;
    let tested = match options.shard {
        Some(shard) => {
            let part = split(listed, &times, shard.count).swap_remove(shard.index);
            if part.is_empty() {
                let message = format!("shard {} of {} holds no test", shard.index, shard.count);
                if options.since.is_none() || shard.index == 0 {
                    return Err(message.into());
                }
                println!("miri: {message}");
                return Ok(());
            }
            let filter = ["--filterset", &filterset(&part)];
            run_tests(&toolchain, &packages, &part, &filter, &times)
        }
        None => run_tests(&toolchain, &packages, &listed, &[], &times),
    };
    let tested = tested.and_then(|measured| {
        warn_drift(&times, &measured);
        if let Some(since) = &options.since {
            refuse_slow(&times, &measured, &functions_since(since)?)?;
        }
        Ok(())
    });
    if options.shard.is_some_and(|shard| shard.index > 0) {
        return tested;
    }
    let mut doc_tests = nightly_cargo(&toolchain);
    doc_tests.args(["miri", "test", "--doc"]).args(&packages);
    tested.and(run(&mut doc_tests))
}

/// Runs only the tests that the commits since the merge base with `rev` add
/// or change, and those of the same name in the packages they touch, and
/// fails if one is too slow for its line in `TIMES`, or to go without one.
fn miri_added(rev: &str) -> Result {
    if !age::git(&["status", "--porcelain", "--", "*.rs"])?.is_empty() {
        return Err("miri --added only sees commits: commit the changed .rs files first".into());
    }
    let base = age::merge_base(rev)?;
    let functions = functions_since(&base)?;
    let changed = touched::changed(&base, PACKAGES)?;
    if functions.changed.is_empty() || changed.is_empty() {
        println!("miri: no change reaches a test of a package with Miri tests");
        return Ok(());
    }
    let toolchain = nightly_toolchain();
    let packages: Vec<&str> = changed
        .iter()
        .flat_map(|package| ["--package", *package])
        .collect();
    let tests = named(listed_tests(&toolchain, &packages)?, &functions.changed);
    if tests.is_empty() {
        println!("miri: no change reaches a test that runs under Miri");
        return Ok(());
    }
    let times = read_times(&read(&build::workspace().join(TIMES))?)?;
    let filter = ["--filterset", &filterset(&tests)];
    let measured = run_tests(&toolchain, &packages, &tests, &filter, &times)?;
    refuse_slow(&times, &measured, &functions)
}

/// The tests of `listed` whose function is one of `functions`.
fn named(mut listed: Vec<Test>, functions: &BTreeSet<String>) -> Vec<Test> {
    listed.retain(|(_, name)| functions.contains(function_of(name)));
    listed
}

/// Runs `tests`, which `filter` selects from those of `packages`, and
/// returns the seconds each took.
fn run_tests(
    toolchain: &str,
    packages: &[&str],
    tests: &[Test],
    filter: &[&str],
    times: &BTreeMap<Test, u32>,
) -> Result<Vec<(Test, f64)>> {
    let target = build::target_directory();
    let config = target.join("nextest-miri.toml");
    let base = read(&build::workspace().join(".config/nextest.toml"))?;
    std::fs::write(&config, overrides(tests, times) + &base)?;
    let report = target.join("nextest/default-miri/junit.xml");
    if report.exists() {
        std::fs::remove_file(&report)?;
    }
    let status = nightly_cargo(toolchain)
        .args(["miri", "nextest", "run", "--no-fail-fast"])
        .args(packages)
        .args(filter)
        .arg("--config-file")
        .arg(config)
        .status()?;
    if !status.success() {
        return Err(format!(
            "cargo miri nextest run failed with {status}\nif a tool is missing, miri needs cargo-nextest and: rustup toolchain install {toolchain} --component miri"
        )
        .into());
    }
    let junit = read(&report)
        .map_err(|error| format!("{error}: the run left no JUnit report to time its tests"))?;
    junit_times(&junit)
}

/// Warns about each test that took more than `DRIFT_FACTOR` times its
/// listed time, and how to fix it. It does not fail the run, which
/// [`refuse_drift`] does only for the tests a change reaches: a test's time
/// under Miri changes up to two and a half times with the tests that share
/// its runner, too close to `LIMIT_FACTOR` to tell drift from that.
fn warn_drift(times: &BTreeMap<Test, u32>, measured: &[(Test, f64)]) {
    for slow in drifted(times, measured) {
        println!(
            "::warning::{slow}: shrink it under cfg(miri), or record its time in {TIMES} with `cargo xtask miri-times` on this run's miri-junit report"
        );
    }
}

/// Fails if a test that `functions` changes is now too slow for its line in
/// `TIMES`, or any is too slow to go without one.
fn refuse_slow(
    times: &BTreeMap<Test, u32>,
    measured: &[(Test, f64)],
    functions: &Functions,
) -> Result {
    let drift = refuse_drift(times, measured, &functions.changed);
    match (drift, refuse_unlisted(times, measured, &functions.added)) {
        (Err(drift), Err(unlisted)) => Err(format!("{drift}\n{unlisted}").into()),
        (drift, unlisted) => drift.and(unlisted),
    }
}

/// Fails if a test whose function is one of `changed` took more than
/// `DRIFT_FACTOR` times its listed time: the change most likely did it, and
/// at `LIMIT_FACTOR` times it the test stops every later pull request.
fn refuse_drift(
    times: &BTreeMap<Test, u32>,
    measured: &[(Test, f64)],
    changed: &BTreeSet<String>,
) -> Result {
    let reached: Vec<_> = measured
        .iter()
        .filter(|(test, _)| times.contains_key(test) && changed.contains(function_of(&test.1)))
        .cloned()
        .collect();
    let slow = drifted(times, &reached);
    if slow.is_empty() {
        return Ok(());
    }
    Err(format!(
        "tests this change edits took over {DRIFT_FACTOR} times their time in {TIMES}; shrink them under cfg(miri), or list their new time:\n{}",
        slow.join("\n")
    )
    .into())
}

/// Fails if a test `TIMES` does not list took more than
/// `UNLISTED_DRIFT_SECONDS`, or `NEW_TEST_SECONDS` if its function is one of
/// `added`, giving the lines that list it: such a test can pass on its pull
/// request and then, on a slower runner, reach `DEFAULT_LIMIT_MINUTES` in the
/// merge queue or fail this check in a later pull request.
fn refuse_unlisted(
    times: &BTreeMap<Test, u32>,
    measured: &[(Test, f64)],
    added: &BTreeSet<String>,
) -> Result {
    let allowed = |(_, name): &Test| {
        if added.contains(function_of(name)) {
            NEW_TEST_SECONDS
        } else {
            UNLISTED_DRIFT_SECONDS
        }
    };
    let slow: BTreeMap<Test, f64> = measured
        .iter()
        .filter(|(test, seconds)| *seconds > allowed(test) && !times.contains_key(test))
        .cloned()
        .collect();
    if slow.is_empty() {
        return Ok(());
    }
    Err(format!(
        "tests over {UNLISTED_DRIFT_SECONDS} s under Miri, or {NEW_TEST_SECONDS} s if this change adds them, without a line in {TIMES}, which a slower runner could stop at {DEFAULT_LIMIT_MINUTES} minutes in the merge queue or refuse in a later pull request; shrink them under cfg(miri), or add:\n{}",
        times_lines(&slow)
    )
    .into())
}

/// The function of the test `name`, without the modules that hold it.
fn function_of(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// The names of the functions that some commits touch.
#[derive(Debug, PartialEq, Eq)]
struct Functions {
    /// Declared on an added line: a test moved to another file counts, as its
    /// name in `TIMES` changes.
    added: BTreeSet<String>,
    /// Those, and the ones with a changed line in their body.
    changed: BTreeSet<String>,
}

/// The functions that the commits from `since` to `HEAD` touch. A function
/// that only calls a changed one is not among them.
fn functions_since(since: &str) -> Result<Functions> {
    let workspace = build::workspace();
    let range = ["--no-renames", "--unified=0", since, "HEAD", "--", "*.rs"];
    let diff = size::git(&workspace, &[&["diff"], &range[..]].concat())?;
    Ok(functions_in(&diff, |path| {
        std::fs::read_to_string(workspace.join(path)).unwrap_or_default()
    }))
}

/// The functions that `diff`, without context, touches in the new files, whose text `read`
/// gives by their path.
fn functions_in(diff: &str, read: impl Fn(&str) -> String) -> Functions {
    let added: BTreeSet<String> = diff
        .lines()
        .filter_map(|line| function_name(line.strip_prefix('+')?))
        .collect();
    let (mut changed, mut text) = (added.clone(), String::new());
    for line in diff.lines() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            text = read(path);
        } else if let Some(touched) = touched_lines(line) {
            let lines: Vec<&str> = text.lines().collect();
            changed.extend(touched.filter_map(|index| function_around(&lines, index)));
        }
    }
    Functions { added, changed }
}

/// The lines of the new file, from 0, that the hunk `header` starts adds,
/// or the one before those it only deletes.
fn touched_lines(header: &str) -> Option<std::ops::Range<usize>> {
    let (_, new) = header.strip_prefix("@@ -")?.split_once(" +")?;
    let (new, _) = new.split_once(" @@")?;
    let (start, count) = new.split_once(',').unwrap_or((new, "1"));
    let first = start.parse::<usize>().ok()?.saturating_sub(1);
    Some(first..first + count.parse::<usize>().ok()?.max(1))
}

/// The function that line `index` of `lines` declares or is in, which the
/// indentation that rustfmt gives every line tells.
fn function_around(lines: &[&str], index: usize) -> Option<String> {
    let indent = |line: &str| line.len() - line.trim_start().len();
    let line = lines.get(index)?;
    let mut inside = indent(line);
    function_name(line).or_else(|| {
        lines[..index].iter().rev().find_map(|line| {
            let ends_signature = line.trim_start().starts_with([')', '{']);
            if line.is_empty() || ends_signature || indent(line) >= inside {
                return None;
            }
            inside = indent(line);
            function_name(line)
        })
    })
}

/// The name of the function a line of Rust declares.
fn function_name(line: &str) -> Option<String> {
    let (before, after) = line.split_once("fn ")?;
    let is_declaration = before.is_empty() || before.ends_with(' ');
    let name = after.split(['(', '<']).next()?;
    (is_declaration && !name.is_empty()).then(|| name.to_owned())
}

/// Each measured test slower than `DRIFT_FACTOR` times its listed time (at
/// least `UNLISTED_DRIFT_SECONDS`), or than `UNLISTED_DRIFT_SECONDS` if
/// `TIMES` does not list it.
fn drifted(times: &BTreeMap<Test, u32>, measured: &[(Test, f64)]) -> Vec<String> {
    measured
        .iter()
        .filter_map(|(test @ (binary, name), seconds)| {
            let listed = times.get(test).map(|&listed| f64::from(listed));
            let allowed = listed.map_or(UNLISTED_DRIFT_SECONDS, |listed| {
                DRIFT_FACTOR * listed.max(UNLISTED_DRIFT_SECONDS)
            });
            let was = listed.map_or_else(
                || "not listed".into(),
                |listed| format!("listed {listed:.0} s"),
            );
            (*seconds > allowed).then(|| format!("{binary} {name}: {seconds:.0} s, {was}"))
        })
        .collect()
}

/// `cargo xtask big-endian [--since <rev>]`: the format libraries' tests
/// under Miri on a big-endian target, so that a test that checks the bytes
/// of a number written or read in the host's order fails on every runner.
/// `--since <rev>` keeps only the libraries the changes since `rev` reach.
pub fn big_endian(args: &[String]) -> Result {
    let selected = match args {
        [] => BIG_ENDIAN_PACKAGES.to_vec(),
        [flag, since] if flag == "--since" => touched::packages(since, BIG_ENDIAN_PACKAGES)?,
        _ => return Err(format!("big-endian takes only --since <rev>\n\n{USAGE}").into()),
    };
    if selected.is_empty() {
        println!("big-endian: no change reaches a format library");
        return Ok(());
    }
    let toolchain = nightly_toolchain();
    let mut tests = nightly_cargo(&toolchain);
    tests.args([
        "miri",
        "test",
        "--no-fail-fast",
        "--target",
        BIG_ENDIAN_TARGET,
    ]);
    for package in selected {
        tests.args(["--package", package]);
    }
    run(&mut tests).map_err(|error| {
        format!("{error}\nif a tool is missing: rustup toolchain install {toolchain} --component miri,rust-src").into()
    })
}

/// `cargo xtask miri-packages <rev>`: the packages with Miri tests that
/// the changes since `rev` reach, on one line, empty if none.
pub fn print_reached(args: &[String]) -> Result {
    let [since] = args else {
        return Err(format!("miri-packages takes one revision\n\n{USAGE}").into());
    };
    println!("{}", touched::packages(since, PACKAGES)?.join(" "));
    Ok(())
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
    let list = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cargo miri nextest list printed no JSON: {error}"))?;
    tests_of_list(&list)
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
            let ignored = case["ignored"]
                .as_bool()
                .ok_or_else(|| format!("{binary} {name}: no ignored field in the list"))?;
            if !ignored {
                tests.push((binary.clone(), name.clone()));
            }
        }
    }
    Ok(tests)
}

/// The seconds of each test that `TIMES` lists.
fn read_times(text: &str) -> Result<BTreeMap<Test, u32>> {
    let mut times = BTreeMap::new();
    let entries = text
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty());
    for line in entries {
        let mut words = line.split_whitespace();
        let (Some(seconds), Some(binary), Some(name), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(
                format!("{TIMES}: want `<seconds> <binary id> <test>`, not {line:?}").into(),
            );
        };
        let named = (binary.to_owned(), name.to_owned());
        let seconds = seconds
            .parse()
            .map_err(|error| format!("{TIMES}: {line:?}: {error}"))?;
        if times.insert(named, seconds).is_some() {
            return Err(format!("{TIMES} lists {binary} {name} twice").into());
        }
    }
    Ok(times)
}

/// Splits the tests into `count` parts of about the same total time: the
/// longest test first, each to the part with the least time so far.
fn split(mut tests: Vec<Test>, times: &BTreeMap<Test, u32>, count: usize) -> Vec<Vec<Test>> {
    let seconds = |test: &Test| times.get(test).copied().unwrap_or(DEFAULT_SECONDS);
    tests.sort_by(|a, b| seconds(b).cmp(&seconds(a)).then_with(|| a.cmp(b)));
    let mut parts = vec![(0_u64, Vec::new()); count];
    for test in tests {
        if let Some((total, part)) = parts.iter_mut().min_by_key(|(total, _)| *total) {
            *total += u64::from(seconds(&test));
            part.push(test);
        }
    }
    parts.into_iter().map(|(_, part)| part).collect()
}

/// cargo-nextest overrides for the listed tests of `part`: they start
/// longest first, ahead of the others (priority 100 for the longest, down to
/// 51, above the 50 that `.config/nextest.toml` gives the slow packages), and
/// each may run `LIMIT_FACTOR` times its listed time, at least
/// `DEFAULT_LIMIT_MINUTES` and at most `MAX_LIMIT_MINUTES`, before it fails
/// with its name.
fn overrides(part: &[Test], times: &BTreeMap<Test, u32>) -> String {
    let Some(longest) = part.iter().filter_map(|test| times.get(test)).max() else {
        return String::new();
    };
    let mut overrides = String::new();
    for test @ (binary, name) in part {
        if let Some(seconds) = times.get(test) {
            let priority = 50 + (u64::from(*seconds) * 50 / u64::from(*longest)).max(1);
            let minutes = (u64::from(*seconds) * LIMIT_FACTOR)
                .div_ceil(60)
                .clamp(DEFAULT_LIMIT_MINUTES, MAX_LIMIT_MINUTES);
            let _ = writeln!(
                overrides,
                "[[profile.default-miri.overrides]]\nfilter = \"binary_id(={binary}) & test(={name})\"\npriority = {priority}\nslow-timeout = {{ period = \"60s\", terminate-after = {minutes} }}\n"
            );
        }
    }
    overrides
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

/// The reports that must time a test before `cargo xtask miri-times` lowers
/// its time: one run can be several times faster than another, depending on
/// the tests that share its runner, and a time set too low stops later runs.
const RUNS_TO_LOWER: usize = 3;

/// `cargo xtask miri-times <junit.xml>...`: updates `TIMES` from the
/// `JUnit` reports of Miri runs. A test the reports name takes its slowest
/// time there, but never less than the file gave it unless at least
/// `RUNS_TO_LOWER` reports name it; a test they do not name keeps its time.
/// `cargo xtask miri-times --since <rev>` instead warns about each time
/// lower than at `rev`.
pub fn write_times(reports: &[String]) -> Result {
    if let [flag, since] = reports
        && flag == "--since"
    {
        return warn_lowered(since);
    }
    if reports.is_empty() || reports.iter().any(|report| report.starts_with('-')) {
        return Err(format!("miri-times takes only JUnit reports\n\n{USAGE}").into());
    }
    let path = build::workspace().join(TIMES);
    let old = read(&path)?;
    let mut measured = Vec::new();
    let mut seen = BTreeSet::new();
    for report in reports {
        if !seen.insert(std::fs::canonicalize(report)?) {
            return Err(format!("{report} is given twice").into());
        }
        let times = junit_times(&read(Path::new(report))?)?;
        if times.is_empty() {
            return Err(format!("{report} holds no test case").into());
        }
        measured.extend(times);
    }
    let header: String = old
        .lines()
        .take_while(|line| line.starts_with('#'))
        .flat_map(|line| [line, "\n"])
        .collect();
    let times = merge_times(&read_times(&old)?, measured);
    std::fs::write(&path, header + &times_lines(&times))?;
    Ok(())
}

/// The times the file kept, with each measured test at its slowest
/// measured time instead, or at the kept time if that is slower and fewer
/// than `RUNS_TO_LOWER` reports timed the test.
fn merge_times(kept: &BTreeMap<Test, u32>, measured: Vec<(Test, f64)>) -> BTreeMap<Test, f64> {
    let mut slowest: BTreeMap<Test, (f64, usize)> = BTreeMap::new();
    for (test, seconds) in measured {
        let (time, runs) = slowest.entry(test).or_default();
        *time = time.max(seconds);
        *runs += 1;
    }
    let mut times: BTreeMap<Test, f64> = BTreeMap::new();
    for (test, (seconds, runs)) in slowest {
        let kept = kept.get(&test).map_or(0.0, |&kept| f64::from(kept));
        let time = if runs >= RUNS_TO_LOWER {
            seconds
        } else {
            seconds.max(kept)
        };
        times.insert(test, time);
    }
    for (test, seconds) in kept {
        times.entry(test.clone()).or_insert(f64::from(*seconds));
    }
    times
}

/// Warns about each test whose time in `TIMES` is lower than at `since`,
/// since only `cargo xtask miri-times` over `RUNS_TO_LOWER` reports should
/// lower one. It does not fail: whether the time came from enough runs
/// cannot be read from the file.
fn warn_lowered(since: &str) -> Result {
    let workspace = build::workspace();
    let before = read_times(&size::git(
        &workspace,
        &["show", &format!("{since}:{TIMES}")],
    )?)?;
    let now = read_times(&read(&workspace.join(TIMES))?)?;
    for line in lowered(&before, &now) {
        println!(
            "::warning::{line}: lower a time only with `cargo xtask miri-times` over {RUNS_TO_LOWER} or more Miri reports"
        );
    }
    Ok(())
}

/// Each test listed in `before` with a lower time in `now`, where a test
/// `now` leaves out counts as `DEFAULT_SECONDS`.
fn lowered(before: &BTreeMap<Test, u32>, now: &BTreeMap<Test, u32>) -> Vec<String> {
    before
        .iter()
        .filter_map(|(test @ (binary, name), &was)| {
            let seconds = now.get(test).copied().unwrap_or(DEFAULT_SECONDS);
            (seconds < was)
                .then(|| format!("{TIMES}: {binary} {name} went from {was} s to {seconds} s"))
        })
        .collect()
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()).into())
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
            let seconds = time
                .parse()
                .map_err(|error| format!("{binary} {name}: time {time:?}: {error}"))?;
            times.push(((binary, name), seconds));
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

    #[test]
    fn a_test_twice_as_slow_as_listed_is_named() {
        let times = BTreeMap::from([
            (test("adkos-fs", "listed"), 100),
            (test("adkos-fs", "short"), 34),
        ]);
        let measured = [
            (test("adkos-fs", "listed"), 200.0),
            (test("adkos-fs", "listed"), 201.0),
            (test("adkos-fs", "short"), 200.0),
            (test("adkos-fs", "short"), 201.0),
            (test("adkos-fs", "new"), 100.0),
            (test("adkos-fs", "new_and_slow"), 101.0),
        ];
        assert_eq!(
            drifted(&times, &measured),
            [
                "adkos-fs listed: 201 s, listed 100 s",
                "adkos-fs short: 201 s, listed 34 s",
                "adkos-fs new_and_slow: 101 s, not listed",
            ]
        );
        assert!(drifted(&times, &measured[..1]).is_empty());
    }

    #[test]
    fn a_slow_test_without_a_line_is_refused_with_the_line_to_add() {
        let times = BTreeMap::from([(test("adkos-fs", "listed"), 100)]);
        let none = BTreeSet::new();
        let measured = [
            (test("adkos-fs", "listed"), 280.0),
            (test("adkos-fs", "quick"), 100.0),
        ];
        assert!(refuse_unlisted(&times, &measured, &none).is_ok());
        let measured = [
            (test("adkos-fs", "quick"), 100.0),
            (test("adkos-fs", "slow"), 100.6),
        ];
        let error = refuse_unlisted(&times, &measured, &none)
            .unwrap_err()
            .to_string();
        assert!(error.ends_with("or add:\n101 adkos-fs slow\n"), "{error}");
    }

    #[test]
    fn a_new_test_needs_its_line_sooner_than_an_old_one() {
        let times = BTreeMap::from([(test("adkos-fs", "tests::listed"), 90)]);
        let added = ["listed", "new", "quick"].map(str::to_owned).into();
        let measured = [
            (test("adkos-fs", "tests::listed"), 90.0),
            (test("adkos-fs", "tests::new"), 40.6),
            (test("adkos-fs", "tests::old"), 90.0),
            (test("adkos-fs", "tests::quick"), 40.0),
        ];
        let error = refuse_unlisted(&times, &measured, &added)
            .unwrap_err()
            .to_string();
        assert!(
            error.ends_with("or add:\n41 adkos-fs tests::new\n"),
            "{error}"
        );
    }

    #[test]
    fn a_changed_test_is_refused_once_it_drifts_from_its_line() {
        let times = BTreeMap::from([
            (test("adkos-fs", "tests::changed"), 135),
            (test("adkos-fs", "tests::other"), 135),
        ]);
        let changed = BTreeSet::from(["changed".to_owned()]);
        let took = |seconds| {
            let measured =
                ["tests::changed", "tests::other"].map(|name| (test("adkos-fs", name), seconds));
            refuse_drift(&times, &measured, &changed)
        };
        assert!(took(270.0).is_ok());
        let error = took(364.0).unwrap_err().to_string();
        assert!(
            error.ends_with("time:\nadkos-fs tests::changed: 364 s, listed 135 s"),
            "{error}"
        );
    }

    #[test]
    fn functions_with_an_added_or_a_changed_line_are_found() {
        let file = "\
impl Disk {
    fn before() {}

    /// A comment added with the next test.
    #[test]
    fn new_test() -> Result {
        often(1)
    }

    fn kept(
        value: u8,
    ) -> Result {
        fn inner() {
            often(3);
        }

        if value > 1 {
            often(2);
        }
    }

    fn shorter() {
        often(1);
    }
}
";
        let diff = "\
--- a/libs/fs/src/lib.rs
+++ b/libs/fs/src/lib.rs
@@ -3,0 +4,6 @@ impl Disk {
+    /// A comment added with the next test.
+    #[test]
+    fn new_test() -> Result {
+        often(1)
+    }
+
-pub fn removed() {}
@@ -20 +18 @@ impl Disk {
-            often(1);
+            often(2);
@@ -25 +22,0 @@ impl Disk {
-        often(2);
";
        let named = |names: &[&str]| names.iter().copied().map(str::to_owned).collect();
        let read = |path: &str| {
            assert_eq!(path, "libs/fs/src/lib.rs");
            file.to_owned()
        };
        assert_eq!(
            functions_in(diff, read),
            Functions {
                added: named(&["new_test"]),
                changed: named(&["kept", "new_test", "shorter"]),
            }
        );
    }

    #[test]
    fn functions_are_told_from_what_looks_like_them() {
        let declared = ["fn a() {", "pub const fn b<T>(value: T) {}"].map(function_name);
        assert_eq!(declared, ["a", "b"].map(|name| Some(name.to_owned())));
        for line in ["let call: fn (u8) = often(1);", "// no declaration"] {
            assert_eq!(function_name(line), None);
        }
    }

    #[test]
    fn drift_is_named_well_before_the_limit() {
        assert!(DRIFT_FACTOR < f64::from(u32::try_from(LIMIT_FACTOR).unwrap()));
        assert!(
            UNLISTED_DRIFT_SECONDS * 3.0
                <= f64::from(u32::try_from(DEFAULT_LIMIT_MINUTES * 60).unwrap())
        );
        const { assert!(NEW_TEST_SECONDS * 2.5 <= UNLISTED_DRIFT_SECONDS) }
        assert!(
            DRIFT_FACTOR * UNLISTED_DRIFT_SECONDS
                < f64::from(u32::try_from(DEFAULT_LIMIT_MINUTES * 60).unwrap())
        );
    }

    fn options(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    fn test(binary: &str, name: &str) -> Test {
        (binary.to_owned(), name.to_owned())
    }

    #[test]
    fn options_parse() -> Result {
        assert_eq!(Options::parse(&[])?, Options::default());
        assert_eq!(
            Options::parse(&options("--shard 5/6"))?,
            Options {
                shard: Some(Shard { index: 5, count: 6 }),
                ..Options::default()
            }
        );
        assert_eq!(
            Options::parse(&options("--since HEAD^1 --shard 0/2"))?,
            Options {
                shard: Some(Shard { index: 0, count: 2 }),
                since: Some("HEAD^1".into()),
                added: None,
            }
        );
        assert_eq!(
            Options::parse(&options("--added HEAD^1"))?,
            Options {
                added: Some("HEAD^1".into()),
                ..Options::default()
            }
        );
        for bad in [
            "--shard",
            "--shard 6/6",
            "--shard 0/0",
            "--shard 1",
            "--shard -1/6",
            "--part 0/2",
            "--shard 0/2 x",
            "--shard 0/2 --shard 1/2",
            "--since",
            "--since a --since b",
            "--added",
            "--added a --added b",
            "--added a --shard 0/2",
            "--since a --added b",
            "--release",
        ] {
            assert!(Options::parse(&options(bad)).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn every_test_lands_in_one_part_and_the_parts_weigh_alike() {
        let tests: Vec<Test> = (0..40).rev().map(|i| test("b", &format!("t{i}"))).collect();
        let times: BTreeMap<Test, u32> = [(test("b", "t0"), 100), (test("b", "t1"), 60)].into();
        let parts = split(tests.clone(), &times, 3);
        let mut all: Vec<Test> = parts.iter().flatten().cloned().collect();
        all.sort();
        let mut expected = tests.clone();
        expected.sort();
        assert_eq!(all, expected);
        let mut sorted = tests;
        sorted.sort();
        assert_eq!(split(sorted, &times, 3), parts);
        let totals: Vec<u32> = parts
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
    fn the_default_limit_is_the_one_nextest_reads() -> Result {
        let config = read(&build::workspace().join(".config/nextest.toml"))?;
        let (_, profile) = config
            .split_once("[profile.default-miri]\n")
            .ok_or("no [profile.default-miri] table")?;
        let limit = format!(
            "slow-timeout = {{ period = \"60s\", terminate-after = {DEFAULT_LIMIT_MINUTES} }}"
        );
        assert!(
            profile.starts_with(&limit),
            "[profile.default-miri] must start with {limit}"
        );
        Ok(())
    }

    #[test]
    fn every_test_limit_ends_before_the_job_limit() -> Result {
        let workflow = read(&build::workspace().join(".github/workflows/ci-full.yml"))?;
        let (_, job) = workflow.split_once("\n  miri:\n").ok_or("no miri job")?;
        let minutes = job
            .lines()
            .find_map(|line| line.trim().strip_prefix("timeout-minutes: "))
            .ok_or("the miri job sets no timeout")?;
        assert_eq!(minutes.parse::<u64>()?, JOB_MINUTES);
        Ok(())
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
    fn listed_tests_start_longest_first_and_get_a_limit_from_their_time() {
        let part = [test("b", "long"), test("b", "short"), test("b", "unlisted")];
        let times = [(test("b", "long"), 600), (test("b", "short"), 3)].into();
        assert_eq!(
            overrides(&part, &times),
            "[[profile.default-miri.overrides]]\nfilter = \"binary_id(=b) & test(=long)\"\npriority = 100\n\
             slow-timeout = { period = \"60s\", terminate-after = 30 }\n\n\
             [[profile.default-miri.overrides]]\nfilter = \"binary_id(=b) & test(=short)\"\npriority = 51\n\
             slow-timeout = { period = \"60s\", terminate-after = 5 }\n\n"
        );
        assert_eq!(overrides(&part[2..], &times), "");
    }

    #[test]
    fn added_tests_are_found_by_their_function_in_any_module() {
        let listed = vec![
            test("b", "tests::new"),
            test("b", "new"),
            test("b", "new::old"),
            test("b", "tests::newer"),
        ];
        assert_eq!(
            named(listed, &["new".to_owned()].into()),
            [test("b", "tests::new"), test("b", "new")]
        );
    }

    #[test]
    fn the_list_leaves_ignored_tests_out() -> Result {
        let list = serde_json::json!({"rust-suites": {"adkos-fs": {"testcases": {
            "tests::run": {"ignored": false},
            "tests::skip": {"ignored": true},
        }}}});
        assert_eq!(tests_of_list(&list)?, [test("adkos-fs", "tests::run")]);
        assert!(tests_of_list(&serde_json::json!({})).is_err());
        let unknown = serde_json::json!({"rust-suites": {"b": {"testcases": {"t": {}}}}});
        assert!(tests_of_list(&unknown).is_err());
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
        let edge = times_lines(&[(test("b", "t"), 30.0), (test("b", "u"), 29.9)].into());
        assert_eq!(edge, "30 b t\n");
        assert_eq!(
            read_times(&lines)?,
            [(test("adkos-fs", "tests::slow"), 46)].into()
        );
        Ok(())
    }

    #[test]
    fn measured_times_replace_kept_ones_and_the_slowest_run_wins() {
        let kept = [
            (test("b", "old"), 50),
            (test("b", "remeasured"), 90),
            (test("b", "slower"), 20),
        ]
        .into();
        let measured = vec![
            (test("b", "remeasured"), 40.0),
            (test("b", "remeasured"), 45.0),
            (test("b", "remeasured"), 41.0),
            (test("b", "slower"), 25.0),
            (test("b", "new"), 31.0),
        ];
        let expected = [
            (test("b", "new"), 31.0),
            (test("b", "old"), 50.0),
            (test("b", "remeasured"), 45.0),
            (test("b", "slower"), 25.0),
        ];
        assert_eq!(merge_times(&kept, measured), expected.into());
    }

    #[test]
    fn fewer_runs_than_needed_never_lower_a_time() {
        let kept = [(test("b", "t"), 90)].into();
        let measured = vec![(test("b", "t"), 40.0), (test("b", "t"), 45.0)];
        assert_eq!(
            merge_times(&kept, measured),
            [(test("b", "t"), 90.0)].into()
        );
    }

    #[test]
    fn lowered_or_dropped_times_are_named() {
        let before = [
            (test("b", "down"), 90),
            (test("b", "up"), 10),
            (test("b", "gone"), 5),
        ]
        .into();
        let now = [
            (test("b", "down"), 40),
            (test("b", "up"), 20),
            (test("b", "new"), 1),
        ]
        .into();
        assert_eq!(
            lowered(&before, &now),
            [
                "xtask/miri-times.txt: b down went from 90 s to 40 s",
                "xtask/miri-times.txt: b gone went from 5 s to 4 s",
            ]
        );
    }

    #[test]
    fn blank_lines_and_extra_spaces_are_read() -> Result {
        let times = read_times("# note\n\n 5  b  t \n")?;
        assert_eq!(times, [(test("b", "t"), 5)].into());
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

    /// The most seconds one test may take under Miri on a ci-full runner, a
    /// third of `MAX_LIMIT_MINUTES`, so a runner three times slower than the
    /// slowest measured still ends it: a test past it shrinks its cases under
    /// `cfg(miri)`, as the others do, or splits.
    const MAX_SECONDS: u64 = MAX_LIMIT_MINUTES * 60 / LIMIT_FACTOR;

    /// The tests `TIMES` still lists past `MAX_SECONDS`, by binary id and name,
    /// in Known debt; the list only shrinks.
    const OVER_MAX_SECONDS: &[(&str, &str)] = &[
        (
            "adkos-tpm",
            "genuine::tests::a_manufacturers_ek_certificate_proves_its_key",
        ),
        (
            "adkos-tpm",
            "genuine::tests::too_many_offered_cas_or_a_cut_root_are_refused",
        ),
    ];

    #[test]
    fn no_test_takes_more_than_a_third_of_the_longest_limit() -> Result {
        let times = read_times(&std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("miri-times.txt"),
        )?)?;
        let over: Vec<(&str, &str)> = times
            .iter()
            .filter(|(_, seconds)| u64::from(**seconds) > MAX_SECONDS)
            .map(|((binary, name), _)| (binary.as_str(), name.as_str()))
            .collect();
        for test in &over {
            assert!(
                OVER_MAX_SECONDS.contains(test),
                "{test:?} takes over {MAX_SECONDS} s under Miri: shrink it under `cfg(miri)`"
            );
        }
        for test in OVER_MAX_SECONDS {
            assert!(
                over.contains(test),
                "{test:?} is back under {MAX_SECONDS} s: take it out of `OVER_MAX_SECONDS`"
            );
        }
        Ok(())
    }

    #[test]
    fn the_times_file_reads_and_names_only_miri_packages() -> Result {
        let times = read_times(&std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("miri-times.txt"),
        )?)?;
        assert!(!times.is_empty());
        for (binary, _) in times.keys() {
            let package = binary.split("::").next().unwrap_or_default();
            assert!(PACKAGES.contains(&package), "{binary}");
        }
        Ok(())
    }
}
