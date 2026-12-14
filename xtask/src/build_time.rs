//! The code of other people that runs while adkos is built: every crates.io
//! crate with a build script or a procedural macro, and every crate those
//! link in, that the workspace, `fuzz/` or `loom/` builds for the CI host or
//! an image target. Each one is listed in `LIST` with its exact version, what
//! it runs and how it was reviewed, so a new one, or a new version of one,
//! cannot run on a build machine unseen. A line for a crate that no longer
//! runs fails too, so the list stays exact.
//!
//! Crates that only a target or a `cfg` adkos never builds would pull in (the
//! `hax` proof tools, Valgrind's client requests, Windows or WebAssembly) are
//! left out: their code does not run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Stdio;

use serde_json::Value;

use crate::{HOST_TARGET, Result, WORKSPACES, build};

/// One line per crate: `name version (kind): what it runs; review`.
const LIST: &str = "supply-chain/build-time.txt";
/// The targets of `rust-toolchain.toml`, besides the CI host.
const IMAGE_TARGETS: [&str; 3] = [
    "x86_64-unknown-uefi",
    "x86_64-unknown-none",
    "aarch64-unknown-none",
];

/// What of a crate runs at build time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    BuildScript,
    ProcMacro,
    BuildScriptAndProcMacro,
    /// A library linked into another crate's build script or macro.
    Linked,
}

const KINDS: [(Kind, &str); 4] = [
    (Kind::BuildScript, "build.rs"),
    (Kind::ProcMacro, "proc-macro"),
    (Kind::BuildScriptAndProcMacro, "build.rs, proc-macro"),
    (Kind::Linked, "linked"),
];

impl Kind {
    fn name(self) -> &'static str {
        KINDS
            .iter()
            .find(|(kind, _)| *kind == self)
            .map_or("", |(_, name)| name)
    }

    fn named(name: &str) -> Option<Self> {
        KINDS
            .iter()
            .find(|(_, known)| *known == name)
            .map(|(kind, _)| *kind)
    }
}

/// A crate, as its name and exact version, and what of it runs.
type Runners = BTreeMap<(String, String), Kind>;

pub fn check() -> Result {
    let workspace = build::workspace();
    let listed = listed(&std::fs::read_to_string(workspace.join(LIST))?)?;
    let mut found = Runners::new();
    for directory in WORKSPACES {
        found.extend(runners(&metadata(&workspace.join(directory))?));
    }
    let problems = problems(&listed, &found);
    if problems.is_empty() {
        println!(
            "build-time: {} crates run code at build time, all listed",
            found.len()
        );
        return Ok(());
    }
    Err(format!(
        "{LIST} does not match the crates that run code at build time:\n{}",
        problems.join("\n")
    )
    .into())
}

/// The crates of `LIST`, failing on a line that is not
/// `name version (kind): what it runs; review` or on a crate listed twice.
fn listed(text: &str) -> Result<Runners> {
    let mut runners = Runners::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, kind) = parse(line).map_err(|why| format!("{LIST}: `{line}`: {why}"))?;
        if runners.insert(key.clone(), kind).is_some() {
            return Err(format!("{LIST} lists {} {} twice", key.0, key.1).into());
        }
    }
    Ok(runners)
}

fn parse(line: &str) -> std::result::Result<((String, String), Kind), String> {
    let (crate_part, notes) = line.split_once(": ").ok_or("no `: ` after the crate")?;
    let (what, review) = notes.split_once("; ").ok_or("no `; ` before the review")?;
    if what.trim().is_empty() || review.trim().is_empty() {
        return Err("what it runs or its review is empty".into());
    }
    let (name, rest) = crate_part.split_once(' ').ok_or("no version")?;
    let (version, kind) = rest.split_once(' ').ok_or("no kind")?;
    if semver::Version::parse(version).is_err() {
        return Err(format!("`{version}` is not a version"));
    }
    let kind = kind
        .strip_prefix('(')
        .and_then(|kind| kind.strip_suffix(')'))
        .and_then(Kind::named)
        .ok_or_else(|| format!("the kind is not one of {}", kind_names()))?;
    Ok(((name.to_owned(), version.to_owned()), kind))
}

fn kind_names() -> String {
    KINDS.map(|(_, name)| format!("({name})")).join(", ")
}

/// What differs between `LIST` and the crates found, one line each.
fn problems(listed: &Runners, found: &Runners) -> Vec<String> {
    let mut problems = Vec::new();
    for (key, kind) in found {
        let (name, version) = key;
        match listed.get(key) {
            None => problems.push(format!(
                "  not listed: {name} {version} ({}); review it and add a line",
                kind.name()
            )),
            Some(listed) if listed != kind => problems.push(format!(
                "  {name} {version} is listed as ({}) but runs as ({})",
                listed.name(),
                kind.name()
            )),
            Some(_) => {}
        }
    }
    for (key, kind) in listed {
        if !found.contains_key(key) {
            problems.push(format!(
                "  listed but not run: {} {} ({}); remove or correct its line",
                key.0,
                key.1,
                kind.name()
            ));
        }
    }
    problems
}

/// `cargo metadata` of the workspace at `directory`, with every feature and
/// only the packages that the CI host and the image targets build. One call
/// names every target, so a build dependency that only the host's `cfg`
/// turns on is kept even under a crate only an image target builds.
/// `RUSTFLAGS` is cleared so that a `--cfg` in the environment changes
/// nothing.
fn metadata(directory: &Path) -> Result<Value> {
    let mut command = build::cargo();
    command
        .current_dir(directory)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .stderr(Stdio::inherit())
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
        ]);
    for target in [HOST_TARGET].iter().chain(&IMAGE_TARGETS) {
        command.args(["--filter-platform", target]);
    }
    let output = command.output()?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata in {} failed with {}",
            directory.display(),
            output.status
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// The non-path packages of `metadata`'s resolved graph whose code runs at
/// build time: those with a build script or a procedural macro, and every
/// package that a build script or a macro links in.
fn runners(metadata: &Value) -> Runners {
    let packages: BTreeMap<&str, &Value> = list(&metadata["packages"])
        .iter()
        .filter_map(|package| Some((package["id"].as_str()?, package)))
        .collect();
    let nodes: BTreeMap<&str, &Value> = list(&metadata["resolve"]["nodes"])
        .iter()
        .filter_map(|node| Some((node["id"].as_str()?, node)))
        .collect();
    let linked = linked(&packages, &nodes);
    nodes
        .keys()
        .filter_map(|id| {
            let package = packages.get(id)?;
            if package["source"].is_null() {
                return None;
            }
            let kind = own_kind(package).or(linked.contains(id).then_some(Kind::Linked))?;
            let name = package["name"].as_str()?.to_owned();
            let version = package["version"].as_str()?.to_owned();
            Some(((name, version), kind))
        })
        .collect()
}

/// Every package whose code a build script or a macro runs: each build
/// dependency, each procedural macro, and whatever those depend on.
fn linked<'a>(
    packages: &BTreeMap<&str, &Value>,
    nodes: &BTreeMap<&'a str, &'a Value>,
) -> BTreeSet<&'a str> {
    let mut pending: Vec<&str> = Vec::new();
    for (id, node) in nodes {
        pending.extend(dependencies(node, |kind| kind == "build"));
        let is_macro = packages.get(id).and_then(|package| own_kind(package));
        if matches!(
            is_macro,
            Some(Kind::ProcMacro | Kind::BuildScriptAndProcMacro)
        ) {
            pending.push(id);
        }
    }
    let mut linked = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if linked.insert(id)
            && let Some(node) = nodes.get(id)
        {
            pending.extend(dependencies(node, |kind| kind != "dev"));
        }
    }
    linked
}

/// The ids of `node`'s dependencies through an edge whose kind (`null` for a
/// normal one) `wanted` accepts.
fn dependencies(node: &Value, wanted: impl Fn(&Value) -> bool) -> Vec<&str> {
    list(&node["deps"])
        .iter()
        .filter(|dependency| {
            list(&dependency["dep_kinds"])
                .iter()
                .any(|kind| wanted(&kind["kind"]))
        })
        .filter_map(|dependency| dependency["pkg"].as_str())
        .collect()
}

/// Whether `package` has a build script, a procedural macro or both.
fn own_kind(package: &Value) -> Option<Kind> {
    let has = |kind: &str| {
        list(&package["targets"])
            .iter()
            .any(|target| list(&target["kind"]).iter().any(|found| found == kind))
    };
    match (has("custom-build"), has("proc-macro")) {
        (true, true) => Some(Kind::BuildScriptAndProcMacro),
        (true, false) => Some(Kind::BuildScript),
        (false, true) => Some(Kind::ProcMacro),
        (false, false) => None,
    }
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn runner(name: &str, version: &str, kind: Kind) -> ((String, String), Kind) {
        ((name.to_owned(), version.to_owned()), kind)
    }

    #[test]
    fn reads_lines_and_skips_comments() {
        let text = "# header\n\nquote 1.0.47 (build.rs): probes rustc; imported audits\n\
                    syn 2.0.119 (linked): parses Rust for macros; trusted publisher\n";
        assert_eq!(
            listed(text).unwrap(),
            Runners::from([
                runner("quote", "1.0.47", Kind::BuildScript),
                runner("syn", "2.0.119", Kind::Linked),
            ])
        );
    }

    #[test]
    fn refuses_a_malformed_line() {
        for line in [
            "quote 1.0.47 (build.rs): probes rustc",
            "quote 1.0.47 (build.rs): ; imported audits",
            "quote 1.0.47 (build.rs): probes rustc; ",
            "quote 1.0.47 (macro): probes rustc; imported audits",
            "quote 1.0.47 (proc-macro, build.rs): probes rustc; imported audits",
            "quote 1.0.47x (build.rs): probes rustc; imported audits",
            "quote 1.0.47: probes rustc; imported audits",
        ] {
            assert!(listed(line).is_err(), "{line}");
        }
    }

    #[test]
    fn refuses_a_crate_listed_twice() {
        let line = "quote 1.0.47 (build.rs): probes rustc; imported audits\n";
        assert!(listed(&line.repeat(2)).is_err());
    }

    #[test]
    fn a_new_crate_or_version_with_build_code_fails() {
        let listed = Runners::from([runner("quote", "1.0.47", Kind::BuildScript)]);
        let found = Runners::from([
            runner("quote", "1.0.48", Kind::BuildScript),
            runner("evil", "0.1.0", Kind::Linked),
        ]);
        let problems = problems(&listed, &found);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(
            problems
                .iter()
                .any(|line| line.contains("not listed: evil 0.1.0 (linked)"))
        );
        assert!(
            problems
                .iter()
                .any(|line| line.contains("listed but not run: quote 1.0.47"))
        );
    }

    #[test]
    fn a_changed_kind_fails_in_one_line() {
        let listed = Runners::from([runner("pastey", "0.2.3", Kind::BuildScript)]);
        let found = Runners::from([runner("pastey", "0.2.3", Kind::ProcMacro)]);
        assert_eq!(
            problems(&listed, &found),
            ["  pastey 0.2.3 is listed as (build.rs) but runs as (proc-macro)"]
        );
    }

    fn package(id: &str, kinds: &[&str]) -> Value {
        let targets: Vec<Value> = kinds.iter().map(|kind| json!({"kind": [kind]})).collect();
        json!({"id": id, "name": id, "version": "1.0.0", "source": "registry", "targets": targets})
    }

    fn edge(pkg: &str, kind: Option<&str>) -> Value {
        json!({"pkg": pkg, "dep_kinds": [{"kind": kind}]})
    }

    #[test]
    fn finds_build_code_and_what_it_links_in() {
        let metadata = json!({
            "packages": [
                {"id": "own", "name": "own", "version": "0.1.0", "source": null,
                 "targets": [{"kind": ["lib"]}, {"kind": ["custom-build"]}]},
                package("script", &["lib", "custom-build"]),
                package("both", &["proc-macro", "custom-build"]),
                package("macro", &["proc-macro"]),
                package("parser", &["lib"]),
                package("tool", &["lib"]),
                package("tool-helper", &["lib"]),
                package("test-only", &["lib"]),
                package("plain", &["lib"]),
                package("unresolved", &["custom-build"]),
            ],
            "resolve": {"nodes": [
                {"id": "own", "deps": [
                    edge("script", None), edge("macro", None), edge("plain", None),
                    edge("tool", Some("build")), edge("test-only", Some("dev")),
                ]},
                {"id": "script", "deps": []},
                {"id": "both", "deps": []},
                {"id": "macro", "deps": [edge("parser", None)]},
                {"id": "parser", "deps": []},
                {"id": "tool", "deps": [edge("tool-helper", None)]},
                {"id": "tool-helper", "deps": []},
                {"id": "test-only", "deps": []},
                {"id": "plain", "deps": []},
            ]}
        });
        assert_eq!(
            runners(&metadata),
            Runners::from([
                runner("both", "1.0.0", Kind::BuildScriptAndProcMacro),
                runner("macro", "1.0.0", Kind::ProcMacro),
                runner("parser", "1.0.0", Kind::Linked),
                runner("script", "1.0.0", Kind::BuildScript),
                runner("tool", "1.0.0", Kind::Linked),
                runner("tool-helper", "1.0.0", Kind::Linked),
            ])
        );
    }

    #[test]
    fn image_targets_are_those_of_the_toolchain_file() {
        let toolchain =
            std::fs::read_to_string(build::workspace().join("rust-toolchain.toml")).unwrap();
        let line = toolchain
            .lines()
            .find(|line| line.starts_with("targets"))
            .unwrap();
        let mut named: Vec<&str> = line.split('"').skip(1).step_by(2).collect();
        let mut expected = IMAGE_TARGETS.to_vec();
        named.sort_unstable();
        expected.sort_unstable();
        assert_eq!(named, expected);
    }

    #[test]
    fn the_repository_list_reads() {
        let text = std::fs::read_to_string(build::workspace().join(LIST)).unwrap();
        assert!(listed(&text).unwrap().len() >= 16);
    }
}
