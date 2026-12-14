//! The code of other people that runs while adkos is built: every crates.io
//! crate with a build script or a procedural macro that the workspace, `fuzz/`
//! or `loom/` compiles for the host or for an image target. Each one is listed
//! in `LIST` with its exact version, what it runs and how it was reviewed, so
//! a new one, or a new version of one, cannot run on a build machine unseen.
//! A line for a crate that no longer runs fails too, so the list stays exact.
//!
//! Crates that only a target or a `cfg` adkos never builds would pull in (the
//! `hax` proof tools, Valgrind's client requests, Windows or WebAssembly) are
//! left out: their code does not run.

use std::collections::BTreeSet;
use std::process::Command;

use serde_json::Value;

use crate::{Result, build};

/// One line per crate: `name version (kinds): what it runs; review`.
const LIST: &str = "supply-chain/build-time.txt";
/// The workspaces, each with its own `Cargo.lock`.
const WORKSPACES: [&str; 3] = ["", "fuzz", "loom"];
/// The targets of `rust-toolchain.toml`; the host is added to them.
const IMAGE_TARGETS: [&str; 3] = [
    "x86_64-unknown-uefi",
    "x86_64-unknown-none",
    "aarch64-unknown-none",
];

/// A crate whose code runs at build time: its name, version and what of it
/// runs, `build.rs`, `proc-macro` or both.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Runner {
    name: String,
    version: String,
    kinds: String,
}

pub fn check() -> Result {
    let workspace = build::workspace();
    let listed = listed(&std::fs::read_to_string(workspace.join(LIST))?)?;
    let mut found = BTreeSet::new();
    for directory in WORKSPACES {
        for target in targets()? {
            found.extend(runners(&metadata(&workspace.join(directory), &target)?));
        }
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
/// `name version (kinds): what it runs; review` or on a crate listed twice.
fn listed(text: &str) -> Result<Vec<Runner>> {
    let mut runners: Vec<Runner> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let runner = parse(line).ok_or_else(|| format!("{LIST}: cannot read `{line}`"))?;
        if runners
            .iter()
            .any(|seen| seen.name == runner.name && seen.version == runner.version)
        {
            return Err(format!("{LIST} lists {} {} twice", runner.name, runner.version).into());
        }
        runners.push(runner);
    }
    Ok(runners)
}

fn parse(line: &str) -> Option<Runner> {
    let (crate_part, notes) = line.split_once(": ")?;
    let (what, review) = notes.split_once("; ")?;
    if what.trim().is_empty() || review.trim().is_empty() {
        return None;
    }
    let (name, rest) = crate_part.split_once(' ')?;
    let (version, kinds) = rest.split_once(' ')?;
    let kinds = kinds.strip_prefix('(')?.strip_suffix(')')?;
    let known = ["build.rs", "proc-macro", "build.rs, proc-macro"];
    known.contains(&kinds).then(|| Runner {
        name: name.to_owned(),
        version: version.to_owned(),
        kinds: kinds.to_owned(),
    })
}

/// What differs between `LIST` and the crates found, one line each.
fn problems(listed: &[Runner], found: &BTreeSet<Runner>) -> Vec<String> {
    let mut problems = Vec::new();
    for runner in found {
        if !listed.contains(runner) {
            problems.push(format!(
                "  not listed: {} {} ({}); review it and add a line",
                runner.name, runner.version, runner.kinds
            ));
        }
    }
    for runner in listed {
        if !found.contains(runner) {
            problems.push(format!(
                "  listed but not run: {} {} ({}); remove or correct its line",
                runner.name, runner.version, runner.kinds
            ));
        }
    }
    problems
}

/// The host and the image targets.
fn targets() -> Result<Vec<String>> {
    let output = Command::new("rustc").arg("-vV").output()?;
    let text = String::from_utf8(output.stdout)?;
    let host = text
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .ok_or("rustc -vV names no host")?;
    let mut targets = vec![host.to_owned()];
    targets.extend(IMAGE_TARGETS.map(str::to_owned));
    Ok(targets)
}

/// `cargo metadata` of the workspace at `directory`, with only the packages
/// that `target` and the host build.
fn metadata(directory: &std::path::Path, target: &str) -> Result<Value> {
    let output = build::cargo()
        .current_dir(directory)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--filter-platform",
            target,
        ])
        .output()?;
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

/// The crates.io packages of `metadata`'s resolved graph with a build script
/// or a procedural macro.
fn runners(metadata: &Value) -> Vec<Runner> {
    let resolved: Vec<&Value> = list(&metadata["resolve"]["nodes"])
        .iter()
        .map(|node| &node["id"])
        .collect();
    list(&metadata["packages"])
        .iter()
        .filter(|package| package["source"].is_string() && resolved.contains(&&package["id"]))
        .filter_map(runner)
        .collect()
}

fn runner(package: &Value) -> Option<Runner> {
    let has = |kind: &str| {
        list(&package["targets"])
            .iter()
            .any(|target| list(&target["kind"]).iter().any(|found| found == kind))
    };
    let kinds = match (has("custom-build"), has("proc-macro")) {
        (true, true) => "build.rs, proc-macro",
        (true, false) => "build.rs",
        (false, true) => "proc-macro",
        (false, false) => return None,
    };
    Some(Runner {
        name: package["name"].as_str()?.to_owned(),
        version: package["version"].as_str()?.to_owned(),
        kinds: kinds.to_owned(),
    })
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runner(name: &str, version: &str, kinds: &str) -> Runner {
        Runner {
            name: name.to_owned(),
            version: version.to_owned(),
            kinds: kinds.to_owned(),
        }
    }

    #[test]
    fn reads_lines_and_skips_comments() {
        let text = "# header\n\nquote 1.0.47 (build.rs): probes rustc; imported audits\n";
        assert_eq!(
            listed(text).unwrap(),
            [runner("quote", "1.0.47", "build.rs")]
        );
    }

    #[test]
    fn refuses_a_line_without_what_it_runs_or_its_review() {
        for line in [
            "quote 1.0.47 (build.rs): probes rustc",
            "quote 1.0.47 (build.rs): ; imported audits",
            "quote 1.0.47 (build.rs): probes rustc; ",
            "quote 1.0.47 (macro): probes rustc; imported audits",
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
        let listed = [runner("quote", "1.0.47", "build.rs")];
        let found = BTreeSet::from([
            runner("quote", "1.0.48", "build.rs"),
            runner("evil", "0.1.0", "build.rs"),
        ]);
        let problems = problems(&listed, &found);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(
            problems
                .iter()
                .any(|line| line.contains("not listed: evil 0.1.0"))
        );
        assert!(
            problems
                .iter()
                .any(|line| line.contains("listed but not run: quote 1.0.47"))
        );
    }

    #[test]
    fn a_proc_macro_listed_as_a_build_script_fails() {
        let listed = [runner("pastey", "0.2.3", "build.rs")];
        let found = BTreeSet::from([runner("pastey", "0.2.3", "proc-macro")]);
        assert_eq!(problems(&listed, &found).len(), 2);
    }

    #[test]
    fn finds_build_scripts_and_macros_of_resolved_registry_crates_only() {
        let metadata = serde_json::json!({
            "packages": [
                {"id": "a", "name": "a", "version": "1.0.0", "source": "registry",
                 "targets": [{"kind": ["lib"]}, {"kind": ["custom-build"]}]},
                {"id": "b", "name": "b", "version": "2.0.0", "source": "registry",
                 "targets": [{"kind": ["proc-macro"]}]},
                {"id": "c", "name": "c", "version": "3.0.0", "source": "registry",
                 "targets": [{"kind": ["custom-build"]}]},
                {"id": "own", "name": "own", "version": "0.1.0", "source": null,
                 "targets": [{"kind": ["custom-build"]}]},
                {"id": "d", "name": "d", "version": "4.0.0", "source": "registry",
                 "targets": [{"kind": ["lib"]}]}
            ],
            "resolve": {"nodes": [{"id": "a"}, {"id": "b"}, {"id": "own"}, {"id": "d"}]}
        });
        assert_eq!(
            runners(&metadata),
            [
                runner("a", "1.0.0", "build.rs"),
                runner("b", "2.0.0", "proc-macro")
            ]
        );
    }

    #[test]
    fn the_repository_list_reads() {
        let text = std::fs::read_to_string(build::workspace().join(LIST)).unwrap();
        assert!(!listed(&text).unwrap().is_empty());
    }
}
