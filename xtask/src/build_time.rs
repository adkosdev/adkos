//! Every external crate whose code runs on the build host (a build script, a
//! procedural macro, a build dependency, or what those depend on) is listed at
//! its exact version in `LIST`, so a new one cannot arrive unseen in a lock
//! file update. Git sources, whose code can change under the same version,
//! are refused by `cargo deny`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::Value;

use crate::{Result, build};

/// One line per crate: `name version: what its build-time code does`.
const LIST: &str = "supply-chain/build-time.txt";
/// Each workspace with a lock file of its own.
const WORKSPACES: [&str; 3] = ["", "fuzz", "loom"];

/// A crate at one exact version.
type Crate = (String, String);

pub fn check() -> Result {
    let root = build::workspace();
    let mut found = BTreeSet::new();
    for workspace in WORKSPACES {
        found.extend(runs_at_build_time(&metadata(&root.join(workspace))?));
    }
    let listed = listed(&std::fs::read_to_string(root.join(LIST))?)?;
    let problems = differences(&found, &listed);
    if problems.is_empty() {
        println!(
            "build-time: {} crates run code while building, all listed",
            found.len()
        );
        return Ok(());
    }
    Err(format!(
        "{LIST} does not match the lock files:\n  {}",
        problems.join("\n  ")
    )
    .into())
}

fn metadata(workspace: &Path) -> Result<Value> {
    let output = build::cargo()
        .current_dir(workspace)
        .args(["metadata", "--format-version", "1", "--locked"])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed in {} with {}",
            workspace.display(),
            output.status
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// The packages from outside the repository (those with a `source`) whose
/// code runs on the build host: those with a build script, procedural macros,
/// build dependencies, and everything those two depend on.
fn runs_at_build_time(metadata: &Value) -> BTreeSet<Crate> {
    let packages: BTreeMap<&str, &Value> = list(&metadata["packages"])
        .filter_map(|package| Some((package["id"].as_str()?, package)))
        .collect();
    let nodes: BTreeMap<&str, &Value> = list(&metadata["resolve"]["nodes"])
        .filter_map(|node| Some((node["id"].as_str()?, node)))
        .collect();
    let mut on_host: Vec<&str> = packages
        .iter()
        .filter(|(_, package)| has_target(package, "proc-macro"))
        .map(|(id, _)| *id)
        .chain(nodes.values().flat_map(|node| build_dependencies(node)))
        .collect();
    let mut seen = BTreeSet::new();
    while let Some(id) = on_host.pop() {
        if seen.insert(id)
            && let Some(node) = nodes.get(id)
        {
            on_host.extend(list(&node["deps"]).filter_map(|dep| dep["pkg"].as_str()));
        }
    }
    let with_build_script = packages
        .iter()
        .filter(|(_, package)| has_target(package, "custom-build"))
        .map(|(id, _)| *id);
    seen.into_iter()
        .chain(with_build_script)
        .filter_map(|id| packages.get(id))
        .filter(|package| !package["source"].is_null())
        .filter_map(|package| {
            Some((
                package["name"].as_str()?.to_owned(),
                package["version"].as_str()?.to_owned(),
            ))
        })
        .collect()
}

/// The packages `node` uses as build dependencies.
fn build_dependencies(node: &Value) -> impl Iterator<Item = &str> {
    list(&node["deps"])
        .filter(|dep| list(&dep["dep_kinds"]).any(|kind| kind["kind"] == "build"))
        .filter_map(|dep| dep["pkg"].as_str())
}

fn has_target(package: &Value, kind: &str) -> bool {
    list(&package["targets"]).any(|target| list(&target["kind"]).any(|each| each == kind))
}

/// The items of a JSON array, or none.
fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

/// The crates in `text`, skipping blank lines and `#` comments; every line
/// must say what the crate's build-time code does.
fn listed(text: &str) -> Result<BTreeSet<Crate>> {
    let mut crates = BTreeSet::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let entry = entry(line)
            .ok_or_else(|| format!("{LIST}: expected `name version: why`, found `{line}`"))?;
        if !crates.insert(entry) {
            return Err(format!("{LIST}: `{line}` is listed twice").into());
        }
    }
    Ok(crates)
}

/// The crate of one `name version: why` line, if it has that shape.
fn entry(line: &str) -> Option<Crate> {
    let (id, why) = line.split_once(':')?;
    let words: Vec<&str> = id.split_whitespace().collect();
    let [name, version] = words[..] else {
        return None;
    };
    (!why.trim().is_empty()).then(|| (name.to_owned(), version.to_owned()))
}

fn differences(found: &BTreeSet<Crate>, listed: &BTreeSet<Crate>) -> Vec<String> {
    let missing = found.difference(listed).map(|(name, version)| {
        format!("{name} {version} runs code while building and is not listed")
    });
    let stale = listed
        .difference(found)
        .map(|(name, version)| format!("{name} {version} is listed but no lock file has it"));
    missing.chain(stale).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crates(list: &[(&str, &str)]) -> BTreeSet<Crate> {
        list.iter()
            .map(|&(name, version)| (name.to_owned(), version.to_owned()))
            .collect()
    }

    #[test]
    fn finds_what_runs_on_the_host_from_outside_only() {
        let package = |name: &str, source: Option<&str>, kind: &str| {
            serde_json::json!({"id": name, "name": name, "version": "1.0.0", "source": source,
                               "targets": [{"kind": [kind]}]})
        };
        let dep = |name: &str, kind: Option<&str>| serde_json::json!({"pkg": name, "dep_kinds": [{"kind": kind}]});
        let metadata = serde_json::json!({
            "packages": [
                package("plain", Some("registry"), "lib"),
                package("script", Some("registry"), "custom-build"),
                package("derive", Some("registry"), "proc-macro"),
                package("parser", Some("registry"), "lib"),
                package("compiler", Some("registry"), "lib"),
                package("ours", None, "custom-build"),
            ],
            "resolve": {"nodes": [
                {"id": "ours", "deps": [dep("plain", None), dep("compiler", Some("build")), dep("derive", None)]},
                {"id": "derive", "deps": [dep("parser", None)]},
                {"id": "script", "deps": [dep("plain", None)]},
            ]},
        });
        let found: Vec<String> = runs_at_build_time(&metadata)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(found, ["compiler", "derive", "parser", "script"]);
    }

    #[test]
    fn a_new_build_script_or_a_stale_line_fails() -> Result {
        let listed = listed("# comment\n\nscript 1.0.0: probes the compiler\nold 0.1.0: gone\n")?;
        let found = crates(&[("script", "1.0.0"), ("new", "3.0.0")]);
        assert_eq!(
            differences(&found, &listed),
            [
                "new 3.0.0 runs code while building and is not listed",
                "old 0.1.0 is listed but no lock file has it",
            ]
        );
        assert!(differences(&found, &found).is_empty());
        Ok(())
    }

    #[test]
    fn a_line_needs_one_version_and_a_reason_and_appears_once() {
        for bad in [
            "script 1.0.0",
            "script 1.0.0:",
            "script: why",
            "script 1.0.0 2.0.0: why",
            "a 1.0.0: x\na 1.0.0: y",
        ] {
            assert!(listed(bad).is_err(), "{bad}");
        }
    }
}
