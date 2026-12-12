//! Every external crate whose code runs on the build host, a build script or
//! a procedural macro, is listed at its exact version in `LIST`, so a new one
//! cannot arrive unseen in a lock file update.

use std::collections::BTreeSet;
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

/// The packages from outside the repository (those with a `source`) that
/// have a build script or are a procedural macro.
fn runs_at_build_time(metadata: &Value) -> BTreeSet<Crate> {
    let packages = metadata["packages"].as_array().into_iter().flatten();
    packages
        .filter(|package| !package["source"].is_null())
        .filter(|package| {
            let kinds = package["targets"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|target| {
                    target["kind"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                });
            kinds
                .into_iter()
                .any(|kind| kind == "custom-build" || kind == "proc-macro")
        })
        .filter_map(|package| {
            Some((
                package["name"].as_str()?.to_owned(),
                package["version"].as_str()?.to_owned(),
            ))
        })
        .collect()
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
        let entry = line.split_once(':').and_then(|(id, why)| {
            let mut words = id.split_whitespace();
            match (
                words.next(),
                words.next(),
                words.next(),
                why.trim().is_empty(),
            ) {
                (Some(name), Some(version), None, false) => {
                    Some((name.to_owned(), version.to_owned()))
                }
                _ => None,
            }
        });
        let entry =
            entry.ok_or_else(|| format!("{LIST}: expected `name version: why`, found `{line}`"))?;
        if !crates.insert(entry) {
            return Err(format!("{LIST}: `{line}` is listed twice").into());
        }
    }
    Ok(crates)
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
    fn finds_build_scripts_and_macros_from_outside_only() {
        let metadata = serde_json::json!({"packages": [
            {"name": "plain", "version": "1.0.0", "source": "registry", "targets": [{"kind": ["lib"]}]},
            {"name": "script", "version": "1.0.0", "source": "registry",
             "targets": [{"kind": ["lib"]}, {"kind": ["custom-build"]}]},
            {"name": "derive", "version": "2.0.0", "source": "registry", "targets": [{"kind": ["proc-macro"]}]},
            {"name": "ours", "version": "0.1.0", "source": null, "targets": [{"kind": ["custom-build"]}]},
        ]});
        assert_eq!(
            runs_at_build_time(&metadata),
            crates(&[("derive", "2.0.0"), ("script", "1.0.0")])
        );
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
