//! The workspace packages a change reaches: those holding a changed file,
//! and every package that depends on one of them, directly or not. A
//! change to a file every build reads (the lock file, the toolchain, the
//! Cargo configuration) reaches every package. A file belongs to the
//! package whose directory holds it: a package that reads a file outside
//! its directory (`include_bytes!`, `#[path]`, a build script) would need
//! that file listed in `EVERY_PACKAGE`.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::{Result, build};

/// Files outside any package that change how every package builds or runs
/// its tests; a path ending in `/` stands for everything under it.
const EVERY_PACKAGE: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    ".config/",
    ".github/actions/",
    ".github/workflows/ci-full.yml",
    "xtask/src/build.rs",
    "xtask/src/kani.rs",
    "xtask/src/miri.rs",
    "xtask/src/touched.rs",
];

/// A workspace package: its name, its directory relative to the
/// workspace, and the names of the workspace packages it depends on.
#[derive(Debug)]
struct Package {
    name: String,
    directory: String,
    dependencies: Vec<String>,
}

/// The packages of `among` that the changes from `since` to `HEAD` reach.
pub fn packages<'a>(since: &str, among: &[&'a str]) -> Result<Vec<&'a str>> {
    let changed = changed_files(since)?;
    let reached = reached(&changed, &workspace_packages()?);
    Ok(among
        .iter()
        .copied()
        .filter(|name| reached.contains(*name))
        .collect())
}

/// The packages of `among` whose own files the changes from `since` to
/// `HEAD` touch.
pub fn changed<'a>(since: &str, among: &[&'a str]) -> Result<Vec<&'a str>> {
    let owners = owners(&changed_files(since)?, &workspace_packages()?);
    Ok(among
        .iter()
        .copied()
        .filter(|name| owners.contains(*name))
        .collect())
}

fn changed_files(since: &str) -> Result<Vec<String>> {
    let output = std::process::Command::new("git")
        .current_dir(build::workspace())
        .args([
            "diff",
            "-z",
            "--name-only",
            "--no-renames",
            "--end-of-options",
        ])
        .args([since, "HEAD", "--"])
        .output()?;
    if !output.status.success() {
        return Err(format!("git diff {since} HEAD failed with {}", output.status).into());
    }
    Ok(String::from_utf8(output.stdout)?
        .split_terminator('\0')
        .map(str::to_owned)
        .collect())
}

fn workspace_packages() -> Result<Vec<Package>> {
    let output = build::cargo()
        .current_dir(build::workspace())
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
        .output()?;
    if !output.status.success() {
        return Err(format!("cargo metadata failed with {}", output.status).into());
    }
    let metadata: Value = serde_json::from_slice(&output.stdout)?;
    let root = metadata["workspace_root"]
        .as_str()
        .ok_or("cargo metadata has no workspace_root")?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata has no packages")?;
    packages
        .iter()
        .map(|package| package_of(package, root))
        .collect()
}

fn package_of(package: &Value, root: &str) -> Result<Package> {
    let name = package["name"].as_str().ok_or("a package without a name")?;
    let manifest = package["manifest_path"]
        .as_str()
        .ok_or_else(|| format!("{name} has no manifest_path"))?;
    let directory = manifest
        .strip_prefix(root)
        .and_then(|path| path.strip_suffix("Cargo.toml"))
        .map(|path| path.trim_matches('/').to_owned())
        .ok_or_else(|| format!("{name}: {manifest} is not a Cargo.toml under {root}"))?;
    let dependencies = package["dependencies"]
        .as_array()
        .ok_or_else(|| format!("{name} has no dependencies list"))?
        .iter()
        .filter(|dependency| dependency["path"].is_string())
        .filter_map(|dependency| dependency["name"].as_str().map(str::to_owned))
        .collect();
    Ok(Package {
        name: name.to_owned(),
        directory,
        dependencies,
    })
}

/// The names of the packages that hold the changed files.
fn owners(changed: &[String], packages: &[Package]) -> BTreeSet<String> {
    changed
        .iter()
        .filter_map(|file| owner(file, packages))
        .collect()
}

/// The names of the packages the changed files reach.
fn reached(changed: &[String], packages: &[Package]) -> BTreeSet<String> {
    let every = changed.iter().any(|file| {
        EVERY_PACKAGE
            .iter()
            .any(|shared| file == shared || (shared.ends_with('/') && file.starts_with(shared)))
    });
    if every {
        return packages
            .iter()
            .map(|package| package.name.clone())
            .collect();
    }
    let mut reached = owners(changed, packages);
    loop {
        let dependents: Vec<String> = packages
            .iter()
            .filter(|package| !reached.contains(&package.name))
            .filter(|package| {
                package
                    .dependencies
                    .iter()
                    .any(|name| reached.contains(name))
            })
            .map(|package| package.name.clone())
            .collect();
        if dependents.is_empty() {
            return reached;
        }
        reached.extend(dependents);
    }
}

/// The package whose directory holds `file`, the innermost one if they
/// nest.
fn owner(file: &str, packages: &[Package]) -> Option<String> {
    packages
        .iter()
        .filter(|package| {
            package.directory.is_empty()
                || file
                    .strip_prefix(&package.directory)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|package| package.directory.len())
        .map(|package| package.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, directory: &str, dependencies: &[&str]) -> Package {
        Package {
            name: name.to_owned(),
            directory: directory.to_owned(),
            dependencies: dependencies.iter().map(|&name| name.to_owned()).collect(),
        }
    }

    fn workspace() -> Vec<Package> {
        vec![
            package("wire", "libs/wire", &[]),
            package("wire-derive", "libs/wire/derive", &[]),
            package("protocols", "libs/protocols", &["wire"]),
            package("kernel", "kernel", &["protocols"]),
            package("fs", "libs/fs", &[]),
        ]
    }

    fn reached_by(files: &[&str]) -> Vec<String> {
        let changed: Vec<String> = files.iter().map(|&file| file.to_owned()).collect();
        reached(&changed, &workspace()).into_iter().collect()
    }

    #[test]
    fn a_change_reaches_its_package_and_every_dependent() {
        assert_eq!(
            reached_by(&["libs/wire/src/lib.rs"]),
            ["kernel", "protocols", "wire"]
        );
        assert_eq!(reached_by(&["libs/fs/tests/a.rs"]), ["fs"]);
    }

    #[test]
    fn a_changed_file_has_only_its_package_as_owner() {
        let changed = ["libs/fs/src/lib.rs", "Cargo.toml"].map(str::to_owned);
        assert_eq!(owners(&changed, &workspace()), ["fs".to_owned()].into());
    }

    #[test]
    fn the_innermost_package_owns_a_file() {
        assert_eq!(
            reached_by(&["libs/wire/derive/src/lib.rs"]),
            ["wire-derive"]
        );
        assert_eq!(reached_by(&["libs/wirex/src/lib.rs"]), Vec::<String>::new());
    }

    #[test]
    fn files_of_no_package_reach_none_unless_every_build_reads_them() {
        assert_eq!(
            reached_by(&[
                "docs/a.md",
                ".github/workflows/ci-fast.yml",
                ".cargo/mutants.toml"
            ])
            .len(),
            0
        );
        for shared in [
            "Cargo.toml",
            "Cargo.lock",
            ".cargo/config.toml",
            ".config/nextest.toml",
            "xtask/src/miri.rs",
        ] {
            assert_eq!(reached_by(&[shared]).len(), 5, "{shared}");
        }
        assert_eq!(reached_by(&["libs/fs/Cargo.toml"]), ["fs"]);
    }

    #[test]
    fn a_package_reads_from_cargo_metadata() -> Result {
        let entry = serde_json::json!({
            "name": "adkos-protocols",
            "manifest_path": "/w/libs/protocols/Cargo.toml",
            "dependencies": [
                {"name": "adkos-wire", "path": "/w/libs/wire"},
                {"name": "serde", "source": "registry+https://github.com/rust-lang/crates.io-index"},
            ],
        });
        let package = package_of(&entry, "/w")?;
        assert_eq!(package.directory, "libs/protocols");
        assert_eq!(package.dependencies, ["adkos-wire"]);
        assert!(package_of(&entry, "/elsewhere").is_err());
        Ok(())
    }

    #[test]
    fn the_workspace_graph_reaches_through_dependents() -> Result {
        let packages = workspace_packages()?;
        let reached = |file: &str| reached(&[file.to_owned()], &packages);
        let from_bytes = reached("libs/bytes/src/lib.rs");
        for dependent in ["adkos-bytes", "adkos-abi", "adkos-kernel"] {
            assert!(from_bytes.contains(dependent), "{dependent}");
        }
        assert!(!reached("boot/src/main.rs").contains("adkos-kernel"));
        Ok(())
    }
}
