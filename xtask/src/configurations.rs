//! Every configuration the workspace compiles is linted too. Each `cfg` that
//! the root `Cargo.toml` declares in `check-cfg` is set by a lint pass of
//! `cargo xtask lint`, in its own flags or in `.cargo/config.toml`, or is
//! listed in [`UNLINTED_CFGS`] with the reason; and each crate of the
//! workspace is in a lint pass, a host package with all its features and a
//! target package with and without them. Which crates a pass that sets a
//! `cfg` builds is not checked.

use std::fs;
use std::path::Path;

use crate::{Result, build};

const MANIFEST: &str = "Cargo.toml";
const CARGO_CONFIG: &str = ".cargo/config.toml";

/// `cfg`s that no lint pass sets, and why.
const UNLINTED_CFGS: [(&str, &str); 1] = [(
    "kani",
    "Kani's proofs need the kani crate, which only Kani provides; `cargo xtask kani` compiles them in ci-full, and they never ship",
)];

pub fn check(workspace: &Path) -> Result {
    let manifest = fs::read_to_string(workspace.join(MANIFEST))?;
    let flags = [
        build::KASAN_LINT_FLAGS.to_owned(),
        fs::read_to_string(workspace.join(CARGO_CONFIG))?,
    ]
    .join("\n");
    let mut problems: Vec<String> = unlinted_cfgs(&manifest, &flags)?
        .into_iter()
        .map(|cfg| format!("cfg({cfg}) is declared in {MANIFEST}, but no lint pass sets it"))
        .collect();
    for member in members(&manifest)? {
        let package = package_name(&fs::read_to_string(workspace.join(member).join(MANIFEST))?)?;
        if !linted(&package) {
            problems.push(format!("{member} ({package}) is in no lint pass"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n").into())
    }
}

fn linted(package: &str) -> bool {
    build::HOST_PACKAGES.contains(&package)
        || build::TARGET_PACKAGES
            .iter()
            .any(|(target_package, _)| *target_package == package)
}

/// The names of the `cfg`s in `manifest`'s `check-cfg` list that neither
/// `flags` set nor [`UNLINTED_CFGS`] lists.
fn unlinted_cfgs<'m>(manifest: &'m str, flags: &str) -> Result<Vec<&'m str>> {
    Ok(list(manifest, "check-cfg")?
        .split("cfg(")
        .skip(1)
        .filter_map(|cfg| cfg.split([')', ',']).next())
        .filter(|name| !UNLINTED_CFGS.iter().any(|(unlinted, _)| unlinted == name))
        .filter(|name| !sets_cfg(flags, name))
        .collect())
}

/// Whether `flags`, as `RUSTFLAGS` or a config's `rustflags` lists, set
/// `cfg`, with or without a value; lines that are comments do not count.
fn sets_cfg(flags: &str, cfg: &str) -> bool {
    let words: Vec<&str> = flags
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .flat_map(|line| line.split(|c: char| c.is_whitespace() || "\"',[]".contains(c)))
        .filter(|word| !word.is_empty())
        .collect();
    words.windows(2).any(|pair| {
        matches!(pair, [flag, name] if *flag == "--cfg" && name.split('=').next() == Some(cfg))
    })
}

/// The paths in the workspace's `members` list.
fn members(manifest: &str) -> Result<Vec<&str>> {
    let members: Vec<&str> = list(manifest, "members")?
        .split('"')
        .skip(1)
        .step_by(2)
        .collect();
    if members.is_empty() {
        return Err(format!("{MANIFEST} lists no members").into());
    }
    Ok(members)
}

/// The text between `key = [` and the next `]`, across lines.
fn list<'m>(manifest: &'m str, key: &str) -> Result<&'m str> {
    let open = format!("{key} = [");
    manifest
        .split_once(open.as_str())
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(list, _)| list)
        .ok_or_else(|| format!("{MANIFEST} has no `{key}` list").into())
}

/// The `name` of the `[package]` in a crate's manifest.
fn package_name(manifest: &str) -> Result<String> {
    manifest
        .split_once("[package]")
        .and_then(|(_, package)| {
            package
                .lines()
                .take_while(|line| !line.starts_with("[["))
                .find_map(|line| line.strip_prefix("name = "))
        })
        .map(|name| name.trim_matches('"').to_owned())
        .ok_or_else(|| "a crate's manifest names no package".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = concat!(
        "members = [\n  \"core\",\n  \"libs/abi\",\n]\n",
        "unexpected_cfgs = { level = \"deny\", check-cfg = [\n  \"cfg(kani)\",\n  \"cfg(kasan)\",\n",
        "  'cfg(chacha20_backend, values(\"soft\"))',\n] }\n",
    );

    #[test]
    fn a_cfg_no_pass_sets_is_reported() {
        assert_eq!(
            unlinted_cfgs(ROOT, "--cfg kasan").unwrap(),
            ["chacha20_backend"]
        );
        assert_eq!(
            unlinted_cfgs(ROOT, "rustflags = [\"--cfg\", 'chacha20_backend=\"soft\"']").unwrap(),
            ["kasan"]
        );
    }

    #[test]
    fn set_and_listed_cfgs_pass() {
        let flags = "--cfg kasan --cfg chacha20_backend=\"soft\"";
        assert!(unlinted_cfgs(ROOT, flags).unwrap().is_empty());
    }

    #[test]
    fn neither_a_longer_name_nor_a_comment_sets_a_cfg() {
        assert!(!sets_cfg("--cfg kasan", "kas"));
        assert!(!sets_cfg("# rustflags = [\"--cfg\", \"kasan\"]", "kasan"));
        assert!(sets_cfg("rustflags = [\"--cfg\", \"kasan\"]", "kasan"));
    }

    #[test]
    fn reads_lists_across_lines_and_fails_without_them() {
        assert_eq!(members(ROOT).unwrap(), ["core", "libs/abi"]);
        assert!(members("members = []").is_err());
        assert!(unlinted_cfgs("[workspace]", "").is_err());
    }

    #[test]
    fn reads_the_package_name_only_from_its_section() {
        let manifest = "[lib]\nname = \"other\"\n[package]\nname = \"adkos-abi\"\n";
        assert_eq!(package_name(manifest).unwrap(), "adkos-abi");
        assert!(package_name("[lib]\nname = \"other\"\n").is_err());
    }
}
