//! A crate version enters a lock file only once it has been on crates.io for
//! `WAIT_DAYS`, the wait `global-min-publish-age` asks of Cargo's resolver,
//! so a version written into a lock by hand is held to it too. A security fix
//! may skip the wait with a line in `EXCEPTIONS` naming the `RustSec` advisory
//! it fixes. Needs git, curl and the network.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::thread;
use std::time::SystemTime;

use crate::outdated::{CRATES_IO, PAUSE, crates_io, day, days_since_epoch};
use crate::{Result, build};

const WAIT_DAYS: u64 = 7;
/// One line per crate version let in early: `name version: RUSTSEC-YYYY-NNNN`.
const EXCEPTIONS: &str = "supply-chain/cooldown-exceptions.txt";
/// Each workspace's lock file.
const LOCKS: [&str; 3] = ["Cargo.lock", "fuzz/Cargo.lock", "loom/Cargo.lock"];
const ADVISORIES: &str = "https://raw.githubusercontent.com/rustsec/advisory-db/main/crates";

/// A crate at one exact version.
type Crate = (String, String);

/// Checks every crates.io version the lock files gained since `since`, and
/// every exception still listed.
pub fn check(since: &str) -> Result {
    let base = merge_base(since)?;
    let mut added = BTreeSet::new();
    let mut locked = BTreeSet::new();
    for lock in LOCKS {
        let now = registry_packages(&std::fs::read_to_string(build::workspace().join(lock))?);
        let before =
            registry_packages(&git(&["show", &format!("{base}:{lock}")]).unwrap_or_default());
        added.extend(now.difference(&before).cloned());
        locked.extend(now);
    }
    let exceptions = exceptions(&std::fs::read_to_string(
        build::workspace().join(EXCEPTIONS),
    )?)?;
    let today = days_since_epoch(SystemTime::now())?;
    let mut problems: Vec<String> = exceptions
        .keys()
        .filter(|krate| !locked.contains(*krate))
        .map(|(name, version)| {
            format!("{name} {version} is in {EXCEPTIONS} but in no lock file; remove it")
        })
        .collect();
    let excepted = exceptions.keys().filter(|krate| locked.contains(*krate));
    let to_check: BTreeSet<&Crate> = added.iter().chain(excepted).collect();
    for (index, krate) in to_check.into_iter().enumerate() {
        if index > 0 {
            thread::sleep(PAUSE);
        }
        let age = today.saturating_sub(published(krate)?);
        problems.extend(problem(krate, age, exceptions.get(krate))?);
    }
    if problems.is_empty() {
        println!(
            "age: {} new crate versions, all at least {WAIT_DAYS} days old or excepted",
            added.len()
        );
        return Ok(());
    }
    Err(format!(
        "lock files fail the {WAIT_DAYS}-day wait:\n  {}",
        problems.join("\n  ")
    )
    .into())
}

/// What is wrong with `krate`, published `age` days ago, if anything.
fn problem(krate: &Crate, age: u64, advisory: Option<&String>) -> Result<Option<String>> {
    let (name, version) = krate;
    let young = age < WAIT_DAYS;
    Ok(match advisory {
        None if young => Some(format!(
            "{name} {version} is {age} days old; wait {WAIT_DAYS} or list it in {EXCEPTIONS}"
        )),
        Some(_) if !young => Some(format!(
            "{name} {version} has waited {WAIT_DAYS} days; remove it from {EXCEPTIONS}"
        )),
        Some(advisory) if !advisory_exists(name, advisory)? => Some(format!(
            "{name} {version}: {advisory} is not a RustSec advisory of {name}"
        )),
        _ => None,
    })
}

/// The crates.io packages of a lock file.
fn registry_packages(lock: &str) -> BTreeSet<Crate> {
    lock.split("[[package]]")
        .filter_map(|block| {
            let field = |key: &str| {
                block.lines().find_map(|line| {
                    line.strip_prefix(key)?
                        .strip_prefix(" = \"")?
                        .strip_suffix('"')
                })
            };
            (field("source")? == CRATES_IO)
                .then(|| Some((field("name")?.to_owned(), field("version")?.to_owned())))?
        })
        .collect()
}

/// The exceptions in `text`, skipping blank lines and `#` comments.
fn exceptions(text: &str) -> Result<BTreeMap<Crate, String>> {
    let mut found = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (krate, advisory) = exception(line).ok_or_else(|| {
            format!("{EXCEPTIONS}: expected `name version: RUSTSEC-YYYY-NNNN`, found `{line}`")
        })?;
        if found.insert(krate, advisory).is_some() {
            return Err(format!("{EXCEPTIONS}: `{line}` is listed twice").into());
        }
    }
    Ok(found)
}

fn exception(line: &str) -> Option<(Crate, String)> {
    let (id, advisory) = line.split_once(':')?;
    let words: Vec<&str> = id.split_whitespace().collect();
    let [name, version] = words[..] else {
        return None;
    };
    let advisory = advisory.trim();
    let digits = advisory.strip_prefix("RUSTSEC-")?;
    let well_formed = digits.len() == 9
        && digits.chars().enumerate().all(|(at, c)| {
            if at == 4 {
                c == '-'
            } else {
                c.is_ascii_digit()
            }
        });
    well_formed.then(|| ((name.to_owned(), version.to_owned()), advisory.to_owned()))
}

/// The day `krate` was published on crates.io.
fn published((name, version): &Crate) -> Result<u64> {
    let answer = crates_io(&format!("{name}/{version}"))?;
    answer["version"]["created_at"]
        .as_str()
        .and_then(day)
        .ok_or_else(|| format!("crates.io gives no date for {name} {version}").into())
}

/// Whether the `RustSec` database, which `cargo deny` reads, holds `advisory`
/// under `name`.
fn advisory_exists(name: &str, advisory: &str) -> Result<bool> {
    let status = Command::new("curl")
        .args([
            "--silent",
            "--fail",
            "--retry",
            "3",
            "--max-time",
            "30",
            "--output",
            "/dev/null",
        ])
        .arg(format!("{ADVISORIES}/{name}/{advisory}.md"))
        .status()?;
    Ok(status.success())
}

fn merge_base(since: &str) -> Result<String> {
    git(&["merge-base", "HEAD", since])
        .map(|base| base.trim().to_owned())
        .map_err(|_| format!("no merge base of HEAD and {since}; fetch it first").into())
}

fn git(args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .current_dir(build::workspace())
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(format!("git {} failed", args.join(" ")).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn krate(name: &str, version: &str) -> Crate {
        (name.to_owned(), version.to_owned())
    }

    #[test]
    fn lock_files_give_only_crates_io_packages() {
        let lock = format!(
            "version = 4\n\n[[package]]\nname = \"ours\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"ab\"\n\n\
             [[package]]\nname = \"forked\"\nversion = \"2.0.0\"\nsource = \"git+https://example.org/forked\"\n"
        );
        assert_eq!(
            registry_packages(&lock),
            BTreeSet::from([krate("serde", "1.0.0")])
        );
    }

    #[test]
    fn a_young_version_needs_an_exception_and_an_old_one_must_drop_it() -> Result {
        let young = krate("serde", "1.0.1");
        assert!(problem(&young, 2, None)?.is_some_and(|text| text.contains("2 days old")));
        assert_eq!(problem(&young, WAIT_DAYS, None)?, None);
        let advisory = "RUSTSEC-2026-0001".to_owned();
        assert!(
            problem(&young, 9, Some(&advisory))?.is_some_and(|text| text.contains("remove it"))
        );
        Ok(())
    }

    #[test]
    fn exceptions_name_one_version_and_one_advisory_once() -> Result {
        let listed = exceptions("# why\n\nserde 1.0.1: RUSTSEC-2026-0001\n")?;
        assert_eq!(
            listed.get(&krate("serde", "1.0.1")).map(String::as_str),
            Some("RUSTSEC-2026-0001")
        );
        for bad in [
            "serde 1.0.1",
            "serde: RUSTSEC-2026-0001",
            "serde 1.0.1: GHSA-xxxx",
            "serde 1.0.1: RUSTSEC-26-1",
            "serde 1.0.1: RUSTSEC-2026-0001\nserde 1.0.1: RUSTSEC-2026-0002",
        ] {
            assert!(exceptions(bad).is_err(), "{bad}");
        }
        Ok(())
    }
}
