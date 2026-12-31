//! A crate version enters a lock file only once it has been on crates.io for
//! `WAIT_DAYS`, the wait Cargo's `global-min-publish-age` applies when it
//! resolves, so a version kept in or written into a lock by hand is held to
//! it too. A security fix may skip the wait with a line in `EXCEPTIONS`
//! naming the `RustSec` advisory it fixes, and so may the release just after
//! a yanked one, since a yanked version fails `cargo deny`. Needs
//! git, curl and the network.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::thread;
use std::time::SystemTime;

use serde_json::Value;

use crate::outdated::{CRATES_IO, PAUSE, crates_io, day};
use crate::{Result, build};

/// How long a version must have been published.
const WAIT_DAYS: u64 = 7;
const DAY_SECONDS: u64 = 86_400;
/// One line per crate version let in early: `name version: RUSTSEC-YYYY-NNNN`
/// or `name version: replaces yanked <version>`.
const EXCEPTIONS: &str = "supply-chain/cooldown-exceptions.txt";
/// Each workspace's lock file.
const LOCKS: &[&str] = &["Cargo.lock", "fuzz/Cargo.lock", "loom/Cargo.lock"];
/// The `RustSec` advisory database that `cargo deny` reads, one file per
/// advisory under its crate.
const ADVISORIES: &str = "https://raw.githubusercontent.com/rustsec/advisory-db/main/crates";

/// A crate at one exact version.
type Crate = (String, String);

/// Why a version may skip the wait.
#[derive(Debug, PartialEq, Eq)]
enum Reason {
    /// It fixes this `RustSec` advisory.
    Advisory(String),
    /// It is the release just after this version of the same crate, which
    /// crates.io yanked.
    Yanked(semver::Version),
}

impl std::fmt::Display for Reason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Advisory(advisory) => formatter.write_str(advisory),
            Self::Yanked(version) => write!(formatter, "replaces yanked {version}"),
        }
    }
}

/// Checks every crates.io version the lock files gained since `since`, and
/// every exception still listed.
pub fn check(since: &str) -> Result {
    let base = merge_base(since)?;
    let mut added = BTreeSet::new();
    let mut locked = BTreeSet::new();
    for lock in LOCKS {
        let now = resolved(lock)?;
        let before =
            registry_packages(&git(&["show", &format!("{base}:{lock}")]).unwrap_or_default());
        added.extend(now.difference(&before).cloned());
        locked.extend(now);
    }
    let exceptions = exceptions(&std::fs::read_to_string(
        build::workspace().join(EXCEPTIONS),
    )?)?;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs();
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
        let age = now.saturating_sub(published(krate)?) / DAY_SECONDS;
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

/// What is wrong with `krate`, published `age` whole days ago, if anything.
fn problem(krate: &Crate, age: u64, reason: Option<&Reason>) -> Result<Option<String>> {
    let (name, version) = krate;
    let young = age < WAIT_DAYS;
    Ok(match reason {
        None if young => Some(format!(
            "{name} {version} is {age} days old; wait {WAIT_DAYS} or list it in {EXCEPTIONS}"
        )),
        Some(_) if !young => Some(format!(
            "{name} {version} has waited {WAIT_DAYS} days; remove it from {EXCEPTIONS}"
        )),
        Some(Reason::Advisory(advisory)) if !advisory_exists(name, advisory)? => Some(format!(
            "{name} {version}: {advisory} is not a RustSec advisory of {name}"
        )),
        Some(Reason::Yanked(old)) if !replaces_yanked(&crates_io(name)?, old, version) => Some(
            format!("{name} {version}: {old} is not a yanked release just before it"),
        ),
        _ => None,
    })
}

/// The crates.io packages Cargo resolves from `lock`, which fails if the lock
/// is not exactly what Cargo would write, so no entry can hide from the check.
fn resolved(lock: &str) -> Result<BTreeSet<Crate>> {
    let manifest = build::workspace().join(lock).with_file_name("Cargo.toml");
    let output = build::cargo()
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--manifest-path",
        ])
        .arg(&manifest)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata --locked failed for {lock}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let metadata: Value = serde_json::from_slice(&output.stdout)?;
    Ok(metadata["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|package| package["source"] == CRATES_IO)
        .filter_map(|package| {
            Some((
                package["name"].as_str()?.to_owned(),
                package["version"].as_str()?.to_owned(),
            ))
        })
        .collect())
}

/// The crates.io packages of a lock file, read as text: used for the base,
/// where any entry it misses only makes the check stricter.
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
fn exceptions(text: &str) -> Result<BTreeMap<Crate, Reason>> {
    let mut found = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (krate, reason) = exception(line).ok_or_else(|| {
            format!(
                "{EXCEPTIONS}: expected `name version: RUSTSEC-YYYY-NNNN` or \
                 `name version: replaces yanked <version>`, found `{line}`"
            )
        })?;
        if found.insert(krate, reason).is_some() {
            return Err(format!("{EXCEPTIONS}: `{line}` is listed twice").into());
        }
    }
    Ok(found)
}

fn exception(line: &str) -> Option<(Crate, Reason)> {
    let (id, reason) = line.split_once(':')?;
    let words: Vec<&str> = id.split_whitespace().collect();
    let [name, version] = words[..] else {
        return None;
    };
    let krate = (name.to_owned(), version.to_owned());
    let reason = reason.trim();
    if let Some(old) = reason.strip_prefix("replaces yanked ") {
        let old = semver::Version::parse(old).ok()?;
        return Some((krate, Reason::Yanked(old)));
    }
    let advisory = reason;
    let digits = advisory.strip_prefix("RUSTSEC-")?;
    let well_formed = digits.len() == 9
        && digits.chars().enumerate().all(|(at, c)| {
            if at == 4 {
                c == '-'
            } else {
                c.is_ascii_digit()
            }
        });
    well_formed.then(|| (krate, Reason::Advisory(advisory.to_owned())))
}

/// Whether, in a crate's crates.io `answer`, `old` is yanked and `new` is
/// the first release after it that is not, so that `new` is what replaces it.
fn replaces_yanked(answer: &Value, old: &semver::Version, new: &str) -> bool {
    let Ok(new) = semver::Version::parse(new) else {
        return false;
    };
    let releases: Vec<(semver::Version, bool)> = answer["versions"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|release| {
            let number = semver::Version::parse(release["num"].as_str()?).ok()?;
            Some((number, release["yanked"].as_bool()?))
        })
        .collect();
    let old_is_yanked = releases.contains(&(old.clone(), true));
    let new_is_listed = releases.contains(&(new.clone(), false));
    let nothing_between = !releases
        .iter()
        .any(|(number, yanked)| !yanked && number > old && *number < new);
    old_is_yanked && new_is_listed && *old < new && nothing_between
}

/// When `krate` was published on crates.io, in seconds since 1970.
fn published((name, version): &Crate) -> Result<u64> {
    let answer = crates_io(&format!("{name}/{version}"))?;
    answer["version"]["created_at"]
        .as_str()
        .and_then(seconds)
        .ok_or_else(|| format!("crates.io gives no time for {name} {version}").into())
}

/// The seconds since 1970 of an RFC 3339 UTC time such as
/// `2026-11-30T12:34:56.789Z`.
pub(crate) fn seconds(time: &str) -> Option<u64> {
    let clock = time.get(11..19)?;
    let mut parts = clock.split(':').map(|part| part.parse::<u64>().ok());
    let (hours, minutes, seconds) = (parts.next()??, parts.next()??, parts.next()??);
    let of_day = hours
        .checked_mul(3600)?
        .checked_add(minutes.checked_mul(60)?)?
        .checked_add(seconds)?;
    day(time)?.checked_mul(DAY_SECONDS)?.checked_add(of_day)
}

/// Whether the `RustSec` database holds `advisory` under `name`.
fn advisory_exists(name: &str, advisory: &str) -> Result<bool> {
    let url = format!("{ADVISORIES}/{name}/{advisory}.md");
    let output = Command::new("curl")
        .args([
            "--silent",
            "--retry",
            "3",
            "--max-time",
            "30",
            "--output",
            "/dev/null",
        ])
        .args(["--write-out", "%{http_code}", &url])
        .output()?;
    match String::from_utf8_lossy(&output.stdout).as_ref() {
        "200" => Ok(true),
        "404" => Ok(false),
        code => Err(format!("could not read {url}: HTTP {code}").into()),
    }
}

/// The merge base of HEAD and `since`.
pub fn merge_base(since: &str) -> Result<String> {
    git(&["merge-base", "HEAD", since])
        .map(|base| base.trim().to_owned())
        .map_err(|_| format!("no merge base of HEAD and {since}; fetch it first").into())
}

/// What `git` with `args` prints, run in the workspace.
pub fn git(args: &[&str]) -> Result<String> {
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
    fn times_count_seconds_from_1970() {
        assert_eq!(seconds("1970-01-02T00:00:01Z"), Some(DAY_SECONDS + 1));
        assert_eq!(
            seconds("2026-12-06T02:05:54.642915Z"),
            seconds("2026-12-06T00:00:00Z").map(|start| start + 7554)
        );
        assert_eq!(seconds("2026-12-06"), None);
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
        for reason in [
            Reason::Advisory("RUSTSEC-2026-0001".to_owned()),
            Reason::Yanked(semver::Version::new(1, 0, 0)),
        ] {
            assert!(
                problem(&young, 9, Some(&reason))?.is_some_and(|text| text.contains("remove it"))
            );
        }
        Ok(())
    }

    #[test]
    fn only_the_release_just_after_a_yanked_one_replaces_it() {
        let answer = serde_json::json!({ "versions": [
            { "num": "1.0.231", "yanked": false },
            { "num": "1.0.230", "yanked": false },
            { "num": "1.0.229", "yanked": true },
            { "num": "1.0.228", "yanked": false },
            { "num": "1.0.100", "yanked": true },
        ]});
        let yanked = semver::Version::new(1, 0, 229);
        assert!(replaces_yanked(&answer, &yanked, "1.0.230"));
        assert!(!replaces_yanked(&answer, &yanked, "1.0.231"));
        assert!(!replaces_yanked(&answer, &yanked, "1.0.229"));
        assert!(!replaces_yanked(&answer, &yanked, "1.0.228"));
        assert!(!replaces_yanked(
            &answer,
            &semver::Version::new(1, 0, 100),
            "1.0.230"
        ));
        assert!(!replaces_yanked(
            &answer,
            &semver::Version::new(1, 0, 228),
            "1.0.230"
        ));
        assert!(!replaces_yanked(&answer, &yanked, "1.0.232"));
    }

    #[test]
    fn exceptions_name_one_version_and_one_reason_once() -> Result {
        let listed = exceptions(
            "# why\n\nserde 1.0.1: RUSTSEC-2026-0001\nserde_core 1.0.230: replaces yanked 1.0.229\n",
        )?;
        assert_eq!(
            listed.get(&krate("serde", "1.0.1")),
            Some(&Reason::Advisory("RUSTSEC-2026-0001".to_owned()))
        );
        assert_eq!(
            listed.get(&krate("serde_core", "1.0.230")),
            Some(&Reason::Yanked(semver::Version::new(1, 0, 229)))
        );
        for bad in [
            "serde 1.0.1",
            "serde: RUSTSEC-2026-0001",
            "serde 1.0.1: GHSA-xxxx",
            "serde 1.0.1: RUSTSEC-26-1",
            "serde 1.0.1: replaces yanked ",
            "serde 1.0.1: replaces yanked 1.0.0 and more",
            "serde 1.0.1: replaces yanked x/../../evil/0.1.0",
            "serde 1.0.1: yanked 1.0.0",
            "serde 1.0.1: RUSTSEC-2026-0001\nserde 1.0.1: RUSTSEC-2026-0002",
        ] {
            assert!(exceptions(bad).is_err(), "{bad}");
        }
        Ok(())
    }
}
