//! The crates.io dependencies the system's packages use directly stay on
//! their latest stable release: a dependency fails once a stable release
//! newer than the locked one has been out for more than `GRACE_DAYS`. Run
//! weekly, as it needs the network.
//!
//! A crate the project decided to keep below some version is listed in
//! `HOLDS`, with the day the decision is reviewed. Until then releases at or
//! above that version do not count; on that day the check fails until the
//! hold is renewed or removed, and a hold that no longer holds anything back
//! fails too, so the list never keeps a stale line.

use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime};

use serde_json::Value;

use crate::Result;

/// How long a newer stable release may wait before the lag fails.
const GRACE_DAYS: u64 = 30;
/// crates.io asks automated clients for at most one request a second and a
/// user agent that says who they are.
pub(crate) const PAUSE: Duration = Duration::from_secs(1);
const USER_AGENT: &str = "adkos-xtask (https://github.com/adkosdev/adkos)";
/// A host tool, not a package of the system.
const TOOLS: &[&str] = &["xtask"];

/// A release of a crate: its version and the day it was published.
#[derive(Debug, PartialEq, Eq)]
struct Release {
    version: Version,
    day: u64,
}

/// A stable version, `major.minor.patch`.
type Version = (u64, u64, u64);

pub(crate) const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
/// The crates kept below a version on purpose, one per line:
/// `name below 1.2.3 until 2027-03-01: reason`.
const HOLDS: &str = "supply-chain/held-back.txt";
/// The furthest a hold's review day may be, so that every hold is looked at
/// again at least once a year.
const MAX_HOLD_DAYS: u64 = 366;

/// A crate kept below `below` until the day `until`, when the decision is
/// reviewed.
#[derive(Debug, PartialEq, Eq)]
struct Hold {
    name: String,
    below: Version,
    until: u64,
}

pub fn check() -> Result {
    let today = days_since_epoch(SystemTime::now())?;
    let holds = holds(&std::fs::read_to_string(
        crate::build::workspace().join(HOLDS),
    )?)?;
    let dependencies = direct_dependencies()?;
    let mut behind = hold_problems(&holds, &dependencies, today);
    for (index, (name, locked)) in dependencies.into_iter().enumerate() {
        if index > 0 {
            thread::sleep(PAUSE);
        }
        let hold = holds.iter().find(|hold| hold.name == name);
        if let Some((latest, days)) = lag(releases(&name)?, locked, hold, today) {
            behind.push(format!(
                "{name} {} is behind {} by {days} days",
                shown(locked),
                shown(latest)
            ));
        }
    }
    if behind.is_empty() {
        println!("outdated: every direct dependency is on its latest stable release");
        return Ok(());
    }
    Err(format!(
        "dependencies behind their latest stable release:\n  {}",
        behind.join("\n  ")
    )
    .into())
}

/// The newest release that counts and how many days the first newer one has
/// been out, when that is more than `GRACE_DAYS`; releases at or above a
/// hold's version do not count.
fn lag(
    mut releases: Vec<Release>,
    locked: Version,
    hold: Option<&Hold>,
    today: u64,
) -> Option<(Version, u64)> {
    if let Some(hold) = hold {
        releases.retain(|release| release.version < hold.below);
    }
    let days = today.saturating_sub(first_newer(&releases, locked)?.day);
    let latest = releases.iter().map(|release| release.version).max()?;
    (days > GRACE_DAYS).then_some((latest, days))
}

/// The crates.io packages the workspace's packages, other than `TOOLS`,
/// use as normal dependencies, each with its locked version.
fn direct_dependencies() -> Result<Vec<(String, Version)>> {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--locked"])
        .output()?;
    if !output.status.success() {
        return Err(format!("cargo metadata failed with {}", output.status).into());
    }
    let metadata: Value = serde_json::from_slice(&output.stdout)?;
    Ok(registry_dependencies(&metadata))
}

/// [`direct_dependencies`] read from the output of `cargo metadata`.
fn registry_dependencies(metadata: &Value) -> Vec<(String, Version)> {
    let packages = list(&metadata["packages"]);
    let package = |id: &Value| packages.iter().find(|package| package["id"] == *id);
    let members = list(&metadata["workspace_members"]);
    let mut found = Vec::new();
    for node in list(&metadata["resolve"]["nodes"]) {
        let is_system = members.contains(&node["id"])
            && package(&node["id"])
                .is_some_and(|member| !TOOLS.iter().any(|tool| member["name"] == *tool));
        if !is_system {
            continue;
        }
        for dependency in list(&node["deps"]) {
            let normal = list(&dependency["dep_kinds"])
                .iter()
                .any(|kind| kind["kind"].is_null());
            let Some(used) = package(&dependency["pkg"]) else {
                continue;
            };
            let from_registry = used["source"] == CRATES_IO;
            let name = used["name"].as_str().unwrap_or_default().to_owned();
            if let (true, true, Some(version)) = (
                normal,
                from_registry,
                used["version"].as_str().and_then(version),
            ) {
                found.push((name, version));
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The holds in the text of [`HOLDS`]; blank lines and lines starting with
/// `#` are skipped, and a crate may be held only once.
fn holds(text: &str) -> Result<Vec<Hold>> {
    let mut holds: Vec<Hold> = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let Some(hold) = hold(line) else {
            return Err(format!(
                "{HOLDS}: not `name below 1.2.3 until 2027-03-01: reason`: {line}"
            )
            .into());
        };
        if holds.iter().any(|held| held.name == hold.name) {
            return Err(format!("{HOLDS}: {} is held more than once", hold.name).into());
        }
        holds.push(hold);
    }
    Ok(holds)
}

/// One line of [`HOLDS`]; `None` unless it is exactly
/// `name below <version> until <YYYY-MM-DD>: <reason>`.
fn hold(line: &str) -> Option<Hold> {
    let (rule, reason) = line.split_once(':')?;
    let [name, "below", below, "until", until] = rule.split_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    if reason.trim().is_empty() || until.len() != 10 {
        return None;
    }
    Some(Hold {
        name: name.to_owned(),
        below: version(below)?,
        until: day(until)?,
    })
}

/// Holds whose review day came, and holds that keep nothing back: their
/// crate is no direct dependency, or its locked version already reached
/// the held one.
fn hold_problems(holds: &[Hold], dependencies: &[(String, Version)], today: u64) -> Vec<String> {
    let mut problems = Vec::new();
    for hold in holds {
        let locked = dependencies
            .iter()
            .find(|(name, _)| *name == hold.name)
            .map(|&(_, version)| version);
        match locked {
            None => problems.push(format!(
                "{} is held back but is no direct dependency: remove it from {HOLDS}",
                hold.name
            )),
            Some(locked) if locked >= hold.below => problems.push(format!(
                "{} {} already reached the held {}: remove it from {HOLDS}",
                hold.name,
                shown(locked),
                shown(hold.below)
            )),
            Some(_) if hold.until > today.saturating_add(MAX_HOLD_DAYS) => problems.push(format!(
                "the hold on {} is reviewed more than a year ahead: set a review day in {HOLDS} within {MAX_HOLD_DAYS} days",
                hold.name
            )),
            Some(_) if today >= hold.until => problems.push(format!(
                "the hold on {} below {} is due for review: renew or remove it in {HOLDS}",
                hold.name,
                shown(hold.below)
            )),
            Some(_) => {}
        }
    }
    problems
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

/// The stable, unyanked releases of `name` on crates.io.
fn releases(name: &str) -> Result<Vec<Release>> {
    Ok(stable_releases(&crates_io(name)?))
}

/// The crates.io API's answer for `path`, such as `serde` or `serde/1.0.0`.
pub(crate) fn crates_io(path: &str) -> Result<Value> {
    let url = format!("https://crates.io/api/v1/crates/{path}");
    let output = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--retry",
            "3",
            "--max-time",
            "30",
        ])
        .args(["--user-agent", USER_AGENT, &url])
        .output()
        .map_err(|error| format!("curl: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "could not read {url}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// The stable, unyanked releases in a crates.io answer for one crate.
fn stable_releases(answer: &Value) -> Vec<Release> {
    list(&answer["versions"])
        .iter()
        .filter(|release| release["yanked"] == false)
        .filter_map(|release| {
            Some(Release {
                version: version(release["num"].as_str()?)?,
                day: day(release["created_at"].as_str()?)?,
            })
        })
        .collect()
}

/// The earliest release newer than `locked`: the lag counts from it.
fn first_newer(releases: &[Release], locked: Version) -> Option<&Release> {
    releases
        .iter()
        .filter(|release| release.version > locked)
        .min_by_key(|release| release.day)
}

/// A semantic version without its build metadata; `None` for a prerelease
/// or anything that is not a version.
fn version(text: &str) -> Option<Version> {
    let version = semver::Version::parse(text).ok()?;
    version
        .pre
        .is_empty()
        .then_some((version.major, version.minor, version.patch))
}

fn shown((major, minor, patch): Version) -> String {
    format!("{major}.{minor}.{patch}")
}

/// The day of an RFC 3339 time such as `2026-11-30T12:00:00Z`, or of a
/// date such as `2026-11-30`, counted from 1970-01-01.
pub(crate) fn day(time: &str) -> Option<u64> {
    let date = time.get(..10)?.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        date[range].iter().try_fold(0, |number, &byte| {
            byte.is_ascii_digit()
                .then(|| number * 10 + u64::from(byte - b'0'))
        })
    };
    if date[4] != b'-' || date[7] != b'-' {
        return None;
    }
    days_from_civil(digits(0..4)?, digits(5..7)?, digits(8..10)?)
}

/// Days from 1970-01-01 to a date of the Gregorian calendar, by Howard
/// Hinnant's `days_from_civil`.
fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) || year < 1970 {
        return None;
    }
    let year = if month <= 2 { year - 1 } else { year };
    let era = year / 400;
    let year_of_era = year - era * 400;
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    (era * 146_097 + day_of_era).checked_sub(719_468)
}

fn days_since_epoch(now: SystemTime) -> Result<u64> {
    Ok(now.duration_since(SystemTime::UNIX_EPOCH)?.as_secs() / 86_400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_stable_releases_only() {
        assert_eq!(version("0.10.9"), Some((0, 10, 9)));
        assert_eq!(version("1.2.3+build.5"), Some((1, 2, 3)));
        for text in ["1.0.0-rc.1", "1.0", "1.0.0.1", "x.1.2", ""] {
            assert_eq!(version(text), None, "{text}");
        }
    }

    #[test]
    fn days_count_from_the_epoch() {
        assert_eq!(day("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(day("2000-03-01T00:00:00Z"), Some(11_017));
        assert_eq!(day("2026-12-12T08:30:00.123+00:00"), Some(20_799));
        assert_eq!(
            days_since_epoch(SystemTime::UNIX_EPOCH + Duration::from_hours(72)).ok(),
            Some(3)
        );
        for bad in ["2026-13-01", "2026-00-10", "1969-12-31", "2026-12"] {
            assert_eq!(day(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_lag_counts_from_the_first_newer_stable_release() {
        let answer = serde_json::json!({ "versions": [
            { "num": "0.11.3", "created_at": "2026-11-30T00:00:00Z", "yanked": false },
            { "num": "0.11.0", "created_at": "2026-03-01T00:00:00Z", "yanked": false },
            { "num": "0.11.1", "created_at": "2026-02-01T00:00:00Z", "yanked": true },
            { "num": "0.12.0-pre.1", "created_at": "2026-01-01T00:00:00Z", "yanked": false },
            { "num": "0.10.9", "created_at": "2025-05-01T00:00:00Z", "yanked": false },
        ]});
        let releases = stable_releases(&answer);
        assert_eq!(releases.len(), 3);
        let first = first_newer(&releases, (0, 10, 9));
        assert_eq!(first.map(|release| release.version), Some((0, 11, 0)));
        assert_eq!(first_newer(&releases, (0, 11, 3)), None);
    }

    #[test]
    fn holds_keep_a_crate_back_until_their_review_day_and_never_go_stale() {
        let holds = holds(
            "# kept back on purpose\n\ned25519-dalek below 3.0.0 until 2027-03-01: no accepted audit\n",
        )
        .unwrap();
        let review = day("2027-03-01T00:00:00Z").unwrap();
        assert_eq!(
            holds,
            [Hold {
                name: "ed25519-dalek".to_owned(),
                below: (3, 0, 0),
                until: review
            }]
        );
        let locked = [("ed25519-dalek".to_owned(), (2, 2, 0))];
        assert!(hold_problems(&holds, &locked, review - 1).is_empty());
        assert_eq!(hold_problems(&holds, &locked, review).len(), 1);
        assert_eq!(
            hold_problems(&holds, &[("ed25519-dalek".to_owned(), (3, 0, 0))], 0).len(),
            1
        );
        assert_eq!(hold_problems(&holds, &[], 0).len(), 1);
        assert_eq!(
            hold_problems(&holds, &locked, review - MAX_HOLD_DAYS - 1).len(),
            1
        );
        assert!(hold_problems(&holds, &locked, review - MAX_HOLD_DAYS).is_empty());
        for bad in [
            "sha2 below 0.11.0 until 2027-03-01",
            "sha2 below 0.11.0 until 2027-03-01:  ",
            "sha2 below 0.11 until 2027-03-01: reason",
            "sha2 above 0.11.0 until 2027-03-01: reason",
            "sha2 below 0.11.0 until 2027-3-1: reason",
            "sha2 below 0.11.0 until 2027-03-01 extra: reason",
        ] {
            assert!(super::holds(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_holds_in_the_repository_parse() {
        let text = std::fs::read_to_string(crate::build::workspace().join(HOLDS)).unwrap();
        assert!(!holds(&text).unwrap().is_empty());
    }

    /// Asked on the day before the first review, so that only a change to the
    /// holds or to a dependency makes it fail, and not the calendar.
    #[test]
    fn every_hold_in_the_repository_keeps_something_back() -> Result {
        let holds = holds(&std::fs::read_to_string(
            crate::build::workspace().join(HOLDS),
        )?)?;
        let Some(first_review) = holds.iter().map(|hold| hold.until).min() else {
            return Ok(());
        };
        let problems = hold_problems(&holds, &direct_dependencies()?, first_review - 1);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        Ok(())
    }

    #[test]
    fn only_the_systems_normal_registry_dependencies_count() {
        let metadata = serde_json::json!({
            "packages": [
                { "id": "core", "name": "adkos-core", "source": null, "version": "0.1.0" },
                { "id": "xtask", "name": "xtask", "source": null, "version": "0.1.0" },
                { "id": "sha2", "name": "sha2", "source": "registry+https://github.com/rust-lang/crates.io-index", "version": "0.10.9" },
                { "id": "proptest", "name": "proptest", "source": "registry+https://github.com/rust-lang/crates.io-index", "version": "1.5.0" },
                { "id": "tool", "name": "tool", "source": "registry+https://github.com/rust-lang/crates.io-index", "version": "2.0.0" },
                { "id": "local", "name": "local", "source": null, "version": "0.1.0" },
            ],
            "workspace_members": ["core", "xtask"],
            "resolve": { "nodes": [
                { "id": "core", "deps": [
                    { "pkg": "sha2", "dep_kinds": [{ "kind": null }] },
                    { "pkg": "proptest", "dep_kinds": [{ "kind": "dev" }] },
                    { "pkg": "local", "dep_kinds": [{ "kind": null }] },
                ]},
                { "id": "xtask", "deps": [{ "pkg": "tool", "dep_kinds": [{ "kind": null }] }] },
            ]},
        });
        assert_eq!(
            registry_dependencies(&metadata),
            [("sha2".to_owned(), (0, 10, 9))]
        );
    }

    #[test]
    fn holds_refuse_impossible_days_and_a_second_hold_on_a_crate() {
        for bad in [
            "sha2 below 0.11.0 until 2027-02-31: reason",
            "sha2 below 0.11.0 until 2027-+3-01: reason",
            "sha2 below 0.11.0 until 2027-03-01: a\nsha2 below 0.12.0 until 2028-03-01: b",
        ] {
            assert!(super::holds(bad).is_err(), "{bad}");
        }
        assert_eq!(day("2028-02-29"), day("2028-03-01").map(|day| day - 1));
        assert_eq!(day("2027-02-29"), None);
    }

    #[test]
    fn a_hold_hides_only_the_releases_at_or_above_its_version() {
        let release = |version, day| Release { version, day };
        let releases = || vec![release((2, 3, 0), 100), release((3, 0, 0), 50)];
        let hold = Hold {
            name: "ed25519-dalek".to_owned(),
            below: (3, 0, 0),
            until: 1_000,
        };
        assert_eq!(
            lag(releases(), (2, 2, 0), None, 200),
            Some(((3, 0, 0), 150))
        );
        assert_eq!(
            lag(releases(), (2, 2, 0), Some(&hold), 200),
            Some(((2, 3, 0), 100))
        );
        assert_eq!(lag(releases(), (2, 3, 0), Some(&hold), 200), None);
        assert_eq!(lag(releases(), (2, 2, 0), Some(&hold), 130), None);
        assert_eq!(
            lag(releases(), (2, 2, 0), Some(&hold), 131),
            Some(((2, 3, 0), 31))
        );
    }
}
