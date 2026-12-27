//! `cargo xtask nightly` runs every stage, or those it is given, even after
//! one fails, and leaves a report a person reads in a minute: the machine it
//! ran on, and how each stage ended and how long it took. The workflow shows
//! the report on the page of the run. `history.tsv`, beside the report, keeps
//! the nights before this one, and the report compares the night with them.
//! Each stage starts with a line of the disk and memory left (see `room`), for
//! the night a runner does not live to report.

use std::fmt::Write as _;
use std::fs;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::{Result, build, qemu};

pub mod figures;
mod history;
mod room;

use history::{Night, StageRun};

/// A stage is slow when it takes over this many percent of its usual time.
const SLOW_PERCENT: u64 = 120;

/// A stage of the night.
pub struct Stage {
    pub name: &'static str,
    pub run: fn() -> Result,
    /// A few words on what the stage covers or left on disk, asked once it
    /// has run.
    pub details: fn() -> String,
}

/// How a stage ended.
struct Outcome {
    stage: &'static str,
    result: Result,
    took: Duration,
    details: String,
}

/// Runs each of `stages` that `names` asks for in turn, or all of them if it
/// is empty, whatever the ones before it did, and fails if one failed. The
/// report is written again after every stage, so that a night cut short still
/// leaves what it had finished. A night that ran to its last stage is added to
/// the history.
pub fn run(stages: &[Stage], names: &[String]) -> Result {
    let stages = chosen(stages, names)?;
    let machine = machine_facts();
    let directory = build::target_directory().join("nightly");
    fs::create_dir_all(&directory)?;
    let history_file = directory.join("history.tsv");
    let mut nights = history::load(&history_file)?;
    let mut outcomes = Vec::new();
    room::watch(directory.clone());
    for stage in stages {
        room::say(
            "notice",
            &format!("{} starts: {}", stage.name, room::line(&directory)),
        );
        outcomes.push(timed(stage));
        fs::write(
            directory.join("report.md"),
            render(&machine, &outcomes, &nights),
        )?;
    }
    let tonight = night(&machine, &outcomes);
    let report = render(&machine, &outcomes, &nights) + &comparison(&tonight, &nights);
    fs::write(directory.join("report.md"), &report)?;
    print!("{report}");
    nights.push(tonight);
    let saved = history::save(&history_file, &nights);
    verdict(&outcomes)?;
    Ok(saved?)
}

/// The stages that `names` asks for, in the order of `stages`, or all of them
/// if it is empty. A name that no stage has fails.
fn chosen<'a>(stages: &'a [Stage], names: &[String]) -> Result<Vec<&'a Stage>> {
    if let Some(unknown) = names
        .iter()
        .find(|name| stages.iter().all(|stage| stage.name != *name))
    {
        return Err(format!("the night has no stage `{unknown}`").into());
    }
    Ok(stages
        .iter()
        .filter(|stage| names.is_empty() || names.iter().any(|name| name == stage.name))
        .collect())
}

/// The night as the history keeps it.
fn night(machine: &[(&str, String)], outcomes: &[Outcome]) -> Night {
    Night {
        commit: fact(machine, "commit"),
        cpu: fact(machine, "cpu"),
        stages: outcomes
            .iter()
            .map(|outcome| StageRun {
                name: outcome.stage.to_owned(),
                passed: outcome.result.is_ok(),
                seconds: outcome.took.as_secs(),
            })
            .collect(),
    }
}

/// The value of the fact `name` of the machine.
fn fact(machine: &[(&str, String)], name: &str) -> String {
    machine
        .iter()
        .find(|(fact, _)| *fact == name)
        .map_or_else(|| "unknown".to_owned(), |(_, value)| value.clone())
}

/// What the end of the report says of the night against the `earlier` ones:
/// each stage that failed after passing or took much longer than usual, or
/// nothing.
fn comparison(tonight: &Night, earlier: &[Night]) -> String {
    let changes = changes(tonight, earlier);
    if changes.is_empty() {
        return String::new();
    }
    let mut text = String::from("\nWorth a look:\n\n");
    for change in changes {
        let _ = writeln!(text, "- {change}");
    }
    text
}

/// A line for each stage that failed after passing, or passed slowly.
fn changes(tonight: &Night, earlier: &[Night]) -> Vec<String> {
    let mut changes = Vec::new();
    for stage in &tonight.stages {
        if !stage.passed {
            if history::passed_last(earlier, &stage.name) {
                changes.push(format!(
                    "{} failed, and it passed the last time it ran",
                    stage.name
                ));
            }
        } else if let Some(usual) = history::usual_seconds(earlier, &tonight.cpu, &stage.name)
            .filter(|&usual| is_slow(stage.seconds, usual))
        {
            changes.push(format!(
                "{} took {}, and on this CPU it usually takes {}",
                stage.name,
                clock(Duration::from_secs(stage.seconds)),
                clock(Duration::from_secs(usual))
            ));
        }
    }
    changes
}

/// Whether `seconds` is much longer than the `usual` time.
fn is_slow(seconds: u64, usual: u64) -> bool {
    u128::from(seconds) * 100 > u128::from(usual) * u128::from(SLOW_PERCENT)
}

/// Runs one stage and says at once if it failed, beside its own output.
fn timed(stage: &Stage) -> Outcome {
    let start = Instant::now();
    let result = (stage.run)();
    let took = start.elapsed();
    if let Err(error) = &result {
        eprintln!("nightly: {} failed: {error}", stage.name);
    }
    Outcome {
        stage: stage.name,
        result,
        took,
        details: (stage.details)(),
    }
}

/// Fails with the names of the stages that failed.
fn verdict(outcomes: &[Outcome]) -> Result {
    let failed: Vec<&str> = outcomes
        .iter()
        .filter(|outcome| outcome.result.is_err())
        .map(|outcome| outcome.stage)
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("nightly stages failed: {}", failed.join(", ")).into())
    }
}

/// What the report says of the machine: a name and a value per line.
fn machine_facts() -> Vec<(&'static str, String)> {
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
    let cores = thread::available_parallelism().map_or(0, usize::from);
    let qemu = qemu::version().map_or_else(
        || "none".to_owned(),
        |(major, minor)| format!("{major}.{minor}"),
    );
    vec![
        (
            "commit",
            first_line_of(Command::new("git").args(["rev-parse", "HEAD"])),
        ),
        ("cpu", field(&read("/proc/cpuinfo"), "model name")),
        ("cores", cores.to_string()),
        ("memory", field(&read("/proc/meminfo"), "MemTotal")),
        ("kvm", if qemu::has_kvm() { "yes" } else { "no" }.to_owned()),
        ("qemu", qemu),
        (
            "rustc",
            first_line_of(Command::new("rustc").arg("--version")),
        ),
        (
            "nightly rustc",
            first_line_of(Command::new("rustup").args([
                "run",
                &crate::nightly_toolchain(),
                "rustc",
                "--version",
            ])),
        ),
    ]
}

/// The first line `command` prints, or `unknown` if it cannot run.
fn first_line_of(command: &mut Command) -> String {
    command
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

/// The value of the first `name: value` line of `text`, as `/proc/cpuinfo`
/// and `/proc/meminfo` write them, or `unknown`.
fn field(text: &str, name: &str) -> String {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim() == name)
        .map_or_else(
            || "unknown".to_owned(),
            |(_, value)| value.trim().to_owned(),
        )
}

/// The report, as Markdown. Beside the time of each stage it gives the time
/// of its last pass and its usual time, both on this CPU, from `earlier`.
fn render(machine: &[(&str, String)], outcomes: &[Outcome], earlier: &[Night]) -> String {
    let cpu = fact(machine, "cpu");
    let earlier_time = |seconds: Option<u64>| {
        seconds.map_or_else(
            || "-".to_owned(),
            |seconds| clock(Duration::from_secs(seconds)),
        )
    };
    let mut report = String::from("# Nightly report\n\n| Machine | |\n|---|---|\n");
    for (name, value) in machine {
        let _ = writeln!(report, "| {name} | {value} |");
    }
    report.push_str(
        "\n| Stage | Result | Time | Last pass | Usual | Details |\n|---|---|---|---|---|---|\n",
    );
    for outcome in outcomes {
        let result = if outcome.result.is_ok() {
            "ok"
        } else {
            "FAILED"
        };
        let _ = writeln!(
            report,
            "| {} | {result} | {} | {} | {} | {} |",
            outcome.stage,
            clock(outcome.took),
            earlier_time(history::last_seconds(earlier, &cpu, outcome.stage)),
            earlier_time(history::usual_seconds(earlier, &cpu, outcome.stage)),
            outcome.details
        );
    }
    for outcome in outcomes {
        if let Err(error) = &outcome.result {
            let _ = writeln!(report, "\n{} failed:\n\n```\n{error}\n```", outcome.stage);
        }
    }
    report
}

/// A duration as hours, minutes and seconds.
fn clock(took: Duration) -> String {
    let seconds = took.as_secs();
    format!(
        "{} h {:02} min {:02} s",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_field_of_proc() {
        let cpuinfo = "processor\t: 0\nmodel name\t: Some CPU 3000\nmodel name\t: Other\n";
        assert_eq!(field(cpuinfo, "model name"), "Some CPU 3000");
        assert_eq!(field("MemTotal:  16000 kB\n", "MemTotal"), "16000 kB");
        assert_eq!(field(cpuinfo, "MemTotal"), "unknown");
    }

    #[test]
    fn writes_a_duration_as_a_clock() {
        assert_eq!(clock(Duration::from_secs(3 * 3600 + 62)), "3 h 01 min 02 s");
        assert_eq!(clock(Duration::from_millis(900)), "0 h 00 min 00 s");
    }

    #[test]
    fn the_report_lists_the_machine_and_each_stage_with_its_failure() {
        let outcomes = [
            Outcome {
                stage: "fuzz",
                result: Ok(()),
                took: Duration::from_secs(61),
                details: "9 targets".to_owned(),
            },
            Outcome {
                stage: "mutants",
                result: Err("2 mutants missed".into()),
                took: Duration::from_hours(2),
                details: "5 caught, 2 missed".to_owned(),
            },
        ];
        let machine = [("cpu", "Some CPU".to_owned())];
        let earlier = [earlier_night(&[("fuzz", true, 59)])];
        let report = render(&machine, &outcomes, &earlier);
        assert_eq!(
            report,
            "# Nightly report\n\n| Machine | |\n|---|---|\n| cpu | Some CPU |\n\n\
             | Stage | Result | Time | Last pass | Usual | Details |\n\
             |---|---|---|---|---|---|\n\
             | fuzz | ok | 0 h 01 min 01 s | 0 h 00 min 59 s | 0 h 00 min 59 s | 9 targets |\n\
             | mutants | FAILED | 2 h 00 min 00 s | - | - | 5 caught, 2 missed |\n\n\
             mutants failed:\n\n```\n2 mutants missed\n```\n"
        );
    }

    fn earlier_night(stages: &[(&str, bool, u64)]) -> Night {
        Night {
            commit: "abc".to_owned(),
            cpu: "Some CPU".to_owned(),
            stages: stages
                .iter()
                .map(|&(name, passed, seconds)| StageRun {
                    name: name.to_owned(),
                    passed,
                    seconds,
                })
                .collect(),
        }
    }

    #[test]
    fn a_stage_is_slow_only_past_a_fifth_over_its_usual_time() {
        assert!(!is_slow(120, 100));
        assert!(is_slow(121, 100));
        assert!(is_slow(u64::MAX, u64::MAX / 2));
    }

    #[test]
    fn the_report_points_at_a_new_failure_and_at_a_slow_stage() {
        let earlier = [earlier_night(&[("fuzz", true, 100), ("kasan", true, 100)])];
        let tonight = earlier_night(&[("fuzz", false, 5), ("kasan", true, 121)]);
        assert_eq!(
            comparison(&tonight, &earlier),
            "\nWorth a look:\n\n\
             - fuzz failed, and it passed the last time it ran\n\
             - kasan took 0 h 02 min 01 s, and on this CPU it usually takes 0 h 01 min 40 s\n"
        );
        let again = earlier_night(&[("fuzz", false, 5), ("kasan", true, 100)]);
        let earlier = [earlier_night(&[("fuzz", false, 5), ("kasan", true, 100)])];
        assert_eq!(comparison(&again, &earlier), "");
    }

    #[test]
    fn runs_the_stages_it_is_given_or_all_of_them() {
        let stages = ["first", "second", "third"].map(|name| Stage {
            name,
            run: || Ok(()),
            details: String::new,
        });
        let chosen = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
            chosen(&stages, &names)
                .map(|stages| stages.iter().map(|stage| stage.name).collect::<Vec<_>>())
                .map_err(|error| error.to_string())
        };
        assert_eq!(chosen(&[]), Ok(vec!["first", "second", "third"]));
        assert_eq!(chosen(&["third", "first"]), Ok(vec!["first", "third"]));
        assert_eq!(
            chosen(&["first", "fourth"]),
            Err("the night has no stage `fourth`".to_owned())
        );
    }

    #[test]
    fn the_night_fails_with_the_names_of_the_stages_that_failed() {
        let stage = |name, run| Stage {
            name,
            run,
            details: String::new,
        };
        let stages = [
            stage("first", || Err("broken".into())),
            stage("second", || Ok(())),
            stage("third", || Err("broken too".into())),
        ];
        let outcomes: Vec<Outcome> = stages.iter().map(timed).collect();
        let error = verdict(&outcomes).map_err(|error| error.to_string());
        assert_eq!(error, Err("nightly stages failed: first, third".to_owned()));
        assert_eq!(verdict(&outcomes[1..2]).ok(), Some(()));
    }
}
