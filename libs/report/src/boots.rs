//! A run of boots in test mode, one after another, that the `loop=<boots>`
//! option asks for: how many went well and how long each took to be ready.
//! Each boot adds itself to what the report of the one before says, so the
//! newest report on the stick tells the whole run, wherever it ends.
//!
//! The report of the boot before comes from a stick that anyone may have
//! written: it decides only how many more times a boot in test mode restarts.
//!
//! Attack: `libs/report/src/boots.rs::a_report_with_absurd_numbers_or_cut_short_never_adds_boots`

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::{MAX_VALUE, Parsed, parse, said_by};

/// The most boots a run may ask for.
pub const MOST_BOOTS: u64 = 5_000;
/// The code `selftest` ends with to have the kernel restart the machine for
/// the next boot of a run.
pub const RESTART: u64 = 0x5e1f_b007;
/// The keys the section of a run may hold.
pub const BOOTS_KEYS: &[&str] = &[
    "boot",
    "failed",
    "not-ready",
    "ready-ms",
    "fastest-ms",
    "mean-ms",
    "slowest-ms",
    "total-ready",
];

/// How many boots that went wrong have the whole log in their report.
const LOGS: u64 = 10;
/// The start of the kernel's line that says how many boots a run has.
const IN_LOG: &str = "adkos: loop boots=";
/// The header keys that must be the same in every report of a run.
const SAME: &[&str] = &["commit", "tree", "machine", "board", "cpu"];

/// The boots the boot option `option` asks for, when it is `loop=` and a
/// number from 1 to [`MOST_BOOTS`].
#[must_use]
pub fn boots(option: &str) -> Option<u64> {
    number(option.strip_prefix("loop=")?).filter(|boots| (1..=MOST_BOOTS).contains(boots))
}

/// The boots of the run this boot belongs to, from the kernel's own line in
/// its log.
#[must_use]
pub fn boots_in_log(log: &str) -> Option<u64> {
    number(log.lines().find_map(|line| line.strip_prefix(IN_LOG))?)
}

/// Whether `log` has the line with which the shell, process `shell`, says that
/// it is ready.
#[must_use]
pub fn shell_ready(log: &str, shell: u64) -> bool {
    said_by(&format!("{shell}"), "shell").is_some_and(|said| {
        log.lines()
            .filter_map(|line| line.strip_prefix(said.as_str()))
            .any(|said| said.starts_with("ready"))
    })
}

/// A run of boots so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// How many boots it asks for and how many there were.
    boots: u64,
    done: u64,
    /// The boots with a failed check, and those whose shell was never ready.
    failed: u64,
    not_ready: u64,
    /// The fastest and the slowest boot that was ready and the sum of all of
    /// them, in milliseconds.
    fastest: u64,
    slowest: u64,
    total: u64,
}

impl Run {
    /// A run of `boots` before this one: what `newest`, the newest report on
    /// the stick, says, when it is of the same run on the machine and the build
    /// that `summary`, this boot's, names, and boots are left; else nothing.
    #[must_use]
    pub fn before(boots: u64, newest: Option<&str>, summary: &str) -> Self {
        newest
            .and_then(parse)
            .zip(parse(summary))
            .filter(|(newest, now)| {
                SAME.iter()
                    .all(|key| field(newest, "header", key) == field(now, "header", key))
            })
            .and_then(|(newest, _)| Self::read(&newest))
            .filter(|run| run.boots == boots && run.more())
            .unwrap_or(Self {
                boots,
                done: 0,
                failed: 0,
                not_ready: 0,
                fastest: 0,
                slowest: 0,
                total: 0,
            })
    }

    /// The run a report tells, unless its numbers cannot be of one.
    fn read(report: &Parsed<'_>) -> Option<Self> {
        let value = |key| field(report, "boots", key);
        let count = |key| value(key).and_then(number);
        let (done, boots) = value("boot")?.split_once('/')?;
        let run = Self {
            boots: number(boots)?,
            done: number(done)?,
            failed: count("failed")?,
            not_ready: count("not-ready")?,
            fastest: count("fastest-ms").unwrap_or(0),
            slowest: count("slowest-ms").unwrap_or(0),
            total: count("total-ready")?,
        };
        (run.failed <= run.done && run.not_ready <= run.done).then_some(run)
    }

    /// Adds a boot, with every check `passed` or not, whose shell was ready
    /// after `ready` milliseconds, `None` if it never was.
    pub fn add(&mut self, passed: bool, ready: Option<u64>) {
        let first = self.ready() == 0;
        self.done = self.done.saturating_add(1);
        self.failed = self.failed.saturating_add(u64::from(!passed));
        let Some(ready) = ready else {
            self.not_ready = self.not_ready.saturating_add(1);
            return;
        };
        self.fastest = if first {
            ready
        } else {
            self.fastest.min(ready)
        };
        self.slowest = self.slowest.max(ready);
        self.total = self.total.saturating_add(ready);
    }

    /// Whether boots are left.
    #[must_use]
    pub const fn more(&self) -> bool {
        self.done < self.boots
    }

    /// Whether the report of this boot, already added, keeps the whole log: only
    /// when it did not go `well`, and for the first ten of those, so that a
    /// run whose every boot fails still fits on the stick.
    #[must_use]
    pub const fn keeps_the_log(&self, well: bool) -> bool {
        !well && self.failed.saturating_add(self.not_ready) <= LOGS
    }

    /// How many boots were ready.
    const fn ready(&self) -> u64 {
        self.done.saturating_sub(self.not_ready)
    }

    /// The fields of the report's section, `ready` being this boot's time;
    /// those of times only once a boot was ready.
    #[must_use]
    pub fn fields(&self, ready: Option<u64>) -> Vec<(&'static str, String)> {
        let mut fields = Vec::from([
            ("boot", format!("{}/{}", self.done, self.boots)),
            ("failed", format!("{}", self.failed)),
            ("not-ready", format!("{}", self.not_ready)),
        ]);
        fields.extend(ready.map(|ready| ("ready-ms", format!("{ready}"))));
        if let Some(mean) = self.total.checked_div(self.ready()) {
            fields.extend(
                [
                    ("fastest-ms", self.fastest),
                    ("mean-ms", mean),
                    ("slowest-ms", self.slowest),
                ]
                .map(|(key, value)| (key, format!("{value}"))),
            );
        }
        fields.push(("total-ready", format!("{}", self.total)));
        fields
    }
}

fn field<'a>(report: &Parsed<'a>, section: &str, key: &str) -> Option<&'a str> {
    let (_, fields) = report.sections.iter().find(|(name, _)| *name == section)?;
    let (_, value) = fields.iter().find(|(found, _)| *found == key)?;
    Some(value)
}

/// A number written in digits alone.
fn number(text: &str) -> Option<u64> {
    let digits = text.len() <= MAX_VALUE && text.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Section, Summary};

    fn header(machine: &str) -> Summary {
        let mut summary = Summary::new();
        summary.section(Section::Header).unwrap();
        summary.field("commit", "abc").unwrap();
        summary.field("machine", machine).unwrap();
        summary.field("firmware-clock", "2026-12-30 01:02").unwrap();
        summary
    }

    fn report(machine: &str, run: &Run, ready: Option<u64>) -> String {
        let mut summary = header(machine);
        summary.section(Section::Boots).unwrap();
        for (key, value) in run.fields(ready) {
            summary.field(key, &value).unwrap();
        }
        String::from(summary.text())
    }

    fn fields(run: &Run, ready: Option<u64>) -> String {
        let fields = run.fields(ready).into_iter();
        let shown: Vec<String> = fields
            .map(|(key, value)| format!("{key}={value} "))
            .collect();
        shown.concat()
    }

    #[test]
    fn a_run_of_ten_adds_up_from_report_to_report() {
        let now = header("Box");
        let mut newest: Option<String> = None;
        for boot in 1..=10_u64 {
            let mut run = Run::before(10, newest.as_deref(), now.text());
            assert!(run.more());
            let ready = (boot != 3).then_some(boot * 100);
            run.add(boot != 7, ready);
            assert_eq!(run.more(), boot < 10);
            newest = Some(report("Box", &run, ready));
        }
        let last = newest.unwrap();
        assert!(last.ends_with(
            "[boots]\nboot=10/10\nfailed=1\nnot-ready=1\nready-ms=1000\nfastest-ms=100\n\
             mean-ms=577\nslowest-ms=1000\ntotal-ready=5200\n"
        ));
        let again = Run::before(10, Some(&last), now.text());
        assert_eq!(again, Run::before(10, None, now.text()));
    }

    #[test]
    fn a_run_whose_first_boots_were_never_ready_has_no_times_until_one_is() {
        let mut run = Run::before(3, None, "");
        run.add(true, None);
        let alone = fields(&run, None);
        assert_eq!(alone, "boot=1/3 failed=0 not-ready=1 total-ready=0 ");
        let now = header("Box");
        let mut run = Run::before(3, Some(&report("Box", &run, None)), now.text());
        run.add(true, Some(40));
        assert!(fields(&run, Some(40)).contains("fastest-ms=40 mean-ms=40 slowest-ms=40 "));
    }

    #[test]
    fn only_the_first_boots_that_go_wrong_keep_the_log() {
        let mut run = Run::before(100, None, "");
        run.add(true, Some(1));
        assert!(!run.keeps_the_log(true));
        let kept = (0..50).filter(|_| {
            run.add(false, Some(1));
            run.keeps_the_log(false)
        });
        assert_eq!(kept.count(), 10);
    }

    #[test]
    fn a_report_of_another_run_machine_or_build_starts_a_new_one() {
        let mut run = Run::before(5, None, "");
        run.add(true, Some(1));
        let kept = report("Box", &run, Some(1));
        let next = |boots, newest: &str, now: &str| Run::before(boots, Some(newest), now).done;
        assert_eq!(next(5, &kept, header("Box").text()), 1);
        assert_eq!(next(6, &kept, header("Box").text()), 0);
        assert_eq!(next(5, &kept, header("Other").text()), 0);
        let rebuilt = kept.replace("commit=abc", "commit=abd");
        assert_eq!(next(5, &rebuilt, header("Box").text()), 0);
        assert_eq!(next(5, header("Box").text(), header("Box").text()), 0);
        assert_eq!(next(5, "", header("Box").text()), 0);
    }

    #[test]
    fn a_report_with_absurd_numbers_or_cut_short_never_adds_boots() {
        let mut run = Run::before(5, None, "");
        run.add(false, Some(9));
        let kept = report("Box", &run, Some(9));
        let now = header("Box");
        for (from, to) in [
            ("boot=1/5", "boot=9/5"),
            ("boot=1/5", "boot=5/5"),
            ("boot=1/5", "boot=-1/5"),
            ("boot=1/5", "boot=+1/5"),
            ("boot=1/5", "boot=1/99999999999999999999999999"),
            ("failed=1", "failed=2"),
            ("not-ready=0", "not-ready=2"),
            ("total-ready=9", "total-ready=x"),
        ] {
            let forged = kept.replace(from, to);
            assert_ne!(forged, kept);
            assert_eq!(Run::before(5, Some(&forged), now.text()).done, 0, "{to}");
        }
        for end in (0..kept.len()).step_by(if cfg!(miri) { 16 } else { 1 }) {
            assert!(Run::before(5, kept.get(..end), now.text()).done <= 1);
        }
        let most = u64::MAX;
        let full = kept.replace("total-ready=9", &format!("total-ready={most}"));
        let mut run = Run::before(5, Some(&full), now.text());
        run.add(false, Some(most));
        assert!(fields(&run, Some(most)).contains(&format!("slowest-ms={most} ")));
    }

    #[test]
    fn only_a_number_of_boots_up_to_the_most_asks_for_a_run() {
        assert_eq!(boots("loop=1"), Some(1));
        assert_eq!(boots("loop=5000"), Some(MOST_BOOTS));
        for refused in [
            "loop",
            "loop=",
            "loop=0",
            "loop=5001",
            "loop=+5",
            "loop=-1",
            "loop=1 ",
            "loop=99999999999999999999999",
            "selftest",
        ] {
            assert_eq!(boots(refused), None, "{refused}");
        }
    }

    #[test]
    fn only_the_kernels_own_line_says_how_many_boots_a_run_has() {
        assert_eq!(boots_in_log("x\nadkos: loop boots=12\ny"), Some(12));
        assert_eq!(
            boots_in_log("adkos: process 9 says adkos: loop boots=12\n"),
            None
        );
        assert_eq!(boots_in_log("adkos: loop boots=\n"), None);
    }

    #[test]
    fn only_the_shells_own_line_says_that_it_is_ready() {
        let log = "adkos: loop\nadkos: process 9 says shell ready, type help\n";
        assert!(shell_ready(log, 9));
        assert!(!shell_ready(log, 19));
        assert!(!shell_ready("adkos: process 9 says shell waits\n", 9));
        assert!(!shell_ready("adkos: process 9 says > shell ready\n", 9));
    }
}
