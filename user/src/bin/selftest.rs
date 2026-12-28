//! Started by the `selftest` boot option once every check has run: reads the
//! boot log, shows each check it reports as `ok` or `FAIL`, on the screen and
//! the console, then each expected check that is missing as a failure, and a
//! summary. Its argument is the shell's process id in the low 16 bits, the
//! number of its reports channels, one per USB controller, in the next 16,
//! and the TPM's description from the kernel in the high 32, zero without
//! one. It asks the TPM only questions that read, through
//! `adkos_user::tpm::ReadOnly`, which refuses any other command, and
//! replays the TPM event log against PCRs 0 to 7 without reporting their
//! values.
//! Once the log has gone quiet it adds a report, a summary in the format of
//! `adkos_report` followed by the log without the shell's lines, both with
//! network addresses scrubbed, to the reports zone of the USB stick on the
//! first controller that has one, and says whether it did. It writes the
//! summary to the console between `adkos_report::BEGIN` and `END`, then
//! tells the shell, which waits for it in test mode.
//! Between the two, once the IOMMU of the USB driver that serves the stick
//! was seen to block its stray DMA, it has that driver forge an interrupt
//! (`adkos_user::driver::FORGE`) and then crash (`CRASH`), and adds a second
//! report that says whether the IOMMU blocked the interrupt and the kernel
//! brought the driver back; the first stays when it did not.
//!
//! Attack: pending LF-9, test programs leave the release image
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

use adkos_crypto::{Secret, Xts};
use adkos_gpt::BLOCK;
use adkos_report::{CRASH_FOLLOWS, NOT_FORGED, NOT_SAVED, Section, Summary};

use adkos_secure_boot::replay;
use adkos_tpm::probe;
use adkos_user::block::{Client, Disk};
use adkos_user::checks::{self, EXPECTED};
use adkos_user::protocol::{self, patience};
use adkos_user::report::{self, BootPcrs, Fault, Marks};
use adkos_user::timeline::{advance, timeline};
use adkos_user::wait_set::{Events, READABLE, WaitSet};
use adkos_user::{
    ARCH, Error, MAX_MESSAGE, Patience, clock, entropy, log, read_record, screen, send, sleep,
};
use adkos_user::{driver, handles, measure, tpm, vectors};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const LOG: u64 = 1;
const DONE: u64 = 2;
/// The first reports channel; the TPM's pages come after the last, then the
/// TPM event log and the screen's channel.
const REPORTS: u64 = 3;
const REPORTS_SHIFT: u32 = 16;
const FIELD: u64 = 0xffff;
const TPM_SHIFT: u32 = 32;
/// How long the log must stay unchanged before the report is saved.
const QUIET: u64 = 3000;
/// The longest the report waits for the log to go quiet, and a crashed
/// driver to come back.
const MOST: u64 = 60_000;
/// The longest boot log after which a crash is still followed in it: the
/// kernel keeps 256 KiB, and a driver's start takes a few.
const FOLLOWED: usize = 192 * 1024;
/// The longest `selftest` waits for the driver to forge an interrupt: more
/// than three times the second its request may take and the wait for the
/// IOMMU's log.
const FORGE_WAIT: u64 = 5000;
/// How often the log is read for what the driver does.
const RETURN_POLL: u64 = 10;
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const PLAIN: &str = "\x1b[0m";
/// The commit the image was built from, and whether the tree had changes.
const COMMIT: Option<&str> = option_env!("ADKOS_COMMIT");
const TREE: Option<&str> = option_env!("ADKOS_TREE");

struct Tally {
    checks: u64,
    failed: u64,
    screen: u64,
    /// Each check's name and outcome, in the order shown.
    outcomes: Vec<(String, &'static str)>,
}

/// Bounds all it waits for the services together, so none of them keeps the
/// shell of test mode waiting for its end.
fn main(argument: u64) -> u64 {
    protocol::within(patience::VOLUME, || run_checks(argument))
}

fn run_checks(argument: u64) -> u64 {
    let shell = argument & FIELD;
    let reports = REPORTS..REPORTS.saturating_add(argument >> REPORTS_SHIFT & FIELD);
    let tpm_argument = argument >> TPM_SHIFT;
    let event_log = reports.end.saturating_add(tpm::handle_count(tpm_argument));
    let screen = event_log.saturating_add(1);
    let mut tally = Tally {
        checks: 0,
        failed: 0,
        screen,
        outcomes: Vec::new(),
    };
    let log = read_all(LOG).unwrap_or_else(|_| {
        tally.add("log", false);
        Vec::new()
    });
    let mut seen = Vec::new();
    for line in log.split(|&byte| byte == b'\n') {
        let found = core::str::from_utf8(line).ok().and_then(checks::parse);
        if let Some(check) = found {
            tally.add(check.name, check.passed);
            seen.push(check.name);
        }
    }
    for missing in EXPECTED.iter().filter(|name| !seen.contains(name)) {
        tally.add_missing(missing);
    }
    let time = clock();
    show(screen, &format!("selftest time ms={time}"));
    show(
        screen,
        &format!(
            "selftest done checks={} failed={}",
            tally.checks, tally.failed
        ),
    );
    let (mut tpm, pcrs) = read_tpm(tpm_argument, reports.end, event_log);
    let verdict = adkos_report::verdict(
        &String::from_utf8_lossy(&log),
        tpm_started(&tpm),
        tpm_proven(tpm_argument, &tpm),
    );
    show_verdict(screen, &verdict);
    show(screen, "saving the report");
    let quiet = quiet_log();
    let described = quiet.as_deref().unwrap_or(&log);
    let mut stick = reports
        .enumerate()
        .find_map(|(index, channel)| stick(index, channel));
    let marks = stick
        .as_mut()
        .zip(pcrs)
        .and_then(|(stick, pcrs)| mark(stick, described, &pcrs));
    if let Some((_, [pcr4, pcr7])) = marks {
        tpm.extend([("pcr4", String::from(pcr4)), ("pcr7", String::from(pcr7))]);
    }
    let boot = Boot {
        log: described,
        tally: &tally,
        time,
        tpm,
        verdict: &verdict,
        measured: measure(),
        crypto: vectors::proof(),
        handles: handles::proof(),
    };
    let marks = marks.map(|(marks, _)| marks);
    let crashing = crashing(stick.as_ref(), described);
    let mut summary = boot.summary(&Shown::nothing(crashing.err().unwrap_or(CRASH_FOLLOWS)));
    let saved = match &quiet {
        Ok(quiet) => save(&summary, quiet, shell, stick, marks.as_ref()),
        Err(_) => Err(Saving::Log),
    };
    show(screen, outcome(&saved));
    match (saved, crashing) {
        (Ok(saved), Ok(served)) => {
            print_summary(&summary);
            show(screen, "crashing the USB driver to see it come back");
            let crash = crash(served, saved, described);
            show(screen, &format!("restart {}", crash.shown.restart));
            summary = boot.summary(&crash.shown);
            let log = [described, &crash.log].concat();
            let saved = save(&summary, &log, shell, crash.stick, marks.as_ref());
            show(screen, &format!("after the crash: {}", outcome(&saved)));
        }
        (Err(_), Ok(_)) => summary = boot.summary(&Shown::nothing(NOT_SAVED)),
        (_, Err(_)) => {}
    }
    print_summary(&summary);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a shell that stopped waiting has nothing left to start"
    )]
    let _ = send(DONE, b"done", None);
    0
}

/// Report fields, by key.
type Fields = Vec<(&'static str, String)>;

/// Where a report is in the reports zone.
#[derive(Clone, Copy)]
struct Saved {
    sector: u64,
    length: usize,
}

/// Why the report was not saved.
enum Saving {
    NoStick,
    Log,
    Report(Fault),
}

/// How saving a report went, for the person at the screen.
const fn outcome(saved: &Result<Saved, Saving>) -> &'static str {
    match saved {
        Ok(_) => "report saved",
        Err(Saving::NoStick) => "report not saved: no stick served a reports zone",
        Err(Saving::Report(Fault::Full)) => "report not saved: the reports zone is full",
        Err(Saving::Report(Fault::TooLong)) => "report not saved: the log is too long",
        Err(Saving::Report(Fault::Disk)) => "report not saved: the stick failed",
        Err(Saving::Log) => "report not saved: the log could not be read",
    }
}

/// What the USB driver showed once the first report was saved.
struct Shown {
    /// The report's `restart` proof.
    restart: String,
    /// The report's `interrupts` proof.
    interrupts: &'static str,
    /// How long the crashed driver took to serve its reports zone again.
    milliseconds: Option<u64>,
}

impl Shown {
    /// Nothing was asked of the driver, for the reason `restart` gives.
    fn nothing(restart: &str) -> Self {
        Self {
            restart: String::from(restart),
            interrupts: NOT_FORGED,
            milliseconds: None,
        }
    }
}

/// How the USB driver went through the forged interrupt and its crash.
struct Crash {
    shown: Shown,
    /// The log from the forged interrupt on.
    log: Vec<u8>,
    /// The reports zone the driver serves again.
    stick: Option<Stick>,
}

/// The USB driver that serves the stick.
#[derive(Clone, Copy)]
struct Served<'a> {
    process: &'a str,
    index: usize,
    channel: u64,
}

/// The driver of `stick` to crash, or why none is, as the report's
/// `restart` proof says it: the boot `log` must show that it is safe, and
/// have room for what follows the crash.
fn crashing<'a>(stick: Option<&Stick>, log: &'a [u8]) -> Result<Served<'a>, &'static str> {
    let served = stick.and_then(|stick| {
        let process = adkos_report::crashable(core::str::from_utf8(log).ok()?, stick.index)?;
        Some(Served {
            process,
            index: stick.index,
            channel: stick.channel,
        })
    });
    match served {
        Some(served) if log.len() <= FOLLOWED => Ok(served),
        Some(_) => Err(adkos_report::LOG_FULL),
        None => Err(adkos_report::NOT_CRASHED),
    }
}

/// Has the USB driver `served` forge an interrupt with its stick when the
/// boot `log` says the IOMMU remaps them, and waits until the log past
/// `before` says how it went: the report's `interrupts` proof.
fn forge(served: Served<'_>, log: &[u8], before: usize) -> &'static str {
    if !adkos_report::remaps_interrupts(&String::from_utf8_lossy(log))
        || send(served.channel, driver::FORGE, None).is_err()
    {
        return NOT_FORGED;
    }
    let mut patience = Patience::new(FORGE_WAIT);
    loop {
        let after = read_from(LOG, before).unwrap_or_default();
        let after = String::from_utf8_lossy(&after);
        match adkos_report::interrupts(&after, served.process) {
            Some(outcome) => return outcome,
            None if patience.ran_out() => {
                return "untested: xhci did not say how an interrupt it forged went";
            }
            None => sleep(RETURN_POLL),
        }
    }
}

/// Has the USB driver `served` forge an interrupt, given the boot `log`,
/// and then crash, waits until the log says it is back, and looks there for
/// the report `saved` before. A
/// driver that does not come back is not asked for the zone, since the
/// answer would never come.
fn crash(served: Served<'_>, saved: Saved, log: &[u8]) -> Crash {
    let Served {
        process,
        index,
        channel,
    } = served;
    let before = read_all(LOG).map_or(0, |log| log.len());
    let interrupts = forge(served, log, before);
    let since = || read_from(LOG, before).unwrap_or_default();
    let back = |log: &[u8]| adkos_report::came_back(&String::from_utf8_lossy(log), process);
    let asked = clock();
    let sent = send(channel, driver::CRASH, None).is_ok();
    let mut log = since();
    while sent && !back(&log) && clock().saturating_sub(asked) < MOST {
        sleep(RETURN_POLL);
        log = since();
    }
    let taken = clock().saturating_sub(asked);
    let mut stick = back(&log).then(|| stick(index, channel)).flatten();
    let milliseconds = stick.is_some().then_some(taken);
    let read_again = stick
        .as_mut()
        .is_some_and(|stick| report::record(stick, saved.sector) == Ok(Some(saved.length)));
    let log = since();
    Crash {
        shown: Shown {
            restart: adkos_report::crash(&String::from_utf8_lossy(&log), process, read_again),
            interrupts,
            milliseconds,
        },
        log,
        stick,
    }
}

/// What the reports of this boot are written from.
struct Boot<'a> {
    log: &'a [u8],
    tally: &'a Tally,
    time: u64,
    tpm: Fields,
    verdict: &'a [(&'static str, String)],
    measured: Fields,
    /// The report's `crypto` proof.
    crypto: String,
    /// The report's `handles` proof.
    handles: String,
}

impl Boot<'_> {
    /// The summary, with network addresses scrubbed, given what the USB
    /// driver showed.
    fn summary(&self, shown: &Shown) -> Vec<u8> {
        report::scrub(summary(self, shown).as_bytes())
    }
}

/// The summary of `boot`: the header, each check, the totals, the
/// verdict, the processor, the boot's timing and memory, the TPM, the devices, the USB devices,
/// the screen and the devices without a driver. A key a section does not
/// allow is left out.
fn summary(boot: &Boot<'_>, shown: &Shown) -> String {
    let Boot {
        log,
        tally,
        time,
        ref tpm,
        verdict,
        ref measured,
        ref crypto,
        ref handles,
    } = *boot;
    let mut summary = Summary::new();
    open(&mut summary, Section::Header);
    let build = [
        ("commit", COMMIT.unwrap_or("unknown")),
        ("tree", TREE.unwrap_or("unknown")),
        ("arch", ARCH),
        ("mode", "test"),
    ];
    for (key, value) in build {
        put(&mut summary, key, value);
    }
    for (key, value) in adkos_report::header_from_log(log) {
        put(&mut summary, key, &value);
    }
    open(&mut summary, Section::Checks);
    for (name, outcome) in &tally.outcomes {
        put(&mut summary, name, outcome);
    }
    open(&mut summary, Section::Totals);
    put(&mut summary, "checks", &format!("{}", tally.checks));
    put(&mut summary, "failed", &format!("{}", tally.failed));
    put(&mut summary, "time-ms", &format!("{time}"));
    open(&mut summary, Section::Verdict);
    for (key, value) in verdict {
        put(&mut summary, key, value);
    }
    let log = String::from_utf8_lossy(log);
    add(
        &mut summary,
        Section::Proofs,
        adkos_report::proofs(
            &log,
            tpm,
            [&shown.restart, crypto, handles, shown.interrupts],
        ),
    );
    add(&mut summary, Section::Cpu, adkos_report::cpu(&log));
    let timing = adkos_report::timing(&log)
        .into_iter()
        .chain(adkos_report::round_trips(&log))
        .chain([adkos_report::dma_map(&log)])
        .chain(measured.iter().cloned())
        .chain(
            shown
                .milliseconds
                .map(|taken| ("xhci-restart-ms", format!("{taken}"))),
        );
    add(&mut summary, Section::Timing, timing.collect());
    add(&mut summary, Section::Memory, adkos_report::memory(&log));
    let interface = adkos_report::tpm_interface(&log).map(|interface| ("interface", interface));
    add(
        &mut summary,
        Section::Tpm,
        interface.into_iter().chain(tpm.iter().cloned()).collect(),
    );
    devices(&mut summary, &log);
    String::from(summary.text())
}

/// What the TPM said in `fields` about whether the firmware started it.
fn tpm_started(fields: &[(&'static str, String)]) -> Option<bool> {
    let started = fields.iter().find(|(key, _)| *key == "started")?;
    Some(started.1 == "yes")
}

/// Whether the TPM proved it is genuine, with an EK certificate that
/// chains to its maker's CA through proved code, or needs not, being
/// inside the processor ([`tpm::may_be_a_chip`]).
fn tpm_proven(argument: u64, fields: &[(&'static str, String)]) -> bool {
    let proven = fields
        .iter()
        .any(|(key, value)| *key == "ek-chain" && value == "proven");
    proven || !tpm::may_be_a_chip(argument)
}

/// Shows whether the machine meets the minimums of each install mode, and
/// how to fix each one it misses.
fn show_verdict(screen: u64, verdict: &[(&'static str, String)]) {
    let is_mode = |key: &str| ["strict", "no-iommu", "unproven-tpm"].contains(&key);
    let modes: Vec<String> = verdict
        .iter()
        .filter(|(key, _)| is_mode(key))
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    show(screen, &format!("verdict {}", modes.join(" ")));
    for (key, fix) in verdict.iter().filter(|(key, _)| !is_mode(key)) {
        show(screen, &format!("  {key}: {fix}"));
    }
}

/// What the TPM the kernel described in `argument`, with its pages granted
/// from handle `first`, answers to the report's questions, and whether the
/// event log at handle `event_log` replays to its PCRs 0 to 7, with the
/// values of those PCRs, kept only to mark the report; nothing without a
/// TPM. When the TPM cannot be opened or fails the first question,
/// `unreachable` says at which step it failed, and nothing more is asked, as
/// each question may wait [`tpm::PATIENCE`].
fn read_tpm(argument: u64, first: u64, event_log: u64) -> (Fields, Option<BootPcrs>) {
    if tpm::handle_count(argument) == 0 {
        return (Vec::new(), None);
    }
    let handles = tpm::Handles {
        registers: first,
        command: first.saturating_add(1),
        response: first.saturating_add(2),
    };
    let log = read_all(event_log).unwrap_or_default();
    let mut tpm = match tpm::ReadOnly::open(argument, handles) {
        Ok(tpm) => tpm,
        Err(step) => return (unreachable(step, &log), None),
    };
    let [first, others @ ..] = probe::questions();
    let first = match tpm.read(&first) {
        Ok(answer) => answer,
        Err(step) => return (unreachable(step, &log), None),
    };
    let [second, third, fourth] = others.map(|question| tpm.read(&question).ok());
    let answers = [Some(first), second, third, fourth];
    let mut fields = probe::describe(&answers);
    let certificates = probe::certificate_questions().map(|question| tpm.read(&question).ok());
    fields.extend(probe::describe_certificates(&certificates));
    fields.extend(endorsement_chain(&mut tpm));
    let answer = tpm.read(&probe::read_boot_pcrs()).ok();
    let pcrs = answer.as_deref().and_then(probe::boot_pcr_values);
    fields.extend(replay_fields(&log, pcrs.as_ref()));
    (fields, pcrs)
}

/// Whether the ECC P-256 EK certificate chains to the manufacturers' CAs
/// (`ek-chain`, see [`tpm::chain_report`]), `unread` when the TPM did not
/// answer, and the CA that issued one that does not (`ek-issuer`).
fn endorsement_chain(tpm: &mut tpm::ReadOnly) -> Fields {
    let (chain, issuer) = match tpm::read_certificate(|command| tpm.read(command)) {
        Ok(Ok(der)) => tpm::chain_report(&der),
        Ok(Err(reason)) => (reason, None),
        Err(_) => ("unread", None),
    };
    let mut fields = Vec::from([("ek-chain", String::from(chain))]);
    fields.extend(issuer.map(|issuer| ("ek-issuer", issuer)));
    fields
}

/// The fields of a TPM that failed at `step`, with what the event `log`
/// says without the TPM's PCRs to check it against.
fn unreachable(step: &str, log: &[u8]) -> Fields {
    let mut fields = Vec::from([("unreachable", String::from(step))]);
    fields.extend(replay_fields(log, None));
    fields
}

/// Whether there is an event `log`, how many entries extend a register,
/// and whether replaying it gives the `read` values of PCRs 0 to 7:
/// `matches`, `differs:` and the PCRs that do not, or `unchecked` when the
/// TPM did not answer with them.
fn replay_fields(log: &[u8], read: Option<&BootPcrs>) -> Vec<(&'static str, String)> {
    if log.is_empty() {
        return Vec::from([("event-log", String::from("no"))]);
    }
    let Some(replayed) = replay::replay(log) else {
        return Vec::from([("event-log", String::from("unreadable"))]);
    };
    let differing = read.map(|read| replayed.differing(read));
    let outcome = match differing.as_deref() {
        None => String::from("unchecked"),
        Some([]) => String::from("matches"),
        Some(pcrs) => {
            let pcrs: Vec<String> = pcrs.iter().map(|pcr| format!("{pcr}")).collect();
            format!("differs:{}", pcrs.join(","))
        }
    };
    Vec::from([
        ("event-log", String::from("yes")),
        ("events", format!("{}", replayed.events)),
        ("replay", outcome),
    ])
}

/// How many times each measurement runs its operation.
const TRIES: usize = 10_000;

/// How many 4 KiB pages are encrypted to time it.
const PAGES: usize = 1_000;

/// How many times a page is mapped and unmapped to time it.
const MAPS: usize = 1_000;

/// How many events of each kind [`message_event`] and [`timeline_event`]
/// time.
const EVENTS: usize = 1_000;

/// How many account unlocks [`unlock`] times: one is milliseconds of work.
const UNLOCKS: usize = 10;

/// The cycle counter's rate and how long an empty system call, encrypting
/// 4 KiB as a disk's blocks are, mapping and unmapping a page, hearing
/// of a message and of a point of a timeline and an account unlock take, in nanoseconds; nothing on an architecture without a counter.
fn measure() -> Fields {
    let Some(rate) = measure::cycles_per_microsecond() else {
        return Vec::new();
    };
    let mut fields = Vec::from([("cycles-per-us", format!("{rate}"))]);
    if let Some(syscall) = measure::cycles_of(TRIES, || {
        core::hint::black_box(adkos_user::version());
    }) {
        fields.push(("syscall-ns", format!("{}", syscall.nanoseconds(rate))));
    }
    let xts = Xts::new(&[1; 64]);
    let mut page = [[0; BLOCK]; 4096 / BLOCK];
    if let Some(encrypted) = measure::cycles_of(PAGES, || {
        for (block, data) in (0..).zip(core::hint::black_box(&mut page)) {
            xts.encrypt(block, data);
        }
    }) {
        fields.push(("xts-4k-ns", format!("{}", encrypted.nanoseconds(rate))));
    }
    if let Some(mapped) = map_cost() {
        fields.push(("memory-map-ns", format!("{}", mapped.nanoseconds(rate))));
    }
    for (key, event) in [
        ("message-event-ns", message_event()),
        ("timeline-event-ns", timeline_event()),
    ] {
        if let Some(event) = event {
            fields.push((key, format!("{}", event.nanoseconds(rate))));
        }
    }
    if let Some(unlock) = unlock() {
        fields.push(("unlock-ns", format!("{}", unlock.nanoseconds(rate))));
    }
    fields
}

/// Times mapping a page of shared memory and unmapping it, [`MAPS`] times;
/// nothing when the kernel refuses one.
fn map_cost() -> Option<measure::Spread> {
    let (page, shared) = adkos_user::Shared::create(1).ok()?;
    let mut mapped = true;
    let spread = measure::cycles_of(MAPS, || mapped &= adkos_user::Shared::map(page).is_ok());
    drop(shared);
    (adkos_user::close(page).is_ok() && mapped).then_some(spread?)
}

/// Times sending a byte to itself, hearing of it through a wait set and
/// receiving it.
fn message_event() -> Option<measure::Spread> {
    let set = WaitSet::new().ok()?;
    let (near, far) = adkos_user::channel().ok()?;
    set.register(far, 0, READABLE).ok()?;
    let (mut events, mut buffer) = (Events::new(), [0; 1]);
    let mut heard = true;
    let spread = measure::cycles_of(EVENTS, || {
        heard &= adkos_user::send(near, b"m", None).is_ok()
            && set.collect(&mut events, 0).is_ok()
            && adkos_user::receive(far, &mut buffer).is_ok();
    });
    [near, far].into_iter().for_each(adkos_user::release);
    spread.filter(|_| heard)
}

/// Times raising a timeline, hearing of it through a wait set and
/// registering its next point.
fn timeline_event() -> Option<measure::Spread> {
    let set = WaitSet::new().ok()?;
    let (signals, waits) = timeline().ok()?;
    let mut point = 1;
    let mut heard = set.register_point(waits, 0, point).is_ok();
    let mut events = Events::new();
    let spread = measure::cycles_of(EVENTS, || {
        heard &= advance(signals, point).is_ok() && set.collect(&mut events, 0).is_ok();
        point = point.saturating_add(1);
        heard &= set.register_point(waits, 0, point).is_ok();
    });
    [signals, waits].into_iter().for_each(adkos_user::release);
    spread.filter(|_| heard)
}

/// Times [`UNLOCKS`] key unwraps as an account unlock does them, at the
/// cost a real account uses (Argon2id over the password, then the unwrap),
/// of a throwaway record wrapped here under random values: no account is
/// read. Nothing when the memory Argon2id needs is not there or an unwrap
/// fails.
fn unlock() -> Option<measure::Spread> {
    use adkos_vault::{COST, KEY, WRAP_RANDOM};
    let (mut password, mut machine) = ([0; 32], [0; 32]);
    let (mut random, mut key) = ([0; WRAP_RANDOM], [0; KEY]);
    for buffer in [&mut password[..], &mut machine, &mut random, &mut key] {
        adkos_user::entropy(buffer).ok()?;
    }
    let name = "selftest";
    let record = adkos_vault::wrap(name, &password, &machine, &random, &key, COST)?;
    let mut unlocked = true;
    let spread = measure::cycles_of(UNLOCKS, || {
        let (password, record) = core::hint::black_box((&password, &record));
        let key = adkos_vault::unlock(name, password, &machine, record, COST);
        unlocked &= core::hint::black_box(key).is_ok();
    })?;
    unlocked.then_some(spread)
}

/// Adds each PCI function the kernel lists in `log` with its driver, the
/// USB controllers and devices, the screen, then the functions without a
/// driver and what the base offers for them.
fn devices(summary: &mut Summary, log: &str) {
    let devices = adkos_report::devices(log);
    open(summary, Section::Devices);
    for device in &devices {
        put(summary, device.address, &device.describe());
    }
    add(summary, Section::Usb, adkos_report::usb(log));
    add(summary, Section::Display, adkos_report::display(log));
    open(summary, Section::Missing);
    for device in &devices {
        if let Some(missing) = device.missing() {
            put(summary, device.address, &missing);
        }
    }
}

/// Opens `section` in `summary`.
fn open(summary: &mut Summary, section: Section) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "what the report does not allow is left out of it, and the verdicts do not read it"
    )]
    let _ = summary.section(section);
}

/// Adds `key=value` to the open section of `summary`.
fn put(summary: &mut Summary, key: &str, value: &str) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "what the report does not allow is left out of it, and the verdicts do not read it"
    )]
    let _ = summary.field(key, value);
}

/// Opens `section` in `summary` and adds `fields` to it.
fn add<K: AsRef<str>>(summary: &mut Summary, section: Section, fields: Vec<(K, String)>) {
    open(summary, section);
    for (key, value) in fields {
        put(summary, key.as_ref(), &value);
    }
}

/// Writes `summary` to the console, one line at a time, between the marks a
/// tool reading the serial console looks for.
fn print_summary(summary: &[u8]) {
    log(CONSOLE, adkos_report::BEGIN.as_bytes());
    for line in summary
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        log(CONSOLE, line);
    }
    log(CONSOLE, adkos_report::END.as_bytes());
}

/// Adds the report, `summary` and the boot log `log`, to the reports zone
/// served on the first of the `reports` channels whose controller has a
/// stick with one. The shell's lines are left out of the
/// log, since they can hold what its user was shown, such as a recovery
/// key, and network addresses are scrubbed.
fn save(
    summary: &[u8],
    log: &[u8],
    shell: u64,
    stick: Option<Stick>,
    marks: Option<&Marks>,
) -> Result<Saved, Saving> {
    let log = report::leave_out(log, shell);
    let mut text = Vec::from(summary);
    text.extend_from_slice(adkos_report::LOG.as_bytes());
    text.push(b'\n');
    text.extend_from_slice(&report::scrub(&log));
    let mut stick = stick.ok_or(Saving::NoStick)?;
    let sector = report::append_marked(&mut stick, &text, marks).map_err(Saving::Report)?;
    Ok(Saved {
        sector,
        length: text.len(),
    })
}

/// The marks of this boot on `stick`, under the salt its reports keep or a
/// fresh one, and whether PCR 4 and PCR 7 (in `pcrs`) are the same as on
/// this machine's previous report there; the machine is named by the
/// kernel's `machine`, `board` and `cpu` lines in `log`. `None` when the
/// stick cannot be read or no fresh salt can be drawn.
fn mark(stick: &mut Stick, log: &[u8], values: &BootPcrs) -> Option<(Marks, [&'static str; 2])> {
    let named: Vec<String> = adkos_report::header_from_log(log)
        .into_iter()
        .filter(|(key, _)| ["machine", "board", "cpu"].contains(key))
        .map(|(key, value)| format!("{key}={value}\n"))
        .collect();
    let machine = named.concat();
    let tag = |salt| Marks::new(salt, machine.as_bytes(), values).machine;
    let found = report::marks(stick, tag).ok()?;
    let (salt, before) = if let Some(found) = found {
        (found.salt, found.newest)
    } else {
        let mut fresh = Secret::unfilled();
        entropy(fresh.expose_mut()).ok()?;
        let salt = *fresh.expose();
        (salt != [0; report::MARK]).then_some((salt, None))?
    };
    let now = Marks::new(salt, machine.as_bytes(), values);
    Some((now, report::compared(before.as_ref(), &now)))
}

/// The reports zone served on `channel`, that of the `index`th USB driver,
/// unless the driver found none.
fn stick(index: usize, channel: u64) -> Option<Stick> {
    let client = Client::open(channel).ok()?;
    let sectors = client.sectors()?;
    Some(Stick {
        client,
        sectors,
        index,
        channel,
    })
}

/// The boot log once it has not changed for `QUIET` milliseconds and the
/// display driver, if the kernel started one, has said what it drives, or
/// after `MOST` milliseconds.
fn quiet_log() -> Result<Vec<u8>, Error> {
    let until = clock().saturating_add(MOST);
    let mut log = read_all(LOG)?;
    loop {
        sleep(QUIET);
        let now = read_all(LOG)?;
        if now.len() == log.len() && display_said(&now) || clock() >= until {
            return Ok(now);
        }
        log = now;
    }
}

/// Whether `log` has the display driver's own line, or no display driver.
fn display_said(log: &[u8]) -> bool {
    let log = String::from_utf8_lossy(log);
    let started = log
        .lines()
        .any(|line| line.starts_with("adkos: driver display process="));
    !started || !adkos_report::display(&log).is_empty()
}

/// The reports zone, served by the USB driver.
struct Stick {
    client: Client,
    sectors: u64,
    /// Which of the USB drivers serves it, and on which channel.
    index: usize,
    channel: u64,
}

impl Disk for Stick {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        if self.client.transfer(write, sector, data) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.client.flush() {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }
}

/// The whole boot record at handle `record`: the boot log or the TPM event
/// log.
fn read_all(record: u64) -> Result<Vec<u8>, Error> {
    read_from(record, 0)
}

/// The boot record at handle `record` from `offset` on.
fn read_from(record: u64, offset: usize) -> Result<Vec<u8>, Error> {
    let (mut log, mut chunk) = (Vec::new(), [0; MAX_MESSAGE]);
    loop {
        let at = offset.saturating_add(log.len());
        let read = read_record(record, at as u64, &mut chunk)?;
        if read == 0 {
            return Ok(log);
        }
        log.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
}

impl Tally {
    fn add(&mut self, name: &str, passed: bool) {
        let outcome = if passed { "ok" } else { "failed" };
        self.outcomes.push((String::from(name), outcome));
        self.show(name, passed);
    }

    fn add_missing(&mut self, name: &str) {
        self.outcomes.push((String::from(name), "missing"));
        self.show(&format!("{name} missing"), false);
    }

    fn show(&mut self, name: &str, passed: bool) {
        self.checks = self.checks.saturating_add(1);
        let (verdict, color) = if passed {
            ("ok  ", GREEN)
        } else {
            self.failed = self.failed.saturating_add(1);
            ("FAIL", RED)
        };
        log(CONSOLE, format!("{verdict} {name}").as_bytes());
        let shown = format!("{color}{verdict}{PLAIN} {name}\n");
        draw(self.screen, &shown);
    }
}

fn show(screen: u64, line: &str) {
    log(CONSOLE, line.as_bytes());
    draw(screen, &format!("{line}\n"));
}

/// Draws `text`, until a display takes one no more: the same lines are on
/// the console.
fn draw(screen: u64, text: &str) {
    static GONE: AtomicBool = AtomicBool::new(false);
    if !GONE.load(Relaxed) && screen::text(screen, text.as_bytes()).is_err() {
        GONE.store(true, Relaxed);
    }
}
