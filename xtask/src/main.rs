#![forbid(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "host build tool that reads only the repository"
)]

mod attack_map;
mod build;
mod chaos;
mod fat;
mod guarantees;
mod hidden_chars;
mod idl;
mod markers;
mod outdated;
mod power_cuts;
mod qemu;
mod report;
mod scenarios;
mod size;
mod slots;
mod tracked;
#[cfg(test)]
mod workflows;

use std::error::Error;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use build::Profile;

type Result<T = ()> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const USAGE: &str = "\
usage: cargo xtask <command> [--release | --kasan]
       cargo xtask scenarios [<name>]
       cargo xtask chaos [--seed <n>] [--boots <n>] [--release | --kasan]
       cargo xtask verify [<crate>]
       cargo xtask semver [--since <rev>]
       cargo xtask miri [--shard <n>/<count>]
       cargo xtask report <before> <after>
       cargo xtask vet [--update]

commands:
  build      build the loader and the kernel into an EFI system partition
  run        build and boot adkos in QEMU: the screen in a window when there
             is a desktop, the serial console (kernel log) on stdio
  test       run host unit tests and boot scenarios in QEMU
  scenarios  run the boot scenarios in QEMU, without the host unit tests;
             `scenarios <name>` runs that one alone, and so does `kasan <name>`
  chaos      boot machines drawn from a seed (default: the clock), 8 unless
             `--boots` says how many: CPUs, threads per core, memory and CPU
             model; ends with `chaos seed=<n> scenarios=<n> failed=<n>
             skipped=<n>`, and a failed boot prints the command that boots
             its machine again
  kasan      run the boot scenarios with the kernel under KASAN (needs the
             nightly rust-src component); `--kasan` builds or runs it alone
  idl        generate libs/protocols from the protocols in idl/; `idl --check`
             only fails if the generated code is out of date
  lint       check formatting, run clippy and build the documentation of
             every target, with warnings as errors; clippy also builds the
             kernel logic and the libraries for aarch64
  size       fail if the kernel's lines or a crate's unsafe sites exceed their budget
  guarantees fail if a guarantee of the security model has no entry in
             docs/guarantees.md, or an entry names a test that does not exist
             or has no test
  attack-map fail if a source file or an on-disk format has no fuzz target,
             mutants or proof, no reason why outside input never reaches it,
             or no queued row; `--report` prints the share of code attacked
  verify     prove the Kani harnesses (needs cargo-kani); `verify <crate>` proves
             one crate
  deny       check dependency advisories, licenses and sources (needs cargo-deny)
  unused     fail if a crate declares a dependency it never uses (needs cargo-machete)
  vet        fail if an external crate has no audit, trusted publisher or
             exemption in supply-chain/ (needs cargo-vet, and the network
             only for crates of Cargo.lock not downloaded yet);
             vet --update fetches the other auditors' audits again
  outdated   fail if a crates.io crate the system uses as a normal dependency
             has had a newer stable release for more than 30 days (needs curl and the
             network; weekly)
  miri       run the kernel and library unit tests under Miri (needs the nightly miri component);
             `--shard <n>/<count>` runs only shard n (from 0) of count, for parallel runners
  coverage   fail if host unit tests reach fewer lines than before (needs cargo-llvm-cov)
  fuzz       fuzz the parsers, a minute each (needs cargo-fuzz and nightly)
  fuzz-short the short fuzz of ci-full: ten seconds per parser
  mutants    find parser and handle changes that no test notices (needs cargo-mutants)
  loom       explore every interleaving of the shared-memory ring under Loom
  timing     check in a release build that every primitive that handles a secret takes the same time for every input
  sanitize   host unit tests under AddressSanitizer and ThreadSanitizer (needs
             the nightly rust-src component)
  semver     fail if the public API of the app library or the protocols breaks
             without a new version, against where HEAD left <rev> (default
             origin/main; needs cargo-semver-checks)
  report     compare the summaries of two test mode reports, each a report
             saved from a stick or a serial console log; fails if a check
             stopped passing, more checks failed or a time grew by more
             than 25 %
  ci-fast    conflict markers, hidden characters, idl --check, size,
             guarantees, power cuts, attack map, lint, deny, unused, vet
             and host unit tests: minutes, for every pull request
  ci-full    ci-fast, boot scenarios in debug, in release and under KASAN,
             coverage, miri, loom, timing, a short fuzz, then verify: for
             every merge
  ci         same as ci-full
  nightly    ten minutes of fuzzing per target, long property tests, sanitizers,
             the boot scenarios under KASAN, then mutants";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match execute(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Runs every boot scenario, or only the one `options` name.
fn boot_scenarios(profile: Profile, options: &[String]) -> Result {
    let mut names = options.iter().filter(|option| !option.starts_with('-'));
    match (names.next(), names.next()) {
        (None, _) => scenarios::run_all(profile),
        (Some(name), None) => scenarios::run_one(profile, name),
        (Some(_), Some(_)) => Err("scenarios takes one name".into()),
    }
}

fn execute(args: &[String]) -> Result {
    let profile = if args.iter().any(|arg| arg == "--kasan") {
        Profile::Kasan
    } else {
        Profile::from_flag(args.iter().any(|arg| arg == "--release"))
    };
    let command = args.first().map(String::as_str);
    let options = args.get(1..).unwrap_or_default();
    let mut shard = None;
    let mut proved = None;
    if command == Some("verify") {
        proved = verified_crate(options)?;
    } else if command == Some("miri") {
        shard = Shard::parse(options)?;
    } else {
        let names_a_scenario = matches!(command, Some("scenarios" | "kasan"));
        let allowed = |arg: &str| {
            arg == "--release"
                || arg == "--kasan"
                || (command == Some("idl") && arg == "--check")
                || (command == Some("attack-map") && arg == "--report")
                || (names_a_scenario && !arg.starts_with('-'))
                || (command == Some("vet") && arg == "--update")
        };
        let checks_its_own_options = matches!(command, Some("semver" | "report" | "chaos"));
        let checked: &[String] = if checks_its_own_options { &[] } else { options };
        if let Some(unknown) = checked.iter().find(|arg| !allowed(arg)) {
            return Err(format!("unknown option {unknown}\n\n{USAGE}").into());
        }
    }
    build::prepare_keys()?;
    match command {
        Some("build") => build::system(profile, false).map(|esp| println!("{}", esp.display())),
        Some("run") => qemu::Machine::new(build::system(profile, true)?)
            .host_cpu()
            .interactive(),
        Some("test") => test(profile),
        Some("scenarios") => boot_scenarios(profile, options),
        Some("kasan") => boot_scenarios(Profile::Kasan, options),
        Some("chaos") => chaos::run(profile, options),
        Some("idl") => idl::run(&build::workspace(), args.iter().any(|arg| arg == "--check")),
        Some("lint") => lint(),
        Some("size") => size::check(&build::workspace()),
        Some("guarantees") => guarantees::check(&build::workspace()),
        Some("attack-map") if options.iter().any(|option| option == "--report") => {
            attack_map::report(&build::workspace())
        }
        Some("attack-map") => attack_map::check(&build::workspace()),
        Some("verify") => verify(proved),
        Some("deny") => deny(),
        Some("unused") => unused_dependencies(),
        Some("vet") => vet(args.iter().any(|arg| arg == "--update")),
        Some("outdated") => outdated::check(),
        Some("miri") => miri(shard),
        Some("coverage") => coverage(),
        Some("fuzz") => fuzz(60),
        Some("fuzz-short") => fuzz(SHORT_FUZZ_SECONDS),
        Some("mutants") => mutants(),
        Some("loom") => loom(),
        Some("timing") => timing(),
        Some("sanitize") => sanitize(),
        Some("semver") => semver(options),
        Some("report") => report::compare(options),
        Some("ci-fast") => ci_fast(),
        Some("ci" | "ci-full") => {
            ci_fast()?;
            scenarios::run_all(Profile::from_flag(false))?;
            scenarios::run_all(Profile::from_flag(true))?;
            scenarios::run_all(Profile::Kasan)?;
            coverage()?;
            miri(None)?;
            loom()?;
            timing()?;
            fuzz(SHORT_FUZZ_SECONDS)?;
            verify(None)
        }
        Some("nightly") => {
            let fuzzed = fuzz(600);
            let properties = long_properties();
            let sanitized = sanitize();
            let kasan = scenarios::run_all(Profile::Kasan);
            mutants()
                .and(fuzzed)
                .and(properties)
                .and(sanitized)
                .and(kasan)
        }
        _ => Err(USAGE.into()),
    }
}

fn ci_fast() -> Result {
    let texts = tracked::texts(&build::workspace())?;
    markers::check(&texts)?;
    hidden_chars::check(&texts)?;
    idl::run(&build::workspace(), true)?;
    size::check(&build::workspace())?;
    guarantees::check(&build::workspace())?;
    power_cuts::check(&build::workspace())?;
    attack_map::check(&build::workspace())?;
    lint()?;
    deny()?;
    unused_dependencies()?;
    vet(false)?;
    host_tests()
}

/// Runs the host unit tests, and the kernel's again as built for the boot
/// scenarios, so that what that build changes is tested too.
fn host_tests() -> Result {
    let mut host = build::cargo();
    host.arg("test").args(
        build::HOST_PACKAGES
            .iter()
            .flat_map(|package| ["--package", package]),
    );
    run(&mut host)?;
    let mut scenario_kernel = build::cargo();
    scenario_kernel.args([
        "test",
        "--package",
        "adkos-kernel",
        "--features",
        "scenarios",
    ]);
    run(&mut scenario_kernel)
}

fn test(profile: Profile) -> Result {
    host_tests()?;
    scenarios::run_all(profile)
}

const VERIFIED: [&str; 13] = [
    "libs/bootinfo",
    "libs/hid",
    "libs/tpm",
    "libs/ring",
    "libs/fs",
    "libs/gpt",
    "libs/keys",
    "libs/initrd",
    "libs/acpi",
    "libs/net",
    "libs/wire",
    "kernel",
    "libs/sign",
];

/// The crate that `verify <crate>` names, or `None` for every crate of
/// `VERIFIED`.
fn verified_crate(options: &[String]) -> Result<Option<&'static str>> {
    match options {
        [] => Ok(None),
        [option] => VERIFIED
            .iter()
            .find(|path| **path == option.as_str())
            .copied()
            .map(Some)
            .ok_or_else(|| {
                format!(
                    "unknown option {option}; verify takes one of {}\n\n{USAGE}",
                    VERIFIED.join(", ")
                )
                .into()
            }),
        _ => Err("verify takes one crate".into()),
    }
}

/// Proves one crate of `VERIFIED`, or all of them.
fn verify(crate_path: Option<&str>) -> Result {
    let crates = if crate_path.is_some() {
        crate_path.as_slice()
    } else {
        &VERIFIED
    };
    for crate_path in crates {
        prove(crate_path)?;
    }
    Ok(())
}

/// Every harness of the crate, in parallel: one CBMC per core. Parallel
/// runs need Kani's terse output, which still names each failed check.
fn prove(crate_path: &str) -> Result {
    let mut kani = build::cargo();
    kani.current_dir(build::workspace().join(crate_path)).args([
        "kani",
        "-Z",
        "unstable-options",
        "--harness-timeout",
        "600s",
        "--jobs",
        "--output-format",
        "terse",
    ]);
    run(&mut kani).map_err(|error| {
        format!(
            "{error}\nif a tool is missing, verify needs Kani: cargo install --locked kani-verifier && cargo kani setup"
        )
        .into()
    })
}

/// A second architecture, so code that only `x86_64` can build stays in the
/// crates of `NON_PORTABLE_PACKAGES`. No image is built for it yet.
const PORTABLE_TARGET: &str = "aarch64-unknown-none";

/// Host packages that are not built for `PORTABLE_TARGET`: the user runtime
/// makes system calls in `x86_64` assembly, and xtask runs only on the host.
const NON_PORTABLE_PACKAGES: [&str; 2] = ["adkos-user", "xtask"];

/// `--package` arguments for the kernel logic and the libraries.
fn portable_packages() -> Vec<&'static str> {
    build::HOST_PACKAGES
        .iter()
        .filter(|package| !NON_PORTABLE_PACKAGES.contains(package))
        .flat_map(|package| ["--package", package])
        .collect()
}

/// The packages with features. Clippy reads them with every feature on and
/// again with none, so code behind `cfg(not(feature = ...))` is read too.
const FEATURED_PACKAGES: [&str; 4] = [
    "adkos-core",
    "adkos-kernel",
    "adkos-protocols",
    "adkos-wire",
];

fn lint() -> Result {
    run(build::cargo().args(["fmt", "--all", "--check"]))?;
    let host_packages: Vec<&str> = build::HOST_PACKAGES
        .iter()
        .flat_map(|package| ["--package", package])
        .collect();
    run(build::cargo()
        .args(["clippy", "--all-targets", "--all-features"])
        .args(&host_packages)
        .args(["--", "-D", "warnings"]))?;
    let featured_host: Vec<&str> = FEATURED_PACKAGES
        .iter()
        .filter(|package| build::HOST_PACKAGES.contains(package))
        .flat_map(|package| ["--package", package])
        .collect();
    run(build::cargo()
        .args(["clippy", "--all-targets"])
        .args(&featured_host)
        .args(["--", "-D", "warnings"]))?;
    run(documentation().arg("--all-features").args(&host_packages))?;
    run(build::cargo()
        .args(["clippy", "--target", PORTABLE_TARGET])
        .args(portable_packages())
        .args(["--", "-D", "warnings"]))?;
    for (package, target) in build::TARGET_PACKAGES {
        let package_and_target = ["--package", package, "--target", target];
        run(build::cargo()
            .arg("clippy")
            .args(package_and_target)
            .args(["--", "-D", "warnings"]))?;
        if FEATURED_PACKAGES.contains(&package) {
            run(build::cargo()
                .args(["clippy", "--all-features"])
                .args(package_and_target)
                .args(["--", "-D", "warnings"]))?;
        }
        run(documentation().args(package_and_target))?;
    }
    run(&mut build::kasan_lint())
}

/// `cargo doc` that fails on a broken link or malformed doc comment, private
/// items included.
fn documentation() -> Command {
    let mut doc = build::cargo();
    doc.args(["doc", "--no-deps", "--document-private-items"])
        .env("RUSTDOCFLAGS", "-D warnings");
    doc
}

/// Runs cargo-deny on the workspace and on `fuzz/` and `loom/`, which are
/// workspaces of their own under the same `deny.toml`.
fn deny() -> Result {
    run(build::cargo().args(["deny", "--workspace", "check"]))?;
    for manifest in ["fuzz/Cargo.toml", "loom/Cargo.toml"] {
        run(build::cargo().args(["deny", "--manifest-path", manifest, "check"])).map_err(
            |error| format!("{error}\nif a tool is missing, deny needs cargo-deny: cargo install --locked cargo-deny"),
        )?;
    }
    Ok(())
}

/// Reads every manifest under the workspace, fuzz/ and loom/ included.
fn unused_dependencies() -> Result {
    let mut machete = Command::new("cargo-machete");
    machete.current_dir(build::workspace());
    run(&mut machete).map_err(|error| {
        format!("{error}\nif a tool is missing, unused needs cargo-machete: cargo install --locked cargo-machete").into()
    })
}

/// fuzz/ and loom/ are workspaces of their own, each with its supply-chain/.
/// The other auditors' audits are kept in `imports.lock`, so a check reads
/// nothing from the network but the crates its `Cargo.lock` names; `update`
/// fetches the audits again and drops the auditors' email addresses, which
/// the repository does not keep.
fn vet(update: bool) -> Result {
    for directory in ["", "fuzz", "loom"] {
        let directory = build::workspace().join(directory);
        let imports = directory.join("supply-chain/imports.lock");
        let vet = |args: &[&str]| {
            run(build::cargo().current_dir(&directory).arg("vet").args(args)).map_err(|error| {
                format!(
                    "{error}\nif a tool is missing, vet needs cargo-vet: cargo install --locked cargo-vet;\n\
                     if a crate needs an audit not imported yet: cargo xtask vet --update"
                )
            })
        };
        if update {
            std::fs::write(&imports, "")?;
            vet(&["regenerate", "imports"])?;
            std::fs::write(
                &imports,
                without_emails(&std::fs::read_to_string(&imports)?),
            )?;
        }
        if std::fs::read_to_string(&imports)?.contains('@') {
            return Err(format!(
                "{} names an email address; run cargo xtask vet --update",
                imports.display()
            )
            .into());
        }
        run(build::cargo()
            .current_dir(&directory)
            .args(["fetch", "--locked"]))?;
        vet(&["--locked", "--frozen"])?;
    }
    Ok(())
}

/// Drops every email address in `text`, with the angle brackets and the
/// space before it, keeping the names beside them.
fn without_emails(text: &str) -> String {
    let mut kept = text.to_owned();
    for email in emails(text) {
        kept = kept
            .replace(&format!(" <{email}>"), "")
            .replace(&format!("<{email}>"), "")
            .replace(email, "");
    }
    kept
}

/// The words of `text` shaped like an email address: something, `@`, then a
/// dotted host, with no `/`, so `@login` and `owner/repo@rev` are not.
fn emails(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || "\"'<>,[]()".contains(c))
        .filter(|word| {
            word.split_once('@').is_some_and(|(name, host)| {
                !name.is_empty() && host.contains('.') && !word.contains('/')
            })
        })
}

/// Loom runs on the stable toolchain, in its own workspace; optimised, since
/// it replays each model once per interleaving.
fn loom() -> Result {
    run(build::cargo().args(["test", "--release", "--manifest-path", "loom/Cargo.toml"]))
}

/// One test at a time, so the timings do not disturb each other, printing every
/// t so a run shows how far each primitive is from the limit.
fn timing() -> Result {
    run(build::cargo().args([
        "test",
        "--release",
        "--package",
        "adkos-crypto",
        "--test",
        "timing",
        "--",
        "--ignored",
        "--test-threads=1",
        "--nocapture",
    ]))
}

/// The sanitizers instrument the standard library too, so it is rebuilt with
/// them (`-Zbuild-std`), each into a target directory of its own. Tests
/// unwind, as build-std must agree on one panic strategy. The heap check
/// asks for an impossible block on purpose and expects it to fail, not to
/// abort the process, and kernel tests leak their fixtures to get `'static`
/// data, so leaks are not checked. `xtask` is left out: it is build tooling
/// that runs rustfmt and QEMU, not adkos code.
fn sanitize() -> Result {
    let toolchain = nightly_toolchain();
    for sanitizer in ["thread", "address"] {
        let flags = format!("-Zsanitizer={sanitizer}");
        let mut test = nightly_cargo(&toolchain);
        test.env("RUSTFLAGS", &flags)
            .env("RUSTDOCFLAGS", &flags)
            .env("CARGO_TARGET_DIR", format!("target/sanitize-{sanitizer}"))
            .env("CARGO_PROFILE_DEV_PANIC", "unwind")
            .env("ASAN_OPTIONS", "allocator_may_return_null=1:detect_leaks=0")
            .env("TSAN_OPTIONS", "allocator_may_return_null=1")
            .args([
                "test",
                "-Zbuild-std",
                "--target",
                HOST_TARGET,
                "--no-fail-fast",
            ])
            .args(["--lib", "--tests"])
            .args(
                build::HOST_PACKAGES
                    .iter()
                    .filter(|package| **package != "xtask")
                    .flat_map(|package| ["--package", package]),
            );
        run(&mut test).map_err(|error| {
            format!(
                "{error}\nif a tool is missing, sanitize needs: rustup toolchain install {toolchain} --component rust-src"
            )
        })?;
    }
    Ok(())
}

/// The sanitizers need an explicit target so `-Zsanitizer` skips build scripts.
const HOST_TARGET: &str = "x86_64-unknown-linux-gnu";

/// Libraries whose unit tests Miri interprets in seconds, run as one job.
const MIRI_PACKAGES: [&str; 17] = [
    "adkos-abi",
    "adkos-acpi",
    "adkos-bootinfo",
    "adkos-console",
    "adkos-elf",
    "adkos-heap",
    "adkos-hid",
    "adkos-initrd",
    "adkos-iommu",
    "adkos-net",
    "adkos-protocols",
    "adkos-report",
    "adkos-ring",
    "adkos-serve",
    "adkos-shell",
    "adkos-user",
    "adkos-wire",
];

/// The fast job, then each of `MIRI_SLOW`.
const MIRI_JOBS: usize = 1 + MIRI_SLOW.len();

/// Slower tests (minutes each under Miri, even where tests shrink their sizes
/// with `cfg(miri)`), each job its own process so they run side by side. A job
/// that names a test filter is paired with one that skips it, so no test is
/// lost.
///
/// The order sets the shards: the fast job is job 0, entry `n` here is job
/// `n + 1`, and a job runs on shard `job % count`. With the six shards of
/// `ci-full`, the fast job and the first five entries each lead a shard, and
/// the shorter entries after them join those shards, so no runner interprets
/// three long jobs at once. Keep that when adding a job.
const MIRI_SLOW: [&[&str]; 15] = [
    &["--package", "adkos-crypto"],
    &["--package", "adkos-fs", "--", "journal", "--skip", "crash"],
    &["--package", "adkos-vault", "--", "volume"],
    &[
        "--package",
        "adkos-fs",
        "--",
        "--skip",
        "crash",
        "--skip",
        "sealed",
        "--skip",
        "journal",
        "--skip",
        "replay",
        "--skip",
        "fails_to_read",
    ],
    &[
        "--package",
        "adkos-fs",
        "--",
        "sealed",
        "replay",
        "fails_to_read",
        "--skip",
        "crash",
        "--skip",
        "journal",
    ],
    &["--package", "adkos-keys"],
    &["--package", "adkos-kernel", "--", "random_system_calls"],
    &["--package", "adkos-sign", "--", "either_broken_half"],
    &["--package", "adkos-sign", "--", "hybrid_keys"],
    &[
        "--package",
        "adkos-kernel",
        "--",
        "--skip",
        "random_system_calls",
    ],
    &["--package", "adkos-tpm"],
    &["--package", "adkos-fs", "--", "crash"],
    &["--package", "adkos-vault", "--", "--skip", "volume"],
    &[
        "--package",
        "adkos-sign",
        "--",
        "--skip",
        "either_broken_half",
        "--skip",
        "hybrid_keys",
    ],
    &["--package", "adkos-secure-boot"],
];

/// Miri and cargo-fuzz need a nightly toolchain; `ADKOS_NIGHTLY` picks which one.
fn nightly_toolchain() -> String {
    std::env::var("ADKOS_NIGHTLY").unwrap_or_else(|_| "nightly".into())
}

/// Cargo on the nightly toolchain, in the workspace.
fn nightly_cargo(toolchain: &str) -> Command {
    let mut command = Command::new("rustup");
    command
        .current_dir(build::workspace())
        .env("ADKOS_PUBLIC_KEY", build::public_key_path())
        .args(["run", toolchain, "cargo"]);
    command
}

/// One of `count` parts of the Miri jobs, so CI can spread them over
/// runners; job `i` belongs to shard `i % count`, so no shard is empty.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Shard {
    index: usize,
    count: usize,
}

impl Shard {
    fn parse(args: &[String]) -> Result<Option<Self>> {
        let [flag, value] = args else {
            return match args {
                [] => Ok(None),
                _ => Err(format!("miri takes only --shard <n>/<count>\n\n{USAGE}").into()),
            };
        };
        let parsed = value
            .split_once('/')
            .and_then(|(index, count)| Some((index.parse().ok()?, count.parse().ok()?)));
        match parsed {
            Some((index, count)) if flag == "--shard" && index < count && count <= MIRI_JOBS => {
                Ok(Some(Self { index, count }))
            }
            _ => Err(format!(
                "bad shard {flag} {value}: want --shard <n>/<count>, n < count <= {MIRI_JOBS}"
            )
            .into()),
        }
    }

    fn holds(self, job: usize) -> bool {
        job % self.count == self.index
    }
}

/// Runs this shard's Miri jobs in parallel. It builds their tests first, so
/// that the jobs do not wait on Cargo's lock.
fn miri(shard: Option<Shard>) -> Result {
    let toolchain = nightly_toolchain();
    let fast: Vec<&str> = MIRI_PACKAGES
        .iter()
        .flat_map(|package| ["--package", package])
        .collect();
    let jobs: Vec<&[&str]> = std::iter::once(&fast[..])
        .chain(MIRI_SLOW)
        .enumerate()
        .filter(|(job, _)| shard.is_none_or(|shard| shard.holds(*job)))
        .map(|(_, job)| job)
        .collect();
    let packages = jobs
        .iter()
        .flat_map(|job| job.iter().take_while(|arg| **arg != "--"));
    let mut build = nightly_cargo(&toolchain);
    build.args(["miri", "test", "--no-run"]).args(packages);
    if let Err(error) = run(&mut build) {
        return Err(format!(
            "{error}\nif a tool is missing, miri needs: rustup toolchain install {toolchain} --component miri"
        )
        .into());
    }
    let children = jobs
        .iter()
        .map(|job| {
            let mut command = nightly_cargo(&toolchain);
            command.args(["miri", "test"]).args(*job);
            let child = command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            Ok((command, child))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut failed = Vec::new();
    for (command, child) in children {
        let output = child.wait_with_output()?;
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        if !output.status.success() {
            failed.push(format!("{command:?} failed with {}", output.status));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("\n").into())
    }
}

/// Line coverage of the host unit tests may only go up; raise it as tests grow.
const COVERAGE_FLOOR: &str = "96";

/// xtask and the user runtime are left out: the boot scenarios exercise
/// them, and the runtime's host tests cover only its `unsafe` memory access.
fn coverage() -> Result {
    let packages = build::HOST_PACKAGES
        .iter()
        .filter(|package| !["xtask", "adkos-user"].contains(package))
        .flat_map(|package| ["--package", package]);
    run(build::cargo()
        .args(["llvm-cov", "--summary-only", "--fail-under-lines"])
        .arg(COVERAGE_FLOOR)
        .args(packages))
    .map_err(|error| {
        format!("{error}\nif a tool is missing, coverage needs cargo-llvm-cov: cargo install --locked cargo-llvm-cov")
            .into()
    })
}

/// The fuzz targets: one file each in `fuzz/fuzz_targets/`, named like the
/// target, sorted by name. A new target needs no list to edit.
fn fuzz_targets(fuzz: &std::path::Path) -> Result<Vec<String>> {
    let mut targets = Vec::new();
    for entry in std::fs::read_dir(fuzz.join("fuzz_targets"))? {
        let path = entry?.path();
        if !path.is_file() || path.extension().is_none_or(|extension| extension != "rs") {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|name| !name.starts_with('.'))
            .ok_or_else(|| format!("{} is not a fuzz target name", path.display()))?;
        targets.push(name.to_owned());
    }
    targets.sort_unstable();
    Ok(targets)
}

/// The toolchain's host triple. cargo-fuzz defaults to the triple it was
/// built for, which is musl for prebuilt binaries, and the sanitizer cannot
/// link against static musl.
fn host_triple(toolchain: &str) -> Result<String> {
    let output = Command::new("rustup")
        .args(["run", toolchain, "rustc", "-vV"])
        .output()?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .ok_or_else(|| format!("rustc on {toolchain} reports no host triple").into())
}

/// How long ci-full fuzzes each target.
const SHORT_FUZZ_SECONDS: u32 = 10;

/// Fuzzes every target for `seconds`, as many at a time as the machine has
/// CPUs, since a libFuzzer run uses one. The targets are built first, in one
/// cargo run, so that no job waits for another's build. Crashes land in
/// `fuzz/artifacts/<target>/`.
fn fuzz(seconds: u32) -> Result {
    let toolchain = nightly_toolchain();
    let host = host_triple(&toolchain)?;
    let targets = fuzz_targets(&build::workspace().join("fuzz"))?;
    run(nightly_cargo(&toolchain).args(["fuzz", "build", "--target", &host]))
        .map_err(|error| with_fuzz_hint(error.as_ref(), &toolchain))?;
    let next = AtomicUsize::new(0);
    let workers = thread::available_parallelism().map_or(1, usize::from);
    let failures: Vec<String> = thread::scope(|scope| {
        let jobs: Vec<_> = (0..workers.min(targets.len()))
            .map(|_| scope.spawn(|| fuzz_targets_from(&targets, &next, &toolchain, &host, seconds)))
            .collect();
        jobs.into_iter().filter_map(failure_of).collect()
    });
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n").into())
    }
}

/// What went wrong in a finished fuzz job, if anything.
fn failure_of(job: thread::ScopedJoinHandle<Result>) -> Option<String> {
    match job.join() {
        Ok(outcome) => outcome.err().map(|error| error.to_string()),
        Err(_) => Some("a fuzz job panicked".to_owned()),
    }
}

/// Takes targets from the shared list until none is left or one of its own
/// fails; the other jobs go on with the rest.
fn fuzz_targets_from(
    targets: &[String],
    next: &AtomicUsize,
    toolchain: &str,
    host: &str,
    seconds: u32,
) -> Result {
    while let Some(target) = targets.get(next.fetch_add(1, Ordering::Relaxed)) {
        let mut fuzz = nightly_cargo(toolchain);
        fuzz.args(["fuzz", "run", "--target", host, target])
            .args(inputs(target)?)
            .arg("--")
            .arg(format!("-max_total_time={seconds}"));
        run(&mut fuzz).map_err(|error| with_fuzz_hint(error.as_ref(), toolchain))?;
    }
    Ok(())
}

/// `error` with what fuzzing needs installed, in case a tool is missing.
fn with_fuzz_hint(error: &dyn Error, toolchain: &str) -> String {
    format!(
        "{error}\nif a tool is missing, fuzz needs: cargo install --locked cargo-fuzz && rustup toolchain install {toolchain}"
    )
}

/// The input folders of `target`: the corpus that grows, which libFuzzer
/// writes to and the CI caches, then the hand-made seeds and the saved
/// regressions in the repository, which every run replays first.
fn inputs(target: &str) -> Result<Vec<std::path::PathBuf>> {
    let fuzz = build::workspace().join("fuzz");
    let corpus = fuzz.join("corpus").join(target);
    std::fs::create_dir_all(&corpus)?;
    let kept = ["seeds", "regressions"].map(|kind| fuzz.join(kind).join(target));
    Ok([corpus]
        .into_iter()
        .chain(kept.into_iter().filter(|folder| folder.is_dir()))
        .collect())
}

/// Crates whose public API apps build against, with their folders: the app
/// library and the protocols generated from the IDL.
const PUBLIC_API: [(&str, &str); 2] = [
    ("adkos-user", "user"),
    ("adkos-protocols", "libs/protocols"),
];

/// Compares the public API with the one at the merge base of HEAD and
/// `--since` (default `origin/main`), with cargo-semver-checks. A break needs a
/// new minor version of the crate (`0.x` rules).
fn semver(options: &[String]) -> Result {
    let since = match options {
        [] => "origin/main",
        [flag, revision] if flag == "--since" => revision,
        _ => return Err(format!("semver takes only --since <rev>\n\n{USAGE}").into()),
    };
    let base = Command::new("git")
        .args(["merge-base", "HEAD", since])
        .output()?;
    if !base.status.success() {
        return Err(format!("no merge base of HEAD and {since}; fetch it first").into());
    }
    let base = String::from_utf8(base.stdout)?;
    let base = base.trim();
    let mut check = build::cargo();
    check.args(["semver-checks", "check-release", "--baseline-rev", base]);
    let mut compared = false;
    for (package, folder) in PUBLIC_API {
        if existed(base, package, folder)? {
            check.args(["--package", package]);
            compared = true;
        } else {
            println!("semver: {package} is new since {base}, nothing to compare");
        }
    }
    if !compared {
        return Ok(());
    }
    run(&mut check).map_err(|error| {
        format!(
            "{error}\nif a tool is missing, semver needs cargo-semver-checks: cargo install --locked cargo-semver-checks"
        )
        .into()
    })
}

/// Whether `package` already had its name in `folder` at `base`: a crate that
/// is new, or was renamed, has no earlier API to break.
fn existed(base: &str, package: &str, folder: &str) -> Result<bool> {
    let manifest = Command::new("git")
        .args(["show", &format!("{base}:{folder}/Cargo.toml")])
        .output()?;
    let named = format!("name = \"{package}\"");
    Ok(manifest.status.success()
        && String::from_utf8_lossy(&manifest.stdout)
            .lines()
            .any(|line| line.trim() == named))
}

/// The property tests, with many more cases than the host tests run, and
/// the slot table's power cuts with every subset of up to eight cached
/// writes at each cut.
fn long_properties() -> Result {
    run(build::cargo()
        .args([
            "test",
            "--release",
            "--package",
            "adkos-fs",
            "--package",
            "adkos-vault",
            "props::",
        ])
        .env("PROPTEST_CASES", "200000"))?;
    run(build::cargo()
        .args([
            "test",
            "--release",
            "--package",
            "adkos-gpt",
            "power_cuts::",
        ])
        .env("POWER_CUT_MASKS", "256"))
}

/// Which files are mutated is set in `.cargo/mutants.toml`.
fn mutants() -> Result {
    run(build::cargo().arg("mutants")).map_err(|error| {
        format!("{error}\nif a tool is missing, mutants needs cargo-mutants: cargo install --locked cargo-mutants").into()
    })
}

fn run(command: &mut Command) -> Result {
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{command:?} failed with {status}").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    /// Each `cfg` the workspace declares in `check-cfg`, and the pass that reads
    /// the code behind it. A new `cfg` needs a pass before it lands.
    const CFG_PASSES: [(&str, &str); 3] = [
        (
            "kasan",
            "clippy of the kernel under `--cfg kasan` (`build::kasan_lint`)",
        ),
        (
            "chacha20_backend",
            "the target passes read it set, as `.cargo/config.toml` sets it for bare-metal targets; the host passes read it unset",
        ),
        (
            "kani",
            "`cargo xtask verify` compiles it; clippy cannot, as the `kani` crate exists only under Kani",
        ),
    ];

    /// The text of the root `Cargo.toml`.
    fn workspace_manifest() -> Result<String> {
        Ok(std::fs::read_to_string(
            build::workspace().join("Cargo.toml"),
        )?)
    }

    #[test]
    fn every_declared_cfg_has_a_lint_pass() -> Result {
        let manifest = workspace_manifest()?;
        let (_, declared) = manifest
            .split_once("check-cfg = [")
            .ok_or("no check-cfg list")?;
        let (declared, _) = declared.split_once(']').ok_or("unclosed check-cfg")?;
        let names: Vec<&str> = declared
            .split("cfg(")
            .skip(1)
            .filter_map(|cfg| cfg.split([')', ',']).next())
            .collect();
        assert!(!names.is_empty());
        for name in &names {
            assert!(
                CFG_PASSES.iter().any(|(cfg, _)| cfg == name),
                "cfg({name}) has no lint pass in CFG_PASSES"
            );
        }
        for (cfg, _) in CFG_PASSES {
            assert!(
                names.contains(&cfg),
                "CFG_PASSES names cfg({cfg}), which is not declared"
            );
        }
        Ok(())
    }

    /// Whether a package manifest gives the package features: a
    /// `[features]` table, dotted `features.` keys, or an optional
    /// dependency, which is a feature of its own.
    fn has_features(manifest: &str) -> bool {
        manifest.lines().map(str::trim_start).any(|line| {
            line.starts_with("[features]")
                || line.starts_with("features.")
                || line.replace(' ', "").contains("optional=true")
        })
    }

    #[test]
    fn features_are_found_however_the_manifest_writes_them() {
        for manifest in [
            "[package]\n[features]",
            "[features]  # what the build may add\r\nx = []",
            "[package]\nfeatures.x = []",
            "[dependencies]\nlog = { version = \"1\", optional = true }",
        ] {
            assert!(has_features(manifest), "{manifest:?}");
        }
        assert!(!has_features(
            "[package]\nname = \"x\"\n[dependencies]\nlog = \"1\""
        ));
    }

    #[test]
    fn every_package_with_features_is_linted_with_and_without_them() -> Result {
        let manifest = workspace_manifest()?;
        let (_, members) = manifest.split_once("members = [").ok_or("no members")?;
        let (members, _) = members.split_once(']').ok_or("unclosed members")?;
        let mut featured = Vec::new();
        let members = members
            .split(',')
            .map(|member| member.trim().trim_matches('"'))
            .filter(|member| !member.is_empty());
        for member in members {
            let crate_manifest =
                std::fs::read_to_string(build::workspace().join(member).join("Cargo.toml"))?;
            if has_features(&crate_manifest) {
                let name = crate_manifest
                    .lines()
                    .find_map(|line| line.strip_prefix("name = "))
                    .ok_or("no package name")?;
                featured.push(name.trim_matches('"').to_owned());
            }
        }
        featured.sort();
        assert_eq!(featured, FEATURED_PACKAGES);
        Ok(())
    }

    #[test]
    fn imports_keep_auditor_names_but_not_their_emails() {
        let imports = "who = \"Ann Lee <ann@example.org>\"\nwho = [\"Bo<b@x.y>\", \"c@d.e\"]\n\
                       notes = \"a <b> c, see @login and owner/repo@v1.2\"\n";
        let kept = without_emails(imports);
        assert_eq!(
            kept,
            "who = \"Ann Lee\"\nwho = [\"Bo\", \"\"]\nnotes = \"a <b> c, see @login and owner/repo@v1.2\"\n"
        );
        assert_eq!(emails(&kept).next(), None);
    }

    #[test]
    fn only_the_scenarios_take_a_name_and_only_one() {
        let error = execute(&options("test boots_without_acpi")).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("unknown option boots_without_acpi")
        );
        let two = options("boots_without_acpi boots_to_kernel_with_128_mib");
        let error = boot_scenarios(Profile::from_flag(false), &two).unwrap_err();
        assert_eq!(error.to_string(), "scenarios takes one name");
    }

    #[test]
    fn miri_shards_split_every_job_once() -> Result {
        assert_eq!(Shard::parse(&[])?, None);
        for count in 1..=MIRI_JOBS {
            let shards = (0..count)
                .map(|index| Shard::parse(&options(&format!("--shard {index}/{count}"))))
                .collect::<Result<Vec<_>>>()?;
            for job in 0..MIRI_JOBS {
                let owners = shards.iter().flatten().filter(|shard| shard.holds(job));
                assert_eq!(owners.count(), 1, "job {job} of {count} shards");
            }
        }
        let too_many = format!("--shard 0/{}", MIRI_JOBS + 1);
        for bad in [
            "--shard",
            "--shard 6/6",
            "--shard 0/0",
            "--shard 1",
            "--part 0/2",
            "--shard 0/2 x",
            "--release",
            &too_many,
        ] {
            assert!(Shard::parse(&options(bad)).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn verify_takes_a_known_crate() -> Result {
        assert_eq!(verified_crate(&options("libs/net"))?, Some("libs/net"));
        assert_eq!(verified_crate(&[])?, None);
        Ok(())
    }

    #[test]
    fn verify_refuses_unknown_crates_and_options() {
        for bad in ["libs/nope", "libs/net libs/ring", "--since", "--release"] {
            assert!(verified_crate(&options(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn hostile_bytes_reach_every_request_and_event_of_every_protocol() -> Result {
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let protocols = workspace.join("libs/protocols/src");
        let target =
            std::fs::read_to_string(workspace.join("fuzz/fuzz_targets/protocol_bytes.rs"))?;
        let (_, call) = target
            .split_once("requests_then_events!(")
            .ok_or("no list of messages")?;
        let lists: Vec<&str> = call.split(['[', ']']).skip(1).step_by(2).collect();
        let listed = |list: &str, module: &str| list.split(',').any(|name| name.trim() == module);
        for module in protocol_modules(&std::fs::read_to_string(protocols.join("lib.rs"))?) {
            let source = std::fs::read_to_string(protocols.join(format!("{module}.rs")))?;
            for (index, kind) in ["Request", "Event"].iter().enumerate() {
                let defined = [" ", "<"]
                    .iter()
                    .any(|after| source.contains(&format!("pub enum {kind}{after}")));
                let fuzzed = lists.get(index).is_some_and(|list| listed(list, module));
                assert_eq!(defined, fuzzed, "{module}::{kind} in protocol_bytes");
            }
        }
        Ok(())
    }

    /// The modules of `libs/protocols` outside its tests.
    fn protocol_modules(lib: &str) -> Vec<&str> {
        let mut gated = false;
        let mut modules = Vec::new();
        for line in lib.lines().map(str::trim) {
            if let Some(module) = line
                .strip_prefix("pub mod ")
                .and_then(|rest| rest.strip_suffix(';'))
                && !gated
            {
                modules.push(module);
            }
            gated = line.starts_with("#[cfg(test)]");
        }
        modules
    }

    #[test]
    fn every_fuzz_target_has_seeds_and_kept_inputs_name_a_target() -> Result {
        let fuzz = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz");
        let targets = super::fuzz_targets(&fuzz)?;
        assert!(!targets.is_empty(), "fuzz/fuzz_targets has no targets");
        for target in &targets {
            let seeds = std::fs::read_dir(fuzz.join("seeds").join(target))?;
            assert!(seeds.count() > 0, "{target} has no seeds");
        }
        for kind in ["seeds", "regressions"] {
            for folder in std::fs::read_dir(fuzz.join(kind))? {
                let name = folder?.file_name();
                let name = name.to_string_lossy();
                assert!(
                    targets.iter().any(|target| *target == name),
                    "{kind}/{name} names no target"
                );
            }
        }
        Ok(())
    }

    /// cargo-fuzz builds only the binaries `fuzz/Cargo.toml` declares, so
    /// each target file has its `[[bin]]`, in name order: two new targets
    /// then land in different places of the manifest.
    #[test]
    fn the_fuzz_manifest_declares_every_target_in_name_order() -> Result {
        let fuzz = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz");
        let manifest = std::fs::read_to_string(fuzz.join("Cargo.toml"))?;
        let declared: Vec<(String, String)> = manifest
            .split("[[bin]]")
            .skip(1)
            .map(|bin| (quoted_value(bin, "name"), quoted_value(bin, "path")))
            .collect();
        let expected: Vec<(String, String)> = super::fuzz_targets(&fuzz)?
            .into_iter()
            .map(|target| (target.clone(), format!("fuzz_targets/{target}.rs")))
            .collect();
        assert_eq!(declared, expected, "fuzz/Cargo.toml [[bin]] entries");
        Ok(())
    }

    /// The value of `key = "value"` in a block of a TOML file, or "".
    fn quoted_value(block: &str, key: &str) -> String {
        block
            .lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| name.trim() == key)
            .map_or(String::new(), |(_, value)| {
                value.trim().trim_matches('"').to_owned()
            })
    }

    #[test]
    fn ci_full_proves_every_verified_crate() -> Result {
        let workflow = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../.github/workflows/ci-full.yml"),
        )?;
        let matrix = workflow
            .lines()
            .find_map(|line| line.trim().strip_prefix("crate: ["))
            .and_then(|line| line.strip_suffix(']'))
            .ok_or("ci-full.yml has no Kani crate matrix")?;
        let mut listed: Vec<&str> = matrix.split(',').map(str::trim).collect();
        let mut verified = VERIFIED.to_vec();
        listed.sort_unstable();
        verified.sort_unstable();
        assert_eq!(listed, verified);
        Ok(())
    }
}
