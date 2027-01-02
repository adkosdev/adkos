#![forbid(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "host build tool that reads only the repository"
)]
#![expect(
    clippy::let_underscore_must_use,
    reason = "host build tool: it writes to strings, cleans up and stops QEMU on a best-effort basis, and checks what a dropped read or write meant at the next step"
)]

mod age;
mod attack_map;
mod bad_network;
mod bench;
mod broken_slots;
mod build;
mod build_time;
mod chaos;
mod clocks;
mod compiled_files;
#[cfg(test)]
mod deadlines;
#[cfg(test)]
mod debt;
mod discarded;
mod doc_lines;
mod ek;
mod fail_open;
mod fat;
mod faults;
mod firmware_keys;
mod firmware_update;
mod flush_cuts;
mod fuzz_coverage;
mod guarantees;
#[cfg(test)]
mod handwritten;
mod hidden_chars;
mod idl;
mod included_code;
mod interrupts;
mod jump_tables;
mod kani;
mod limit_mutants;
mod limits;
#[cfg(test)]
mod listed;
mod little_memory;
mod markers;
mod message_cost;
mod miri;
mod mutant_exclusions;
#[cfg(test)]
mod mutant_vec;
mod nightly;
mod outdated;
mod ports;
mod power_cuts;
mod qemu;
mod qemu_aarch64;
mod raw_bytes;
mod recorded_disk;
mod refused_frame;
mod registers;
#[cfg(test)]
mod registries;
mod release;
mod report;
mod rest;
mod scenarios;
mod secrets;
mod setup_cuts;
mod size;
mod slots;
mod stub_kernel;
mod test_modules;
mod touched;
mod tracked;
mod unsafe_api;
mod unsafe_ledger;
mod unsafe_ratchet;
#[cfg(test)]
mod waits;
#[cfg(test)]
mod workflows;

use std::error::Error;
use std::ffi::OsStr;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread;

use build::Profile;

type Result<T = ()> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const USAGE: &str = "\
usage: cargo xtask <command> [--release | --kasan]
       cargo xtask scenarios [<name>]
       cargo xtask chaos [--seed <n> [--shrink]] [--boots <n> | --kept] [--release | --kasan]
       cargo xtask bench net [--peer <ip:port>] [--seconds <n>] [--release | --kasan]
       cargo xtask verify [<crate>...]
       cargo xtask verify-crates <rev>
       cargo xtask semver [--since <rev>]
       cargo xtask size [--since <rev>]
       cargo xtask idl-unused [--since <rev>]
       cargo xtask age [--since <rev>]
       cargo xtask miri [--shard <n>/<count>] [--since <rev>] | --added <rev>
       cargo xtask miri-packages <rev>
       cargo xtask miri-times <junit.xml>... | --since <rev>
       cargo xtask big-endian [--since <rev>]
       cargo xtask report <before> <after>
       cargo xtask nightly [<stage>...]
       cargo xtask vet [--update]
       cargo xtask release --root-public <file> [--profile <file>]

commands:
  build      build the loader and the kernel into an EFI system partition
  release    build a release's payload (loader, kernel, initrd and release
             record, unsigned) into target/payload, the same bytes on any
             machine, trusting the root public key in <file>; `--profile`
             optimises it with that profile instead of the stored one; prints
             and writes target/payload.sha512
  reproduce  build the payload here and in a second checkout of HEAD at
             another path, with a toy profile and as a release is built, and
             fail unless the bytes match; on a mismatch the second payload
             stays in target/reproduce (nightly)
  run        build and boot adkos in QEMU: the screen in a window when there
             is a desktop, the serial console (kernel log) on stdio
  test       run host unit tests and boot scenarios in QEMU
  scenarios  run the boot scenarios in QEMU, without the host unit tests;
             `scenarios <name>` runs that one alone, and so does `kasan <name>`
  chaos      boot machines drawn from a seed (default: the clock), 8 unless
             `--boots` says how many: CPUs, threads per core, memory, CPU
             model and whether a reset, a power cut, a second cut while the
             disk recovers, a stop, a slow disk, a disk taken out, one that
             fills up, rotten bits or a failing sector or flush on it,
             rotten bits in the system it boots, the network cable out, a
             network that loses, doubles and reorders packets, the TPM
             lost or answering errors while the disk is made, or drawn
             power cuts interrupt a first boot, or the machine has less
             memory than the system is built for; ends with `chaos seed=<n>
             scenarios=<n> failed=<n> skipped=<n> power-cuts=<n> booted=<n>`
             and the fastest, mean and slowest time from the loader to the
             drivers, and a failed boot prints the command that boots its
             machine again; `--kept` boots instead every seed kept in
             xtask/chaos-seeds/, one file per seed that once failed and at
             least one per kind of machine, and ends with the same line,
             which starts with `chaos kept`;
             `--shrink` looks for a plainer machine that fails as the
             seed's does, booting each `--boots` times, and prints its line
             for that folder
  bench      `bench net` measures the network from the host against the
             scenarios image's echo in test mode, or with `--peer` against any echo
             server on UDP and TCP at that address, 5 seconds a measure
             unless `--seconds` says how many: round trips, transactions,
             throughput, round trips under load and a flood of datagrams
  kasan      run the boot scenarios with the kernel under KASAN (needs the
             nightly rust-src component); `--kasan` builds or runs it alone
  idl        generate libs/protocols from the protocols in idl/; `idl --check`
             only fails if the generated code is out of date
  idl-unused list the protocols that no program uses; fail if one was not so at
             the merge base with <rev> (default origin/main) and its file does
             not say which queue row it unblocks, or if one is past level 0
  lint       check formatting, run clippy and build the documentation of
             every target, with warnings as errors; clippy also builds the
             kernel logic and the libraries for aarch64 and riscv64
  size       print the kernel's and the programs' (user/src/bin) code lines
             and the unsafe sites; `--since <rev>` fails when one grew since
             the merge base with <rev>, unless a commit since then has a
             `Size: <why>`, `Programs: <why>` or `Unsafe: <why>` line
  fail-open  fail if production code turns a missing value into `true`
             without being listed with a reason in xtask/src/fail_open.rs
  unsafe     fail if a file's unsafe sites differ from xtask/src/unsafe_ledger.rs,
             an entry names no real test, or a crate not allowed unsafe does
             not forbid it
  guarantees fail if a guarantee of the security model has no entry in
             docs/guarantees/, or an entry names a test that does not exist
             or has no test
  attack-map fail if a source file or an on-disk format has no fuzz target,
             mutants or proof, no reason why outside input never reaches it,
             or no queued row; `--report` prints the share of code attacked
             and the files and lines each queued row still owes
  limits     fail if a limit of the base is missing from docs/limits.md, or a
             limit's tests do not exist, name it or reach a type's MAX or
             millions; `limits --since <rev>` also fails if a limit is
             without tests that was not so at the merge base with <rev>
  limits-long
             the long tests far over each limit (`extreme_*`, ignored
             elsewhere), in release; LIMITS_SCALE sets their length (10);
             fails if none runs
  limits-mutants
             double each tested limit of docs/limits.md in turn; fails if its
             tests still pass, fail without the mutant, run no test, or if a
             mutant does not build; `limits-mutants --since <rev>` doubles
             only the limits that the changes since the merge base touch
  verify     prove the Kani harnesses (needs cargo-kani); `verify <crate>...`
             proves only the crates named
  verify-crates
             print the crates `verify` proves that the changes since rev reach
  deny       check dependency advisories, licenses and sources (needs cargo-deny)
  unused     fail if a crate declares a dependency it never uses (needs cargo-machete)
  vet        fail if an external crate has no audit, trusted publisher or
             exemption in supply-chain/ (needs cargo-vet, and the network
             only for crates of Cargo.lock not downloaded yet);
             vet --update fetches the other auditors' audits again
  age        fail if a crates.io version the lock files gained since <rev> (default
             origin/main) is less than 7 days old and has no RustSec exception in
             supply-chain/cooldown-exceptions.txt, or if an exception is no longer
             needed (needs git, curl and the network)
  build-time fail if an external crate whose code runs while building is
             missing from supply-chain/build-time.txt at its exact version
  outdated   fail if a crates.io crate the system uses as a normal dependency
             has had a newer stable release for more than 30 days (needs curl and the
             network; weekly)
  miri       run the kernel and library unit tests under Miri (needs cargo-nextest and the
             nightly miri component); `--shard <n>/<count>` runs only shard n (from 0)
             of count, for parallel runners; the shards are cut by the times in
             xtask/miri-times.txt; `--since <rev>` keeps only the packages that the
             changes since rev reach, through their files or their dependencies;
             `--added <rev>` runs only the tests that the branch adds or changes since rev
  miri-packages
             print the packages with Miri tests that the changes since rev reach
  miri-times rewrite xtask/miri-times.txt from the JUnit reports the ci-full Miri jobs upload,
             lowering a time only when 3 or more reports time its test; `--since <rev>` instead
             warns about each time lower than at rev
  big-endian run the tests of the format libraries under Miri on s390x, a big-endian target
             (needs the nightly miri and rust-src components); `--since <rev>` keeps only
             the libraries that the changes since rev reach
  coverage   fail if host unit tests reach fewer lines than before (needs cargo-llvm-cov)
  fuzz       fuzz the parsers, a minute each (needs cargo-fuzz and nightly)
  fuzz-short the short fuzz of ci-full: ten seconds per parser
  mutants    find parser and handle changes that no test notices (needs cargo-mutants
             and cargo-nextest);
             options go to cargo-mutants, and each process gets at most 4 GiB of heap
  loom       explore every interleaving of the shared-memory ring, the kernel spin lock and
             the scheduler's halted-CPU marks under Loom
  timing     check in a release build that every primitive that handles a secret
             takes the same time for every input, on this CPU
  secret-flow
             check under MemorySanitizer that no branch or memory address
             depends on a secret, on any CPU (needs the nightly rust-src
             component)
  sanitize   host unit tests under AddressSanitizer and ThreadSanitizer (needs
             the nightly rust-src component)
  semver     fail if the public API of the app library or the protocols breaks
             without a new version, against where HEAD left <rev> (default
             origin/main; needs cargo-semver-checks)
  report     compare the summaries of two test mode reports, each a report
             saved from a stick or a serial console log; fails if a check
             stopped passing, more checks failed or a time grew by more
             than 25 %
  ci-fast    conflict markers, hidden characters, doc lines, port use,
             idl --check, unused protocols, size, guarantees, limits, power cuts, attack map,
             lint, build-time, host unit tests and, last, deny, unused and
             vet, which fail if their tool is missing: minutes, for every
             pull request
  ci-full    ci-fast, boot scenarios in debug, in release and under KASAN,
             the kept chaos seeds in release and under KASAN,
             coverage, miri, loom, secret-flow, a short fuzz, then verify: for
             every merge (the workflow adds timing at night)
  ci         same as ci-full
  nightly    ten minutes of fuzzing per target, long property tests, the long
             limit tests and their mutants, sanitizers, the boot scenarios under
             KASAN, the kept chaos seeds, then mutants: every stage runs
             even after one fails, and target/nightly/report.md says how each
             ended, how long it took and what it did, beside the nights before
             it; with stages named, runs only those, for parallel runners: fuzz,
             properties, limits, limit-mutants, sanitizers, kasan, chaos-seeds,
             mutants-0, mutants-1 and mutants-2 (a third of the mutants each)";

/// The stages of `cargo xtask nightly`, in the order they run. The details
/// of the stages in the middle are what they are set to cover.
const NIGHTLY_STAGES: &[nightly::Stage] = &[
    nightly::Stage {
        name: "fuzz",
        run: nightly_fuzz,
        details: fuzz_figures,
    },
    nightly::Stage {
        name: "properties",
        run: long_properties,
        details: || {
            format!(
                "{VOLUME_CASES} cases per property of adkfs, {PROPERTY_CASES} per property of the \
                 disk encryption, {POWER_CUT_MASKS} power-cut masks"
            )
        },
    },
    nightly::Stage {
        name: "limits",
        run: limits_long,
        details: || "the `extreme_*` tests far over each limit".to_owned(),
    },
    nightly::Stage {
        name: "limit-mutants",
        run: || limit_mutants::run(&build::workspace()),
        details: || "each tested limit doubled in turn".to_owned(),
    },
    nightly::Stage {
        name: "sanitizers",
        run: sanitize,
        details: || SANITIZERS.join(" and "),
    },
    nightly::Stage {
        name: "kasan",
        run: || scenarios::run_all(Profile::Kasan),
        details: || format!("{} scenarios", scenarios::count()),
    },
    nightly::Stage {
        name: "chaos-seeds",
        run: || chaos::run(Profile::Release, &["--kept".to_owned()]),
        details: || "the kept chaos seeds, in release".to_owned(),
    },
    nightly::Stage {
        name: "mutants-0",
        run: || mutants_part(0),
        details: mutants_figures,
    },
    nightly::Stage {
        name: "mutants-1",
        run: || mutants_part(1),
        details: mutants_figures,
    },
    nightly::Stage {
        name: "mutants-2",
        run: || mutants_part(2),
        details: mutants_figures,
    },
];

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

/// Refuses an option `command` does not take.
fn check_options(command: Option<&str>, options: &[String]) -> Result {
    let names_a_scenario = matches!(command, Some("scenarios" | "kasan"));
    let allowed = |arg: &str| {
        arg == "--release"
            || arg == "--kasan"
            || (command == Some("idl") && arg == "--check")
            || (command == Some("attack-map") && arg == "--report")
            || (names_a_scenario && !arg.starts_with('-'))
            || (command == Some("vet") && arg == "--update")
    };
    let checks_its_own_options = matches!(
        command,
        Some(
            "semver"
                | "report"
                | "age"
                | "idl-unused"
                | "limits"
                | "limits-mutants"
                | "chaos"
                | "bench"
                | "miri-times"
                | "miri-packages"
                | "verify-crates"
                | "big-endian"
                | "size"
                | "mutants"
                | "nightly"
        )
    ) || command == Some("release");
    let checked: &[String] = if checks_its_own_options { &[] } else { options };
    if let Some(unknown) = checked.iter().find(|arg| !allowed(arg)) {
        return Err(format!("unknown option {unknown}\n\n{USAGE}").into());
    }
    Ok(())
}

/// Refuses to work on the workspace this was built in when Cargo runs it from
/// `running`, another: two that share a target directory take each other's builds.
fn check_workspace(running: Option<&OsStr>) -> Result {
    let built = env!("CARGO_MANIFEST_DIR");
    match running {
        Some(running) if running != built => Err(format!(
            "built in {built}, run in {}: give each worktree its own CARGO_TARGET_DIR",
            running.display()
        )
        .into()),
        _ => Ok(()),
    }
}

fn execute(args: &[String]) -> Result {
    check_workspace(std::env::var_os("CARGO_MANIFEST_DIR").as_deref())?;
    let profile = if args.iter().any(|arg| arg == "--kasan") {
        Profile::Kasan
    } else {
        Profile::from_flag(args.iter().any(|arg| arg == "--release"))
    };
    let command = args.first().map(String::as_str);
    let options = args.get(1..).unwrap_or_default();
    let mut miri_options = miri::Options::default();
    let mut proved = Vec::new();
    if command == Some("verify") {
        proved = verified_crates(options)?;
    } else if command == Some("miri") {
        miri_options = miri::Options::parse(options)?;
    } else {
        check_options(command, options)?;
    }
    build::prepare_keys()?;
    match command {
        Some("build") => build::system(profile, false).map(|esp| println!("{}", esp.display())),
        Some("release") => release::run(options),
        Some("reproduce") => release::reproduce(),
        Some("run") => qemu::Machine::new(build::system(profile, true)?)
            .host_cpu()
            .interactive(),
        Some("test") => test(profile),
        Some("scenarios") => boot_scenarios(profile, options),
        Some("kasan") => boot_scenarios(Profile::Kasan, options),
        Some("chaos") => chaos::run(profile, options),
        Some("bench") => bench::run(profile, options),
        Some("idl") => idl::run(&build::workspace(), args.iter().any(|arg| arg == "--check")),
        Some("idl-unused") => idl::unused::check(
            &tracked::texts(&build::workspace())?,
            Some(since(options, "idl-unused")?),
        ),
        Some("lint") => lint(),
        Some("size") => size(options),
        Some("fail-open") => fail_open::check(&build::workspace()),
        Some("unsafe") => unsafe_ledger::check(&build::workspace()),
        Some("guarantees") => guarantees::check(&build::workspace()),
        Some("limits") if options.is_empty() => limits::check(&build::workspace()),
        Some("limits") => limits::check_since(&build::workspace(), since(options, "limits")?),
        Some("limits-long") => limits_long(),
        Some("limits-mutants") if options.is_empty() => limit_mutants::run(&build::workspace()),
        Some("limits-mutants") => {
            limit_mutants::run_since(&build::workspace(), since(options, "limits-mutants")?)
        }
        Some("attack-map") if options.iter().any(|option| option == "--report") => {
            attack_map::report(&build::workspace())
        }
        Some("attack-map") => attack_map::check(&build::workspace()),
        Some("verify") => verify(&proved),
        Some("deny") => deny(),
        Some("unused") => unused_dependencies(),
        Some("vet") => vet(args.iter().any(|arg| arg == "--update")),
        Some("outdated") => outdated::check(),
        Some("build-time") => build_time::check(),
        Some("miri") => miri::miri(&miri_options),
        Some("miri-packages") => miri::print_reached(options),
        Some("verify-crates") => print_reached_proofs(options),
        Some("miri-times") => miri::write_times(options),
        Some("big-endian") => miri::big_endian(options),
        Some("coverage") => coverage(),
        Some("fuzz") => fuzz(60).map(drop),
        Some("fuzz-short") => fuzz(SHORT_FUZZ_SECONDS).map(drop),
        Some("mutants") => mutants(options),
        Some("loom") => loom(),
        Some("timing") => timing(),
        Some("secret-flow") => secret_flow(),
        Some("sanitize") => sanitize(),
        Some("semver") => semver(options),
        Some("age") => age::check(since(options, "age")?),
        Some("report") => report::compare(options),
        Some("ci-fast") => ci_fast(),
        Some("ci" | "ci-full") => ci_full(),
        Some("nightly") => nightly::run(NIGHTLY_STAGES, options),
        _ => Err(USAGE.into()),
    }
}

/// Every stage of `ci-full`, one after the other.
fn ci_full() -> Result {
    ci_fast()?;
    scenarios::run_all(Profile::from_flag(false))?;
    scenarios::run_all(Profile::from_flag(true))?;
    scenarios::run_all(Profile::Kasan)?;
    for profile in [Profile::Release, Profile::Kasan] {
        chaos::run(profile, &["--kept".to_owned()])?;
    }
    coverage()?;
    miri::miri(&miri::Options::default())?;
    miri::big_endian(&[])?;
    loom()?;
    secret_flow()?;
    fuzz(SHORT_FUZZ_SECONDS)?;
    verify(&[])
}

fn ci_fast() -> Result {
    let texts = tracked::texts(&build::workspace())?;
    markers::check(&texts)?;
    hidden_chars::check(&texts)?;
    clocks::check(&texts)?;
    included_code::check(&texts)?;
    test_modules::check(&texts)?;
    doc_lines::check(&texts)?;
    ports::check(&texts)?;
    idl::run(&build::workspace(), true)?;
    let since = std::env::var("ADKOS_SIZE_SINCE")
        .ok()
        .filter(|since| !since.is_empty());
    idl::unused::check(&texts, since.as_deref())?;
    size::check(&build::workspace(), since.as_deref())?;
    if let Some(since) = &since {
        doc_lines::check_against(&build::workspace(), &texts, since)?;
    }
    guarantees::check(&build::workspace())?;
    limits::check(&build::workspace())?;
    fail_open::check(&build::workspace())?;
    unsafe_ledger::check(&build::workspace())?;
    power_cuts::check(&build::workspace())?;
    attack_map::check(&build::workspace())?;
    lint()?;
    build_time::check()?;
    host_tests()?;
    dependency_checks()
}

/// The checks that need a tool of their own (cargo-deny, cargo-machete and
/// cargo-vet), last and all three, so that a machine without one still runs
/// everything else and then fails, naming each tool it lacks.
fn dependency_checks() -> Result {
    let failed: Vec<String> = [deny(), unused_dependencies(), vet(false)]
        .into_iter()
        .filter_map(Result::err)
        .map(|error| error.to_string())
        .collect();
    if failed.is_empty() {
        return Ok(());
    }
    Err(failed.join("\n").into())
}

/// Runs the host unit tests, the kernel's again as built for the boot
/// scenarios, and those that look at the stack a call left again in release
/// with the software ciphers of an image, so that what those builds change is tested too.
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
    run(&mut scenario_kernel)?;
    run(build::cargo()
        .env("RUSTFLAGS", build::SOFTWARE_CIPHERS)
        .env("CARGO_TARGET_DIR", "target/wiped-stack")
        .args(["test", "--release", "--test", "wiped_stack"])
        .args(["--package", "adkos-kernel", "--package", "adkos-crypto"]))
}

fn test(profile: Profile) -> Result {
    host_tests()?;
    scenarios::run_all(profile)
}

const VERIFIED: &[&str] = &[
    "libs/bootinfo",
    "libs/bytes",
    "libs/hid",
    "libs/tpm",
    "libs/ring",
    "libs/gpt",
    "libs/keys",
    "libs/initrd",
    "libs/acpi",
    "libs/net",
    "libs/wire",
    "libs/protocols",
    "kernel",
];

/// The crates that `verify <crate>...` names, each once, or none for every
/// crate of `VERIFIED`.
fn verified_crates(options: &[String]) -> Result<Vec<&'static str>> {
    let mut crates = Vec::new();
    for option in options {
        let known = VERIFIED.iter().find(|path| **path == option.as_str());
        match known {
            Some(path) if !crates.contains(path) => crates.push(*path),
            Some(path) => return Err(format!("verify names {path} twice").into()),
            None => {
                return Err(format!(
                    "unknown option {option}; verify takes crates of {}\n\n{USAGE}",
                    VERIFIED.join(", ")
                )
                .into());
            }
        }
    }
    Ok(crates)
}

/// `cargo xtask verify-crates <rev>`: the crates of `VERIFIED` that the
/// changes since `rev` reach, on one line, empty if none.
fn print_reached_proofs(args: &[String]) -> Result {
    let [since] = args else {
        return Err(format!("verify-crates takes one revision\n\n{USAGE}").into());
    };
    let packages: Vec<String> = VERIFIED.iter().copied().map(package_of).collect();
    let names: Vec<&str> = packages.iter().map(String::as_str).collect();
    let reached = touched::packages(since, &names)?;
    let crates: Vec<&str> = VERIFIED
        .iter()
        .copied()
        .filter(|path| reached.contains(&package_of(path).as_str()))
        .collect();
    println!("{}", crates.join(" "));
    Ok(())
}

/// The name of the package in the directory `path` of the workspace.
fn package_of(path: &str) -> String {
    format!("adkos-{}", path.trim_start_matches("libs/"))
}

/// Proves the crates named, or every crate of `VERIFIED` when none is. A
/// crate that fails does not stop the others.
fn verify(crates: &[&str]) -> Result {
    let crates = if crates.is_empty() { VERIFIED } else { crates };
    let failed: Vec<String> = crates
        .iter()
        .filter_map(|crate_path| prove(crate_path).err())
        .map(|error| error.to_string())
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("\n").into())
    }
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
        &format!("{}s", kani::TIMEOUT_SECONDS),
        "--jobs",
        "--output-format",
        "terse",
    ]);
    let hint = "if a tool is missing, verify needs Kani: cargo install --locked kani-verifier && cargo kani setup";
    let mut child = kani
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| format!("{kani:?}: {error}\n{hint}"))?;
    let stdout = child.stdout.take().ok_or("Kani has no output")?;
    let mut log = String::new();
    for line in std::io::BufRead::lines(std::io::BufReader::new(stdout)) {
        let line = line?;
        println!("{line}");
        log.push_str(&line);
        log.push('\n');
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(format!("{kani:?} failed with {status}\n{hint}").into());
    }
    let times = kani::harness_times(&log);
    let Some(verified) = kani::verified(&log) else {
        return Err(
            format!("{crate_path}: Kani printed no summary; did it run any harness?").into(),
        );
    };
    if verified != times.len() {
        println!(
            "::warning::{crate_path}: read the time of {} harnesses, but Kani verified {verified}; has its output changed?",
            times.len()
        );
    }
    for warning in kani::warnings(&times) {
        println!("::warning::{crate_path}: {warning}");
    }
    Ok(())
}

/// The other architectures, so code that only `x86_64` can build stays in the
/// crates of `NON_PORTABLE_PACKAGES`. No image is built for them yet.
const PORTABLE_TARGETS: &[&str] = &["aarch64-unknown-none", "riscv64gc-unknown-none-elf"];

/// Host packages that are not built for `PORTABLE_TARGETS`: the library for
/// programs makes system calls in `x86_64` assembly, the base's services build
/// on it, and xtask runs only on the host.
const NON_PORTABLE_PACKAGES: &[&str] = &["adkos", "adkos-user", "xtask"];

/// `--package` arguments for the kernel logic and the libraries.
fn portable_packages() -> Vec<&'static str> {
    build::HOST_PACKAGES
        .iter()
        .filter(|package| !NON_PORTABLE_PACKAGES.contains(package))
        .flat_map(|package| ["--package", package])
        .collect()
}

/// The packages with features. Clippy reads them with every feature on and
/// again with none, so code behind `cfg(not(feature = ...))` is read too: a
/// package built for a target of its own without features there, as its
/// programs need that target's panic handler.
const FEATURED_PACKAGES: &[&str] = &[
    "adkos-core",
    "adkos-crypto",
    "adkos-kernel",
    "adkos-net",
    "adkos-protocols",
    "adkos-tpm",
    "adkos-user",
    "adkos-wire",
];

fn lint() -> Result {
    run(build::cargo().args(["fmt", "--all", "--check"]))?;
    raw_bytes::check(&build::workspace())?;
    discarded::check(&build::workspace())?;
    secrets::check(&build::workspace())?;
    let host_packages: Vec<&str> = build::HOST_PACKAGES
        .iter()
        .flat_map(|package| ["--package", package])
        .collect();
    run(build::cargo()
        .args(["clippy", "--all-targets", "--all-features"])
        .args(&host_packages)
        .args(["--", "-D", "warnings"]))?;
    let on_a_target = |package: &&&str| {
        build::TARGET_PACKAGES
            .iter()
            .any(|(target_package, _)| target_package == *package)
    };
    let featured_host: Vec<&str> = FEATURED_PACKAGES
        .iter()
        .filter(|package| build::HOST_PACKAGES.contains(package) && !on_a_target(package))
        .flat_map(|package| ["--package", package])
        .collect();
    run(build::cargo()
        .args(["clippy", "--all-targets"])
        .args(&featured_host)
        .args(["--", "-D", "warnings"]))?;
    run(documentation().arg("--all-features").args(&host_packages))?;
    for target in PORTABLE_TARGETS {
        run(build::cargo()
            .args(["clippy", "--target", target])
            .args(portable_packages())
            .args(["--", "-D", "warnings"]))?;
    }
    for (package, target) in build::TARGET_PACKAGES {
        let package_and_target = ["--package", package, "--target", target];
        run(build::cargo()
            .arg("clippy")
            .args(package_and_target)
            .args(["--", "-D", "warnings"]))?;
        if FEATURED_PACKAGES.contains(package) {
            run(build::cargo()
                .args(["clippy", "--all-features"])
                .args(package_and_target)
                .args(["--", "-D", "warnings"]))?;
        }
        run(documentation().args(package_and_target))?;
    }
    run(build::cargo()
        .args([
            "check",
            "--locked",
            "--bins",
            "--manifest-path",
            "fuzz/Cargo.toml",
        ])
        .env("CARGO_TARGET_DIR", build::workspace().join("target")))?;
    run(&mut build::kasan_lint())?;
    run(&mut secret_flow_lint())
}

/// Clippy over the secret-flow check as `secret-flow` builds it, so the code behind
/// `cfg(adkos_msan)` meets the same lints.
fn secret_flow_lint() -> Command {
    let mut command = build::cargo();
    command
        .env("RUSTFLAGS", "--cfg adkos_msan")
        .env("CARGO_TARGET_DIR", "target/secret-flow-lint")
        .args([
            "clippy",
            "--package",
            "adkos-crypto",
            "--test",
            "secret_flow",
        ])
        .args(["--", "-D", "warnings"]);
    command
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
/// workspaces of their own under the same `deny.toml`. When Cargo is offline
/// (`CARGO_NET_OFFLINE=true`), so is cargo-deny: it reads the advisory
/// database that `cargo deny fetch` downloaded before.
fn deny() -> Result {
    let deny = || {
        let mut command = build::cargo();
        command.arg("deny");
        if std::env::var_os("CARGO_NET_OFFLINE").is_some_and(|value| value == "true") {
            command.arg("--offline");
        }
        command
    };
    let missing = "if a tool is missing, deny needs cargo-deny: cargo install --locked cargo-deny";
    run(deny().args(["--workspace", "check"])).map_err(|error| format!("{error}\n{missing}"))?;
    for manifest in ["fuzz/Cargo.toml", "loom/Cargo.toml"] {
        run(deny().args(["--manifest-path", manifest, "check"]))
            .map_err(|error| format!("{error}\n{missing}"))?;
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
///
/// Runs the timing tests on the portable AES the images build, not on the
/// host's AES-NI.
fn timing() -> Result {
    run(build::cargo()
        .env("RUSTFLAGS", "--cfg aes_force_soft")
        .args([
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

/// What a test stopped by `MemorySanitizer` prints.
const SECRET_FLOW_REPORT: &str = "MemorySanitizer: use-of-uninitialized-value";

/// What a leaky reference prints just before its leak: only a report after it counts, as the
/// runner may have no symbolizer to name where the test stopped.
const LEAK_FOLLOWS: &str = "secret-flow: the leak follows";

/// The tests of `secret_flow.rs` that must be stopped, one run each.
const LEAKY_REFERENCES: &[&str] = &["leaky_reference_branch", "leaky_reference_lookup"];

/// Runs `libs/crypto/tests/secret_flow.rs` under `MemorySanitizer`, then each leaky reference alone,
/// which must be stopped. A release build, as the primitives ship, with `aes`'s portable code as
/// the images build it, and eager checks off so that passing a secret to a function is not taken
/// for a use of it.
fn secret_flow() -> Result {
    let toolchain = nightly_toolchain();
    let cargo = || {
        let mut test = nightly_cargo(&toolchain);
        let flags = "-Zsanitizer=memory -Cllvm-args=-msan-eager-checks=0 --cfg adkos_msan --cfg aes_force_soft";
        test.env("RUSTFLAGS", flags)
            .env("CARGO_TARGET_DIR", "target/secret-flow")
            .env("CARGO_PROFILE_RELEASE_PANIC", "unwind")
            .args(["test", "--release", "-Zbuild-std", "--target", HOST_TARGET])
            .args(["--package", "adkos-crypto", "--test", "secret_flow", "--"]);
        test
    };
    run(&mut cargo())?;
    for reference in LEAKY_REFERENCES {
        let output = cargo()
            .args(["--ignored", "--nocapture", "--exact", reference])
            .output()?;
        let printed = String::from_utf8_lossy(&output.stderr);
        let stopped_there = printed
            .split_once(LEAK_FOLLOWS)
            .is_some_and(|(_, after)| after.contains(SECRET_FLOW_REPORT));
        if output.status.success() || !stopped_there {
            return Err(format!("secret-flow missed the leak in {reference}:\n{printed}").into());
        }
    }
    Ok(())
}

/// The sanitizers the host tests run under.
const SANITIZERS: &[&str] = &["thread", "address"];

/// The sanitizers instrument the standard library too, so it is rebuilt with
/// them (`-Zbuild-std`), each into a target directory of its own. Tests
/// unwind, as build-std must agree on one panic strategy. The heap check
/// asks for an impossible block on purpose and expects it to fail, not to
/// abort the process, and kernel tests leak their fixtures to get `'static`
/// data, so leaks are not checked. `xtask` is left out: it is build tooling
/// that runs rustfmt and QEMU, not adkos code. So are, by
/// `cfg(adkos_sanitized)`, the tests that look at the stack a call left:
/// instrumented code leaves more on it than the build that ships.
fn sanitize() -> Result {
    let toolchain = nightly_toolchain();
    for sanitizer in SANITIZERS {
        let flags = format!("-Zsanitizer={sanitizer} --cfg adkos_sanitized");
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

/// Line coverage of the host unit tests may only go up; raise it as tests grow.
const COVERAGE_FLOOR: &str = "96";

/// xtask, the library for programs and the base's services are left out: the
/// boot scenarios exercise them, and the library's host tests cover only its
/// `unsafe` memory access.
fn coverage() -> Result {
    let packages = build::HOST_PACKAGES
        .iter()
        .filter(|package| !["xtask", "adkos", "adkos-user"].contains(package))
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

/// The longest one input may run before libFuzzer reports it as a hang.
/// Its default, 1200 seconds, is longer than a whole run, so a loop that
/// never ends would pass unseen.
const FUZZ_INPUT_SECONDS: u32 = 10;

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
/// `fuzz/artifacts/<target>/`. Returns the code edges each target reached.
fn fuzz(seconds: u32) -> Result<fuzz_coverage::Coverage> {
    let toolchain = nightly_toolchain();
    let host = host_triple(&toolchain)?;
    let targets = fuzz_targets(&build::workspace().join("fuzz"))?;
    run(nightly_cargo(&toolchain).args(["fuzz", "build", "--target", &host]))
        .map_err(|error| with_fuzz_hint(error.as_ref(), &toolchain))?;
    let next = AtomicUsize::new(0);
    let coverage = Mutex::new(fuzz_coverage::Coverage::new());
    let workers = thread::available_parallelism().map_or(1, usize::from);
    let job = FuzzJob {
        targets: &targets,
        next: &next,
        coverage: &coverage,
        toolchain: &toolchain,
        host: &host,
        seconds,
    };
    let failures: Vec<String> = thread::scope(|scope| {
        let jobs: Vec<_> = (0..workers.min(targets.len()))
            .map(|_| scope.spawn(|| job.run()))
            .collect();
        jobs.into_iter().filter_map(failure_of).collect()
    });
    if failures.is_empty() {
        Ok(coverage
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner))
    } else {
        Err(failures.join("\n").into())
    }
}

/// The night's fuzzing: ten minutes per target, then each target's code
/// edges against the ones kept, beside the history, the night before.
fn nightly_fuzz() -> Result {
    let tonight = fuzz(600)?;
    let kept = build::target_directory().join("nightly/fuzz-coverage.tsv");
    let before = fuzz_coverage::load(&kept)?;
    fuzz_coverage::save(&kept, &tonight)?;
    let falls = fuzz_coverage::falls(&before, &tonight);
    if falls.is_empty() {
        Ok(())
    } else {
        Err(format!("fuzz targets reach less code:\n  {}", falls.join("\n  ")).into())
    }
}

/// What went wrong in a finished fuzz job, if anything.
fn failure_of(job: thread::ScopedJoinHandle<Result>) -> Option<String> {
    match job.join() {
        Ok(outcome) => outcome.err().map(|error| error.to_string()),
        Err(_) => Some("a fuzz job panicked".to_owned()),
    }
}

/// What the fuzz jobs share: the targets and which is next, where each
/// leaves its code edges, and how to run one.
struct FuzzJob<'a> {
    targets: &'a [String],
    next: &'a AtomicUsize,
    coverage: &'a Mutex<fuzz_coverage::Coverage>,
    toolchain: &'a str,
    host: &'a str,
    seconds: u32,
}

impl FuzzJob<'_> {
    /// Takes targets from the shared list until none is left or one of its
    /// own fails; the other jobs go on with the rest.
    fn run(&self) -> Result {
        while let Some(target) = self.targets.get(self.next.fetch_add(1, Ordering::Relaxed)) {
            let mut fuzz = nightly_cargo(self.toolchain);
            fuzz.args(["fuzz", "run", "--target", self.host, target])
                .args(inputs(target)?)
                .arg("--")
                .arg(format!("-max_total_time={}", self.seconds))
                .arg(format!("-timeout={FUZZ_INPUT_SECONDS}"));
            let edges = run_reading_edges(&mut fuzz)
                .map_err(|error| with_fuzz_hint(error.as_ref(), self.toolchain))?;
            let edges = edges.ok_or_else(|| {
                format!("{target} did not report the code edges it reached and has")
            })?;
            self.coverage
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(target.clone(), edges);
        }
        Ok(())
    }
}

/// Runs a fuzz `command`, passing on what it writes to the standard error,
/// and returns the code edges its last report gives, of those it has.
fn run_reading_edges(command: &mut Command) -> Result<Option<fuzz_coverage::Edges>> {
    let mut child = command.stderr(std::process::Stdio::piped()).spawn()?;
    let output = child.stderr.take().ok_or("no standard error to read")?;
    let (mut reached, mut whole) = (None, None);
    for line in std::io::BufRead::split(std::io::BufReader::new(output), b'\n') {
        let line = line?;
        let line = String::from_utf8_lossy(&line);
        eprintln!("{line}");
        reached = fuzz_coverage::reached(&line).or(reached);
        whole = fuzz_coverage::whole(&line).or(whole);
    }
    let status = child.wait()?;
    if status.success() {
        Ok(reached
            .zip(whole)
            .map(|(reached, whole)| fuzz_coverage::Edges { reached, whole }))
    } else {
        Err(format!("{command:?} failed with {status}").into())
    }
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
const PUBLIC_API: &[(&str, &str)] = &[
    ("adkos", "libs/adkos"),
    ("adkos-protocols", "libs/protocols"),
];

/// `cargo xtask size [--since <rev>]`: the size budget, against the merge
/// base with `<rev>` when one is given.
fn size(options: &[String]) -> Result {
    let since = match options {
        [] => None,
        [flag, revision] if flag == "--since" => Some(revision.as_str()),
        _ => return Err(format!("size takes only --since <rev>\n\n{USAGE}").into()),
    };
    size::check(&build::workspace(), since)
}

/// The revision of `--since <rev>`, origin/main without it.
fn since<'a>(options: &'a [String], command: &str) -> Result<&'a str> {
    match options {
        [] => Ok("origin/main"),
        [flag, revision] if flag == "--since" => Ok(revision),
        _ => Err(format!("{command} takes only --since <rev>\n\n{USAGE}").into()),
    }
}

/// Compares the public API with the one at the merge base of HEAD and
/// `--since` (default `origin/main`), with cargo-semver-checks. A break needs a
/// new minor version of the crate (`0.x` rules).
fn semver(options: &[String]) -> Result {
    let since = since(options, "semver")?;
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

/// How many cases the night gives each long property test of the disk
/// encryption, as `PROPTEST_CASES` takes it.
const PROPERTY_CASES: &str = "200000";

/// The same for `adkfs`, whose cases each make, change and mount a volume:
/// about seven minutes on four cores.
const VOLUME_CASES: &str = "10000";

/// How many torn-write masks the night gives each power-cut test, as
/// `POWER_CUT_MASKS` takes it.
const POWER_CUT_MASKS: &str = "256";

/// The property tests and the power cuts of `adkfs`, with many more cases
/// than the host tests run, and the slot table's power cuts with every subset
/// of up to eight cached writes at each cut.
fn long_properties() -> Result {
    run(build::cargo()
        .args([
            "test",
            "--release",
            "--package",
            "adkos-fs",
            "--",
            "props::",
            "power_cuts::",
        ])
        .env("PROPTEST_CASES", VOLUME_CASES))?;
    run(build::cargo()
        .args(["test", "--release", "--package", "adkos-vault", "props::"])
        .env("PROPTEST_CASES", PROPERTY_CASES))?;
    run(build::cargo()
        .args([
            "test",
            "--release",
            "--package",
            "adkos-gpt",
            "power_cuts::",
        ])
        .env("POWER_CUT_MASKS", POWER_CUT_MASKS))
}

/// The `#[ignore]`d `extreme_*` tests of every host package, which push
/// each limit of `docs/limits.md` millions of times; `LIMITS_SCALE`
/// multiplies their rounds, 10 unless set. Fails if none of them ran.
fn limits_long() -> Result {
    let scale = std::env::var("LIMITS_SCALE").unwrap_or_else(|_| "10".to_owned());
    let output = build::cargo()
        .args(["test", "--release"])
        .args(
            build::HOST_PACKAGES
                .iter()
                .flat_map(|package| ["--package", package]),
        )
        .args(["--", "--ignored", "extreme_"])
        .env("LIMITS_SCALE", scale)
        .stderr(std::process::Stdio::inherit())
        .output()?;
    let report = String::from_utf8_lossy(&output.stdout);
    print!("{report}");
    if !output.status.success() {
        return Err(format!("the long limit tests failed with {}", output.status).into());
    }
    if extreme_passed(&report) == 0 {
        return Err("no `extreme_*` test ran".into());
    }
    Ok(())
}

/// How many `extreme_*` tests the libtest `report` shows as passed.
fn extreme_passed(report: &str) -> usize {
    report
        .lines()
        .filter(|line| line.starts_with("test ") && line.ends_with(" ... ok"))
        .filter(|line| line.contains("extreme_"))
        .count()
}

/// What makes the property tests draw the same cases in every run of the
/// mutants: a fixed seed, any number, and no replay of the cases that failed
/// for an earlier mutant, which proptest saves beside the tests. Otherwise a
/// mutant that only a rare case catches could pass on a pull request and then
/// be missed by the merge queue on the same code. The tests still draw new
/// cases wherever they run without mutants.
const SAME_CASES: &[(&str, &str)] = &[
    ("PROPTEST_RNG_SEED", "1"),
    ("PROPTEST_DISABLE_FAILURE_PERSISTENCE", "true"),
];

/// Runs cargo-mutants with `options`, printing every mutant as it finishes so
/// a run cut short still shows the last one, each process with its heap
/// capped. cargo-nextest runs the tests under its
/// `mutants` profile, which stops at the first test that fails. Which files are mutated is set in
/// `.cargo/mutants.toml`. The lists of an earlier run are removed first, so
/// that what is read afterwards is this run's. A failure names the mutants no
/// test caught. A pattern that leaves out a mutant that is gone fails first.
/// Cargo builds incrementally, which it does not where `CI` is set: each
/// mutant changes one line, and building its whole library again takes most of
/// the run.
fn mutants(options: &[String]) -> Result {
    let output = mutants_output();
    if output.exists() {
        std::fs::remove_dir_all(&output)?;
    }
    mutant_exclusions::check()?;
    let mut command = build::cargo_with_capped_heap();
    command
        .env("NEXTEST_PROFILE", "mutants")
        .envs(SAME_CASES.iter().copied())
        .env("CARGO_INCREMENTAL", "1")
        .args(["mutants", mutant_exclusions::EVERY_PACKAGE])
        .args(["--caught", "--unviable", "--output"])
        .arg(build::target_directory())
        .args(options);
    run(&mut command).map_err(|error| {
        let missed = nightly::figures::mutants_list(&output, "missed");
        let missed = if missed.is_empty() {
            String::new()
        } else {
            format!("mutants no test caught:\n{}\n", missed.trim_end())
        };
        format!("{error}\n{missed}if a tool is missing, mutants needs cargo-mutants and cargo-nextest: cargo install --locked cargo-mutants cargo-nextest").into()
    })
}

/// In how many parts the night tests the mutants, each a stage of its own, so
/// that a runner takes one: all of them on one runner no longer fit in the
/// time a job is given.
const MUTANT_PARTS: usize = 3;

/// Tests part `index`, from 0, of the mutants.
fn mutants_part(index: usize) -> Result {
    mutants(&[
        "--jobs".to_owned(),
        mutant_jobs(cores()).to_string(),
        "--shard".to_owned(),
        format!("{index}/{MUTANT_PARTS}"),
        "--sharding".to_owned(),
        "round-robin".to_owned(),
    ])
}

/// What the last run of the mutants left, for the nightly report.
fn mutants_figures() -> String {
    nightly::figures::mutants(&mutants_output())
}

/// The cores of this machine, or one where it does not say.
fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// How many mutants the night builds and tests at a time on `cores` cores:
/// all but one, which is left as room. The kernel's tests take some twenty
/// seconds and run once for each of its mutants, so one at a time they no
/// longer fit in the night.
fn mutant_jobs(cores: usize) -> usize {
    cores.saturating_sub(1).max(1)
}

/// The folder cargo-mutants writes its lists to, inside its `--output`: under
/// `target/`, as offline.sh throws away what is written beside it.
fn mutants_output() -> std::path::PathBuf {
    build::target_directory().join("mutants.out")
}

/// What the fuzz targets hold after a run, for the nightly report.
fn fuzz_figures() -> String {
    let fuzz = build::workspace().join("fuzz");
    let targets = fuzz_targets(&fuzz).unwrap_or_default();
    nightly::figures::fuzz(&fuzz, &targets)
}

/// Whether the CI runs this on an entry of the merge queue, where what a pull
/// request must spare is there to be used.
fn in_merge_queue() -> bool {
    std::env::var_os("ADKOS_MERGE_QUEUE").is_some_and(|value| value == "true")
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

    #[test]
    fn runs_only_on_the_workspace_it_was_built_in() {
        let running = std::env::var_os("CARGO_MANIFEST_DIR");
        assert!(check_workspace(running.as_deref()).is_ok());
        assert!(check_workspace(None).is_ok());
        assert!(check_workspace(Some(OsStr::new("elsewhere/xtask"))).is_err());
    }

    #[test]
    fn a_fuzz_run_gives_the_edges_of_its_last_report_and_fails_when_it_fails() {
        let mut reports = Command::new("sh");
        reports.args([
            "-c",
            "echo 'INFO: Loaded 1 modules (20 inline 8-bit counters): 20' >&2; \
             echo '#1 NEW cov: 5 ft: 9' >&2; echo '#9 DONE cov: 7 ft: 9' >&2",
        ]);
        let edges = fuzz_coverage::Edges {
            reached: 7,
            whole: 20,
        };
        assert_eq!(run_reading_edges(&mut reports).unwrap(), Some(edges));
        let mut silent = Command::new("true");
        assert_eq!(run_reading_edges(&mut silent).unwrap(), None);
        assert!(run_reading_edges(&mut Command::new("false")).is_err());
    }

    #[test]
    fn every_stage_of_the_night_fits_in_the_notices_github_shows() {
        assert!(NIGHTLY_STAGES.len() <= 10);
    }

    #[test]
    fn the_night_tests_every_part_of_the_mutants() {
        let stages: Vec<&str> = NIGHTLY_STAGES
            .iter()
            .map(|stage| stage.name)
            .filter(|name| name.starts_with("mutants-"))
            .collect();
        let parts: Vec<String> = (0..MUTANT_PARTS)
            .map(|index| format!("mutants-{index}"))
            .collect();
        assert_eq!(stages, parts);
    }

    #[test]
    fn the_runners_of_the_night_share_out_every_stage() -> Result {
        let workflow =
            std::fs::read_to_string(build::workspace().join(".github/workflows/nightly.yml"))?;
        let mut shared: Vec<&str> = workflow
            .lines()
            .filter_map(|line| line.trim().strip_prefix("stages: "))
            .flat_map(str::split_whitespace)
            .collect();
        let mut stages: Vec<&str> = NIGHTLY_STAGES.iter().map(|stage| stage.name).collect();
        shared.sort_unstable();
        stages.sort_unstable();
        assert_eq!(shared, stages);
        Ok(())
    }

    fn options(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    /// Each `cfg` the workspace declares in `check-cfg`, and the pass that reads
    /// the code behind it. A new `cfg` needs a pass before it lands.
    const CFG_PASSES: &[(&str, &str)] = &[
        (
            "kasan",
            "clippy of the kernel under `--cfg kasan` (`build::kasan_lint`)",
        ),
        (
            "chacha20_backend",
            "the target passes read it set, as `.cargo/config.toml` sets it for bare-metal targets; the host passes read it unset",
        ),
        (
            "aes_force_soft",
            "the target passes read it set, as `.cargo/config.toml` sets it for bare-metal and UEFI targets; the host passes read it unset",
        ),
        (
            "adkos_msan",
            "clippy of the secret-flow check under `--cfg adkos_msan` (`secret_flow_lint`)",
        ),
        (
            "adkos_sanitized",
            "every pass reads it unset, and it only takes whole test files out",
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
                names.contains(cfg),
                "CFG_PASSES names cfg({cfg}), which is not declared"
            );
        }
        Ok(())
    }

    #[test]
    fn a_test_that_looks_at_its_stack_is_left_out_under_a_sanitizer() -> Result {
        let looks = concat!("/proc/self", "/mem");
        let mut looking = 0;
        for root in ["boot", "core", "kernel", "libs", "user", "xtask"] {
            for file in size::rust_files(&build::workspace().join(root))? {
                let text = std::fs::read_to_string(&file)?;
                if text.contains(looks) {
                    looking += 1;
                    assert!(
                        text.contains(
                            "\n#![cfg(all(target_os = \"linux\", not(adkos_sanitized)))]\n"
                        ),
                        "{} runs under the sanitizers",
                        file.display()
                    );
                }
            }
        }
        assert!(looking >= 2);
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
        let two = options("boots_without_acpi boots_to_kernel_with_256_mib");
        let error = boot_scenarios(Profile::from_flag(false), &two).unwrap_err();
        assert_eq!(error.to_string(), "scenarios takes one name");
    }

    #[test]
    fn verify_takes_known_crates() -> Result {
        assert_eq!(verified_crates(&options("libs/net"))?, ["libs/net"]);
        assert_eq!(
            verified_crates(&options("libs/net libs/ring"))?,
            ["libs/net", "libs/ring"]
        );
        assert!(verified_crates(&[])?.is_empty());
        Ok(())
    }

    #[test]
    fn verify_refuses_unknown_crates_and_options() {
        for bad in ["libs/nope", "libs/net libs/net", "--since", "--release"] {
            assert!(verified_crates(&options(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn hostile_bytes_reach_every_request_event_and_reply_of_every_protocol() -> Result {
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let protocols = workspace.join("libs/protocols/src");
        for (target, run) in [
            ("protocols", "one_message"),
            ("protocol_bytes", "every_message"),
        ] {
            let path = workspace.join(format!("fuzz/fuzz_targets/{target}.rs"));
            assert!(std::fs::read_to_string(path)?.contains(&format!("every_protocol!({run},")));
        }
        let lib = std::fs::read_to_string(protocols.join("lib.rs"))?;
        let (_, call) = lib.split_once("$($given,)*").ok_or("no list of messages")?;
        let lists: Vec<&str> = call.split(['[', ']']).skip(1).step_by(2).collect();
        let listed = |list: &str, module: &str| list.split(',').any(|name| name.trim() == module);
        for module in protocol_modules(&lib) {
            let source = std::fs::read_to_string(protocols.join(format!("{module}.rs")))?;
            let kinds: &[(&str, &[&str])] = &[
                ("pub enum Request", &[" ", "<"]),
                ("pub enum Event", &[" ", "<"]),
                ("pub fn reply_again", &["("]),
            ];
            for (index, (kind, endings)) in kinds.iter().enumerate() {
                let defined = endings
                    .iter()
                    .any(|after| source.contains(&format!("{kind}{after}")));
                let fuzzed = lists.get(index).is_some_and(|list| listed(list, module));
                assert_eq!(defined, fuzzed, "{module}::{kind} in every_protocol");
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
    fn every_workflow_runs_mutants_under_the_heap_cap() -> Result {
        let workflows =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows");
        for entry in std::fs::read_dir(workflows)? {
            let path = entry?.path();
            let text = std::fs::read_to_string(&path)?;
            assert!(
                !text
                    .lines()
                    .any(|line| !line.trim_start().starts_with('#')
                        && line.contains("cargo mutants")),
                "{} runs cargo mutants without `cargo xtask mutants` and its heap cap",
                path.display()
            );
        }
        Ok(())
    }

    #[test]
    fn the_night_tests_mutants_on_all_cores_but_one() {
        assert_eq!(mutant_jobs(4), 3);
        assert_eq!(mutant_jobs(2), 1);
        assert_eq!(mutant_jobs(1), 1);
        assert_eq!(mutant_jobs(0), 1);
    }

    #[test]
    fn every_verified_crate_is_the_package_of_its_directory() -> Result {
        for path in VERIFIED {
            let manifest =
                std::fs::read_to_string(build::workspace().join(path).join("Cargo.toml"))?;
            let name = format!("name = \"{}\"", package_of(path));
            assert!(
                manifest.lines().any(|line| line == name),
                "{path}: no {name}"
            );
        }
        Ok(())
    }

    #[test]
    fn ci_full_proves_every_verified_crate() -> Result {
        let workflow = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../.github/workflows/ci-full.yml"),
        )?;
        let groups = workflow
            .split_once("needs.reach.outputs.proofs)\n")
            .and_then(|(_, rest)| rest.split_once("|| '")?.1.split_once('\''))
            .ok_or("ci-full.yml has no Kani crates")?
            .0;
        let groups: Vec<String> = serde_json::from_str(groups)?;
        let mut listed: Vec<&str> = groups
            .iter()
            .flat_map(|group| group.split_whitespace())
            .collect();
        let mut verified = VERIFIED.to_vec();
        listed.sort_unstable();
        verified.sort_unstable();
        assert_eq!(listed, verified);
        Ok(())
    }
}
