# CI on GitHub-hosted runners

The repository is public, so the workflows in `.github/workflows/` run on
GitHub-hosted runners (`ubuntu-latest`). The shared setup (Rust, the cargo
cache with `Swatinem/rust-cache`, cargo tools, QEMU/OVMF with KVM, Kani in a
cache) lives in `.github/actions/setup`.

Every download a workflow or its scripts start (rustup, apt, `cargo fetch`,
`cargo install`, curl, `git fetch`) goes through `.github/scripts/retry.sh`,
which tries four times over about two and a half minutes, so a reset
connection to a package server fails no job; a test in `xtask/src/workflows.rs`
requires it. Retrying hides no fault in the code: what is fetched is checked
by a lock file's checksum, apt's signatures or a pinned SHA-256. Kani is pinned
to one release, its bundle checked against its SHA-256 before setup unpacks it,
and its cache is keyed by that release alone, so a new Rust toolchain does not
send every merge queue run back to the download. A server that answers
slowly fails nothing, so the fetch of the QEMU packages, the largest from apt,
is stopped after three minutes a try and `apt-get update` after two. Both run
through `.github/scripts/apt.sh`, which after a failed try moves the mirror it
asked to the end of the runner's list, so the next try resumes from another one:
four tries at the same slow mirror once failed a job, and one took 25 of a
job's 30 minutes. apt checks every mirror's packages against the same signed
index.

Some runners give their VM no IBRS or IBPB, so a KVM guest there cannot be
kept from reading its kernel and adkos stops before its first program. On
those runners `xtask` makes the guest report QEMU's emulator signature, which
the kernel trusts as it trusts any hypervisor, so the scenarios still run;
the mitigations themselves are exercised only on runners that have them.

The scenario `stays_idle_on_a_starved_host` needs `taskset` and `timeout`
(util-linux and coreutils), which every Linux runner has, and holds one
core of the runner busy for about ten seconds.

The setup mounts `target/scenarios`, where the scenarios keep their machines'
disks and TPM state, in memory, up to 6 GiB; a run of every scenario removes
those of each scenario that passes. `swtpm_setup` waits two seconds
for a new TPM's first answer; on a runner whose disk is slow to sync that
fails with `Could not receive response to CMD_GET_INFO`, and a guest's writes
to a disk time out.

| Workflow  | When                                     | Runs                   | Approximate time   |
|-----------|------------------------------------------|------------------------|--------------------|
| `ci-fast` | every pull request to `main` and the merge queue | the tests of the contribution gate, the sign-off check on pull requests, `cargo xtask ci-fast`, then `cargo xtask semver` against the base branch, or in the queue against the entry ahead | a few minutes |
| `ci-full` | every pull request (boot scenarios, the kept chaos seeds, short fuzzing, mutants of the changed lines, `opens_the_disk_with_the_least_memory` and `lacks_memory_cleanly_below_the_least` under KASAN, and Miri, the big-endian run and Kani over the packages its changes reach), the merge queue and every night at 02:47 UTC | the stages of `cargo xtask ci-full` as parallel jobs, Miri over twelve runners (six on a pull request), each with an equal part of the test time | 5 to 30 min on a pull request, by the packages it reaches; ~25 min in the queue |
| `nightly` | every night at 03:17 UTC                 | the stages of `cargo xtask nightly` over six runners | ~1 h 30 min, set by the longest part |
| `dependencies` | every Monday at 04:41 UTC | `cargo xtask outdated`: fails when a crates.io crate that a package of the system uses as a normal dependency has had a newer stable release for more than 30 days | seconds |
| `contribution-gate` | every 15 minutes | `.github/scripts/contribution-gate.mjs` over the open pull requests | seconds |
| `settings` | every day at 03:37 UTC, and on a pull request that changes what it expects | `.github/scripts/settings.mjs`: fails when a setting of the repository on GitHub is not the one its files rely on | seconds |
| `weekly-count` | every Monday at 05:23 UTC | `.github/scripts/weekly-count.mjs` over the last seven days of `ci-full` in the merge queue and on the schedule | a few minutes |

`ci-fast` and `ci-full` are the required checks for merging into `main`.
Pull requests enter `main` through GitHub's merge queue, which runs both
again on the pull request applied on top of the latest `main` and of the
pull requests ahead of it in the queue. There `ci-fast` skips the public API
check, already done on the pull request, and `ci-full` runs every job but
`checks`, which repeats `ci-fast`, and proves every crate, even for a
Markdown-only change.

On pull requests, `ci-full` runs only the boot scenarios, two of them again
under KASAN, the machines of the kept chaos seeds, in release and under KASAN, the short fuzz and the mutants of the changed lines (see below),
Miri, the big-endian run and Kani over the crates it reaches, and none of them when the pull request changes only Markdown files (`*.md`); lint and host tests
are `ci-fast`'s. The short fuzz builds every fuzz target, so a change that
breaks one shows on its pull request; there it starts from an empty corpus.
Miri runs the packages whose files the pull request changes and every
package that depends on them (`cargo xtask miri --since`), or all of them
when it changes a file every build reads, such as `Cargo.lock`. A first job
lists those packages (`cargo xtask miri-packages`) and the crates with
proofs among them (`cargo xtask verify-crates`), and the Miri runners
start only when it finds some, as does the big-endian run, which tests the
format libraries those changes reach under Miri on s390x (`cargo xtask
big-endian --since`); a shard left with no test still lists the
tests before it stops. Undefined behaviour or a test too slow for Miri then
shows on the pull request instead of failing its queue entry and every entry
behind it. For the same reason a pull request boots
`lacks_memory_cleanly_below_the_least` and the scenario below under KASAN, where a program that grows stops fitting first; outside the queue
`opens_the_disk_with_the_least_memory` gets 2 MiB less, so the change that
uses the margin up fails and not the queue. The
rest of the scenarios under KASAN, coverage, the full Miri, Loom and every proof of Kani run
once, in the merge queue, on the exact tree that lands on `main`, so a merge
gets no second run. Every job of a run takes a runner from the account's shared pool,
which gives 20 at once, and a full `ci-full` has about 27 jobs, so running it on every push of
every pull request left jobs waiting longer than they ran. Outside pull
requests every job but the summary asks for its runner as the run starts, and
cancelling a run frees its runners once any report upload ends: only the
summary job outlives it. The nightly
schedule runs `ci-full` on `main` and saves the caches that every other run
reads; `ci-fast` reads the cache of `ci-full`'s `checks` job, which runs the
same command and runs only on the schedule and by hand. The secret-flow check runs on pull requests and in the queue only when the change touches what the primitives are built from; the clock-based timing check runs only in the nightly `ci-full` and by hand (see [Known debt](debt.md#known-debt)).

Each pull request, and the queue again, runs cargo mutants on the lines the change touches in
the files of `.cargo/mutants.toml` and in every other file of the kernel,
the libraries and the services' logic in `user/src`, whose host tests cover them; not the boot loader, `core`,
`xtask`, or the code that only boot scenarios run, which `exclude_globs` and `exclude_re`
list, the programs themselves among it (`cargo xtask mutants --in-diff <diff> --file ...`;
the nightly runs them all in three parts, each with as many mutants at a
time as its runner has cores, less one). On Linux each of its processes gets at most 4 GiB of heap, so a
mutant that allocates without end fails alone instead of taking the runner down.
The tests of the limit mutants run under the same cap: a test that fills a
limit asks for twice the memory once the limit is doubled.
cargo-nextest runs the tests of each mutant and stops at the first one that
fails, so a mutant a quick test catches does not wait for the package's
slowest test; it runs no doctests, so a mutant only a doctest catches counts
as missed. Cargo builds each mutant incrementally, which it otherwise leaves out where
`CI` is set: a mutant changes one line, and most of its time goes into the
build. The property tests draw the same cases in every run of the
mutants, so on the same code the queue misses none that the pull request
caught by chance; every other run, the nightly's long property tests among
them, draws new ones.
So a change whose tests miss a mutant, or let one hang, shows it on its own
pull request, stops before it merges and not the night after, wherever its
code lives. Four runners share the mutants, since a new library has
hundreds. Kani proofs and the
code only fuzz targets build are left out, since no `cargo test` compiles
them. A change that touches none of those lines has no mutants and passes at
once; one that only deletes lines, weakens tests or edits
`.cargo/mutants.toml` is left to the nightly run.

To freeze `main`, someone of the project opens an issue with the label
`merge-freeze`; closing it lifts the freeze. While one is open, `ci-fast`
fails in the merge queue with a link to the issue, so the queue drops every
pull request that reaches it and each has to be queued again afterwards.
GitHub's queue has no pause of its own. An issue opened from outside the
project does not count, whatever its labels.

The slowest Miri runner decides how long a queue run takes, and one hosted
runner takes up to 2.6 times longer than another over the same tests, so the
queue cuts Miri into twelve parts. A few jobs then wait for a runner, but the
short ones free theirs within minutes. Each Miri runner takes an equal part of the tests by time: `cargo xtask miri`
gives the longest test to the runner with the least time so far, using the
times in `xtask/miri-times.txt` and 4 seconds for a test not listed there.
Every Miri job uploads its cargo-nextest JUnit report (`miri-junit-<n>`);
`cargo xtask miri-times <junit.xml>...` rewrites the file from them when the
runners drift apart, keeping each test's slowest measured time. It lowers a time only
when three or more different reports time the test, because one run can be several
times faster than another depending on the tests that share its runner, and
ci-fast warns about any time a change lowers (`cargo xtask miri-times --since
<rev>`). A cargo-nextest test fails with its name once it passes its limit: five
minutes, or three times its listed time for a test the file lists, never
more than 30 minutes, so one test that hangs under Miri cannot use up its
runner's 45-minute job. A new test that needs more than 40 seconds under
Miri gets its line in `xtask/miri-times.txt` in the same pull request,
and none may list more than 600 seconds, a third of that cap, or it
shrinks its cases under `cfg(miri)`; `cargo xtask miri --added origin/main` times
only the tests a branch adds or changes. The run also warns, naming the test,
when a test takes more than twice its listed time (counted as at least 100
seconds), or more than 100 seconds if the file does not list it, so the
change that slows a test can record its new time from that run's report.
On a pull request whose other tests pass, a test over 100 seconds that the
file does not list, or over 40 if the pull request adds or moves it, fails
the run, which prints the line to add; so does a listed test whose own
lines the pull request changes and that takes more than twice its listed time. A test's time
under Miri changes up to two and a half times with the runner and the tests
that share it, so one near 100 seconds could still reach its five minutes in
the merge queue, and a new one near 40 could pass 100 later, in a pull request
that did not touch it. That can still happen to a test that was already there;
the added line settles it for every later run. Other slow times only
warn, as do all of them in the queue and the nightly.
The shared setup action (`.github/actions/setup`) first prints the
runner's CPU model, its cores and the time it takes to hash 256 MiB (about
300 ms on a usual runner), so every job that uses it names its machine. On a
runner several times slower than the others, every test runs over these
limits at once; a test that hangs runs over them alone.

Kani runs on three runners, each proving a few crates one after another;
the crates are grouped so that each runner takes about the same time. On a
pull request one runner proves the crates its changes reach: a few minutes
for the kernel alone, about twenty for all of them. A proof that
never ends once held the merge queue for 55 minutes; now it shows on the
pull request, and in the queue the job is cut at 30. Kani
checks a crate's harnesses at once, one per core, on a runner with 16 GB, so
each harness keeps its unwinding bound as low as its loops need: a bound of
40 on the ring's harnesses once took about 10 GB for one of them and the
runner went down.

`nightly` shares its stages out over six runners, as all of them on one no
longer fit in the time a job is given: `fuzz`; the long property tests, the
long limit tests and the limit mutants; the sanitizers, the scenarios under
KASAN and the kept chaos seeds; and the mutants in three parts, one runner
each. `cargo xtask nightly` without arguments runs them all in turn, and with
the names of some runs those; a test checks that the workflow leaves none out.

Each runner runs every stage it has even after one fails, and ends with a
report on the page of the run and in its `nightly-report-<part>` artifact:
the commit, the runner's CPU, cores, memory, KVM, QEMU and compilers, and for each stage
whether it passed, how long it took and a few details, with the error of
each one that failed. The details of `fuzz` and of each part of the mutants
are counted from what they leave: the targets, the inputs their corpus holds and the findings
saved, and the mutants caught, missed, timed out and unviable. A failed
part lists the mutants no test caught. The details of the other stages
are what they are set to cover: the cases of each long property test, the
sanitizers and the number of scenarios under KASAN.
The report is rewritten after each stage, so a night cut short still
shows what it finished.
A runner that runs out of disk or memory is stopped without a word,
so the night says how much of each is free as every stage starts, and again
every minute while either is under 2 GiB. On GitHub Actions each of those
lines is also an annotation of the run (`nightly`, a notice for a stage
that starts and a warning for little room), so that a night whose runner
is lost, which leaves no log, may still show on the page of the run which
stage it was in and what it had left. GitHub shows the first ten
annotations of each kind in a step: the night has at most ten stages, which
a test checks, and of the warnings the first ten minutes of little room.

The report also compares the night with the ones before it. `cargo xtask
nightly` keeps one line per night in `target/nightly/history.tsv` (the
commit, the CPU, and each stage with how it ended and its seconds), and the
workflow carries the file of each part from one night to the next in
the Actions cache and uploads it with the report. Beside the time of each
stage the report gives the time of its last pass and its usual time, the
median of its last seven passes. A stage's time is only comparable between
nights on the same CPU, so both come from nights on the CPU of this one. The
report ends with what is worth a look: a stage that failed after passing the last time it ran, and a stage
that took over 20 % longer than usual. A night cut short before its last
stage is not added to the history.

`nightly` fuzzes each target for ten minutes, runs the host unit tests under
ThreadSanitizer and AddressSanitizer and the boot scenarios with the kernel
under KASAN, the long property tests, the long limit tests and the limit
mutants of [limits](limits.md), then runs cargo mutants over the files listed
in `.cargo/mutants.toml`; it goes red on a fuzzer crash, a sanitizer or KASAN
report, an undetected mutant (of the code or of a limit) or a timeout. It also goes red when a fuzz
target reaches a tenth fewer code edges than the night before and its
share of the edges it has also drops by a tenth, since removing code lowers
the edges alone. A target that stops calling part of its code can lose edges
and keep its share; only the review sees that. libFuzzer
reports both for each run, and the night keeps them in
`target/nightly/fuzz-coverage.tsv`, cached from night to night, also after a night that failed. The
corpus only grows, so a fall means the target or the code it attacks
changed, for instance a new check that the inputs no longer get past; the
night after compares with the new numbers. Equivalent mutants are excluded by
file, column, function and mutation, not by line, so moving code keeps the run
green; editing one of those lines turns it red until its entry is checked. An
entry that no longer matches any mutant, as when its function was renamed,
fails every run of the mutants, on a pull request too, and so does a file
or folder of the list of examined ones that gives no mutant. Each
runner's report is kept as an artifact of the run. One run goes at a time: a scheduled
or hand-started run waits for the one in progress, and of several waiting only
the newest is kept (the others show as cancelled without having started).

`cflite` builds the fuzz targets each week the way OSS-Fuzz does, in the
image `.clusterfuzzlite/` describes (a pinned OSS-Fuzz image with a pinned
nightly, each target starting from its seeds and saved regressions), and runs
OSS-Fuzz's bad build checks, so those files are ready the day the project
applies to OSS-Fuzz. The fuzzing itself is `ci-full`'s and the nightly's.

`scorecard` runs [OpenSSF Scorecard](https://scorecard.dev) each week and
after each push to `main`: it rates the supply-chain practices of the
repository, shows what it finds in code scanning and publishes the score.
Only that job may write security events and ask for an OIDC token, which the
Scorecard API needs to know which repository publishes.

Scheduled times sit off the hour because GitHub delays or drops scheduled runs
at busy times; a run that never starts shows no entry at all, so check the
Actions tab the morning after a change.

The project uses no self-hosted runner: the repository is public, so any pull
request could run its own code on that machine.

## Security

- **Settings → Actions → General** requires approval before running workflows
  from outside collaborators and from pull requests from forks.
- The workflows only read the repository (`permissions: contents: read`), keep
  no credentials in the checkout and use no secrets. `ci-fast` may also read
  issues, to see the merge freeze. A host test (`xtask/src/workflows.rs`) fails
  if a workflow names `secrets` in any form, sets no top-level permissions,
  writes `permissions` in a form it cannot read, asks for a permission not
  listed there with its reason, or grants a permission to write to the whole
  workflow instead of to the job that writes.
- `sources` may write releases: on each change of a lock file in `main` it
  uploads every crates.io package that a lock file of `main` has named and
  that is not kept yet, as the `.crate` checked against the lock's SHA-256,
  to the `sources-*` releases (see [dependencies](dependencies.md#sources-archive)).
  It only downloads; no crate's code runs there.
- `weekly-count` may read the runs and their checks. It counts two signs of a
  test that does not give the same answer twice: the `retried` warnings that
  `cargo xtask timing` leaves on the `timing` job for each measurement it had
  to repeat, by test, and the runs of `ci-full` that failed in the merge
  queue, where every pull request has already passed `ci-full` once, by the
  job that failed and with the pull request and the run of each. It writes
  the count to its log and to the summary of its run, and never fails on
  what it counts. It asks the API once for each run's commit and once
  more for each failed run, about 450 requests in a week of 375 runs, of the
  1000 an hour that the workflows of the repository share; the API lists at
  most 1000 runs for each of the two events.
- `settings` reads what a file of the repository cannot carry and GitHub keeps:
  the property that points code scanning at `.github/codeql/config.yml`, that
  `main` has its rules, its two required checks and its merge queue,
  private vulnerability reporting and discussions. It
  fails with each one that is missing, not as expected or not readable, and
  says why it is needed. A setting something in the repository comes to rely on is added to
  `.github/scripts/settings.mjs`. The token of a workflow cannot read who may
  bypass the rules of `main`, what a squash takes as its message
  (`CONTRIBUTING.md` counts on the messages of the commits) nor the setup of
  code scanning itself, so none of them is checked.
- `contribution-gate` may comment on and close pull
  requests. Every 15 minutes it runs from `main` over the open pull
  requests, reads them only through the API and never checks out their code.
  It does not use `pull_request_target`, which GitHub blocks by default in
  public repositories because a mistake there runs a stranger's code with
  write access. It skips owners,
  members, collaborators, anyone with write access, bots and drafts, and
  closes any other pull request whose template "What and why" is missing or
  shorter than 40 characters, that changes more than 500 lines or 50 files,
  that touches a file that decides how the code is checked, built or which
  crates it trusts (`.github/`, `xtask/`, any `.cargo/` or `supply-chain/`,
  manifests, lock files, build and linker scripts, toolchain and tool
  settings, `.config/`, `.gitattributes`, and the documents the checks
  read, which a test keeps in `MAINTAINER_ONLY`), or with a commit that its
  author has not signed off (`sign-off.mjs`), with a comment that lists
  what it missed.
