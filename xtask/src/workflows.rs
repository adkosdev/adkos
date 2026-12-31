//! The workflows under `.github/workflows/` hold no secret and ask for no
//! permission beyond reading the code, so a key cannot be slipped into CI
//! unseen. The only extra permissions are those in `EXTRA_PERMISSIONS`, and
//! a permission to write is granted to the job that writes, never to the
//! whole workflow.
//! Every download they or their scripts start goes through
//! `.github/scripts/retry.sh`, so a reset connection fails no job. No test
//! runs again when it fails: a test that passes on a second run is
//! intermittent and is looked into, not hidden. The one exception, the
//! timing test's second measurement, leaves a `retried` warning on the run.

use std::path::Path;

use crate::build;

/// Each permission beyond `contents: read`: the workflow, the permission and
/// why it needs it.
const EXTRA_PERMISSIONS: &[(&str, &str, &str)] = &[
    (
        "ci-fast.yml",
        "issues: read",
        "reads the merge-freeze issue",
    ),
    (
        "contribution-gate.yml",
        "pull-requests: write",
        "comments on and closes pull requests that miss the minimum",
    ),
    (
        "sources.yml",
        "contents: write",
        "uploads the crate sources to releases; runs no crate code",
    ),
    (
        "weekly-count.yml",
        "actions: read",
        "lists the runs of ci-full and the jobs that failed",
    ),
    (
        "weekly-count.yml",
        "checks: read",
        "reads the warnings the timing job left",
    ),
    (
        "scorecard.yml",
        "security-events: write",
        "shows Scorecard's findings in code scanning",
    ),
    (
        "scorecard.yml",
        "id-token: write",
        "proves to the Scorecard API which repository publishes the score",
    ),
];

/// Commands that download from a server outside the runner. A network
/// fault there says nothing about the code, so each goes through
/// `retry.sh`; what they fetch is checked by checksum or signature.
const DOWNLOADS: &[&str] = &[
    ".github/scripts/apt.sh",
    "apt-get install",
    "apt-get update",
    "cargo fetch",
    "cargo install",
    "cargo kani setup",
    "curl",
    "git clone",
    "git fetch",
    "npm ci",
    "npm install",
    "pip install",
    "rustup component add",
    "rustup target add",
    "rustup toolchain install",
    "wget",
];

/// Every workflow file's name and text.
fn workflows() -> Vec<(String, String)> {
    files_in(".github/workflows", &["yml", "yaml"])
}

/// The name and text of each file in `directory` of the workspace whose
/// extension is one of `extensions`, sorted by name.
fn files_in(directory: &str, extensions: &[&str]) -> Vec<(String, String)> {
    let directory = build::workspace().join(directory);
    let mut found: Vec<(String, String)> = std::fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("{}: {error}", directory.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extensions.iter().any(|each| extension == *each))
        })
        .map(|path| {
            (
                file_name(&path),
                std::fs::read_to_string(&path)
                    .unwrap_or_else(|error| panic!("{}: {error}", path.display())),
            )
        })
        .collect();
    found.sort();
    found
}

/// The workflows, the local actions and the scripts they run.
fn ci_files() -> Vec<(String, String)> {
    let mut found = workflows();
    found.extend(files_in(".github/scripts", &["sh"]));
    let actions = build::workspace().join(".github/actions");
    for entry in std::fs::read_dir(&actions).expect("the actions directory") {
        let path = entry.expect("a directory entry").path().join("action.yml");
        let text = std::fs::read_to_string(&path).expect("an action.yml");
        found.push((
            format!("actions/{}", file_name(path.parent().expect("a parent"))),
            text,
        ));
    }
    found
}

/// Words that may come before a command on its line.
const COMMAND_PREFIXES: &[&str] = &[
    "sudo", "if", "then", "else", "while", "until", "do", "!", "exec", "env", "time",
];

/// The lines of `text` that start a download without `retry.sh`. A command
/// is each part of a line between `&`, `|`, `;`, `(` and a backquote, after
/// `run:`, the words in `COMMAND_PREFIXES` and variable assignments; a curl
/// that retries every error itself passes.
fn downloads_without_retry(text: &str) -> Vec<usize> {
    let mut found = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        let unretried = line
            .split(['&', '|', ';', '(', '`'])
            .map(command)
            .any(|command| {
                DOWNLOADS
                    .iter()
                    .any(|download| starts_command(command, download))
                    && !(command.starts_with("curl") && command.contains("--retry-all-errors"))
            });
        if unretried {
            found.push(at + 1);
        }
    }
    found
}

/// The command in `part`, without a leading `- run:`, prefix word or `NAME=value`.
fn command(part: &str) -> &str {
    let mut rest = part.trim();
    for prefix in ["- run:", "run:"] {
        rest = rest.strip_prefix(prefix).unwrap_or(rest).trim_start();
    }
    loop {
        let first = rest.split_whitespace().next().unwrap_or_default();
        let assignment = first.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if !COMMAND_PREFIXES.contains(&first) && !assignment {
            return rest;
        }
        rest = rest[first.len()..].trim_start();
    }
}

/// Whether `command` is `download` followed by nothing or by an argument.
fn starts_command(command: &str, download: &str) -> bool {
    command
        .strip_prefix(download)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

#[test]
fn every_download_in_ci_retries() {
    let files = ci_files();
    assert!(files.iter().any(|(name, _)| name == "retry.sh"));
    for (name, text) in files {
        let lines = downloads_without_retry(&text);
        assert!(
            lines.is_empty(),
            "{name}: lines {lines:?} download without .github/scripts/retry.sh"
        );
    }
}

/// Whether `line` runs a failed test again: cargo-nextest's `retries`
/// setting, `--retries` option or `NEXTEST_RETRIES` variable, a retry action,
/// or `retry.sh` around a test run.
fn reruns_failed_tests(line: &str) -> bool {
    let words: Vec<&str> = line
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'))
        .filter(|word| !word.is_empty())
        .collect();
    let key = |name: &str| {
        line.split_once(name).is_some_and(|(before, after)| {
            !before.ends_with(|c: char| c.is_alphanumeric() || c == '_')
                && after
                    .trim_start_matches('"')
                    .trim_start()
                    .starts_with(['=', ':'])
        })
    };
    key("retries")
        || words.contains(&"NEXTEST_RETRIES")
        || (words.contains(&"--retries") && words.contains(&"nextest"))
        || (line.contains("uses:") && line.to_ascii_lowercase().contains("retry"))
        || (line.contains("retry.sh")
            && ["cargo test", "nextest", "xtask"]
                .iter()
                .any(|run| line.contains(run)))
}

/// The files that may set how tests run: the CI files, the cargo and
/// cargo-nextest configuration, and the xtask code that starts the tests.
fn test_runners() -> Vec<(String, String)> {
    let mut files = ci_files();
    files.extend(files_in(".config", &["toml"]));
    files.extend(files_in(".cargo", &["toml"]));
    files.extend(
        files_in("xtask/src", &["rs"])
            .into_iter()
            .filter(|(name, _)| name != "workflows.rs"),
    );
    files
}

#[test]
fn no_failed_test_runs_again() {
    let found: Vec<String> = test_runners()
        .into_iter()
        .flat_map(|(name, text)| {
            text.lines()
                .enumerate()
                .filter(|(_, line)| !line.trim_start().starts_with(['#', '/']))
                .filter(|(_, line)| reruns_failed_tests(line))
                .map(|(at, _)| format!("{name}:{}", at + 1))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        found.is_empty(),
        "lines that run a failed test again, which would hide an intermittent one: {found:?}"
    );
}

#[test]
fn reruns_of_failed_tests_are_found() {
    for rerun in [
        "retries = 2",
        "profile.ci.retries = 2",
        "\"retries\" = { backoff = \"fixed\", count = 2 }",
        "overrides = [{ filter = \"all()\", retries = 2 }]",
        "  run: cargo nextest run --retries=3",
        "      NEXTEST_RETRIES: 2",
        "export NEXTEST_RETRIES=2",
        "        .env(\"NEXTEST_RETRIES\", \"2\")",
        "      - uses: nick-fields/retry@v3",
        "  run: .github/scripts/retry.sh cargo xtask test",
    ] {
        assert!(reruns_failed_tests(rerun), "{rerun}");
    }
    for other in [
        "slow-timeout = \"60s\"",
        "  run: .github/scripts/retry.sh git fetch origin",
        "  run: .github/scripts/retry.sh pip install --retries 5 x",
        "max_retries_seen = 1",
        "  it retries nothing",
    ] {
        assert!(!reruns_failed_tests(other), "{other}");
    }
}

#[test]
fn downloads_without_retry_are_found() {
    let text = "\
- run: cargo fetch --locked
  run: sudo apt-get update -q
# curl in a comment
  CARGO_HOME=x cargo install kani-verifier
  .github/scripts/retry.sh curl -sSf -o a b
  rustup show active-toolchain || rustup toolchain install
  curl --retry 3 --retry-all-errors -o a b
  curl --retry 3 -o a b
  .github/scripts/offline.sh curl -sS https://crates.io
  cargo fetcher; wget x
  echo curling
  for w in a b; do cargo fetch; done
  if ! curl -sf x; then :; fi
  base=$(git fetch origin main)
  env A=1 rustup target add x
  echo \"$(dirname \"$0\")/retry.sh\" cargo fetch
  .github/scripts/apt.sh 120 update
  .github/scripts/retry.sh .github/scripts/apt.sh 120 update
";
    assert_eq!(
        downloads_without_retry(text),
        [1, 2, 4, 6, 8, 10, 12, 13, 14, 15, 17]
    );
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned())
}

/// The permissions `text` grants, one `scope: level` each, at the top and in
/// every job; a whole-token grant such as `write-all` comes as it is.
fn permissions(text: &str) -> Vec<String> {
    let mut granted = Vec::new();
    let mut block: Option<usize> = None;
    for line in text.lines() {
        let content = line.split('#').next().unwrap_or_default().trim_end();
        let trimmed = content.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let indent = content.len().saturating_sub(trimmed.len());
        if block.is_some_and(|start| indent > start) {
            granted.push(trimmed.to_owned());
            continue;
        }
        block = None;
        if let Some(value) = trimmed.strip_prefix("permissions:") {
            match value.trim() {
                "" => block = Some(indent),
                whole => granted.push(whole.to_owned()),
            }
        }
    }
    granted
}

/// Whether `text` grants permissions for the whole workflow, so no job falls
/// back to the repository's default token.
fn sets_top_permissions(text: &str) -> bool {
    text.lines().any(|line| line.starts_with("permissions:"))
}

/// The permissions `text` grants to the whole workflow, one `scope: level`
/// each; a whole-token grant such as `read-all` comes as it is.
fn top_permissions(text: &str) -> Vec<String> {
    let mut granted = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let content = line.split('#').next().unwrap_or_default().trim_end();
        if content.trim().is_empty() {
            continue;
        }
        if !content.starts_with(' ') {
            inside = false;
            match content.strip_prefix("permissions:").map(str::trim) {
                Some("") => inside = true,
                Some(whole) => granted.push(whole.to_owned()),
                None => {}
            }
        } else if inside {
            granted.push(content.trim().to_owned());
        }
    }
    granted
}

/// Whether `text` names the `secrets` context in any spelling: GitHub reads
/// `Secrets.X`, `secrets['X']`, `toJSON(secrets)` and `secrets: inherit` alike.
fn names_secrets(text: &str) -> bool {
    text.to_lowercase().contains("secrets")
}

/// Whether every `permissions` key in `text` is one the line scan reads, so a
/// quoted, spaced or flow-style key fails instead of going unseen.
fn permissions_are_plain(text: &str) -> bool {
    let named = text.matches("permissions").count();
    let plain = text
        .lines()
        .filter(|line| line.trim_start().starts_with("permissions:"))
        .count();
    named == plain
}

/// The `actions/upload-artifact` steps that would fail their job when the
/// artifact service does not answer. A stored file only helps read a run, so
/// each such step sets `continue-on-error: true`.
fn uploads_that_can_fail(text: &str) -> Vec<usize> {
    let lines: Vec<&str> = text.lines().collect();
    let indent = |line: &str| line.len() - line.trim_start().len();
    let key = |line: &str| line.trim_start().trim_start_matches("- ").to_owned();
    let mut failing = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if !(key(line).starts_with("uses:") && line.contains("actions/upload-artifact")) {
            continue;
        }
        let start = (0..=at)
            .rev()
            .find(|&i| lines[i].trim_start().starts_with("- "))
            .unwrap_or(at);
        let step_indent = indent(lines[start]);
        let end = lines[start + 1..]
            .iter()
            .position(|line| !line.trim().is_empty() && indent(line) <= step_indent)
            .map_or(lines.len(), |length| start + 1 + length);
        let soft = lines[start..end]
            .iter()
            .any(|line| indent(line) <= step_indent + 2 && key(line) == "continue-on-error: true");
        if !soft {
            failing.push(at + 1);
        }
    }
    failing
}

#[test]
fn no_artifact_upload_fails_a_job() {
    for (name, text) in workflows() {
        let lines = uploads_that_can_fail(&text);
        assert!(
            lines.is_empty(),
            "{name}: lines {lines:?} upload an artifact without continue-on-error: true"
        );
    }
}

#[test]
fn uploads_that_can_fail_are_found() {
    let soft = "      - if: always()\n        uses: actions/upload-artifact@x\n        continue-on-error: true\n        with:\n          name: a\n";
    let hard = "      - uses: actions/upload-artifact@x\n        with:\n          name: a\n      - run: true\n        continue-on-error: true\n";
    let nested = "      - uses: actions/upload-artifact@x\n        with:\n          continue-on-error: true\n";
    assert!(uploads_that_can_fail(soft).is_empty());
    assert_eq!(uploads_that_can_fail(nested), [1]);
    assert_eq!(uploads_that_can_fail(hard), [1]);
}

#[test]
fn no_workflow_reads_a_secret() {
    for (name, text) in workflows() {
        assert!(
            !names_secrets(&text),
            "{name} reads a secret: CI holds no key"
        );
    }
}

#[test]
fn secrets_are_found_however_they_are_spelled() {
    for text in [
        "${{ secrets.KEY }}",
        "${{ Secrets.KEY }}",
        "${{ secrets['KEY'] }}",
        "${{ toJSON(secrets) }}",
        "secrets: inherit",
    ] {
        assert!(names_secrets(text), "{text}");
    }
    assert!(!names_secrets("token: ${{ github.token }}"));
}

#[test]
fn every_workflow_only_reads_the_code_unless_listed() {
    let workflows = workflows();
    assert!(!workflows.is_empty());
    for (name, text) in &workflows {
        assert!(
            sets_top_permissions(text),
            "{name} sets no top-level permissions"
        );
        assert!(
            permissions_are_plain(text),
            "{name} writes `permissions` in a form the scan cannot read"
        );
        for permission in permissions(text) {
            let listed = EXTRA_PERMISSIONS
                .iter()
                .any(|&(each, extra, _)| each == name && extra == permission);
            assert!(
                permission == "contents: read" || listed,
                "{name} asks for `{permission}`"
            );
        }
    }
    for &(name, permission, _) in EXTRA_PERMISSIONS {
        let still_used = workflows
            .iter()
            .any(|(each, text)| each == name && permissions(text).contains(&permission.to_owned()));
        assert!(
            still_used,
            "{name} no longer asks for `{permission}`; drop it from EXTRA_PERMISSIONS"
        );
    }
}

#[test]
fn only_jobs_ask_to_write() {
    for (name, text) in workflows() {
        for permission in top_permissions(&text) {
            assert!(
                !permission.contains("write"),
                "{name} grants `{permission}` to the whole workflow; grant it to the job that writes"
            );
        }
    }
}

#[test]
fn top_permissions_leave_out_those_of_jobs() {
    let text = "permissions:\n  contents: read # why\n\njobs:\n  a:\n    permissions:\n      id-token: write\n";
    assert_eq!(top_permissions(text), ["contents: read"]);
    assert_eq!(
        top_permissions("permissions: write-all\njobs: {}\n"),
        ["write-all"]
    );
    assert_eq!(
        top_permissions("permissions: read-all\nconcurrency:\n  group: x\n"),
        ["read-all"]
    );
}

#[test]
fn permissions_are_found_at_the_top_in_jobs_and_inline() {
    let text = "permissions:\n  contents: read # why\n\njobs:\n  a:\n    permissions:\n      id-token: write\n    steps: []\n  b:\n    permissions: write-all\n";
    assert_eq!(
        permissions(text),
        ["contents: read", "id-token: write", "write-all"]
    );
    assert!(sets_top_permissions(text));
    assert!(!sets_top_permissions(
        "jobs:\n  a:\n    permissions: read-all\n"
    ));
    assert_eq!(
        permissions("permissions: { contents: write }\n"),
        ["{ contents: write }"]
    );
    assert!(permissions_are_plain(text));
    for hidden in [
        "jobs:\n  a:\n    \"permissions\": write-all\n",
        "jobs:\n  a:\n    permissions : write-all\n",
        "jobs: {a: {permissions: write-all}}\n",
    ] {
        assert!(!permissions_are_plain(hidden), "{hidden}");
    }
}

/// The jobs of a workflow that name `HEAD^1` without fetching it: a
/// checkout holds one commit unless told to fetch more.
fn jobs_without_their_base(text: &str) -> Vec<String> {
    let mut missing = Vec::new();
    let mut job = String::new();
    let mut body = String::new();
    for line in text.lines().chain(["  end:"]) {
        let header = line.len() > 3
            && line.starts_with("  ")
            && !line.starts_with("   ")
            && line.ends_with(':');
        if header {
            let fetches = body.contains("fetch-depth: 2") || body.contains("fetch-depth: 0");
            if body.contains("HEAD^1") && !fetches {
                missing.push(job.clone());
            }
            job = line.trim().trim_end_matches(':').to_owned();
            body.clear();
        } else if !line.trim_start().starts_with('#') {
            body.push_str(line);
            body.push('\n');
        }
    }
    missing
}

#[test]
fn every_job_that_compares_with_the_base_fetches_it() {
    for (name, text) in workflows() {
        let jobs = jobs_without_their_base(&text);
        assert!(
            jobs.is_empty(),
            "{name}: {jobs:?} use HEAD^1 without fetch-depth: 2"
        );
    }
}

#[test]
fn jobs_without_their_base_are_found() {
    let text = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@x\n        with:\n          fetch-depth: 2\n      - run: x --since HEAD^1\n  b:\n    steps:\n      - uses: actions/checkout@x\n      - run: x --since HEAD^1\n  c:\n    steps:\n      - run: true\n";
    assert_eq!(jobs_without_their_base(text), ["b"]);
}

/// The jobs of a workflow whose own `if` holds `always()` or `!failure()`:
/// GitHub keeps them running after their run is cancelled.
fn jobs_that_outlive_a_cancel(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut job = "";
    let mut in_condition = false;
    for line in text.lines() {
        let line = line.split(" #").next().unwrap_or_default().trim_end();
        if line.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 2 && line.ends_with(':') {
            job = line.trim().trim_end_matches(':');
        }
        if indent <= 4 {
            in_condition = line.starts_with("    if:");
        }
        let condition = line.to_lowercase().replace(' ', "");
        if in_condition && (condition.contains("always()") || condition.contains("!failure()")) {
            found.push(job.to_owned());
        }
    }
    found
}

#[test]
fn only_the_summary_outlives_a_cancelled_run() {
    for (name, text) in workflows() {
        let jobs = jobs_that_outlive_a_cancel(&text);
        assert!(
            jobs.iter().all(|job| job == "ci-full"),
            "{name}: {jobs:?} keep their runners after a cancel; use !cancelled()"
        );
    }
}

#[test]
fn jobs_that_outlive_a_cancel_are_found() {
    let text = "jobs:\n  a:\n    if: always()\n  b:\n    if: >-\n      true\n\n      && Always ()\n  c: # note\n    if: ${{ !failure() }}\n  d:\n    if: ${{ !cancelled() }}\n    steps:\n      - if: always()\n        run: true\n";
    assert_eq!(jobs_that_outlive_a_cancel(text), ["a", "b", "c"]);
}
