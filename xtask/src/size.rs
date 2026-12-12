//! The size budget: no source file may pass [`FILE_LINES`] code lines (the
//! few already past it may not pass their limit in [`OVERSIZED`], which only
//! goes down), each kernel source file may not grow past the code lines its
//! own `//! Size:` line allows, and the workspace's `unsafe` sites
//! may not grow without a reason. `cargo xtask size --since <rev>` fails
//! when the sites grew since the merge base of `HEAD` and `<rev>`, unless a
//! commit after that base says why in an `Unsafe: <why>` line. Keeping each
//! file's limit in the file, and measuring `unsafe` against each change's own
//! base, means that no two pull requests edit the same limit. `ci-fast` runs
//! it on every pull request and merge queue entry against `HEAD^1` (set in
//! `ADKOS_SIZE_SINCE`): the `main`, or the queue entry, it lands on.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::Result;

const KERNEL_CRATES: [&str; 3] = ["core/src", "kernel/src", "libs/iommu/src"];
const SOURCE_ROOTS: [&str; 6] = ["boot", "core", "kernel", "libs", "user", "fuzz"];
/// How a kernel source file states its limit, in its leading comments:
/// `//! Size: at most 120 code lines`.
const SIZE: &str = "//! Size:";
const UNSAFE_FORMS: [&str; 4] = ["unsafe {", "unsafe fn", "unsafe impl", "#[unsafe("];
const TEST_MODULES: [&str; 3] = ["tests", "fuzz", "proofs"];
const TEST_CFGS: [&str; 3] = ["#[cfg(test)]", "#[cfg(kani)]", "#[cfg(any(test, kani))]"];
const TRAILER: &str = "Unsafe:";

/// Code lines any source file may hold: past it a file is hard to read and
/// to test, and is split into modules with their own tests.
const FILE_LINES: usize = 1_500;

/// Files already past [`FILE_LINES`], each with the most code lines it may
/// keep until it is split (`docs/debt.md`); a limit is lowered as its file
/// shrinks, never raised.
const OVERSIZED: [(&str, usize); 2] = [
    ("user/src/bin/shell.rs", 1_900),
    ("user/src/bin/users.rs", 2_800),
];

/// Checks each kernel file against its own limit and prints the `unsafe`
/// sites; with `since`, also fails when the sites grew past the base
/// without an `Unsafe:` line in a commit message.
pub fn check(workspace: &Path, since: Option<&str>) -> Result {
    let mut problems = kernel_problems(workspace)?;
    if !problems.is_empty() {
        problems.push("kernel files over their limit: shrink the change, or raise the file's limit and say why in the pull request".to_owned());
    }
    problems.extend(oversized(workspace)?);
    let sites = unsafe_sites_under(workspace)?;
    match since {
        None => println!("size: unsafe {sites} sites"),
        Some(since) => match unsafe_since(workspace, since, sites) {
            Ok(change) => println!("size: {change}"),
            Err(error) => problems.push(error.to_string()),
        },
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(problems.join("\n").into())
}

/// Each kernel source file over its own `//! Size:` limit, or stating
/// none; prints the kernel's lines against the sum of the limits.
fn kernel_problems(workspace: &Path) -> Result<Vec<String>> {
    let (mut kernel, mut allowed) = (0, 0_usize);
    let mut problems = Vec::new();
    for crate_path in KERNEL_CRATES {
        for file in rust_files(&workspace.join(crate_path))? {
            let relative = file.strip_prefix(workspace)?;
            if is_test_file(relative) {
                continue;
            }
            let source = fs::read_to_string(&file)?;
            let lines = code_lines(&source);
            kernel += lines;
            match written_limit(&source) {
                Ok(limit) => {
                    allowed = allowed.saturating_add(limit);
                    if lines > limit {
                        problems.push(format!(
                            "{}: {lines} code lines, over its `{SIZE} at most {limit} code lines`",
                            relative.display()
                        ));
                    }
                }
                Err(why) => problems.push(format!("{}: {why}", relative.display())),
            }
        }
    }
    println!("size: kernel {kernel}/{allowed} lines");
    Ok(problems)
}

/// Every source file past its limit: [`FILE_LINES`], or its own in
/// [`OVERSIZED`]; and every file listed there that is gone or no longer
/// needs it.
fn oversized(workspace: &Path) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    let mut seen = Vec::new();
    for root in SOURCE_ROOTS {
        for file in rust_files_if_any(&workspace.join(root))? {
            if is_test_file(file.strip_prefix(workspace.join(root))?) {
                continue;
            }
            let name = slash_path(file.strip_prefix(workspace)?);
            let lines = code_lines(&fs::read_to_string(&file)?);
            problems.extend(file_problem(&name, lines));
            seen.push(name);
        }
    }
    for (listed, _) in OVERSIZED {
        if !seen.iter().any(|name| name == listed) {
            problems.push(format!("{listed}: gone; remove its entry from OVERSIZED"));
        }
    }
    Ok(problems)
}

/// `path` with `/` between its parts, on any system.
fn slash_path(path: &Path) -> String {
    let parts: Vec<_> = path.iter().map(|part| part.to_string_lossy()).collect();
    parts.join("/")
}

/// Why `file`, with `lines` code lines, breaks the line limits, if it does.
fn file_problem(file: &str, lines: usize) -> Option<String> {
    let listed = OVERSIZED.iter().find(|(path, _)| *path == file);
    let limit = listed.map_or(FILE_LINES, |(_, limit)| *limit);
    if lines > limit {
        Some(format!(
            "{file}: {lines} code lines, over its limit of {limit}; split it into modules with their own tests"
        ))
    } else if listed.is_some() && lines <= FILE_LINES {
        Some(format!(
            "{file}: back within {FILE_LINES} code lines; remove its entry from OVERSIZED"
        ))
    } else {
        None
    }
}

/// The `unsafe` sites now against the merge base of `HEAD` and `since`,
/// or why they may not grow.
fn unsafe_since(workspace: &Path, since: &str, now: usize) -> Result<String> {
    if since.starts_with('-') {
        return Err(format!("size: {since} is not a revision").into());
    }
    let base = git(workspace, &["merge-base", "HEAD", since])
        .map_err(|error| format!("{error}\nno merge base of HEAD and {since}; fetch it first"))?;
    let before = unsafe_sites_at(workspace, &base)?;
    let log = git(workspace, &["log", "--format=%B", &format!("{base}..HEAD")])?;
    let change = verdict(before, now, &log).map_err(|error| format!("since {base}: {error}"))?;
    Ok(format!("since {base}: {change}"))
}

/// What a change from `before` to `now` sites adds, and whether `log` holds
/// an `Unsafe:` line that allows it to grow.
fn verdict(before: usize, now: usize, log: &str) -> std::result::Result<String, String> {
    let sites = now.cast_signed() - before.cast_signed();
    let change = format!("unsafe {now} sites ({sites:+})");
    if sites <= 0 {
        return Ok(change);
    }
    let reasons = reasons(log);
    if reasons.is_empty() {
        return Err(format!(
            "{change}: unsafe grew; remove it, or say why it must grow in a line `{TRAILER} <why>` in a commit message body"
        ));
    }
    Ok(format!("{change}, allowed by: {}", reasons.join("; ")))
}

/// The text of each `Unsafe:` line (in any letter case) that gives a reason.
fn reasons(log: &str) -> Vec<&str> {
    log.lines()
        .map(str::trim)
        .filter(|line| {
            line.get(..TRAILER.len())
                .is_some_and(|key| key.eq_ignore_ascii_case(TRAILER))
        })
        .map(|line| line[TRAILER.len()..].trim())
        .filter(|reason| !reason.is_empty())
        .collect()
}

/// The `unsafe` sites of every source root of `tree`.
fn unsafe_sites_under(tree: &Path) -> Result<usize> {
    let mut sites = 0;
    for root in SOURCE_ROOTS {
        for file in rust_files_if_any(&tree.join(root))? {
            sites += unsafe_sites(&fs::read_to_string(&file)?);
        }
    }
    Ok(sites)
}

/// The Rust files under `directory`, or none when the base has no such
/// directory yet.
fn rust_files_if_any(directory: &Path) -> Result<Vec<std::path::PathBuf>> {
    if directory.exists() {
        rust_files(directory)
    } else {
        Ok(Vec::new())
    }
}

/// The `unsafe` sites at `revision`, counted on its source roots unpacked
/// into a directory of this process's own.
fn unsafe_sites_at(workspace: &Path, revision: &str) -> Result<usize> {
    let tree = workspace
        .join("target")
        .join(format!("size-base-{}", std::process::id()));
    if tree.exists() {
        fs::remove_dir_all(&tree)?;
    }
    fs::create_dir_all(&tree)?;
    let sites = unpack(workspace, revision, &tree).and_then(|()| unsafe_sites_under(&tree));
    let cleaned = fs::remove_dir_all(&tree);
    let sites = sites?;
    cleaned?;
    Ok(sites)
}

/// The code lines a kernel source file allows itself in its leading
/// comments, or why it states none.
fn written_limit(source: &str) -> std::result::Result<usize, String> {
    let limits: Vec<&str> = source
        .lines()
        .map(str::trim)
        .take_while(|line| line.is_empty() || line.starts_with("//") || line.starts_with("#!"))
        .filter_map(|line| line.strip_prefix(SIZE))
        .collect();
    match limits.as_slice() {
        [] => Err(format!(
            "has no `{SIZE} at most <n> code lines` line in its leading comments"
        )),
        [limit] => limit
            .trim()
            .strip_prefix("at most ")
            .and_then(|rest| rest.strip_suffix(" code lines"))
            .and_then(|number| number.parse().ok())
            .ok_or_else(|| {
                format!("cannot read `{SIZE}{limit}`: write `{SIZE} at most <n> code lines`")
            }),
        _ => Err(format!("has more than one `{SIZE}` line")),
    }
}

/// Writes the source roots of `revision` under `tree` with `git archive`.
fn unpack(workspace: &Path, revision: &str, tree: &Path) -> Result {
    let roots: Vec<&str> = SOURCE_ROOTS
        .iter()
        .copied()
        .filter(|root| {
            git(
                workspace,
                &["cat-file", "-e", &format!("{revision}:{root}")],
            )
            .is_ok()
        })
        .collect();
    if roots.is_empty() {
        return Ok(());
    }
    let mut archive = Command::new("git")
        .current_dir(workspace)
        .args(["archive", "--format=tar", revision, "--"])
        .args(&roots)
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    let stdout = archive.stdout.take().ok_or("git archive has no output")?;
    let untar = Command::new("tar")
        .arg("-x")
        .arg("-C")
        .arg(tree)
        .stdin(stdout)
        .status()?;
    let archived = archive.wait()?;
    if archived.success() && untar.success() {
        Ok(())
    } else {
        Err(format!("unpacking {revision} failed: git archive {archived}, tar {untar}").into())
    }
}

/// Runs git in the workspace and returns what it printed, trimmed.
fn git(workspace: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .current_dir(workspace)
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub(crate) fn rust_files(directory: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    let entries =
        fs::read_dir(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                files.extend(rust_files(&path)?);
            }
        } else if kind.is_file() && path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    Ok(files)
}

/// Test and proof modules (`tests`, `fuzz`, `proofs`) as their own file or directory.
pub fn is_test_file(path: &Path) -> bool {
    let is_test = |name: &std::ffi::OsStr| TEST_MODULES.iter().any(|module| name == *module);
    path.file_stem().is_some_and(is_test) || path.components().any(|part| is_test(part.as_os_str()))
}

/// Non-blank lines that are not comments, outside inline modules built only
/// for tests or proofs.
pub(crate) fn code_lines(source: &str) -> usize {
    production_lines(source)
        .into_iter()
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .count()
}

/// The trimmed lines of `source` outside inline modules built only for tests
/// or proofs.
pub(crate) fn production_lines(source: &str) -> Vec<&str> {
    let mut lines = source.lines().peekable();
    let mut kept = Vec::new();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let gated = TEST_CFGS.contains(&line);
        let mut attributes = Vec::new();
        while gated && let Some(attribute) = lines.next_if(|next| next.trim().starts_with("#[")) {
            attributes.push(attribute.trim());
        }
        if gated
            && lines
                .peek()
                .is_some_and(|next| is_inline_module(next.trim()))
        {
            skip_module(&mut lines);
            continue;
        }
        kept.push(line);
        kept.extend(attributes);
    }
    kept
}

/// Whether `line` opens an inline module, private or public.
fn is_inline_module(line: &str) -> bool {
    let rest = line
        .strip_prefix("pub(crate) ")
        .or_else(|| line.strip_prefix("pub "))
        .unwrap_or(line);
    rest.starts_with("mod ") && rest.ends_with('{')
}

/// Skips an inline module through the `}` that closes it, found at the
/// indentation of its opening line as `rustfmt` lays it out, so that braces
/// in strings inside the module cannot hide the code after it.
fn skip_module<'a>(lines: &mut impl Iterator<Item = &'a str>) {
    let Some(opening) = lines.next() else {
        return;
    };
    let indent = opening.strip_suffix(opening.trim_start()).unwrap_or("");
    for line in lines {
        if line.trim_end().strip_prefix(indent) == Some("}") {
            return;
        }
    }
}

/// `unsafe` blocks, functions, impls and attributes, and `unsafe extern`
/// blocks; `unsafe extern "abi" fn(...)` pointer types are not sites.
pub(crate) fn unsafe_sites(source: &str) -> usize {
    source
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .map(|line| {
            let extern_block = line.contains("unsafe extern") && line.ends_with('{');
            UNSAFE_FORMS
                .iter()
                .map(|form| line.matches(form).count())
                .sum::<usize>()
                + usize::from(extern_block)
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kernel_file_states_one_limit_in_its_leading_comments() {
        assert_eq!(
            written_limit("//! Docs.\n//!\n//! Size: at most 12 code lines\nfn a() {}\n"),
            Ok(12)
        );
        assert_eq!(
            written_limit("// Generated.\n//! Size: at most 3 code lines\n#![no_std]\n"),
            Ok(3)
        );
        for source in [
            "fn a() {}\n",
            "fn a() {}\n//! Size: at most 3 code lines\n",
            "//! Size: at most three code lines\n",
            "//! Size: 3 code lines\n",
            "//! Size: at most 3 code lines\n//! Size: at most 4 code lines\n",
        ] {
            assert!(written_limit(source).is_err(), "{source}");
        }
    }

    #[test]
    fn code_lines_skip_blanks_comments_and_inline_tests() {
        let source = "fn a() {}\n\n// note\n/// doc\n#[cfg(kani)]\nmod proofs {\n    fn p() { q() }\n}\nfn b() {}\n#[cfg(test)]\nmod tests {\n    fn c() {}\n}\n";
        assert_eq!(code_lines(source), 2);
    }

    #[test]
    fn code_lines_keep_test_items_outside_the_test_module() {
        assert_eq!(code_lines("#[cfg(test)]\nmod tests;\nfn a() {}\n"), 3);
        assert_eq!(
            code_lines("#[cfg(test)]\npub mod host {\n    fn h() {}\n}\nfn a() {}\n"),
            1
        );
        assert_eq!(
            code_lines("#[cfg(test)]\npub(crate) mod host {\n}\nfn a() {}\n"),
            1
        );
        assert_eq!(code_lines("#[cfg(test)]\n#[inline]\nfn a() {}\n"), 3);
    }

    #[test]
    fn code_lines_skip_modules_built_for_tests_or_proofs() {
        assert_eq!(
            code_lines("#[cfg(any(test, kani))]\npub mod host {\n    fn h() {}\n}\nfn a() {}\n"),
            1
        );
    }

    #[test]
    fn code_lines_count_code_after_a_test_module_with_a_brace_in_a_string() {
        let source = "#[cfg(test)]\nmod tests {\n    const OPEN: &str = \"{\";\n}\nfn a() {}\n";
        assert_eq!(code_lines(source), 1);
        let nested = "mod a {\n    #[cfg(test)]\n    mod tests {\n        fn c() {}\n    }\n    fn b() {}\n}\n";
        assert_eq!(code_lines(nested), 3);
    }

    #[test]
    fn code_lines_skip_test_modules_behind_other_attributes() {
        assert_eq!(
            code_lines(
                "#[cfg(test)]\n#[allow(dead_code)]\nmod tests {\n    fn c() {}\n}\nfn a() {}\n"
            ),
            1
        );
    }

    #[test]
    fn unsafe_sites_count_each_form_and_skip_comments() {
        let source = "unsafe fn f() { unsafe { g() } }\nunsafe impl Send for T {}\n// unsafe {\n#![forbid(unsafe_code)]\nunsafe extern \"C\" {\n#[unsafe(no_mangle)]\n";
        assert_eq!(unsafe_sites(source), 5);
    }

    #[test]
    fn unsafe_function_pointer_types_are_not_sites() {
        assert_eq!(
            unsafe_sites("    read: unsafe extern \"efiapi\" fn(*mut u8) -> Status,\n"),
            0
        );
    }

    #[test]
    fn a_change_that_does_not_grow_needs_no_reason() {
        assert_eq!(verdict(10, 10, ""), Ok("unsafe 10 sites (+0)".into()));
        assert_eq!(verdict(10, 9, ""), Ok("unsafe 9 sites (-1)".into()));
    }

    #[test]
    fn any_growth_needs_a_reason() {
        assert!(verdict(10, 11, "Add a driver\n").is_err());
        assert_eq!(
            verdict(10, 11, "Add a driver\n\nUnsafe: its ring\n"),
            Ok("unsafe 11 sites (+1), allowed by: its ring".into())
        );
    }

    #[test]
    fn only_size_lines_with_a_reason_count() {
        let log = "Add a driver\n\nUnsafe: the xHCI ring needs two unsafe blocks\nUnsafe:\n  unsafe:  \nUNSAFE: one more\nSigned-off-by: x\n";
        assert_eq!(
            reasons(log),
            ["the xHCI ring needs two unsafe blocks", "one more"]
        );
        assert!(reasons("Make it safe\nUnsafety: no\n* Unsafe: a subject\n").is_empty());
    }

    #[test]
    fn a_root_the_base_lacks_counts_as_empty() -> Result {
        let tree = std::env::temp_dir().join(format!("size-empty-{}", std::process::id()));
        fs::create_dir_all(tree.join("kernel/src"))?;
        fs::write(
            tree.join("kernel/src/lib.rs"),
            "fn a() { unsafe { b() } }\n",
        )?;
        let sites = unsafe_sites_under(&tree);
        fs::remove_dir_all(&tree)?;
        assert_eq!(sites?, 1);
        Ok(())
    }

    #[test]
    fn a_file_may_not_pass_its_line_limit() {
        assert_eq!(file_problem("libs/a/src/lib.rs", FILE_LINES), None);
        assert!(file_problem("libs/a/src/lib.rs", FILE_LINES + 1).is_some());
        let (listed, limit) = OVERSIZED[0];
        assert_eq!(file_problem(listed, limit), None);
        assert!(file_problem(listed, limit + 1).is_some());
        assert!(file_problem(listed, FILE_LINES).is_some());
    }

    #[test]
    fn the_walk_checks_fuzz_targets_and_skips_tests() -> Result {
        let tree = std::env::temp_dir().join(format!("size-lines-{}", std::process::id()));
        let long = "fn a() {}\n".repeat(FILE_LINES + 1);
        for (file, text) in [
            ("fuzz/fuzz_targets/long.rs", long.as_str()),
            ("libs/a/src/tests.rs", long.as_str()),
            ("user/src/bin/shell.rs", "fn a() {}\n"),
        ] {
            fs::create_dir_all(tree.join(file).parent().ok_or("no parent")?)?;
            fs::write(tree.join(file), text)?;
        }
        let problems = oversized(&tree);
        fs::remove_dir_all(&tree)?;
        let problems = problems?.join("\n");
        assert!(
            problems.contains("fuzz/fuzz_targets/long.rs: "),
            "{problems}"
        );
        assert!(!problems.contains("tests.rs"), "{problems}");
        assert!(
            problems.contains("user/src/bin/shell.rs: back within"),
            "{problems}"
        );
        assert!(
            problems.contains("user/src/bin/users.rs: gone"),
            "{problems}"
        );
        Ok(())
    }

    #[test]
    fn test_files_are_recognized_by_name_and_directory() {
        assert!(is_test_file(Path::new("kernel/src/process/tests.rs")));
        assert!(is_test_file(Path::new("kernel/src/tests/pci_tests.rs")));
        assert!(is_test_file(Path::new("kernel/src/process/proofs.rs")));
        assert!(!is_test_file(Path::new("kernel/src/process.rs")));
    }
}
