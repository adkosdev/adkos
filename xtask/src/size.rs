//! The size budget: no source file may pass [`FILE_LINES`] code lines, and
//! the kernel's code lines, the programs' code lines and the workspace's
//! `unsafe` sites may not grow without a reason. The programs of
//! `user/src/bin` have no host tests of their own, so their code is moved into
//! libraries with tests rather than grown. `cargo xtask size --since <rev>`
//! counts all three at the merge base of `HEAD` and `<rev>`, and in the
//! working tree, and fails when one grew, unless a commit after that base
//! says why in a line of its message body: `Size: <why>` for the kernel,
//! `Programs: <why>` for the programs, `Unsafe: <why>` for `unsafe`. Each
//! crate's `unsafe` blocks only go down, unless a commit names the queue
//! row that approved one more (`crate::unsafe_ratchet`). Outside the merge
//! queue it also fails when a file grew past [`FILE_ROOM`].
//! Measuring each change against its own base keeps every limit out of the
//! tree, so that no two pull requests edit the same number. `ci-fast` runs
//! it on every pull request and merge queue entry against `HEAD^1` (set in
//! `ADKOS_SIZE_SINCE`): the `main`, or the queue entry, it lands on.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::Result;

const KERNEL_CRATES: &[&str] = &["core/src", "kernel/src", "libs/iommu/src", "libs/pci/src"];
const PROGRAMS: &str = "user/src/bin";
const SOURCE_ROOTS: &[&str] = &["boot", "core", "kernel", "libs", "user", "fuzz"];
const UNSAFE_FORMS: &[&str] = &["unsafe {", "unsafe fn", "unsafe impl", "#[unsafe("];
const TEST_MODULES: &[&str] = &["tests", "fuzz", "proofs"];
const TEST_CFGS: &[&str] = &["#[cfg(test)]", "#[cfg(kani)]", "#[cfg(any(test, kani))]"];

/// A count that may not grow without a reason: what it counts and the key
/// of the commit message line that gives the reason.
struct Budget {
    name: &'static str,
    unit: &'static str,
    key: &'static str,
}

const KERNEL: Budget = Budget {
    name: "kernel",
    unit: "code lines",
    key: "Size:",
};
const PROGRAM_LINES: Budget = Budget {
    name: "programs",
    unit: "code lines",
    key: "Programs:",
};
const UNSAFE: Budget = Budget {
    name: "unsafe",
    unit: "sites",
    key: "Unsafe:",
};

/// Code lines any source file may hold: past it a file is hard to read and
/// to test, and is split into modules with their own tests.
pub(crate) const FILE_LINES: usize = 1_500;

/// Code lines a pull request may grow a file to. The rest up to [`FILE_LINES`] is
/// for others that grow the same file at once: each passes alone, and the merge
/// queue, which checks only that limit, refuses the one that goes past it. Two
/// that each add many lines still can.
const FILE_ROOM: usize = 1_480;

/// Fails on a file past its line limit, then prints the kernel's and the
/// programs' code lines and the `unsafe` sites; with `since`, fails when one
/// grew past the base without a reason.
pub fn check(workspace: &Path, since: Option<&str>) -> Result {
    let oversized = oversized(workspace)?;
    if !oversized.is_empty() {
        return Err(oversized.join("\n").into());
    }
    let now = counts(workspace)?;
    let Some(since) = since else {
        println!(
            "size: kernel {} code lines, programs {} code lines, unsafe {} sites",
            now.kernel_lines, now.program_lines, now.unsafe_sites
        );
        return Ok(());
    };
    if since.starts_with('-') {
        return Err(format!("size: {since} is not a revision").into());
    }
    let base = git(workspace, &["merge-base", "HEAD", since])
        .map_err(|error| format!("{error}\nno merge base of HEAD and {since}; fetch it first"))?;
    let before = counts_at(workspace, &base)?;
    let log = git(workspace, &["log", "--format=%b", &format!("{base}..HEAD")])?;
    let mut problems = Vec::new();
    let budgets = [
        (KERNEL, before.kernel_lines, now.kernel_lines),
        (PROGRAM_LINES, before.program_lines, now.program_lines),
        (UNSAFE, before.unsafe_sites, now.unsafe_sites),
    ];
    for (budget, before, now) in budgets {
        match verdict(&budget, before, now, &log) {
            Ok(change) => println!("size: since {base}: {change}"),
            Err(error) => problems.push(format!("since {base}: {error}")),
        }
    }
    match crate::unsafe_ratchet::verdict(&before.unsafe_blocks, &now.unsafe_blocks, &log) {
        Ok(changes) => changes
            .iter()
            .for_each(|change| println!("size: since {base}: {change}")),
        Err(error) => problems.push(format!("since {base}: {error}")),
    }
    if !crate::in_merge_queue() {
        problems.extend(crowded(&before.long_files, &now.long_files));
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(problems.join("\n").into())
}

/// What the size budget counts in a tree.
#[derive(Debug, PartialEq)]
struct Counts {
    kernel_lines: usize,
    program_lines: usize,
    unsafe_sites: usize,
    unsafe_blocks: BTreeMap<String, usize>,
    /// The code lines of each file past [`FILE_ROOM`].
    long_files: BTreeMap<String, usize>,
}

fn counts(tree: &Path) -> Result<Counts> {
    Ok(Counts {
        kernel_lines: code_lines_under(tree, KERNEL_CRATES)?,
        program_lines: code_lines_under(tree, &[PROGRAMS])?,
        unsafe_sites: unsafe_sites_under(tree)?,
        unsafe_blocks: crate::unsafe_ratchet::blocks_by_crate(tree, SOURCE_ROOTS)?,
        long_files: files_past(tree, FILE_ROOM)?,
    })
}

/// The code lines of the source files in `directories` of `tree`, without
/// test and proof modules.
fn code_lines_under(tree: &Path, directories: &[&str]) -> Result<usize> {
    let mut lines = 0;
    for directory in directories {
        for file in rust_files_if_any(&tree.join(directory))? {
            if !is_test_file(file.strip_prefix(tree)?) {
                lines += code_lines(&fs::read_to_string(&file)?);
            }
        }
    }
    Ok(lines)
}

/// What a change from `before` to `now` adds to `budget`, and whether
/// `log` holds a line with its key that allows it to grow.
fn verdict(
    budget: &Budget,
    before: usize,
    now: usize,
    log: &str,
) -> std::result::Result<String, String> {
    let (name, unit, key) = (budget.name, budget.unit, budget.key);
    let grown = now.cast_signed() - before.cast_signed();
    let change = format!("{name} {now} {unit} ({grown:+})");
    if grown <= 0 {
        return Ok(change);
    }
    let reasons = reasons(log, key);
    if reasons.is_empty() {
        return Err(format!(
            "{change}: {name} grew; shrink the change, or say why it must grow in a line `{key} <why>` in a commit message body"
        ));
    }
    Ok(format!("{change}, allowed by: {}", reasons.join("; ")))
}

/// The text of each line starting with `key` (in any letter case) that
/// gives a reason.
fn reasons<'a>(log: &'a str, key: &str) -> Vec<&'a str> {
    log.lines()
        .map(str::trim)
        .filter(|line| {
            line.get(..key.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(key))
        })
        .map(|line| line[key.len()..].trim())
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

/// What is wrong with every source file past [`FILE_LINES`].
fn oversized(workspace: &Path) -> Result<Vec<String>> {
    Ok(files_past(workspace, FILE_LINES)?
        .iter()
        .map(|(file, lines)| {
            format!(
                "{file}: {lines} code lines, over the limit of {FILE_LINES}; split it into modules with their own tests"
            )
        })
        .collect())
}

/// What is wrong with every file of `now` that grew since `before`, both the
/// files past [`FILE_ROOM`].
fn crowded(before: &BTreeMap<String, usize>, now: &BTreeMap<String, usize>) -> Vec<String> {
    now.iter()
        .filter(|(file, lines)| before.get(*file).is_none_or(|before| before < lines))
        .map(|(file, lines)| {
            format!(
                "{file}: grew to {lines} code lines, and a change may grow a file to {FILE_ROOM}, to leave room under {FILE_LINES} for others at once; split it into modules with their own tests"
            )
        })
        .collect()
}

/// The code lines of every source file of `tree` with more than `limit`, without
/// test and proof modules.
fn files_past(tree: &Path, limit: usize) -> Result<BTreeMap<String, usize>> {
    let mut files = BTreeMap::new();
    for root in SOURCE_ROOTS {
        for file in rust_files_if_any(&tree.join(root))? {
            if is_test_file(file.strip_prefix(tree.join(root))?) {
                continue;
            }
            let lines = code_lines(&fs::read_to_string(&file)?);
            if lines > limit {
                files.insert(slash_path(file.strip_prefix(tree)?), lines);
            }
        }
    }
    Ok(files)
}

/// `path` with `/` between its parts, on any system.
fn slash_path(path: &Path) -> String {
    let parts: Vec<_> = path.iter().map(|part| part.to_string_lossy()).collect();
    parts.join("/")
}

/// The Rust files under `directory`, or none when the base has no such
/// directory yet.
pub(crate) fn rust_files_if_any(directory: &Path) -> Result<Vec<std::path::PathBuf>> {
    if directory.exists() {
        rust_files(directory)
    } else {
        Ok(Vec::new())
    }
}

/// The counts at `revision`, taken on its source roots unpacked into a
/// directory of this process's own.
fn counts_at(workspace: &Path, revision: &str) -> Result<Counts> {
    let tree = workspace
        .join("target")
        .join(format!("size-base-{}", std::process::id()));
    if tree.exists() {
        fs::remove_dir_all(&tree)?;
    }
    fs::create_dir_all(&tree)?;
    let counted = unpack(workspace, revision, &tree).and_then(|()| counts(&tree));
    let cleaned = fs::remove_dir_all(&tree);
    let counted = counted?;
    cleaned?;
    Ok(counted)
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
pub(crate) fn git(workspace: &Path, args: &[&str]) -> Result<String> {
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

/// The `.rs` files under `directory`, leaving out build output.
pub(crate) fn rust_files(directory: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    let entries =
        fs::read_dir(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() && !is_build_output(&path) {
            files.extend(rust_files(&path)?);
        } else if kind.is_file() && path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    Ok(files)
}

/// Whether `folder` is a crate's build output: a `target` folder beside a
/// `Cargo.toml` (`fuzz/target`). A `target` folder anywhere else, such as a
/// module `src/target/`, is source like any other.
pub(crate) fn is_build_output(folder: &Path) -> bool {
    folder.ends_with("target") && folder.with_file_name("Cargo.toml").exists()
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
    fn no_source_file_states_a_line_limit_of_its_own() -> Result {
        let workspace = crate::build::workspace();
        let mut found = Vec::new();
        for root in SOURCE_ROOTS {
            for file in rust_files_if_any(&workspace.join(root))? {
                if fs::read_to_string(&file)?
                    .lines()
                    .any(|line| line.starts_with("//! Size:"))
                {
                    found.push(file.display().to_string());
                }
            }
        }
        assert!(
            found.is_empty(),
            "growth is measured against each change's base; drop these `//! Size:` lines: {found:?}"
        );
        Ok(())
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
        assert_eq!(
            verdict(&UNSAFE, 10, 10, ""),
            Ok("unsafe 10 sites (+0)".into())
        );
        assert_eq!(
            verdict(&KERNEL, 10, 9, ""),
            Ok("kernel 9 code lines (-1)".into())
        );
    }

    #[test]
    fn any_growth_needs_a_reason() {
        assert!(verdict(&UNSAFE, 10, 11, "Add a driver\n").is_err());
        assert_eq!(
            verdict(&UNSAFE, 10, 11, "Add a driver\n\nUnsafe: its ring\n"),
            Ok("unsafe 11 sites (+1), allowed by: its ring".into())
        );
        assert!(verdict(&KERNEL, 10, 11, "Add a driver\n\nUnsafe: its ring\n").is_err());
        assert_eq!(
            verdict(&KERNEL, 10, 11, "Add a driver\n\nSize: the driver\n"),
            Ok("kernel 11 code lines (+1), allowed by: the driver".into())
        );
        assert!(verdict(&PROGRAM_LINES, 10, 11, "Add a command\n\nSize: it\n").is_err());
        assert_eq!(
            verdict(
                &PROGRAM_LINES,
                10,
                11,
                "Add a command\n\nPrograms: its parser\n"
            ),
            Ok("programs 11 code lines (+1), allowed by: its parser".into())
        );
    }

    #[test]
    fn only_lines_with_the_key_and_a_reason_count() {
        let log = "Add a driver\n\nUnsafe: the xHCI ring needs two unsafe blocks\nUnsafe:\n  unsafe:  \nUNSAFE: one more\nSigned-off-by: x\n";
        assert_eq!(
            reasons(log, "Unsafe:"),
            ["the xHCI ring needs two unsafe blocks", "one more"]
        );
        assert!(
            reasons(
                "Make it safe\nUnsafety: no\n* Unsafe: a subject\n",
                "Unsafe:"
            )
            .is_empty()
        );
        assert_eq!(
            reasons("Size: a reason\nUnsafe: not this\n", "Size:"),
            ["a reason"]
        );
    }

    #[test]
    fn a_root_the_base_lacks_counts_as_empty() -> Result {
        let tree = std::env::temp_dir().join(format!("size-empty-{}", std::process::id()));
        fs::create_dir_all(tree.join("kernel/src"))?;
        fs::write(
            tree.join("kernel/src/lib.rs"),
            "fn a() { unsafe { b() } }\n",
        )?;
        fs::write(
            tree.join("kernel/src/tests.rs"),
            "fn t() { unsafe { b() } }\n",
        )?;
        fs::write(
            tree.join("kernel/src/a.rs"),
            "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n",
        )?;
        fs::create_dir_all(tree.join("user/src/bin"))?;
        fs::write(
            tree.join("user/src/bin/p.rs"),
            "fn main() {}\n// a comment\nfn b() {}\n",
        )?;
        let counted = counts(&tree);
        fs::remove_dir_all(&tree)?;
        assert_eq!(
            counted?,
            Counts {
                kernel_lines: 2,
                program_lines: 2,
                unsafe_sites: 2,
                unsafe_blocks: [("kernel".to_owned(), 1)].into(),
                long_files: BTreeMap::new(),
            }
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

    #[test]
    fn a_change_may_shorten_a_long_file_or_leave_it_but_not_grow_it() {
        let long = |lines| BTreeMap::from([("libs/a/src/lib.rs".to_owned(), lines)]);
        let at = FILE_ROOM + 5;
        assert!(crowded(&long(at), &long(at)).is_empty());
        assert!(crowded(&long(at), &long(at - 1)).is_empty());
        assert!(crowded(&long(at), &BTreeMap::new()).is_empty());
        assert_eq!(crowded(&long(at), &long(at + 1)).len(), 1);
        assert_eq!(crowded(&BTreeMap::new(), &long(FILE_ROOM + 1)).len(), 1);
    }

    #[test]
    fn the_walk_checks_fuzz_targets_and_skips_tests() -> Result {
        let tree = std::env::temp_dir().join(format!("size-lines-{}", std::process::id()));
        let long = "fn a() {}\n".repeat(FILE_LINES + 1);
        let full = "fn a() {}\n".repeat(FILE_LINES);
        for (file, text) in [
            ("fuzz/fuzz_targets/long.rs", long.as_str()),
            ("fuzz/fuzz_targets/full.rs", full.as_str()),
            ("libs/a/src/tests.rs", long.as_str()),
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
        assert!(!problems.contains("full.rs"), "{problems}");
        Ok(())
    }

    #[test]
    fn rust_files_walk_a_target_module_but_not_build_output() -> Result {
        let tree = std::env::temp_dir().join(format!("size-target-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tree);
        fs::create_dir_all(tree.join("src/target"))?;
        fs::create_dir_all(tree.join("target"))?;
        fs::write(tree.join("Cargo.toml"), "")?;
        fs::write(tree.join("src/target/mod.rs"), "fn a() {}\n")?;
        fs::write(tree.join("target/build.rs"), "fn b() {}\n")?;
        let from_crate = rust_files(&tree);
        let from_sources = rust_files(&tree.join("src"));
        fs::remove_dir_all(&tree)?;
        let module = tree.join("src/target/mod.rs");
        assert_eq!(from_crate?, std::slice::from_ref(&module));
        assert_eq!(from_sources?, [module]);
        Ok(())
    }
}
