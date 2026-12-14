//! The size budget: the kernel's lines and the workspace's `unsafe` sites.
//! `cargo xtask size --since <rev>` fails when either has grown since the
//! merge base of `HEAD` and `<rev>`, unless a commit after that base says
//! why in a `Size:` trailer. Each change is measured against its own base,
//! so no pull request edits a shared limit to grow the code. `ci-fast` runs
//! it on every pull request and merge queue entry against `HEAD^1` (set in
//! `ADKOS_SIZE_SINCE`): the `main`, or the queue entry, it lands on.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::Result;

const KERNEL_CRATES: [&str; 3] = ["core/src", "kernel/src", "libs/iommu/src"];
const SOURCE_ROOTS: [&str; 6] = ["boot", "core", "kernel", "libs", "user", "fuzz"];
const UNSAFE_FORMS: [&str; 4] = ["unsafe {", "unsafe fn", "unsafe impl", "#[unsafe("];
const TEST_MODULES: [&str; 3] = ["tests", "fuzz", "proofs"];
const TRAILER: &str = "Size:";

/// The kernel's lines and the `unsafe` sites of a source tree.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Size {
    kernel_lines: usize,
    unsafe_sites: usize,
}

/// Prints the size of the workspace and, with `since`, fails when it grew
/// past the base without a `Size:` trailer.
pub fn check(workspace: &Path, since: Option<&str>) -> Result {
    let now = measure(workspace)?;
    let Some(since) = since else {
        println!(
            "size: kernel {} lines, unsafe {} sites",
            now.kernel_lines, now.unsafe_sites
        );
        return Ok(());
    };
    if since.starts_with('-') {
        return Err(format!("size: {since} is not a revision").into());
    }
    let base = git(workspace, &["merge-base", "HEAD", since])
        .map_err(|error| format!("{error}\nno merge base of HEAD and {since}; fetch it first"))?;
    let before = measure_at(workspace, &base)?;
    let log = git(workspace, &["log", "--format=%B", &format!("{base}..HEAD")])?;
    let change =
        verdict(before, now, &log).map_err(|error| format!("size since {base}: {error}"))?;
    println!("size since {base}: {change}");
    Ok(())
}

/// What a change from `before` to `now` adds, and whether `log` holds a
/// `Size:` trailer that allows it to grow.
fn verdict(before: Size, now: Size, log: &str) -> std::result::Result<String, String> {
    let lines = now.kernel_lines.cast_signed() - before.kernel_lines.cast_signed();
    let sites = now.unsafe_sites.cast_signed() - before.unsafe_sites.cast_signed();
    let change = format!(
        "kernel {} lines ({lines:+}), unsafe {} sites ({sites:+})",
        now.kernel_lines, now.unsafe_sites
    );
    if lines <= 0 && sites <= 0 {
        return Ok(change);
    }
    let reasons = reasons(log);
    if reasons.is_empty() {
        return Err(format!(
            "{change}: the budget grew; shrink the change, or say why it must grow in a commit trailer `{TRAILER} <why>`"
        ));
    }
    Ok(format!("{change}, allowed by: {}", reasons.join("; ")))
}

/// The text of each `Size:` line (in any letter case) that gives a reason.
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

fn measure(tree: &Path) -> Result<Size> {
    let mut kernel_lines = 0;
    for crate_path in KERNEL_CRATES {
        for file in rust_files_if_any(&tree.join(crate_path))? {
            if !is_test_file(file.strip_prefix(tree)?) {
                kernel_lines += code_lines(&fs::read_to_string(&file)?);
            }
        }
    }
    let mut unsafe_sites = 0;
    for root in SOURCE_ROOTS {
        for file in rust_files_if_any(&tree.join(root))? {
            unsafe_sites += unsafe_sites_in(&fs::read_to_string(&file)?);
        }
    }
    Ok(Size {
        kernel_lines,
        unsafe_sites,
    })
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

/// The size at `revision`, measured on its source roots unpacked into a
/// directory of this process's own.
fn measure_at(workspace: &Path, revision: &str) -> Result<Size> {
    let tree = workspace
        .join("target")
        .join(format!("size-base-{}", std::process::id()));
    if tree.exists() {
        fs::remove_dir_all(&tree)?;
    }
    fs::create_dir_all(&tree)?;
    let size = unpack(workspace, revision, &tree).and_then(|()| measure(&tree));
    fs::remove_dir_all(&tree)?;
    size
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

/// Non-blank lines that are not comments, outside inline `cfg(test)` and
/// `cfg(kani)` modules.
pub(crate) fn code_lines(source: &str) -> usize {
    production_lines(source)
        .into_iter()
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .count()
}

/// The trimmed lines of `source` outside inline `cfg(test)` and `cfg(kani)`
/// modules.
pub(crate) fn production_lines(source: &str) -> Vec<&str> {
    let mut lines = source.lines().map(str::trim).peekable();
    let mut kept = Vec::new();
    while let Some(line) = lines.next() {
        let gated = line == "#[cfg(test)]" || line == "#[cfg(kani)]";
        let mut attributes = Vec::new();
        while gated && let Some(attribute) = lines.next_if(|next| next.starts_with("#[")) {
            attributes.push(attribute);
        }
        if gated
            && lines
                .peek()
                .is_some_and(|next| next.starts_with("mod ") && next.ends_with('{'))
        {
            skip_block(&mut lines);
            continue;
        }
        kept.push(line);
        kept.extend(attributes);
    }
    kept
}

fn skip_block<'a>(lines: &mut impl Iterator<Item = &'a str>) {
    let mut depth = 0_isize;
    for line in lines {
        depth += line.matches('{').count().cast_signed() - line.matches('}').count().cast_signed();
        if depth <= 0 {
            return;
        }
    }
}

/// `unsafe` blocks, functions, impls and attributes, and `unsafe extern`
/// blocks; `unsafe extern "abi" fn(...)` pointer types are not sites.
fn unsafe_sites_in(source: &str) -> usize {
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
    fn code_lines_skip_blanks_comments_and_inline_tests() {
        let source = "fn a() {}\n\n// note\n/// doc\n#[cfg(kani)]\nmod proofs {\n    fn p() { q() }\n}\nfn b() {}\n#[cfg(test)]\nmod tests {\n    fn c() {}\n}\n";
        assert_eq!(code_lines(source), 2);
    }

    #[test]
    fn code_lines_keep_test_items_outside_the_test_module() {
        assert_eq!(code_lines("#[cfg(test)]\nmod tests;\nfn a() {}\n"), 3);
        assert_eq!(code_lines("#[cfg(test)]\n#[inline]\nfn a() {}\n"), 3);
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
        assert_eq!(unsafe_sites_in(source), 5);
    }

    #[test]
    fn unsafe_function_pointer_types_are_not_sites() {
        assert_eq!(
            unsafe_sites_in("    read: unsafe extern \"efiapi\" fn(*mut u8) -> Status,\n"),
            0
        );
    }

    const BASE: Size = Size {
        kernel_lines: 100,
        unsafe_sites: 10,
    };

    #[test]
    fn a_change_that_does_not_grow_needs_no_reason() {
        let smaller = Size {
            kernel_lines: 90,
            unsafe_sites: 10,
        };
        assert!(verdict(BASE, BASE, "").is_ok());
        assert_eq!(
            verdict(BASE, smaller, ""),
            Ok("kernel 90 lines (-10), unsafe 10 sites (+0)".into())
        );
    }

    #[test]
    fn any_growth_needs_a_reason() {
        for bigger in [
            Size {
                kernel_lines: 101,
                ..BASE
            },
            Size {
                unsafe_sites: 11,
                ..BASE
            },
            Size {
                kernel_lines: 50,
                unsafe_sites: 11,
            },
        ] {
            assert!(
                verdict(BASE, bigger, "Add a driver\n").is_err(),
                "{bigger:?}"
            );
            assert!(verdict(BASE, bigger, "Add a driver\n\nSize: its ring\n").is_ok());
        }
    }

    #[test]
    fn only_size_lines_with_a_reason_count() {
        let log = "Add a driver\n\nSize: the xHCI ring needs two unsafe blocks\nSize:\n  size:  \nSIZE: one more\nSigned-off-by: x\n";
        assert_eq!(
            reasons(log),
            ["the xHCI ring needs two unsafe blocks", "one more"]
        );
        assert!(reasons("Resize the window\nSizes: no\n* Size: a subject\n").is_empty());
    }

    #[test]
    fn a_root_the_base_lacks_counts_as_empty() -> Result {
        let tree = std::env::temp_dir().join(format!("size-empty-{}", std::process::id()));
        fs::create_dir_all(tree.join("kernel/src"))?;
        fs::write(
            tree.join("kernel/src/lib.rs"),
            "fn a() { unsafe { b() } }\n",
        )?;
        let size = measure(&tree);
        fs::remove_dir_all(&tree)?;
        assert_eq!(
            size?,
            Size {
                kernel_lines: 1,
                unsafe_sites: 1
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
}
