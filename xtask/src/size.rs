//! The size budget: the kernel's lines and the workspace's `unsafe` sites.
//! `cargo xtask size --since <rev>` fails when either has grown since the
//! merge base of `HEAD` and `<rev>`, unless a commit after that base says
//! why in a `Size:` trailer. Each change is measured against its own base,
//! so no pull request edits a shared limit to grow the code. `ci-fast` runs
//! it on every pull request against the `main` it merges into.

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
    let base = git(workspace, &["merge-base", "HEAD", since])?;
    let before = measure_at(workspace, &base)?;
    println!(
        "size: kernel {} lines (was {}), unsafe {} sites (was {}) since {base}",
        now.kernel_lines, before.kernel_lines, now.unsafe_sites, before.unsafe_sites
    );
    if !grew(before, now) {
        return Ok(());
    }
    let log = git(workspace, &["log", "--format=%B", &format!("{base}..HEAD")])?;
    let reasons = reasons(&log);
    if reasons.is_empty() {
        return Err(format!(
            "size budget exceeded: shrink the change, or say why it must grow in a commit trailer `{TRAILER} <why>`"
        )
        .into());
    }
    for reason in reasons {
        println!("size: allowed by `{TRAILER} {reason}`");
    }
    Ok(())
}

fn grew(before: Size, now: Size) -> bool {
    now.kernel_lines > before.kernel_lines || now.unsafe_sites > before.unsafe_sites
}

/// The text of each `Size:` trailer that gives a reason.
fn reasons(log: &str) -> Vec<&str> {
    log.lines()
        .filter_map(|line| line.trim().strip_prefix(TRAILER))
        .map(str::trim)
        .filter(|reason| !reason.is_empty())
        .collect()
}

fn measure(tree: &Path) -> Result<Size> {
    let mut kernel_lines = 0;
    for crate_path in KERNEL_CRATES {
        for file in rust_files(&tree.join(crate_path))? {
            if !is_test_file(file.strip_prefix(tree)?) {
                kernel_lines += code_lines(&fs::read_to_string(&file)?);
            }
        }
    }
    let mut unsafe_sites = 0;
    for root in SOURCE_ROOTS {
        for file in rust_files(&tree.join(root))? {
            unsafe_sites += unsafe_sites_in(&fs::read_to_string(&file)?);
        }
    }
    Ok(Size {
        kernel_lines,
        unsafe_sites,
    })
}

/// The size at `revision`, measured in a temporary worktree.
fn measure_at(workspace: &Path, revision: &str) -> Result<Size> {
    let tree = workspace.join("target").join("size-base");
    if tree.exists() {
        git(
            workspace,
            &["worktree", "remove", "--force", &tree.to_string_lossy()],
        )?;
    }
    git(
        workspace,
        &[
            "worktree",
            "add",
            "--detach",
            &tree.to_string_lossy(),
            revision,
        ],
    )?;
    let size = measure(&tree);
    git(
        workspace,
        &["worktree", "remove", "--force", &tree.to_string_lossy()],
    )?;
    size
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
fn is_test_file(path: &Path) -> bool {
    let is_test = |name: &std::ffi::OsStr| TEST_MODULES.iter().any(|module| name == *module);
    path.file_stem().is_some_and(is_test) || path.components().any(|part| is_test(part.as_os_str()))
}

/// Non-blank lines that are not comments, outside inline `cfg(test)` and
/// `cfg(kani)` modules.
pub(crate) fn code_lines(source: &str) -> usize {
    let mut lines = source.lines().map(str::trim).peekable();
    let mut count = 0;
    while let Some(line) = lines.next() {
        let gated = line == "#[cfg(test)]" || line == "#[cfg(kani)]";
        let mut attributes = 0;
        while gated && lines.next_if(|next| next.starts_with("#[")).is_some() {
            attributes += 1;
        }
        if gated
            && lines
                .peek()
                .is_some_and(|next| next.starts_with("mod ") && next.ends_with('{'))
        {
            skip_block(&mut lines);
            continue;
        }
        count += attributes;
        if !line.is_empty() && !line.starts_with("//") {
            count += 1;
        }
    }
    count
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

    #[test]
    fn any_growth_needs_a_reason() {
        let base = Size {
            kernel_lines: 100,
            unsafe_sites: 10,
        };
        assert!(!grew(base, base));
        let smaller = Size {
            kernel_lines: 90,
            unsafe_sites: 9,
        };
        assert!(!grew(base, smaller));
        for bigger in [
            Size {
                kernel_lines: 101,
                ..base
            },
            Size {
                unsafe_sites: 11,
                ..base
            },
        ] {
            assert!(grew(base, bigger));
        }
    }

    #[test]
    fn only_trailers_with_a_reason_count() {
        let log = "Add a driver\n\nSize: the xHCI ring needs two unsafe blocks\nSize:\n  Size:  \nSigned-off-by: x\n";
        assert_eq!(reasons(log), ["the xHCI ring needs two unsafe blocks"]);
        assert!(reasons("Resize the window\nSizes: no\n").is_empty());
    }

    #[test]
    fn test_files_are_recognized_by_name_and_directory() {
        assert!(is_test_file(Path::new("kernel/src/process/tests.rs")));
        assert!(is_test_file(Path::new("kernel/src/tests/pci_tests.rs")));
        assert!(is_test_file(Path::new("kernel/src/process/proofs.rs")));
        assert!(!is_test_file(Path::new("kernel/src/process.rs")));
    }
}
