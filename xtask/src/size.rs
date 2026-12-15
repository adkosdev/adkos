//! The size budget: each kernel source file may not grow past the code
//! lines its own `//! Size:` line allows, and the workspace's `unsafe` sites
//! may not grow past the limit below. A pull request that needs more raises
//! the limit and says why. Keeping each file's limit in the file means that
//! pull requests growing different files never edit the same line.

use std::fs;
use std::path::Path;

use crate::Result;

const UNSAFE_SITES: usize = 312;

const KERNEL_CRATES: [&str; 3] = ["core/src", "kernel/src", "libs/iommu/src"];
const SOURCE_ROOTS: [&str; 6] = ["boot", "core", "kernel", "libs", "user", "fuzz"];
/// How a kernel source file states its limit, in its leading comments:
/// `//! Size: at most 120 code lines`.
const SIZE: &str = "//! Size:";
const UNSAFE_FORMS: [&str; 4] = ["unsafe {", "unsafe fn", "unsafe impl", "#[unsafe("];
const TEST_MODULES: [&str; 3] = ["tests", "fuzz", "proofs"];

pub fn check(workspace: &Path) -> Result {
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
    let mut sites = 0;
    for root in SOURCE_ROOTS {
        for file in rust_files(&workspace.join(root))? {
            sites += unsafe_sites(&fs::read_to_string(&file)?);
        }
    }
    println!("size: kernel {kernel}/{allowed} lines, unsafe {sites}/{UNSAFE_SITES} sites");
    if sites > UNSAFE_SITES {
        problems.push(format!(
            "{sites} unsafe sites, over the {UNSAFE_SITES} in xtask/src/size.rs"
        ));
    }
    if problems.is_empty() {
        return Ok(());
    }
    problems.push("size budget exceeded: shrink the change or raise the limit and say why in the pull request".to_owned());
    Err(problems.join("\n").into())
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
    fn test_files_are_recognized_by_name_and_directory() {
        assert!(is_test_file(Path::new("kernel/src/process/tests.rs")));
        assert!(is_test_file(Path::new("kernel/src/tests/pci_tests.rs")));
        assert!(is_test_file(Path::new("kernel/src/process/proofs.rs")));
        assert!(!is_test_file(Path::new("kernel/src/process.rs")));
    }
}
