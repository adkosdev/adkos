//! The size budget: the kernel's lines and the workspace's `unsafe` sites
//! may not grow past the limits below. A pull request that needs more raises
//! the limit here and says why.

use std::fs;
use std::path::Path;

use crate::Result;

const KERNEL_LINES: usize = 12_975;
const UNSAFE_SITES: usize = 305;

const KERNEL_CRATES: [&str; 3] = ["core/src", "kernel/src", "libs/iommu/src"];
const SOURCE_ROOTS: [&str; 6] = ["boot", "core", "kernel", "libs", "user", "fuzz"];
const UNSAFE_FORMS: [&str; 4] = ["unsafe {", "unsafe fn", "unsafe impl", "#[unsafe("];
const TEST_MODULES: [&str; 3] = ["tests", "fuzz", "proofs"];
const TEST_CFGS: [&str; 3] = ["#[cfg(test)]", "#[cfg(kani)]", "#[cfg(any(test, kani))]"];

pub fn check(workspace: &Path) -> Result {
    let mut kernel = 0;
    for crate_path in KERNEL_CRATES {
        for file in rust_files(&workspace.join(crate_path))? {
            if !is_test_file(file.strip_prefix(workspace)?) {
                kernel += code_lines(&fs::read_to_string(&file)?);
            }
        }
    }
    let mut sites = 0;
    for root in SOURCE_ROOTS {
        for file in rust_files(&workspace.join(root))? {
            sites += unsafe_sites(&fs::read_to_string(&file)?);
        }
    }
    println!("size: kernel {kernel}/{KERNEL_LINES} lines, unsafe {sites}/{UNSAFE_SITES} sites");
    if kernel > KERNEL_LINES || sites > UNSAFE_SITES {
        return Err("size budget exceeded: shrink the change or raise the limit in xtask/src/size.rs and say why in the pull request".into());
    }
    Ok(())
}

fn rust_files(directory: &Path) -> Result<Vec<std::path::PathBuf>> {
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

/// Non-blank lines that are not comments, outside inline modules built only
/// for tests or proofs.
fn code_lines(source: &str) -> usize {
    let mut lines = source.lines().peekable();
    let mut count = 0;
    while let Some(line) = lines.next() {
        let line = line.trim();
        let gated = TEST_CFGS.contains(&line);
        let mut attributes = 0;
        while gated
            && lines
                .next_if(|next| next.trim().starts_with("#["))
                .is_some()
        {
            attributes += 1;
        }
        if gated
            && lines
                .peek()
                .is_some_and(|next| is_inline_module(next.trim()))
        {
            skip_module(&mut lines);
            continue;
        }
        count += attributes;
        if !line.is_empty() && !line.starts_with("//") {
            count += 1;
        }
    }
    count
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
fn unsafe_sites(source: &str) -> usize {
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
        assert_eq!(
            code_lines("#[cfg(test)]\npub mod host {\n    fn h() {}\n}\nfn a() {}\n"),
            1
        );
        assert_eq!(
            code_lines("#[cfg(test)]\npub(crate) mod host {\n}\nfn a() {}\n"),
            1
        );
        assert_eq!(code_lines("#[cfg(test)]\n#[inline]\nfn a() {}\n"), 3);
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
    fn test_files_are_recognized_by_name_and_directory() {
        assert!(is_test_file(Path::new("kernel/src/process/tests.rs")));
        assert!(is_test_file(Path::new("kernel/src/tests/pci_tests.rs")));
        assert!(is_test_file(Path::new("kernel/src/process/proofs.rs")));
        assert!(!is_test_file(Path::new("kernel/src/process.rs")));
    }
}
