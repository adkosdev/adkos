//! The files the compiler read to build an image, as it lists them itself in the dep-info file
//! beside each binary: every one is a `.rs` file of the workspace, which the text checks walk
//! once it is tracked, or one of the few files of data and linking named here. So code or data
//! the compiler takes from any other file, whatever form names it, builds no image.
//!
//! Cargo lists the files of the workspace's crates and of build scripts there, not those of the
//! crates from a registry, which `cargo vet` covers. The assembler and the linker read files
//! that no list names: `included_code` refuses what asks them to.

use std::fs;
use std::path::{Path, PathBuf};

use crate::Result;

/// The files other than Rust that images are built from: the kernel's linker script, the
/// certificates of the TPM makers, the common passwords, the words of a phrase and the profiles to
/// optimise with, each a file or a directory.
const DATA: &[&str] = &[
    "core/linker.ld",
    "libs/tpm/manufacturers",
    "libs/vault/src/common_passwords.txt",
    "libs/vault/src/phrase_words.txt",
    "pgo",
];

/// Fails when `binary`, just built in `workspace`, was compiled from a file other than its Rust
/// files, [`DATA`] and `root_public`, the key the loader trusts.
pub fn check(workspace: &Path, binary: &Path, root_public: &Path) -> Result {
    let workspace = workspace.canonicalize()?;
    let list = binary.with_extension("d");
    let text = fs::read_to_string(&list).map_err(|error| format!("{}: {error}", list.display()))?;
    let files = listed(&text).ok_or_else(|| format!("{} lists no files", list.display()))?;
    let strange: Vec<String> = files
        .iter()
        .filter(|file| *file != root_public && !is_source(&workspace, file))
        .map(|file| file.display().to_string())
        .collect();
    if strange.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} was compiled from files no check reads: move their code to a `.rs` file, or \
             list data in xtask/src/compiled_files.rs:\n{}",
            binary.display(),
            strange.join("\n")
        )
        .into())
    }
}

/// Whether `file` is a Rust file of the workspace that no build wrote, or one of [`DATA`].
fn is_source(workspace: &Path, file: &Path) -> bool {
    let Ok(path) = file.strip_prefix(workspace) else {
        return false;
    };
    let is_rust = path.extension().is_some_and(|extension| extension == "rs");
    let is_plain = path
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)));
    is_plain
        && (is_rust && !path.starts_with("target")
            || DATA.iter().any(|allowed| path.starts_with(allowed)))
}

/// The files a dep-info file says its binary was built from: after `binary:`, separated by
/// spaces, with those inside a name escaped. `None` when it lists none.
fn listed(text: &str) -> Option<Vec<PathBuf>> {
    let (_, files) = text.lines().next()?.split_once(": ")?;
    let files: Vec<PathBuf> = files
        .replace("\\ ", "\0")
        .split_whitespace()
        .map(|file| PathBuf::from(file.replace('\0', " ")))
        .collect();
    (!files.is_empty()).then_some(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(files: &str) -> Option<String> {
        let directory = std::env::temp_dir().join(format!(
            "adkos-compiled-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let directory = directory.canonicalize().unwrap();
        let binary = directory.join("adkos-boot.efi");
        let workspace = directory.join("w x");
        fs::create_dir_all(&workspace).unwrap();
        let escaped = workspace.display().to_string().replace(' ', "\\ ");
        fs::write(
            directory.join("adkos-boot.d"),
            files.replace("/w\\ x", &escaped),
        )
        .unwrap();
        let found = check(&workspace, &binary, Path::new("/keys/root.public"));
        fs::remove_dir_all(&directory).unwrap();
        found.err().map(|error| {
            error
                .to_string()
                .replace(&workspace.display().to_string(), "/w x")
        })
    }

    #[test]
    fn the_files_of_an_image_are_rust_and_known_data() {
        let known = "/out/adkos-boot.efi: /w\\ x/boot/src/main.rs /w\\ x/core/linker.ld \
                     /w\\ x/libs/tpm/manufacturers/anchors/a.bin /keys/root.public\n";
        assert_eq!(problem(known), None);
        for file in [
            "/w\\ x/boot/src/code.bin",
            "/w\\ x/target/debug/build/a/out/made.rs",
            "/w\\ x/../y/main.rs",
            "/w\\ x/core/linker.ld.rs.txt",
            "/y/main.rs",
            "/keys/other.public",
        ] {
            let found = problem(&format!("/out/a: /w\\ x/boot/src/main.rs {file}\n"));
            let name = file.replace("\\ ", " ");
            assert!(found.is_some_and(|found| found.ends_with(&format!(":\n{name}"))));
        }
    }

    #[test]
    fn a_list_without_files_is_refused() {
        for text in ["", "/out/a:\n", "/out/a: \n"] {
            assert!(problem(text).is_some_and(|found| found.ends_with("lists no files")));
        }
    }
}
