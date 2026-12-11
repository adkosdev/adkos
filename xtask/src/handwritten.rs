//! Hand-written cryptography and oversized files, kept from growing.
//!
//! Cryptography comes from audited crates (`docs/dependencies.md`). Every
//! file of `libs/crypto` and `libs/sign` is listed below either as a thin
//! wrapper over an audited crate or as hand-written code, so a new primitive
//! written by hand cannot slip in unseen. Outside those crates, a function
//! named after a primitive (`hmac`, `kdfa`, `aes`...) is refused unless it
//! is listed too. Hand-written code names its row in the "Kept as ours"
//! table of `docs/dependencies.md`, which says why no audited crate fits,
//! and that row must exist. Entries only leave: a file that no longer
//! exists, or a function no longer found, fails the check until its entry
//! is removed.
//!
//! A file that grows past [`FILE_LINES`] code lines is hard to read and to
//! test; the few that already do may not grow past their recorded size.

use std::fs;
use std::path::{Path, PathBuf};

use crate::Result;
use crate::size::{TEST_MODULES, code_lines, is_test_file, rust_files};

const CRYPTO_CRATES: [&str; 2] = ["libs/crypto/src", "libs/sign/src"];
const SOURCE_ROOTS: [&str; 5] = ["boot", "core", "kernel", "libs", "user"];
const DEPENDENCIES: &str = "docs/dependencies.md";
const KEPT_HEADING: &str = "### Kept as ours";

/// Files of the cryptographic crates that only call an audited crate, or
/// only combine primitives that are listed elsewhere.
const WRAPPERS: [(&str, &str); 7] = [
    ("libs/crypto/src/sha256.rs", "libcrux-sha2"),
    ("libs/crypto/src/p256.rs", "libcrux-p256"),
    ("libs/crypto/src/blake2b.rs", "libcrux-blake2"),
    ("libs/sign/src/sha512.rs", "libcrux-sha2"),
    ("libs/sign/src/mldsa.rs", "libcrux-ml-dsa"),
    ("libs/sign/src/ed25519.rs", "ed25519-dalek"),
    (
        "libs/sign/src/lib.rs",
        "joins the hybrid and root signatures",
    ),
];

/// Files of the cryptographic crates that implement a primitive by hand,
/// each with the start of its row in the "Kept as ours" table.
const HANDWRITTEN: [(&str, &str); 4] = [
    ("libs/crypto/src/aes.rs", "AES-256"),
    ("libs/crypto/src/argon2.rs", "Argon2id"),
    ("libs/crypto/src/lib.rs", "XTS mode, sealing construction"),
    ("libs/sign/src/slhdsa.rs", "SLH-DSA"),
];

/// Where a function named after a primitive gets its cryptography.
#[derive(Clone, Copy)]
enum Origin {
    /// Written here; the start of its row in the "Kept as ours" table.
    Kept(&'static str),
    /// Only calls audited code, or builds something that is not a primitive.
    Calls(&'static str),
}

/// Words that name a primitive. A function outside the cryptographic crates
/// whose name contains one, between underscores, is cryptography.
const PRIMITIVES: [&str; 22] = [
    "aes", "argon2", "argon2id", "blake2b", "cfb", "chacha20", "ctr", "ecdh", "gcm", "hkdf",
    "hmac", "kdf", "kdfa", "kdfe", "keccak", "p256", "poly1305", "sha256", "sha384", "sha512",
    "shake256", "xts",
];

/// Functions outside the cryptographic crates whose name contains a
/// primitive.
const NAMED_LIKE_PRIMITIVES: [(&str, &str, Origin); 6] = [
    (
        "libs/tpm/src/lib.rs",
        "hmac",
        Origin::Calls("the HMAC of libs/crypto"),
    ),
    (
        "libs/tpm/src/lib.rs",
        "kdfa",
        Origin::Kept("XTS mode, sealing construction"),
    ),
    (
        "libs/tpm/src/lib.rs",
        "kdfe",
        Origin::Kept("XTS mode, sealing construction"),
    ),
    (
        "libs/tpm/src/endorsement.rs",
        "cfb_encrypt",
        Origin::Kept("XTS mode, sealing construction"),
    ),
    (
        "libs/tpm/src/lib.rs",
        "hmac_session",
        Origin::Calls("builds a TPM command"),
    ),
    (
        "libs/secure-boot/src/lib.rs",
        "authenticode_sha256",
        Origin::Calls("libcrux-sha2"),
    ),
];

/// Code lines a source file may hold.
pub const FILE_LINES: usize = 1_500;

/// Files already past [`FILE_LINES`], with the most code lines each may keep.
const OVERSIZED: [(&str, usize); 1] = [("user/src/bin/users.rs", 2_708)];

pub fn check(workspace: &Path) -> Result {
    let mut problems = crypto_files(workspace)?;
    problems.extend(named_like_primitives(workspace)?);
    problems.extend(kept_rows(workspace)?);
    problems.extend(oversized(workspace)?);
    println!(
        "handwritten: {} cryptographic files by hand, {} oversized files",
        HANDWRITTEN.len(),
        OVERSIZED.len()
    );
    if problems.is_empty() {
        return Ok(());
    }
    Err(problems.join("\n").into())
}

/// Every file of the cryptographic crates is a listed wrapper or listed as
/// hand-written, and every listed file exists.
fn crypto_files(workspace: &Path) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    let mut seen = Vec::new();
    for root in CRYPTO_CRATES {
        for file in source_files(workspace, root)? {
            let listed = WRAPPERS
                .iter()
                .chain(&HANDWRITTEN)
                .any(|(path, _)| *path == file);
            if !listed {
                problems.push(format!(
                    "{file}: new cryptographic code; use an audited crate and list the file in WRAPPERS, or list it in HANDWRITTEN with its row in {DEPENDENCIES}"
                ));
            }
            if !test_modules_gated(&fs::read_to_string(workspace.join(&file))?) {
                problems.push(format!(
                    "{file}: a `tests`, `fuzz` or `proofs` module without `#[cfg(...)]` would ship unchecked; gate it or rename it"
                ));
            }
            seen.push(file);
        }
    }
    let listed = WRAPPERS.iter().chain(&HANDWRITTEN).map(|(path, _)| *path);
    for path in listed.filter(|path| !seen.iter().any(|file| file == path)) {
        problems.push(format!(
            "{path}: listed in xtask/src/handwritten.rs but gone; remove its entry"
        ));
    }
    Ok(problems)
}

/// Functions outside the cryptographic crates named after a primitive are
/// listed, and every listed one still exists.
fn named_like_primitives(workspace: &Path) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    let mut found = Vec::new();
    for root in SOURCE_ROOTS {
        for file in source_files(workspace, root)? {
            if CRYPTO_CRATES
                .iter()
                .any(|crate_root| file.starts_with(crate_root))
            {
                continue;
            }
            let source = fs::read_to_string(workspace.join(&file))?;
            for name in function_names(&source).filter(|name| names_a_primitive(name)) {
                let listed = NAMED_LIKE_PRIMITIVES
                    .iter()
                    .any(|(path, function, _)| *path == file && *function == name);
                if !listed {
                    problems.push(format!(
                        "{file}: fn {name} looks like cryptography; call libs/crypto, or list it in NAMED_LIKE_PRIMITIVES with why"
                    ));
                }
                found.push((file.clone(), name.to_owned()));
            }
        }
    }
    for (path, function, origin) in NAMED_LIKE_PRIMITIVES {
        if !found
            .iter()
            .any(|(file, name)| file == path && name == function)
        {
            let (Origin::Kept(why) | Origin::Calls(why)) = origin;
            problems.push(format!(
                "{path}: fn {function} ({why}) is listed but gone; remove its entry"
            ));
        }
    }
    Ok(problems)
}

/// Every hand-written file and function names a row of the "Kept as ours"
/// table that exists.
fn kept_rows(workspace: &Path) -> Result<Vec<String>> {
    let table = fs::read_to_string(workspace.join(DEPENDENCIES))?;
    let parts = kept_parts(&table);
    let named = NAMED_LIKE_PRIMITIVES
        .iter()
        .filter_map(|(path, _, origin)| match origin {
            Origin::Kept(part) => Some((*path, *part)),
            Origin::Calls(_) => None,
        });
    let problems = HANDWRITTEN
        .into_iter()
        .chain(named)
        .filter(|(_, part)| !parts.iter().any(|row| row.starts_with(part)))
        .map(|(path, part)| {
            format!(
                "{path}: written by hand, but {DEPENDENCIES} has no row \"{part}\" under \"{KEPT_HEADING}\"; say there why no audited crate fits"
            )
        })
        .collect();
    Ok(problems)
}

/// The first column of each row of the "Kept as ours" table in `text`.
fn kept_parts(text: &str) -> Vec<&str> {
    text.lines()
        .skip_while(|line| line.trim() != KEPT_HEADING)
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .filter_map(|line| line.strip_prefix("| "))
        .filter_map(|row| row.split(" |").next())
        .filter(|part| !part.starts_with('-') && *part != "Part")
        .collect()
}

/// Whether every module of `source` named like a test module, whose file
/// these checks skip, is behind a `#[cfg(...)]` and so never ships.
fn test_modules_gated(source: &str) -> bool {
    let mut previous = "";
    source.lines().map(str::trim).all(|line| {
        let declares = TEST_MODULES
            .iter()
            .any(|module| line.ends_with(&format!("mod {module};")));
        let gated = !declares || previous.starts_with("#[cfg(");
        previous = line;
        gated
    })
}

/// Files past [`FILE_LINES`] are listed and within their own limit, and
/// every listed file is still past it.
fn oversized(workspace: &Path) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    for root in SOURCE_ROOTS {
        for file in source_files(workspace, root)? {
            let lines = code_lines(&fs::read_to_string(workspace.join(&file))?);
            let listed = OVERSIZED.iter().find(|(path, _)| *path == file);
            let limit = listed.map_or(FILE_LINES, |(_, limit)| *limit);
            if lines > limit {
                problems.push(format!(
                    "{file}: {lines} code lines, limit {limit}; split it into modules with their own tests"
                ));
            } else if listed.is_some() && lines <= FILE_LINES {
                problems.push(format!(
                    "{file}: back under {FILE_LINES} code lines; remove its entry from OVERSIZED"
                ));
            }
        }
    }
    Ok(problems)
}

/// Non-test Rust files under `root`, as paths relative to the workspace with
/// `/` between parts.
fn source_files(workspace: &Path, root: &str) -> Result<Vec<String>> {
    let mut files = Vec::new();
    for file in rust_files(&workspace.join(root))? {
        let relative: PathBuf = file.strip_prefix(workspace)?.to_path_buf();
        if !is_test_file(&relative) {
            let parts: Vec<_> = relative.iter().map(|part| part.to_string_lossy()).collect();
            files.push(parts.join("/"));
        }
    }
    files.sort();
    Ok(files)
}

/// The names of the functions `source` defines.
fn function_names(source: &str) -> impl Iterator<Item = &str> {
    source.lines().filter_map(|line| {
        let line = line.trim_start();
        if line.starts_with("//") {
            return None;
        }
        let (before, after) = line.split_once("fn ")?;
        let is_definition = without_visibility(before).split_whitespace().all(|word| {
            matches!(
                word,
                "pub" | "const" | "unsafe" | "async" | "extern" | "safe"
            ) || (word.starts_with('"') && word.ends_with('"'))
        });
        let end = after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
        is_definition
            .then_some(&after[..end])
            .filter(|name| !name.is_empty())
    })
}

/// `qualifiers` with a leading `pub(...)`, such as `pub(in crate::tpm)`,
/// taken off.
fn without_visibility(qualifiers: &str) -> &str {
    qualifiers
        .strip_prefix("pub(")
        .and_then(|rest| rest.split_once(')'))
        .map_or(qualifiers, |(_, rest)| rest)
}

/// Whether a word of `name`, with or without a size after it (`aes256`),
/// is a primitive.
fn names_a_primitive(name: &str) -> bool {
    name.split('_').any(|word| {
        let unsized_word = word.trim_end_matches(|c: char| c.is_ascii_digit());
        PRIMITIVES.contains(&word) || PRIMITIVES.contains(&unsized_word)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_definitions_and_skips_calls_and_comments() {
        let source = "pub fn hmac(a: u8) {}\n    pub(crate) const fn kdfa() {}\n// fn aes()\nlet x = hmac(1);\nfn mount_encrypted() {}\npub(in crate::tpm) fn kdfe<T>() {}\npub unsafe extern \"C\" fn xts() {}\nf: extern \"C\" fn(u8),\n";
        let names: Vec<_> = function_names(source).collect();
        assert_eq!(names, ["hmac", "kdfa", "mount_encrypted", "kdfe", "xts"]);
    }

    #[test]
    fn a_primitive_must_be_a_whole_word() {
        assert!(names_a_primitive("cfb_encrypt"));
        assert!(names_a_primitive("authenticode_sha256"));
        assert!(names_a_primitive("aes256_encrypt"));
        assert!(!names_a_primitive("texts"));
        assert!(!names_a_primitive("mount_encrypted"));
        assert!(!names_a_primitive("ctrl_pressed"));
    }

    #[test]
    fn a_test_module_must_be_gated() {
        assert!(test_modules_gated("#[cfg(test)]\nmod tests;\n"));
        assert!(!test_modules_gated("mod tests;\n"));
        assert!(!test_modules_gated("mod aes;\npub mod proofs;\n"));
    }

    #[test]
    fn reads_only_the_kept_table() {
        let text = "### Switched\n\n| Part | Why |\n|------|-----|\n| HMAC | gone |\n\n### Kept as ours\n\n| Part | Why |\n|------|-----|\n| SLH-DSA (`libs/sign`) | none |\n| AES-256 | gap |\n\nTLS comes later.\n\n## Next\n\n| Other | x |\n";
        assert_eq!(kept_parts(text), ["SLH-DSA (`libs/sign`)", "AES-256"]);
    }

    #[test]
    fn the_workspace_passes() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        check(&workspace).unwrap();
    }
}
