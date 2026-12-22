//! Cryptography is taken from audited or proved crates, and what is written
//! here instead says so where it is written. Every source file of
//! `libs/crypto` and `libs/sign`, and every other source file that names a
//! primitive in a function or type (`fn hkdf_expand`, `struct Sha512Hasher`)
//! or uses a block cipher or a cryptography crate directly, names in a
//! `//! Crypto:` line of its header what its cryptography is, as entries
//! joined by `;`:
//!
//! - `wraps <crate>`: a thin layer over a crate its package depends on,
//!   one of this repository or one named in `docs/dependencies.md`;
//! - `ours: <part>`: written here, with its reason in the row of
//!   `docs/dependencies.md` whose first cell names `<part>` before its
//!   place in parentheses, under "Kept as ours" or "to switch".
//!
//! Each file states its own line, so no two pull requests edit one list.
//! A primitive under a neutral name, in a macro or outside Rust is not
//! found; the review of each change is what catches those.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use crate::size::{is_test_file, production_lines};

/// The crates whose every source file states its cryptography.
const CRYPTO_CRATES: &[&str] = &["libs/crypto/", "libs/sign/"];

/// The directories whose other source files are read.
const SOURCES: &[&str] = &["boot/", "core/", "kernel/", "libs/", "user/"];

/// Words of a name, split at `_` and at a lower-case letter followed by a
/// capital, that name a primitive, a mode or a construction.
const PRIMITIVES: &[&str] = &[
    "aes", "aes128", "aes256", "xts", "cfb", "ctr", "gcm", "ccm", "chacha", "chacha20", "poly1305",
    "sha1", "sha2", "sha256", "sha384", "sha512", "sha3", "shake", "shake256", "keccak", "blake2",
    "blake2b", "blake2s", "hmac", "hkdf", "kdf", "kdfa", "kdfe", "pbkdf2", "argon2", "argon2id",
    "scrypt", "ed25519", "x25519", "p256", "p384", "p521", "ecdh", "ecdsa", "rsa", "mldsa",
    "mlkem", "slhdsa", "wots", "fors", "xmss",
];

/// Paths of a code line that use a cryptography crate or a block cipher
/// directly, rather than through `adkos-crypto` or `adkos-sign`.
const DIRECT: &[&str] = &[
    "libcrux_",
    "ed25519_dalek",
    "p384::",
    "p521::",
    "chacha20::",
    "sha2::",
    "sha3::",
    "aes::",
    "hmac::",
    "blake2::",
    "argon2::",
    "Aes128",
    "Aes256",
];

const MARKER: &str = "//! Crypto:";

/// What `docs/dependencies.md` allows a marker to name.
struct Table {
    /// The crates it names, each as a code span.
    crates: Vec<String>,
    /// The parts written here: the first cell, up to its place in
    /// parentheses, of each row under "Kept as ours" or marked "to switch".
    parts: Vec<String>,
}

impl Table {
    fn read(markdown: &str) -> Self {
        let crates = markdown
            .split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect();
        let mut parts = Vec::new();
        let mut kept = false;
        let mut previous = "";
        for line in markdown.lines() {
            if line.starts_with('#') {
                kept = line == "### Kept as ours";
            }
            let header = !previous.starts_with('|');
            previous = line;
            let Some(cell) = line
                .strip_prefix("| ")
                .and_then(|row| row.split(" |").next())
            else {
                continue;
            };
            if !header && (kept || cell.ends_with(", to switch")) {
                parts.push(cell.split(" (").next().unwrap_or(cell).to_owned());
            }
        }
        Self { crates, parts }
    }
}

/// A crate a package depends on, by its package name.
struct Dependency {
    name: String,
    /// Whether it is one of this repository's crates.
    local: bool,
}

/// What is wrong with `entry`, one entry of a `//! Crypto:` line, for a file
/// whose package depends on `dependencies`.
fn entry_problem(entry: &str, dependencies: &[Dependency], table: &Table) -> Option<String> {
    if let Some(name) = entry.strip_prefix("wraps ") {
        let Some(dependency) = dependencies
            .iter()
            .find(|dependency| dependency.name == name)
        else {
            return Some(format!(
                "wraps `{name}`, which its package does not depend on"
            ));
        };
        return (!dependency.local && !table.crates.iter().any(|named| named == name))
            .then(|| format!("wraps `{name}`, which docs/dependencies.md does not name"));
    }
    if let Some(part) = entry.strip_prefix("ours: ") {
        return (!table.parts.iter().any(|row| row == part))
            .then(|| format!("ours: `{part}` names no part kept as ours in docs/dependencies.md"));
    }
    Some(format!(
        "`{entry}` is neither `wraps <crate>` nor `ours: <part>`"
    ))
}

/// The entries of the `//! Crypto:` line in the header of `text`: the
/// inner doc comments and attributes it starts with.
fn stated(text: &str) -> Option<Vec<&str>> {
    let line = text
        .lines()
        .take_while(|line| line.starts_with("//!") || line.starts_with("#!") || line.is_empty())
        .find_map(|line| line.strip_prefix(MARKER))?;
    Some(line.split(';').map(str::trim).collect())
}

/// The lower-case words of `name`, split at `_` and where a lower-case
/// letter or a digit is followed by a capital.
fn words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut previous = '_';
    for letter in name.trim_start_matches("r#").chars() {
        let capital_after_lower =
            letter.is_uppercase() && (previous.is_lowercase() || previous.is_ascii_digit());
        if letter == '_' || capital_after_lower {
            words.push(String::new());
        }
        if letter != '_' {
            words
                .last_mut()
                .into_iter()
                .for_each(|word| word.extend(letter.to_lowercase()));
        }
        previous = letter;
    }
    words.retain(|word| !word.is_empty());
    words
}

/// The names that `line` defines as a function or a type.
fn defined_names(line: &str) -> impl Iterator<Item = &str> {
    ["fn ", "struct ", "enum ", "trait ", "type "]
        .into_iter()
        .flat_map(move |keyword| {
            line.match_indices(keyword)
                .map(move |(at, _)| &line[at + keyword.len()..])
        })
        .map(|rest| {
            rest.split(|letter: char| !letter.is_alphanumeric() && letter != '_' && letter != '#')
                .next()
                .unwrap_or_default()
        })
}

/// Whether the code of `text`, outside comments and test modules, defines a
/// function or type named after a primitive or uses one directly.
fn uses_cryptography(text: &str) -> bool {
    production_lines(text)
        .into_iter()
        .filter(|line| !line.starts_with("//"))
        .any(|line| {
            DIRECT.iter().any(|path| line.contains(path))
                || defined_names(line)
                    .flat_map(words)
                    .any(|word| PRIMITIVES.contains(&word.as_str()))
        })
}

/// The dependencies of the package that holds `path`: the nearest package
/// folder above it among `packages`.
fn package_of<'a>(path: &str, packages: &'a BTreeMap<String, Vec<Dependency>>) -> &'a [Dependency] {
    Path::new(path)
        .ancestors()
        .skip(1)
        .find_map(|folder| packages.get(folder.to_str()?))
        .map_or(&[], Vec::as_slice)
}

/// Each problem of the source files among `texts`, for the workspace
/// `packages` by folder and `table`.
fn problems(
    texts: &[(String, String)],
    packages: &BTreeMap<String, Vec<Dependency>>,
    table: &Table,
) -> Vec<String> {
    let mut found = Vec::new();
    for (path, text) in texts {
        let source = Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "rs")
            && SOURCES.iter().any(|root| path.starts_with(root))
            && !is_test_file(Path::new(path));
        let crypto = CRYPTO_CRATES.iter().any(|root| path.starts_with(root));
        if !source || !(crypto || uses_cryptography(text)) {
            continue;
        }
        let Some(entries) = stated(text) else {
            found.push(format!("{path}: no `{MARKER}` line in its header"));
            continue;
        };
        let dependencies = package_of(path, packages);
        found.extend(
            entries
                .into_iter()
                .filter_map(|entry| entry_problem(entry, dependencies, table))
                .map(|problem| format!("{path}: {problem}")),
        );
    }
    found
}

/// The normal dependencies of each package of `metadata` (from
/// `cargo metadata --no-deps`), by its folder relative to `workspace`.
fn packages(metadata: &Value, workspace: &Path) -> BTreeMap<String, Vec<Dependency>> {
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    list(&metadata["packages"])
        .iter()
        .filter_map(|package| {
            let manifest = Path::new(package["manifest_path"].as_str()?);
            let folder = manifest.parent()?.strip_prefix(workspace).ok()?;
            let dependencies = list(&package["dependencies"])
                .iter()
                .filter(|dependency| dependency["kind"].is_null())
                .filter_map(|dependency| {
                    Some(Dependency {
                        name: dependency["name"].as_str()?.to_owned(),
                        local: !dependency["path"].is_null(),
                    })
                })
                .collect();
            Some((folder.to_str()?.to_owned(), dependencies))
        })
        .collect()
}

#[test]
fn every_piece_of_cryptography_says_whose_it_is() {
    let workspace = crate::build::workspace();
    let texts = crate::tracked::texts(&workspace).expect("tracked files");
    let table = std::fs::read_to_string(workspace.join("docs/dependencies.md"))
        .expect("docs/dependencies.md");
    let output = crate::build::cargo()
        .current_dir(&workspace)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .output()
        .expect("cargo metadata");
    assert!(output.status.success(), "cargo metadata failed");
    let metadata: Value = serde_json::from_slice(&output.stdout).expect("cargo metadata JSON");
    let found = problems(
        &texts,
        &packages(&metadata, &workspace),
        &Table::read(&table),
    );
    assert!(
        found.is_empty(),
        "cryptography that does not say whose it is (see xtask/src/handwritten.rs):\n{}",
        found.join("\n")
    );
}

#[test]
fn names_split_into_words() {
    assert_eq!(words("hkdf_expand"), ["hkdf", "expand"]);
    assert_eq!(words("Sha512Hasher"), ["sha512", "hasher"]);
    assert_eq!(words("r#KDFa"), ["kdfa"]);
    assert_eq!(words("aes128Cfb"), ["aes128", "cfb"]);
}

#[test]
fn unstated_cryptography_is_found() {
    let table = Table::read(concat!(
        "### Switched or to switch\n\n| Part | Why |\n|---|---|\n",
        "| Argon2id (`libs/crypto`), to switch | `argon2` |\n",
        "| ChaCha20 (kernel), switched | `chacha20` |\n\n",
        "### Kept as ours\n\n| Part | Why |\n|---|---|\n",
        "| XTS mode (`libs/crypto`) | `subtle` |\n\n## Next\n\n| GPT | no |\n",
    ));
    let dependency = |name: &str, local| Dependency {
        name: name.to_owned(),
        local,
    };
    let packages = BTreeMap::from([
        (
            "libs/crypto".to_owned(),
            vec![
                dependency("subtle", false),
                dependency("adkos-bytes", true),
                dependency("libcrux-sha3", false),
            ],
        ),
        (
            "libs/tpm".to_owned(),
            vec![dependency("adkos-crypto", true)],
        ),
    ]);
    let file = |path: &str, text: &str| (path.to_owned(), text.to_owned());
    let texts = [
        file(
            "libs/crypto/src/lib.rs",
            "//! Crypto: wraps subtle; ours: XTS mode\n#![no_std]\n",
        ),
        file(
            "libs/crypto/src/argon2.rs",
            "//! Crypto: ours: Argon2id; wraps adkos-bytes\n",
        ),
        file("libs/crypto/src/gcm.rs", "//! Seals.\nfn seal() {}\n"),
        file(
            "libs/crypto/src/late.rs",
            "//! Late.\n\nuse a;\n//! Crypto: wraps subtle\n",
        ),
        file(
            "libs/crypto/src/sha.rs",
            "//! Crypto: wraps libcrux-sha3; wraps libcrux-sha2\n",
        ),
        file(
            "libs/crypto/src/xts.rs",
            "//! Crypto: ours: XTS; ours: ChaCha20; ours: GPT; ours: Part; none\n",
        ),
        file("libs/crypto/src/tests.rs", "fn hkdf() {}\n"),
        file(
            "libs/tpm/src/kdf.rs",
            "pub fn label() {} fn hkdf_expand(key: &[u8]) {}\n",
        ),
        file("libs/tpm/src/cfb.rs", "use adkos_crypto::Aes128;\n"),
        file("libs/tpm/src/hash.rs", "pub struct Sha256Digest;\n"),
        file("libs/tpm/src/said.rs", "// fn hkdf() {}\nfn texts() {}\n"),
        file(
            "libs/tpm/src/kept.rs",
            "//! Crypto: wraps adkos-crypto\nfn kdfe() {}\n",
        ),
        file(
            "libs/tpm/src/inline.rs",
            "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn hmac() {}\n}\n",
        ),
    ];
    assert_eq!(
        problems(&texts, &packages, &table),
        [
            "libs/crypto/src/gcm.rs: no `//! Crypto:` line in its header",
            "libs/crypto/src/late.rs: no `//! Crypto:` line in its header",
            "libs/crypto/src/sha.rs: wraps `libcrux-sha3`, which docs/dependencies.md does not name",
            "libs/crypto/src/sha.rs: wraps `libcrux-sha2`, which its package does not depend on",
            "libs/crypto/src/xts.rs: ours: `XTS` names no part kept as ours in docs/dependencies.md",
            "libs/crypto/src/xts.rs: ours: `ChaCha20` names no part kept as ours in docs/dependencies.md",
            "libs/crypto/src/xts.rs: ours: `GPT` names no part kept as ours in docs/dependencies.md",
            "libs/crypto/src/xts.rs: ours: `Part` names no part kept as ours in docs/dependencies.md",
            "libs/crypto/src/xts.rs: `none` is neither `wraps <crate>` nor `ours: <part>`",
            "libs/tpm/src/kdf.rs: no `//! Crypto:` line in its header",
            "libs/tpm/src/cfb.rs: no `//! Crypto:` line in its header",
            "libs/tpm/src/hash.rs: no `//! Crypto:` line in its header",
        ]
    );
}
