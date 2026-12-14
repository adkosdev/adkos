//! `cargo xtask release --root-public <file>`: builds the payload of a
//! release, the part two independent machines must build to the same bytes
//! before it is signed, into `target/payload/`, with `payload.sha512` beside
//! it in the format of `sha512sum`. The signature and the key list signed by
//! the root are added later, where the keys are, and are not part of it.

use std::fmt::Write;
use std::path::{Path, PathBuf};

use crate::{Result, build};

const SUMS: &str = "payload.sha512";

pub fn run(options: &[String]) -> Result {
    let root_public = root_public(options)?;
    let payload = build::target_directory().join("payload");
    let files = build::payload(&root_public, &payload)?;
    let sums = sums(&payload, &files)?;
    std::fs::write(build::target_directory().join(SUMS), &sums)?;
    print!("{sums}");
    Ok(())
}

/// The root public key file `--root-public` names, checked for its length.
fn root_public(options: &[String]) -> Result<PathBuf> {
    let [flag, path] = options else {
        return Err("release takes --root-public <file>".into());
    };
    if flag != "--root-public" {
        return Err(format!("unknown option {flag}; release takes --root-public <file>").into());
    }
    let path = std::fs::canonicalize(path)?;
    let len = std::fs::metadata(&path)?.len();
    if len != adkos_sign::ROOT_PUBLIC_KEY as u64 {
        return Err(format!(
            "{} holds {len} bytes, not the {} of a root public key",
            path.display(),
            adkos_sign::ROOT_PUBLIC_KEY
        )
        .into());
    }
    Ok(path)
}

/// One line per file of `payload`: its SHA-512 in hex, two spaces and its
/// path, as `sha512sum --check` reads them from inside `payload`.
fn sums(payload: &Path, files: &[&str]) -> Result<String> {
    let mut sums = String::new();
    for file in files {
        let digest = adkos_sign::sha512(&std::fs::read(payload.join(file))?);
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        writeln!(sums, "{hex}  {file}")?;
    }
    Ok(sums)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_read_like_sha512sum() {
        let directory = build::target_directory().join("release-test");
        std::fs::create_dir_all(directory.join("a")).unwrap();
        std::fs::write(directory.join("a/b"), b"abc").unwrap();
        let sums = sums(&directory, &["a/b"]).unwrap();
        assert_eq!(
            sums,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f  a/b\n"
        );
    }

    #[test]
    fn root_public_needs_its_flag_and_a_key_sized_file() {
        assert!(root_public(&[]).is_err());
        let file = build::target_directory().join("release-test-key");
        std::fs::create_dir_all(build::target_directory()).unwrap();
        std::fs::write(&file, [0; 3]).unwrap();
        let path = file.display().to_string();
        assert!(root_public(&["--root".into(), path.clone()]).is_err());
        assert!(root_public(&["--root-public".into(), path.clone()]).is_err());
        std::fs::write(&file, vec![0; adkos_sign::ROOT_PUBLIC_KEY]).unwrap();
        assert!(root_public(&["--root-public".into(), path]).is_ok());
    }
}
