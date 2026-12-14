//! `cargo xtask release --root-public <file>`: builds the payload of a
//! release, the part two independent machines must build to the same bytes
//! before it is signed, into `target/payload/`, with `payload.sha512` beside
//! it in the format of `sha512sum`. The signature and the key list signed by
//! the root are added later, where the keys are, and are not part of it.
//!
//! `cargo xtask reproduce` builds the payload twice, here and in a second
//! checkout of `HEAD` at another path, and fails unless both give the same
//! bytes. The nightly runs it.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Result, build, run as run_command};

const SUMS: &str = "payload.sha512";

pub fn run(options: &[String]) -> Result {
    let root_public = root_public(options)?;
    let payload = build::target_directory().join("payload");
    let sums_file = build::target_directory().join(SUMS);
    if sums_file.exists() {
        std::fs::remove_file(&sums_file)?;
    }
    let files = build::payload(&root_public, &payload)?;
    let sums = sums(&payload, &files)?;
    std::fs::write(sums_file, &sums)?;
    print!("{sums}");
    Ok(())
}

pub fn reproduce() -> Result {
    let key = build::public_key_path();
    let key_option = key.to_str().ok_or("the key path is not UTF-8")?;
    run(&["--root-public".into(), key_option.into()])?;
    let first = std::fs::read_to_string(build::target_directory().join(SUMS))?;
    let base = std::env::temp_dir().join(format!("adkos-reproduce-{}", std::process::id()));
    let checkout = base.join("second checkout").join("adkos");
    let workspace = build::workspace();
    run_command(
        Command::new("git")
            .current_dir(&workspace)
            .args(["worktree", "add", "--detach"])
            .arg(&checkout)
            .arg("HEAD"),
    )?;
    let second = build_in(&checkout, key_option);
    let kept = build::target_directory().join("reproduce");
    if second.as_ref().is_ok_and(|second| *second != first) {
        if kept.exists() {
            std::fs::remove_dir_all(&kept)?;
        }
        std::fs::rename(checkout.join("target/payload"), &kept)?;
    }
    run_command(
        Command::new("git")
            .current_dir(&workspace)
            .args(["worktree", "remove", "--force"])
            .arg(&checkout),
    )?;
    std::fs::remove_dir_all(&base)?;
    let second = second?;
    if second == first {
        println!("reproduce: two checkouts built the same payload");
        return Ok(());
    }
    Err(format!(
        "two checkouts built different payloads:\nhere:\n{first}second checkout:\n{second}\
         compare them with: diffoscope target/payload target/reproduce"
    )
    .into())
}

/// Builds the payload in the checkout at `checkout` and returns its sums.
fn build_in(checkout: &Path, key: &str) -> Result<String> {
    run_command(
        Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .current_dir(checkout)
            .args(["xtask", "release", "--root-public", key]),
    )?;
    Ok(std::fs::read_to_string(checkout.join("target").join(SUMS))?)
}

/// The root public key file `--root-public` names, checked for its length.
fn root_public(options: &[String]) -> Result<PathBuf> {
    let [flag, path] = options else {
        return Err("release takes --root-public <file>".into());
    };
    if flag != "--root-public" {
        return Err(format!("unknown option {flag}; release takes --root-public <file>").into());
    }
    let path = std::fs::canonicalize(path).map_err(|error| format!("{path}: {error}"))?;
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
        for byte in digest {
            write!(sums, "{byte:02x}")?;
        }
        writeln!(sums, "  {file}")?;
    }
    Ok(sums)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_read_like_sha512sum() {
        let directory = std::env::temp_dir().join(format!("xtask-sums-{}", std::process::id()));
        std::fs::create_dir_all(directory.join("a")).unwrap();
        std::fs::write(directory.join("a/b"), b"abc").unwrap();
        let sums = sums(&directory, &["a/b"]).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
        assert_eq!(
            sums,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f  a/b\n"
        );
    }

    #[test]
    fn root_public_needs_its_flag_and_a_key_sized_file() {
        assert!(root_public(&[]).is_err());
        let file = std::env::temp_dir().join(format!("xtask-root-{}", std::process::id()));
        std::fs::write(&file, [0; 3]).unwrap();
        let path = file.display().to_string();
        assert!(root_public(&["--root".into(), path.clone()]).is_err());
        assert!(root_public(&["--root-public".into(), path.clone()]).is_err());
        std::fs::write(&file, vec![0; adkos_sign::ROOT_PUBLIC_KEY]).unwrap();
        assert!(root_public(&["--root-public".into(), path]).is_ok());
        std::fs::remove_file(file).unwrap();
    }
}
