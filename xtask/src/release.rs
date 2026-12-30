//! `cargo xtask release --root-public <file> [--profile <file>]`: builds the payload of a
//! release, the part two independent machines must build to the same bytes
//! before it is signed, into `target/payload/`, with `payload.sha512` beside
//! it in the format of `sha512sum`. The signature and the key list signed by
//! the root are added later, where the keys are, and are not part of it.
//!
//! `cargo xtask reproduce` builds the payload twice, here and in a second
//! checkout of `HEAD` at another path, with a profile to optimise with and
//! without, and fails unless both give the same bytes. The nightly runs it.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Result, build, run as run_command};

const SUMS: &str = "payload.sha512";
/// A profile of a program that does nothing, with which `reproduce` shows
/// that a profile keeps the payload reproducible. A new `rustc` reads the
/// profiles of older ones.
const TOY_PROFILE: &str = "pgo/toy.bin";

pub fn run(options: &[String]) -> Result {
    let (root_public, profile) = inputs(options)?;
    let payload = build::target_directory().join("payload");
    let sums_file = build::target_directory().join(SUMS);
    if sums_file.exists() {
        std::fs::remove_file(&sums_file)?;
    }
    let files = build::payload(&root_public, profile.as_deref(), &payload)?;
    crate::slots::fits_half_a_slot(payload_bytes(&payload, &files)?)?;
    let sums = sums(&payload, &files)?;
    std::fs::write(sums_file, &sums)?;
    print!("{sums}");
    Ok(())
}

/// Builds the payload here and in a second checkout of `HEAD`, with
/// [`TOY_PROFILE`] and then as a release is built, and fails unless the sums
/// match, or if the profile changed nothing; on a mismatch the second payload
/// is copied to `target/reproduce`. The second checkout is removed whatever
/// happens.
pub fn reproduce() -> Result {
    std::env::set_current_dir(build::workspace())?;
    let kept = build::target_directory().join("reproduce");
    remove_if_present(&kept)?;
    let key = build::public_key_path();
    let key = key.to_str().ok_or("the key path is not UTF-8")?;
    let base = std::env::temp_dir().join(format!("adkos-reproduce-{}", std::process::id()));
    let checkout = base.join("second checkout").join("adkos");
    remove_checkout(&base, &checkout)?;
    git(
        &["worktree", "add", "--detach"],
        Some(&checkout),
        Some("HEAD"),
    )?;
    let release = ["--root-public", key];
    let with_profile = [release.as_slice(), &["--profile", TOY_PROFILE]].concat();
    let both = same_payload(&checkout, &with_profile, &kept)
        .and_then(|with| Ok((with, same_payload(&checkout, &release, &kept)?)));
    let removed = remove_checkout(&base, &checkout);
    let (with, without) = both?;
    removed?;
    if with == without {
        return Err(format!("{TOY_PROFILE} changed nothing in the payload").into());
    }
    println!("reproduce: two checkouts built the same payload, with a profile and without");
    Ok(())
}

/// Builds the payload with `options` here and in the checkout at `checkout`,
/// and returns its sums; fails, with the second payload copied to `kept`, if
/// they differ.
fn same_payload(checkout: &Path, options: &[&str], kept: &Path) -> Result<String> {
    let owned: Vec<String> = options.iter().map(|&option| option.to_owned()).collect();
    run(&owned)?;
    let first = std::fs::read_to_string(build::target_directory().join(SUMS))?;
    let second = build_in(checkout, options)?;
    if second == first {
        return Ok(first);
    }
    let payload = checkout.join("target/payload");
    run_command(Command::new("cp").arg("-R").arg(payload).arg(kept))?;
    Err(format!(
        "two checkouts built different payloads with {options:?}:\nhere:\n{first}second checkout:\n{second}\
         compare them with: diffoscope target/payload target/reproduce"
    )
    .into())
}

/// Unregisters the worktree at `checkout`, also one an interrupted run left,
/// and deletes `base`, which holds it.
fn remove_checkout(base: &Path, checkout: &Path) -> Result {
    if checkout.exists() {
        git(&["worktree", "remove", "--force"], Some(checkout), None)?;
    }
    git(&["worktree", "prune"], None, None)?;
    remove_if_present(base)
}

/// Runs git in the workspace with `arguments`, then `path` and `last`.
fn git(arguments: &[&str], path: Option<&Path>, last: Option<&str>) -> Result {
    let mut command = Command::new("git");
    command
        .current_dir(build::workspace())
        .args(arguments)
        .args(path)
        .args(last);
    run_command(&mut command)
}

fn remove_if_present(directory: &Path) -> Result {
    match std::fs::remove_dir_all(directory) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

/// Builds the payload in the checkout at `checkout` and returns its sums.
fn build_in(checkout: &Path, options: &[&str]) -> Result<String> {
    let mut command = build::cargo();
    command.current_dir(checkout).args(["xtask", "release"]);
    run_command(command.args(options))?;
    Ok(std::fs::read_to_string(checkout.join("target").join(SUMS))?)
}

/// The files `options` name: the root public key, checked for its length,
/// and the profile to optimise with, if any.
fn inputs(options: &[String]) -> Result<(PathBuf, Option<PathBuf>)> {
    let options: Vec<&str> = options.iter().map(String::as_str).collect();
    let (key, profile) = match options[..] {
        ["--root-public", key] => (key, None),
        ["--root-public", key, "--profile", profile] => (key, Some(profile)),
        _ => return Err("release takes --root-public <file> [--profile <file>]".into()),
    };
    let found =
        |path: &str| std::fs::canonicalize(path).map_err(|error| format!("{path}: {error}"));
    let key = found(key)?;
    let len = std::fs::metadata(&key)?.len();
    if len != adkos_sign::ROOT_PUBLIC_KEY as u64 {
        return Err(format!(
            "{} holds {len} bytes, not the {} of a root public key",
            key.display(),
            adkos_sign::ROOT_PUBLIC_KEY
        )
        .into());
    }
    Ok((key, profile.map(found).transpose()?))
}

/// The bytes of every file of `payload`, which a base slot holds.
fn payload_bytes(payload: &Path, files: &[&str]) -> Result<usize> {
    let mut total = 0;
    for file in files {
        total += usize::try_from(std::fs::metadata(payload.join(file))?.len())?;
    }
    Ok(total)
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
    fn takes_a_key_sized_file_and_a_profile_that_exists() {
        assert!(inputs(&[]).is_err());
        let file = std::env::temp_dir().join(format!("xtask-root-{}", std::process::id()));
        std::fs::write(&file, [0; 3]).unwrap();
        let path = file.display().to_string();
        assert!(inputs(&["--root".into(), path.clone()]).is_err());
        assert!(inputs(&["--root-public".into(), path.clone()]).is_err());
        std::fs::write(&file, vec![0; adkos_sign::ROOT_PUBLIC_KEY]).unwrap();
        let key = ["--root-public".to_owned(), path.clone()];
        assert!(matches!(inputs(&key), Ok((_, None))));
        let with =
            |profile: &str| [&key[..], &["--profile".to_owned(), profile.to_owned()]].concat();
        assert!(matches!(inputs(&with(&path)), Ok((_, Some(_)))));
        assert!(inputs(&with("no such file")).is_err());
        std::fs::remove_file(file).unwrap();
    }
}
