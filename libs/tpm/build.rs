//! Lists the manufacturers' CA certificates under `manufacturers/` for
//! `adkos_tpm::manufacturers`, one file per certificate, so a CA is added
//! or dropped by adding or removing its file. `issuers/` holds the CAs
//! that only sign roots, which the tests need and the image does not.
//!
//! With the `test-manufacturer` feature, for the boot scenarios only, the
//! CA in the file `ADKOS_TEST_EK_CA` names is trusted too: the one whose
//! key `cargo xtask` keeps to certify the EKs of the scenarios' TPMs.

use std::error::Error;
use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs};

/// The file of the scenarios' test CA, in DER.
const TEST_CA: &str = "ADKOS_TEST_EK_CA";

const FOLDERS: [(&str, &str, &str); 3] = [
    ("ANCHORS", "anchors", ""),
    ("INTERMEDIATES", "intermediates", ""),
    ("ISSUERS", "issuers", "#[cfg(test)]\n"),
];

fn main() -> Result<(), Box<dyn Error>> {
    let mut code = String::new();
    let test_ca = test_ca()?;
    for (constant, folder, only) in FOLDERS {
        let names = certificates(folder)?;
        writeln!(code, "{only}pub const {constant}: &[&[u8]] = &[")?;
        for name in &names {
            let path = format!("/manufacturers/{folder}/{name}.bin");
            writeln!(
                code,
                "    include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {path:?})),"
            )?;
        }
        if constant == "ANCHORS"
            && let Some(path) = &test_ca
        {
            writeln!(code, "    include_bytes!({path:?}),")?;
        }
        writeln!(
            code,
            "];\n{only}pub const {constant}_NAMES: &[&str] = &{names:?};"
        )?;
    }
    fs::write(
        Path::new(&env::var("OUT_DIR")?).join("manufacturers.rs"),
        code,
    )?;
    Ok(())
}

/// The path of the scenarios' test CA, with the `test-manufacturer`
/// feature and `ADKOS_TEST_EK_CA` set. The feature without the variable,
/// as in a lint of every feature, adds nothing. It is not listed in
/// `ANCHORS_NAMES`, which the README's table of hashes covers.
fn test_ca() -> Result<Option<String>, Box<dyn Error>> {
    if env::var_os("CARGO_FEATURE_TEST_MANUFACTURER").is_none() {
        return Ok(None);
    }
    println!("cargo:rerun-if-env-changed={TEST_CA}");
    let Some(path) = env::var_os(TEST_CA) else {
        return Ok(None);
    };
    let path = path
        .into_string()
        .map_err(|_| format!("{TEST_CA} is not UTF-8"))?;
    println!("cargo:rerun-if-changed={path}");
    Ok(Some(path))
}

/// The names, without `.bin`, of the files in `folder`, sorted, so the
/// list is the same on every build host. Any other file is refused.
fn certificates(folder: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let path = Path::new(&env::var("CARGO_MANIFEST_DIR")?)
        .join("manufacturers")
        .join(folder);
    println!("cargo:rerun-if-changed={}", path.display());
    let mut names = Vec::new();
    for entry in fs::read_dir(&path)? {
        let file = entry?.file_name();
        let file = file.to_str().ok_or("a file name that is not UTF-8")?;
        let name = file
            .strip_suffix(".bin")
            .ok_or_else(|| format!("{folder}/{file} is not a .bin certificate"))?;
        names.push(name.to_owned());
    }
    names.sort();
    Ok(names)
}
