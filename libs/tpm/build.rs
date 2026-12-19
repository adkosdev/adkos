//! Lists the manufacturers' CA certificates under `manufacturers/` for
//! `adkos_tpm::manufacturers`, one file per certificate, so a CA is added
//! or dropped by adding or removing its file. `issuers/` holds the CAs
//! that only sign roots, which the tests need and the image does not.

use std::error::Error;
use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs};

const FOLDERS: [(&str, &str, &str); 3] = [
    ("ANCHORS", "anchors", ""),
    ("INTERMEDIATES", "intermediates", ""),
    ("ISSUERS", "issuers", "#[cfg(test)]\n"),
];

fn main() -> Result<(), Box<dyn Error>> {
    let mut code = String::new();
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
