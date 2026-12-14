//! The text files git tracks, read once for the checks that look at every
//! line of the repository.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::Result;

/// Directories of raw input data that may hold any byte.
pub const DATA: [&str; 2] = ["fuzz/seeds/", "fuzz/regressions/"];

/// Each tracked file as its path and contents. Fails on a file that is not
/// UTF-8 text without a NUL byte, unless it is raw data: under [`DATA`], or a
/// `.bin` file such as a test vector. Otherwise one stray byte would hide the
/// whole file from every check.
pub fn texts(workspace: &Path) -> Result<Vec<(String, String)>> {
    let mut texts = Vec::new();
    let mut binary = Vec::new();
    for path in paths(workspace)? {
        let bytes = fs::read(workspace.join(&path)).map_err(|error| format!("{path}: {error}"))?;
        match String::from_utf8(bytes) {
            Ok(text) if !text.contains('\0') => texts.push((path, text)),
            _ if is_data(&path) => {}
            _ => binary.push(path),
        }
    }
    if binary.is_empty() {
        Ok(texts)
    } else {
        Err(format!(
            "tracked files that are not UTF-8 text (raw data goes under {} or in a .bin file):\n{}",
            DATA.join(" or "),
            binary.join("\n")
        )
        .into())
    }
}

/// Whether `path` is raw data that may hold any byte.
pub fn is_data(path: &str) -> bool {
    DATA.iter().any(|data| path.starts_with(data))
        || Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("bin"))
}

fn paths(workspace: &Path) -> Result<BTreeSet<String>> {
    let listed = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(workspace)
        .output()
        .map_err(|error| format!("git ls-files: {error}"))?;
    if !listed.status.success() {
        let reason = String::from_utf8_lossy(&listed.stderr);
        return Err(format!("git ls-files failed: {}", reason.trim()).into());
    }
    Ok(String::from_utf8_lossy(&listed.stdout)
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect())
}
