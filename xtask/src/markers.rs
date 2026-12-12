//! No text file the repository tracks keeps a line git writes for a merge
//! conflict: one that starts with `<<<<<<< `, `||||||| ` or `>>>>>>> `, or
//! is `=======` alone.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::Result;

pub fn check(workspace: &Path) -> Result {
    let listed = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(workspace)
        .output()
        .map_err(|error| format!("git ls-files: {error}"))?;
    if !listed.status.success() {
        let reason = String::from_utf8_lossy(&listed.stderr);
        return Err(format!("git ls-files failed: {}", reason.trim()).into());
    }
    let paths: BTreeSet<String> = String::from_utf8_lossy(&listed.stdout)
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect();
    let mut found = Vec::new();
    for path in paths {
        let Ok(bytes) = fs::read(workspace.join(&path)) else {
            continue;
        };
        if !bytes.contains(&0) {
            let text = String::from_utf8_lossy(&bytes);
            found.extend(markers(&text).map(|line| format!("{path}:{line}")));
        }
    }
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!("merge conflict markers left in:\n{}", found.join("\n")).into())
    }
}

/// The numbers, from 1, of the lines of `text` that are conflict markers.
fn markers(text: &str) -> impl Iterator<Item = usize> + '_ {
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            ["<<<<<<< ", "||||||| ", ">>>>>>> "]
                .iter()
                .any(|marker| line.starts_with(marker))
                || *line == "======="
        })
        .map(|(index, _)| index + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_each_marker_of_a_conflict() {
        let text = "a\n<<<<<<< HEAD\nb\n||||||| base\nc\n=======\nd\n>>>>>>> origin/main\n";
        assert_eq!(markers(text).collect::<Vec<_>>(), [2, 4, 6, 8]);
    }

    #[test]
    fn finds_markers_in_crlf_text() {
        let text = "<<<<<<< HEAD\r\nb\r\n=======\r\nc\r\n>>>>>>> x\r\n";
        assert_eq!(markers(text).collect::<Vec<_>>(), [1, 3, 5]);
    }

    #[test]
    fn leaves_lines_that_only_look_alike() {
        let text = "Title\n=====\n======== \n<<<<<<<<\n>>>>>>>\n";
        assert_eq!(markers(text).count(), 0);
    }
}
