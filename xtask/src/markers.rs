//! No text file the repository tracks keeps a line git writes for a merge
//! conflict: one that starts with `<<<<<<< `, `||||||| ` or `>>>>>>> `, or
//! is `=======` alone.

use crate::Result;

/// Fails with each `path:line` of `texts`, pairs of path and contents, that
/// is a conflict marker.
pub fn check(texts: &[(String, String)]) -> Result {
    let found: Vec<String> = texts
        .iter()
        .flat_map(|(path, text)| markers(text).map(move |line| format!("{path}:{line}")))
        .collect();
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
