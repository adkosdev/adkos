//! The code each fuzz target reaches, night after night. A target whose
//! inputs stop getting past a first check (a checksum, a magic number, a
//! length) still runs for hours and finds nothing. libFuzzer says how many
//! code edges a run reached; the night keeps that number for each target
//! beside its history, and fails when one falls clearly below
//! the night before. The corpus only grows, so a fall means the target or
//! the code it attacks changed; the night after compares with the new number.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

/// A target has fallen when it reaches this many percent fewer edges, or more.
const FALL_PERCENT: u64 = 10;

/// The code edges each target reached.
pub type Coverage = BTreeMap<String, u64>;

/// The edges a line of libFuzzer's output reports, as in
/// `#50 DONE cov: 1755 ft: 6047`.
pub fn edges(line: &str) -> Option<u64> {
    let mut words = line.split_whitespace().skip_while(|&word| word != "cov:");
    words.nth(1)?.parse().ok()
}

/// The coverage kept in `path`, one `target<TAB>edges` line each; none if
/// the file is not there yet.
pub fn load(path: &Path) -> io::Result<Coverage> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(parse(&text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Coverage::new()),
        Err(error) => Err(error),
    }
}

fn parse(text: &str) -> Coverage {
    text.lines()
        .filter_map(|line| line.split_once('\t'))
        .filter_map(|(target, edges)| Some((target.to_owned(), edges.parse().ok()?)))
        .collect()
}

/// Writes `coverage` to `path` for [`load`] to read.
pub fn save(path: &Path, coverage: &Coverage) -> io::Result<()> {
    let lines: Vec<String> = coverage
        .iter()
        .map(|(target, edges)| format!("{target}\t{edges}\n"))
        .collect();
    fs::write(path, lines.concat())
}

/// A line for each target that reaches clearly less code `now` than `before`.
pub fn falls(before: &Coverage, now: &Coverage) -> Vec<String> {
    now.iter()
        .filter_map(|(target, &edges)| {
            let was = *before.get(target)?;
            let fell = u128::from(edges) * 100 <= u128::from(was) * u128::from(100 - FALL_PERCENT);
            (fell && was > 0)
                .then(|| format!("{target} reaches {edges} code edges, {was} the night before"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coverage(entries: &[(&str, u64)]) -> Coverage {
        entries
            .iter()
            .map(|&(target, edges)| (target.to_owned(), edges))
            .collect()
    }

    #[test]
    fn edges_are_read_from_a_line_of_libfuzzer() {
        let done = "#50785\tDONE   cov: 1755 ft: 6047 corp: 284/9660b lim: 139 exec/s: 336";
        assert_eq!(edges(done), Some(1755));
        assert_eq!(edges("Done 50785 runs in 151 second(s)"), None);
        assert_eq!(edges("cov:"), None);
    }

    #[test]
    fn coverage_is_read_back_as_it_was_saved() {
        let file = crate::build::target_directory().join("fuzz-coverage-test.tsv");
        let kept = coverage(&[("fs_image", 1755), ("wire_echo", 90)]);
        save(&file, &kept).unwrap();
        assert_eq!(load(&file).unwrap(), kept);
        fs::remove_file(&file).unwrap();
        assert!(load(&file).unwrap().is_empty());
    }

    #[test]
    fn a_target_falls_at_a_tenth_fewer_edges_and_a_new_one_never() {
        let before = coverage(&[("a", 1000), ("b", 1000), ("gone", 5), ("empty", 0)]);
        let now = coverage(&[("a", 901), ("b", 900), ("new", 1), ("empty", 0)]);
        assert_eq!(
            falls(&before, &now),
            ["b reaches 900 code edges, 1000 the night before"]
        );
    }
}
