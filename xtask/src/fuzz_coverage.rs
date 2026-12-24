//! The code each fuzz target reaches, night after night. A target whose
//! inputs stop getting past a first check (a checksum, a magic number, a
//! length) still runs for hours and finds nothing. libFuzzer says how many
//! code edges a run reached and how many the target has; the night keeps both
//! for each target beside its history, and fails when the edges reached and
//! their share of the whole both fall clearly below the night before. Edges
//! alone also fall when code is removed, and the share alone when code the
//! target does not reach is added. Removing much of the code a target covers
//! best can still trip both; and a target that no longer calls part of its
//! code, which then leaves the program, can lose edges and keep its share, so
//! that loss is left to the review of the change. The corpus only grows, so a fall of both
//! means the target or the code it attacks changed; the night after compares
//! with the new numbers.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

/// A target has fallen when it reaches this many percent fewer edges, or more.
const FALL_PERCENT: u64 = 10;

/// The code edges a target reached, of those it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edges {
    pub reached: u64,
    pub whole: u64,
}

/// What each target reached.
pub type Coverage = BTreeMap<String, Edges>;

/// The edges a line of libFuzzer's output says were reached, as in
/// `#50 DONE cov: 1755 ft: 6047`.
pub fn reached(line: &str) -> Option<u64> {
    let mut words = line.split_whitespace().skip_while(|&word| word != "cov:");
    words.nth(1)?.parse().ok()
}

/// The edges a target has, which libFuzzer says as it starts, as in
/// `INFO: Loaded 1 modules   (3418 inline 8-bit counters): 3418 [...]`.
pub fn whole(line: &str) -> Option<u64> {
    let (count, _) = line.split_once(" inline 8-bit counters)")?;
    count.rsplit_once('(')?.1.parse().ok()
}

/// The coverage kept in `path`, one `target<TAB>reached<TAB>whole` line each;
/// none if the file is not there yet.
pub fn load(path: &Path) -> io::Result<Coverage> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(parse(&text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Coverage::new()),
        Err(error) => Err(error),
    }
}

fn parse(text: &str) -> Coverage {
    text.lines()
        .filter_map(|line| {
            let (target, edges) = line.split_once('\t')?;
            let (reached, whole) = edges.split_once('\t')?;
            let edges = Edges {
                reached: reached.parse().ok()?,
                whole: whole.parse().ok()?,
            };
            Some((target.to_owned(), edges))
        })
        .collect()
}

/// Writes `coverage` to `path` for [`load`] to read.
pub fn save(path: &Path, coverage: &Coverage) -> io::Result<()> {
    let lines: Vec<String> = coverage
        .iter()
        .map(|(target, edges)| format!("{target}\t{}\t{}\n", edges.reached, edges.whole))
        .collect();
    fs::write(path, lines.concat())
}

/// Whether `now` is clearly less than `before`, both in edges and as a share
/// of the whole.
fn fell(before: Edges, now: Edges) -> bool {
    let kept = u128::from(100 - FALL_PERCENT);
    let [reached, whole, was, was_whole] =
        [now.reached, now.whole, before.reached, before.whole].map(u128::from);
    was > 0 && reached * 100 <= was * kept && reached * was_whole * 100 <= was * whole * kept
}

/// A line for each target that reaches clearly less code `now` than `before`.
pub fn falls(before: &Coverage, now: &Coverage) -> Vec<String> {
    now.iter()
        .filter_map(|(target, &edges)| {
            let was = *before.get(target)?;
            fell(was, edges).then(|| {
                format!(
                    "{target} reaches {} of {} code edges, {} of {} the night before",
                    edges.reached, edges.whole, was.reached, was.whole
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coverage(entries: &[(&str, u64, u64)]) -> Coverage {
        entries
            .iter()
            .map(|&(target, reached, whole)| (target.to_owned(), Edges { reached, whole }))
            .collect()
    }

    #[test]
    fn edges_are_read_from_a_line_of_libfuzzer() {
        let done = "#50785\tDONE   cov: 1755 ft: 6047 corp: 284/9660b lim: 139 exec/s: 336";
        assert_eq!(reached(done), Some(1755));
        assert_eq!(reached("Done 50785 runs in 151 second(s)"), None);
        assert_eq!(reached("cov:"), None);
        let loaded = "INFO: Loaded 1 modules   (3418 inline 8-bit counters): 3418 [0x1, 0x2),";
        assert_eq!(whole(loaded), Some(3418));
        assert_eq!(
            whole("INFO: Loaded 1 PC tables (3418 PCs): 3418 [0x1,0x2),"),
            None
        );
    }

    #[test]
    fn coverage_is_read_back_as_it_was_saved() {
        let file = crate::build::target_directory().join("fuzz-coverage-test.tsv");
        let kept = coverage(&[("fs_image", 1755, 4938), ("wire_echo", 90, 497)]);
        save(&file, &kept).unwrap();
        assert_eq!(load(&file).unwrap(), kept);
        fs::remove_file(&file).unwrap();
        assert!(load(&file).unwrap().is_empty());
        assert!(parse("fs_image\t1755\n").is_empty());
    }

    #[test]
    fn a_target_falls_at_a_tenth_fewer_edges_and_a_new_one_never() {
        let before = coverage(&[
            ("a", 1000, 2000),
            ("b", 1000, 2000),
            ("gone", 5, 9),
            ("empty", 0, 9),
        ]);
        let now = coverage(&[
            ("a", 901, 2000),
            ("b", 900, 2000),
            ("new", 1, 9),
            ("empty", 0, 9),
        ]);
        assert_eq!(
            falls(&before, &now),
            ["b reaches 900 of 2000 code edges, 1000 of 2000 the night before"]
        );
    }

    #[test]
    fn a_target_does_not_fall_when_code_it_reached_is_removed_or_code_it_does_not_is_added() {
        let before = coverage(&[("removed", 1372, 3715), ("added", 1000, 2000)]);
        let now = coverage(&[("removed", 1206, 3418), ("added", 1000, 4000)]);
        assert!(falls(&before, &now).is_empty());
    }
}
