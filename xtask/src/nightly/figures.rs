//! What a stage of the night left on disk, in a few words for the report.

use std::fs;
use std::path::Path;

use crate::build;

/// How many targets were fuzzed, the inputs their corpus holds now and the
/// crashes libFuzzer saved.
pub fn fuzz() -> String {
    let fuzz = build::workspace().join("fuzz");
    let (targets, inputs) = folders_and_their_files(&fuzz.join("corpus"));
    let (_, crashes) = folders_and_their_files(&fuzz.join("artifacts"));
    format!("{targets} targets, {inputs} corpus inputs, {crashes} crashes")
}

/// How many mutants the tests caught and missed, how many ran out of time
/// and how many did not build.
pub fn mutants() -> String {
    let lines = |list: &str| mutants_list(list).lines().count();
    format!(
        "{} caught, {} missed, {} timed out, {} unviable",
        lines("caught"),
        lines("missed"),
        lines("timeout"),
        lines("unviable")
    )
}

/// The mutants no test caught, one per line, or a line that says the list
/// is empty.
pub fn missed_mutants() -> String {
    let missed = mutants_list("missed");
    if missed.is_empty() {
        "none listed\n".to_owned()
    } else {
        missed
    }
}

/// A list cargo-mutants wrote, empty if it wrote none.
fn mutants_list(list: &str) -> String {
    let file = build::workspace()
        .join("mutants.out")
        .join(format!("{list}.txt"));
    fs::read_to_string(file).unwrap_or_default()
}

/// How many folders `parent` holds and how many files they hold together;
/// zero of each if `parent` is missing.
fn folders_and_their_files(parent: &Path) -> (usize, usize) {
    let folders: Vec<_> = entries(parent).filter(|path| path.is_dir()).collect();
    let files = folders
        .iter()
        .flat_map(|folder| entries(folder))
        .filter(|path| path.is_file())
        .count();
    (folders.len(), files)
}

/// The paths in `folder`, none if it cannot be read.
fn entries(folder: &Path) -> impl Iterator<Item = std::path::PathBuf> {
    fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_the_folders_and_the_files_inside_them() {
        let parent = build::target_directory().join("nightly-figures-test");
        let _ = fs::remove_dir_all(&parent);
        for (folder, files) in [("wire", 2), ("elf", 1)] {
            fs::create_dir_all(parent.join(folder)).unwrap();
            for file in 0..files {
                fs::write(parent.join(folder).join(file.to_string()), "").unwrap();
            }
        }
        fs::write(parent.join("loose"), "").unwrap();
        assert_eq!(folders_and_their_files(&parent), (2, 3));
        assert_eq!(folders_and_their_files(&parent.join("missing")), (0, 0));
        fs::remove_dir_all(&parent).unwrap();
    }
}
