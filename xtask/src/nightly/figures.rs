//! What a stage of the night left on disk, in a few words for the report.

use std::fs;
use std::path::Path;

/// For the fuzz `targets` in the folder `fuzz`: how many they are, the
/// inputs their corpus holds now and the findings libFuzzer saved.
pub fn fuzz(fuzz: &Path, targets: &[String]) -> String {
    let files_under = |kind: &str| -> usize {
        targets
            .iter()
            .map(|target| files_in(&fuzz.join(kind).join(target)))
            .sum()
    };
    format!(
        "{} targets, {} corpus inputs, {} saved findings",
        targets.len(),
        files_under("corpus"),
        files_under("artifacts")
    )
}

/// From the folder cargo-mutants wrote: how many mutants the tests caught
/// and missed, how many ran out of time and how many did not build.
pub fn mutants(output: &Path) -> String {
    let lines = |list: &str| mutants_list(output, list).lines().count();
    format!(
        "{} caught, {} missed, {} timed out, {} unviable",
        lines("caught"),
        lines("missed"),
        lines("timeout"),
        lines("unviable")
    )
}

/// A list cargo-mutants wrote in `output`, empty if it wrote none.
pub fn mutants_list(output: &Path, list: &str) -> String {
    fs::read_to_string(output.join(format!("{list}.txt"))).unwrap_or_default()
}

/// How many files `folder` holds; none if it cannot be read.
fn files_in(folder: &Path) -> usize {
    let Ok(entries) = fs::read_dir(folder) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| entry.path().is_file())
        .count()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// An empty folder for a test to fill.
    fn empty_folder(name: &str) -> PathBuf {
        let folder = crate::build::target_directory().join(name);
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn fuzz_counts_what_its_targets_hold() {
        let fuzz_folder = empty_folder("nightly-figures-fuzz");
        let files = [
            ("corpus/wire", 2),
            ("corpus/elf", 1),
            ("corpus/gone", 5),
            ("artifacts/wire", 1),
        ];
        for (folder, count) in files {
            fs::create_dir_all(fuzz_folder.join(folder)).unwrap();
            for file in 0..count {
                fs::write(fuzz_folder.join(folder).join(file.to_string()), "").unwrap();
            }
        }
        let targets = ["elf", "wire", "new"].map(str::to_owned);
        assert_eq!(
            fuzz(&fuzz_folder, &targets),
            "3 targets, 3 corpus inputs, 1 saved findings"
        );
    }

    #[test]
    fn mutants_counts_the_lines_of_each_list() {
        let output = empty_folder("nightly-figures-mutants");
        fs::write(output.join("caught.txt"), "a\nb\nc\n").unwrap();
        fs::write(output.join("missed.txt"), "d\n").unwrap();
        fs::write(output.join("timeout.txt"), "").unwrap();
        assert_eq!(
            mutants(&output),
            "3 caught, 1 missed, 0 timed out, 0 unviable"
        );
        assert_eq!(mutants_list(&output, "missed"), "d\n");
    }
}
