//! Every on-disk format that `docs/naming.md` lists says how it survives a
//! power cut: it names the host test that cuts power while it is rewritten
//! in place, under a disk whose unflushed writes land in any subset, or why
//! it is never rewritten in place. A format added to the list without an
//! answer here fails `ci-fast`, and so does an answer whose test is gone.

use std::fs;
use std::path::Path;

use crate::{Result, guarantees};

const NAMING: &str = "docs/naming.md";
const SECTION: &str = "## On-disk and signed formats";

/// How a format survives a power cut.
enum Cover {
    /// Tests that cut power while the format is rewritten in place.
    Tested(&'static [&'static str]),
    /// Why the format is never rewritten in place.
    NotRewritten(&'static str),
}

const SIGNED: Cover = Cover::NotRewritten(
    "signed, written whole before it is used and checked by its signature, so a torn copy is refused",
);
const REFUSED: Cover = Cover::NotRewritten("an older format that is refused and never written");

const FORMATS: &[(&str, Cover)] = &[
    (
        "adkfs",
        Cover::Tested(&[
            "libs/fs/src/v7/volume/power_cuts.rs::a_power_cut_keeps_whole_commits",
            "libs/fs/src/v7/volume/power_cuts.rs::a_power_cut_while_making_a_volume_leaves_none_or_an_empty_one",
            "libs/fs/src/v7/files/tree_props.rs::a_power_cut_keeps_whole_operations",
        ]),
    ),
    (
        "GPT",
        Cover::Tested(&[
            "libs/gpt/src/power_cuts.rs::every_cut_in_an_update_to_a_good_version_boots_a_whole_image",
            "libs/gpt/src/power_cuts.rs::every_cut_in_an_update_to_a_broken_version_falls_back",
            "libs/gpt/src/power_cuts.rs::a_cut_while_files_confirms_a_slot_keeps_a_table",
            "libs/gpt/src/power_cuts.rs::a_cut_while_the_loader_counts_a_try_on_a_damaged_primary_keeps_a_table",
        ]),
    ),
    (
        "adkos-crypt5",
        Cover::Tested(&[
            "libs/vault/src/header/disk/power_cuts.rs::a_cut_setup_still_asks_for_a_setup",
            "libs/vault/src/header/props.rs::a_cut_replacement_leaves_the_old_header_or_the_new_one",
        ]),
    ),
    ("adkos-keys-2", SIGNED),
    ("adkos-boot-3", SIGNED),
    ("adkos-slot-2", SIGNED),
    ("adkos-program-1", SIGNED),
    ("adkos-signed-1", SIGNED),
    (
        "adkos-phrase-1",
        Cover::NotRewritten(
            "a prototype that nothing writes yet; whatever comes to write it reads it back before the disk is touched",
        ),
    ),
    (
        "adkos-report-1",
        Cover::NotRewritten("a test-mode report, written once; a torn one is only a lost report"),
    ),
    ("adkos-crypt", REFUSED),
    ("adkos-crypt2", REFUSED),
    ("adkos-crypt3", REFUSED),
    ("adkos-crypt4", REFUSED),
];

pub fn check(workspace: &Path) -> Result {
    let naming = fs::read_to_string(workspace.join(NAMING))?;
    let listed = listed_formats(&naming);
    let mut problems = Vec::new();
    for name in &listed {
        if !FORMATS.iter().any(|(format, _)| format == name) {
            problems.push(format!(
                "`{name}` in {NAMING} has no power-cut test or reason in xtask/src/power_cuts.rs"
            ));
        }
    }
    for (format, cover) in FORMATS {
        if !listed.contains(format) {
            problems.push(format!("`{format}` is not listed in {NAMING}"));
        }
        match cover {
            Cover::Tested(tests) => problems.extend(
                tests
                    .iter()
                    .filter_map(|test| guarantees::test_problem(workspace, test)),
            ),
            Cover::NotRewritten(reason) if reason.split_whitespace().count() < 3 => {
                problems.push(format!("`{format}` needs a reason, not `{reason}`"));
            }
            Cover::NotRewritten(_) => {}
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n").into())
    }
}

/// The names in backticks in the first paragraph of the formats section.
pub(crate) fn listed_formats(naming: &str) -> Vec<&str> {
    let Some((_, section)) = naming.split_once(SECTION) else {
        return Vec::new();
    };
    let paragraph = section
        .trim_start()
        .split("\n\n")
        .next()
        .unwrap_or_default();
    paragraph.split('`').skip(1).step_by(2).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_the_names_in_backticks_of_the_first_paragraph() {
        let naming = "# N\n\n## On-disk and signed formats\n\n`a` and `b-1`\nand `c`.\n\n`d`\n";
        assert_eq!(listed_formats(naming), ["a", "b-1", "c"]);
    }
}
