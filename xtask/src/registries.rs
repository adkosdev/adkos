//! Lists of names in xtask are registries that many pull requests extend.
//! A list typed with its length, such as `[&str; 21]`, makes every one of
//! them rewrite the same count, so two of them conflict on that line. Such a
//! list is a slice (`&[&str]`), and a count that depends on it is computed
//! from it, never written by hand.

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::Result;
    use crate::size::rust_files;

    /// Whether a line declares a constant or static list of names with a
    /// length written in it.
    fn counts_names_by_hand(line: &str) -> bool {
        let line = line.trim_start();
        let declaration = [
            "const ",
            "static ",
            "pub const ",
            "pub(crate) const ",
            "pub static ",
        ]
        .iter()
        .any(|start| line.starts_with(start));
        let Some((_, typed)) = line.split_once(": [") else {
            return false;
        };
        let Some((element, rest)) = typed.rsplit_once(';') else {
            return false;
        };
        let length = rest.trim_start().split(']').next().unwrap_or_default();
        declaration
            && element.contains("&str")
            && !length.is_empty()
            && length.chars().all(|c| c.is_ascii_digit() || c == '_')
    }

    #[test]
    fn hand_counts_are_recognized() {
        assert!(counts_names_by_hand("const NAMES: [&str; 3] = ["));
        assert!(counts_names_by_hand(
            "pub const PAIRS: [(&str, Cover); 13] = ["
        ));
        assert!(counts_names_by_hand(
            "    const PASSES: [(&str, &str); 3] = ["
        ));
        assert!(!counts_names_by_hand("const NAMES: &[&str] = &["));
        assert!(!counts_names_by_hand("const KEY: [[u8; 16]; 5] = ["));
        assert!(!counts_names_by_hand("let attempts: [(u64, &str); 4] = ["));
    }

    #[test]
    fn no_list_of_names_in_xtask_counts_itself() -> Result {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        for file in rust_files(&source)? {
            for (number, line) in std::fs::read_to_string(&file)?.lines().enumerate() {
                if counts_names_by_hand(line) {
                    found.push(format!(
                        "{}:{}: {}",
                        file.display(),
                        number + 1,
                        line.trim()
                    ));
                }
            }
        }
        assert!(
            found.is_empty(),
            "write these lists as slices (&[...]):\n{}",
            found.join("\n")
        );
        Ok(())
    }
}
