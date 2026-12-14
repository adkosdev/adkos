//! No tracked file, nor its path, holds a character a reader cannot see or
//! that shows the text in another order than a compiler or shell reads it:
//! bidirectional controls (the "Trojan Source" attack, CVE-2021-42574),
//! zero-width, blank and other invisible characters, and control characters
//! other than tab, line feed and a carriage return before a line feed. This
//! covers every kind of file alike: Rust, workflows, scripts, manifests and
//! documentation. No-break and other visible spaces are allowed.
//!
//! Raw data (fuzz seeds and regressions, `.bin` files) is never read by a
//! person or a compiler as text, so it is left out.

use crate::{Result, tracked};

/// Fails with each `path:line: U+XXXX` of `texts`, pairs of path and
/// contents, that holds a hidden character, in its path or its text.
pub fn check(texts: &[(String, String)]) -> Result {
    let mut found: Vec<String> = Vec::new();
    for (path, text) in texts {
        found.extend(
            hidden(path).map(|(_, c)| format!("{path}: U+{:04X} in the path", u32::from(c))),
        );
        if !tracked::is_data(path) {
            found.extend(
                hidden(text).map(|(line, c)| format!("{path}:{line}: U+{:04X}", u32::from(c))),
            );
        }
    }
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "hidden or reordering characters (remove them; in code, write them as an escape such as \\u{{200B}}):\n{}",
            found.join("\n")
        )
        .into())
    }
}

/// The line, from 1, and the character of each hidden character in `text`.
fn hidden(text: &str) -> impl Iterator<Item = (usize, char)> + '_ {
    text.split('\n').enumerate().flat_map(|(index, line)| {
        let body = line.strip_suffix('\r').unwrap_or(line);
        body.chars()
            .filter(|&c| is_hidden(c))
            .map(move |c| (index + 1, c))
    })
}

/// Whether `c` is invisible, reorders text, or is a control character other
/// than tab and line feed: every format character (Unicode category Cf) and
/// default-ignorable code point, and the blanks used as invisible letters.
fn is_hidden(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{8}'
            | '\u{B}'..='\u{1F}'
            | '\u{7F}'..='\u{9F}'
            | '\u{AD}'
            | '\u{34F}'
            | '\u{600}'..='\u{605}'
            | '\u{61C}'
            | '\u{6DD}'
            | '\u{70F}'
            | '\u{890}'..='\u{891}'
            | '\u{8E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(usize, char)> {
        hidden(text).collect()
    }

    #[test]
    fn finds_bidirectional_controls() {
        let text = "a\nif x { /* \u{202E} } \u{2066}if y */\n";
        assert_eq!(found(text), [(2, '\u{202E}'), (2, '\u{2066}')]);
    }

    #[test]
    fn finds_invisible_characters() {
        for c in [
            '\u{200B}',
            '\u{200D}',
            '\u{2060}',
            '\u{FEFF}',
            '\u{AD}',
            '\u{3164}',
            '\u{2800}',
            '\u{180E}',
            '\u{600}',
            '\u{1D173}',
            '\u{E0041}',
            '\u{E0100}',
        ] {
            assert_eq!(
                found(&format!("ab{c}c")),
                [(1, c)],
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    #[test]
    fn finds_control_characters_and_a_bare_carriage_return() {
        for c in [
            '\u{0}', '\u{8}', '\u{B}', '\u{C}', '\u{D}', '\u{1B}', '\u{7F}', '\u{85}',
        ] {
            assert_eq!(found(&format!("x{c}y")), [(1, c)], "U+{:04X}", u32::from(c));
        }
    }

    #[test]
    fn leaves_ordinary_text() {
        let text = "tab\there\r\nñ é ü µ → ≤ “quotes” — 日本語 a\u{A0}b\r\n";
        assert!(found(text).is_empty());
    }

    #[test]
    fn checks_paths_leaves_raw_data_and_names_the_rest() {
        let texts = [
            ("fuzz/seeds/t/a".to_owned(), "\u{202E}".to_owned()),
            ("libs/x/vector.bin".to_owned(), "\u{1}".to_owned()),
            ("docs/x.md".to_owned(), "ok\n\u{200B}".to_owned()),
            ("docs/\u{202E}y.md".to_owned(), String::new()),
        ];
        let error = check(&texts)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        let lines: Vec<&str> = error.lines().skip(1).collect();
        assert_eq!(
            lines,
            [
                "docs/x.md:2: U+200B",
                "docs/\u{202E}y.md: U+202E in the path"
            ]
        );
    }
}
