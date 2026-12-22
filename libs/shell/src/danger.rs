//! Levels of danger: what a step asks before it changes anything, as
//! [docs/shell/safety.md](../../../docs/shell/safety.md#levels-of-danger) sets out.
//!
//! Attack: `fuzz shell_line`

use crate::grammar::Options;

/// How much a step can undo of what is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Changes nothing that was there: `ls`, `new`, `cp` to a free path.
    Normal,
    /// Removes or replaces what is there: `rm`, and `cp`, `mv` or `>`
    /// over a file that exists.
    Destructive,
    /// Cannot be undone even from a snapshot: erasing a disk or a user.
    Irreversible,
}

/// The line's `--dry` and `--force`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Care {
    /// Show what would change, and change nothing.
    pub dry: bool,
    /// Skip the confirmation of a destructive step.
    pub force: bool,
}

impl Care {
    /// The care `options` ask for.
    #[must_use]
    pub fn of(options: Options) -> Self {
        Self {
            dry: options.has("dry"),
            force: options.has("force"),
        }
    }

    /// Whether the line asks for either.
    #[must_use]
    pub fn any(self) -> bool {
        self.dry || self.force
    }
}

/// What the shell does before a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Go {
    /// Go ahead.
    Ahead,
    /// Go ahead, and record that the confirmation was skipped.
    Forced,
    /// Show what it touches, then go ahead only once the person confirms.
    Ask,
    /// Show what it touches and stop.
    Dry,
}

/// What a step of `level` does first, as `care` asks. `--dry` always only
/// shows, and `--force` never skips the confirmation of an irreversible
/// step.
#[must_use]
pub fn decide(level: Level, care: Care) -> Go {
    match (level, care.dry, care.force) {
        (_, true, _) => Go::Dry,
        (Level::Normal, false, _) => Go::Ahead,
        (Level::Destructive, false, true) => Go::Forced,
        (Level::Destructive | Level::Irreversible, false, _) => Go::Ask,
    }
}

/// Whether `typed` confirms a destructive step: `yes`, nothing else.
#[must_use]
pub fn confirms(typed: &str) -> bool {
    typed == "yes"
}

#[cfg(test)]
mod tests {
    use super::{Care, Go, Level, confirms, decide};

    #[test]
    fn each_level_asks_what_the_table_says() {
        let (none, dry, force) = (
            Care::default(),
            Care {
                dry: true,
                force: false,
            },
            Care {
                dry: false,
                force: true,
            },
        );
        let both = Care {
            dry: true,
            force: true,
        };
        for (level, care, go) in [
            (Level::Normal, none, Go::Ahead),
            (Level::Normal, force, Go::Ahead),
            (Level::Normal, dry, Go::Dry),
            (Level::Destructive, none, Go::Ask),
            (Level::Destructive, force, Go::Forced),
            (Level::Destructive, dry, Go::Dry),
            (Level::Destructive, both, Go::Dry),
            (Level::Irreversible, none, Go::Ask),
            (Level::Irreversible, force, Go::Ask),
            (Level::Irreversible, both, Go::Dry),
        ] {
            assert_eq!(decide(level, care), go, "{level:?} {care:?}");
        }
    }

    #[test]
    fn only_yes_confirms() {
        assert!(confirms("yes"));
        for typed in ["", "y", "Yes", "yes!", "no", " yes", "yess"] {
            assert!(!confirms(typed), "{typed:?}");
        }
    }
}
