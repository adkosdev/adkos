//! The keyboard in the grammar: `set dev input layout=es` changes what its
//! keys write.
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter};

use adkos_hid::Layout;

use crate::grammar::{Head, Kind, Line, Object, Verb};

/// Why a `set` on `dev` cannot run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl Display for Refused {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(
            "only the keyboard of dev can be set, as in set dev input layout=es; the layouts are",
        )?;
        Layout::ALL
            .iter()
            .try_for_each(|layout| write!(f, " {}", layout.name()))
    }
}

/// The layout that `line` sets, or `None` when it is no `set` on `dev`.
#[must_use]
pub fn ask(line: &Line<'_>) -> Option<Result<Layout, Refused>> {
    let (
        Head::Verb(Verb::Set),
        Some(Object::System {
            kind: Kind::Dev,
            words,
        }),
    ) = (line.head, line.object)
    else {
        return None;
    };
    let mut fields = line.fields.iter();
    let field = fields.next().filter(|_| fields.next().is_none());
    let bare = !line.options.has_other_than(&[]) && line.filters.is_empty() && line.save.is_none();
    let layout = field
        .filter(|&(name, _)| bare && name == "layout" && words.iter().eq(["input"]))
        .and_then(|(_, name)| Layout::named(name));
    Some(layout.ok_or(Refused))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(line: &str) -> Option<Result<Layout, Refused>> {
        ask(&Line::parse(line).unwrap())
    }

    #[test]
    fn a_layout_is_set_by_its_name() {
        assert_eq!(asked("set dev input layout=es"), Some(Ok(Layout::Spanish)));
        assert_eq!(
            asked("set device input layout=us"),
            Some(Ok(Layout::UnitedStates))
        );
    }

    #[test]
    fn any_other_set_on_dev_is_refused() {
        for line in [
            "set dev input layout=fr",
            "set dev input layout=es layout=us",
            "set dev input name=es",
            "set dev input",
            "set dev layout=es",
            "set dev input 1 layout=es",
            "set dev input layout=es --dry",
            "set dev input layout=es | count",
            "set dev input layout=es > a",
        ] {
            assert_eq!(asked(line), Some(Err(Refused)), "{line}");
        }
        for line in ["get dev input", "set net dns server=1.2.3.4:53", "ls dev"] {
            assert_eq!(asked(line), None, "{line}");
        }
    }

    #[test]
    fn a_refusal_names_the_layouts() {
        extern crate std;
        use std::string::ToString;
        assert!(Refused.to_string().ends_with("the layouts are us es"));
    }
}
