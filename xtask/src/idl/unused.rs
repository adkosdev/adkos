//! The protocols of `idl/` that no program uses. Nobody has tried the design
//! of such a protocol, so they may only become fewer: against a base
//! revision, one is unused only if it already was there, or if its `.adl`
//! file says which row of the work queue, being built now, it unblocks:
//!
//! `// Unused: unblocks <row>, <what will use it>`
//!
//! The line goes once the protocol is used. An unused protocol also stays at
//! level 0, as a higher level promises that what came before never changes.
//!
//! A use is a path into the protocol's module of `adkos_protocols` in a file
//! of [`PROGRAMS`], outside tests and macros. So a wrapper in a library counts
//! before any program calls it, which the review looks at.

use std::collections::BTreeSet;
use std::path::Path;

use syn::visit::{self, Visit};
use syn::{Ident, Item, ItemUse, UseTree};

use super::check::latest;
use super::parse::parse;
use crate::fail_open::only_for_tests;
use crate::{Result, age, size};

/// Where the code of the base that may use a protocol is.
const PROGRAMS: &[&str] = &["boot/", "core/", "kernel/", "libs/", "user/"];
/// The generated code, which names every protocol.
const GENERATED: &str = "libs/protocols/";
const CRATE: &str = "adkos_protocols";
const MARK: &str = "// Unused:";

/// A protocol no program uses, and the row that it says it unblocks.
#[derive(Debug, PartialEq, Eq)]
struct Unused<'a> {
    name: &'a str,
    unblocks: Option<&'a str>,
}

/// Prints the unused protocols of `texts`, the tracked files as path and
/// contents. Fails if one is past level 0 or says wrongly whether it is used
/// and, with `since`, if one was not already unused at the merge base.
pub fn check(texts: &[(String, String)], since: Option<&str>) -> Result {
    let (unused, mut problems) = unused(texts)?;
    if let Some(since) = since {
        problems.extend(added(&unused, &unused_at(&age::merge_base(since)?)?));
    }
    let names: Vec<&str> = unused.iter().map(|protocol| protocol.name).collect();
    println!(
        "idl: no program uses {} protocols: {}",
        names.len(),
        names.join(", ")
    );
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!("unused protocols:\n  {}", problems.join("\n  ")).into())
}

/// The unused protocols of `texts`, and what is wrong with the line or the
/// level of any protocol.
fn unused(texts: &[(String, String)]) -> Result<(Vec<Unused<'_>>, Vec<String>)> {
    let used = used(texts)?;
    let mut unused = Vec::new();
    let mut problems = Vec::new();
    for (path, source) in texts {
        let Some(name) = protocol(path) else {
            continue;
        };
        let line = source
            .lines()
            .find_map(|line| line.trim().strip_prefix(MARK));
        if used.contains(name) {
            if line.is_some() {
                problems.push(format!("{path}: a program uses it now; remove `{MARK}`"));
            }
            continue;
        }
        let unblocks = line.and_then(row);
        if line.is_some() && unblocks.is_none() {
            problems.push(format!(
                "{path}: write `{MARK} unblocks <row>, <what will use it>`"
            ));
        }
        let level = latest(&parse(source).map_err(|error| format!("{path}:{error}"))?);
        if level > 0 {
            problems.push(format!(
                "{path}: no program uses it, so it cannot reach level {level}: a level above 0 freezes the ones before it"
            ));
        }
        unused.push(Unused { name, unblocks });
    }
    Ok((unused, problems))
}

/// The protocols of `now` that were not unused `before` and unblock no row.
fn added(now: &[Unused<'_>], before: &BTreeSet<String>) -> Vec<String> {
    now.iter()
        .filter(|protocol| protocol.unblocks.is_none() && !before.contains(protocol.name))
        .map(|protocol| {
            format!(
                "idl/{}.adl: it is new, or lost its last user; use it in this change, or write `{MARK} unblocks <row>, <what will use it>`",
                protocol.name
            )
        })
        .collect()
}

/// The unused protocols at the commit `base`.
fn unused_at(base: &str) -> Result<BTreeSet<String>> {
    let listed = age::git(&["ls-tree", "-r", "--name-only", base, "idl"])?;
    let users = age::git(&["grep", "--name-only", CRATE, base, "--", "*.rs"])?;
    let users = users.lines().filter_map(|line| line.split_once(':'));
    let mut texts = Vec::new();
    for path in users.map(|(_, path)| path).filter(|path| is_program(path)) {
        texts.push((
            path.to_owned(),
            age::git(&["show", &format!("{base}:{path}")])?,
        ));
    }
    let used = used(&texts)?;
    Ok(listed
        .lines()
        .filter_map(protocol)
        .filter(|name| !used.contains(*name))
        .map(str::to_owned)
        .collect())
}

/// The row that the rest of an `Unused:` line names, such as `CFG-A7`.
fn row(line: &str) -> Option<&str> {
    let (row, user) = line.trim().strip_prefix("unblocks ")?.split_once(", ")?;
    let (queue, number) = row.split_once('-')?;
    let named = queue.starts_with(|first: char| first.is_ascii_uppercase())
        && number.contains(|digit: char| digit.is_ascii_digit())
        && row
            .chars()
            .all(|letter| letter.is_ascii_uppercase() || letter.is_ascii_digit() || letter == '-');
    (named && !user.trim().is_empty()).then_some(row)
}

/// The protocol that the file at `path` defines.
fn protocol(path: &str) -> Option<&str> {
    path.strip_prefix("idl/")?.strip_suffix(".adl")
}

fn is_program(path: &str) -> bool {
    Path::new(path).extension().is_some_and(|ext| ext == "rs")
        && PROGRAMS.iter().any(|folder| path.starts_with(folder))
        && !path.starts_with(GENERATED)
        && !size::is_test_file(Path::new(path))
}

/// The protocols that the programs among `texts` use.
fn used(texts: &[(String, String)]) -> Result<BTreeSet<String>> {
    let mut uses = Uses::default();
    for (path, source) in texts {
        if is_program(path) && source.contains(CRATE) {
            uses.visit_file(&syn::parse_file(source).map_err(|error| format!("{path}: {error}"))?);
        }
    }
    Ok(uses.protocols)
}

/// The modules of [`CRATE`] that a syntax tree names outside its tests.
#[derive(Default)]
struct Uses {
    protocols: BTreeSet<String>,
}

impl Uses {
    fn add(&mut self, name: &Ident) {
        self.protocols.insert(name.to_string());
    }

    /// Adds the first name of each branch of `tree`, which follows the crate.
    fn add_modules(&mut self, tree: &UseTree) {
        match tree {
            UseTree::Path(path) => self.add(&path.ident),
            UseTree::Name(name) => self.add(&name.ident),
            UseTree::Rename(name) => self.add(&name.ident),
            UseTree::Group(group) => group.items.iter().for_each(|tree| self.add_modules(tree)),
            UseTree::Glob(_) => {}
        }
    }
}

impl<'ast> Visit<'ast> for Uses {
    fn visit_item(&mut self, item: &'ast Item) {
        let attributes = match item {
            Item::Fn(item) => &item.attrs[..],
            Item::Impl(item) => &item.attrs,
            Item::Mod(item) => &item.attrs,
            Item::Use(item) => &item.attrs,
            _ => &[],
        };
        if !only_for_tests(attributes) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        if let UseTree::Path(path) = &item.tree
            && path.ident == CRATE
        {
            self.add_modules(&path.tree);
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let mut names = path.segments.iter().map(|segment| &segment.ident);
        if names.next().is_some_and(|name| name == CRATE)
            && let Some(module) = names.next()
        {
            self.add(module);
        }
        visit::visit_path(self, path);
    }
}

#[cfg(test)]
mod tests {
    use super::{Unused, added, row, unused, used};
    use std::collections::BTreeSet;

    const PLAIN: &str = "protocol lamp = 90 @since(0) {\n    @1 go();\n}\n";

    fn texts(files: &[(&str, &str)]) -> Vec<(String, String)> {
        files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
            .collect()
    }

    fn modules(path: &str, source: &str) -> Vec<String> {
        used(&texts(&[(path, source)]))
            .unwrap()
            .into_iter()
            .collect()
    }

    #[test]
    fn finds_every_form_of_use() {
        for (source, expected) in [
            ("use adkos_protocols::lamp;", &["lamp"][..]),
            ("pub use adkos_protocols::lamp::*;", &["lamp"]),
            ("use adkos_protocols::lamp as light;", &["lamp"]),
            (
                "use adkos_protocols::{lamp::{self, Go}, fan};",
                &["fan", "lamp"],
            ),
            ("fn f() -> u32 { adkos_protocols::lamp::GO }", &["lamp"]),
            ("fn f(at: &adkos_protocols::lamp::Go<'_>) {}", &["lamp"]),
            ("use other::lamp; fn f() { lamp::go() }", &[]),
            (
                "// adkos_protocols::lamp\nconst A: &str = \"adkos_protocols::lamp\";",
                &[],
            ),
        ] {
            assert_eq!(modules("user/src/a.rs", source), expected, "{source}");
        }
    }

    #[test]
    fn tests_and_other_trees_use_nothing() {
        let plain = "use adkos_protocols::lamp;";
        for path in [
            "fuzz/fuzz_targets/a.rs",
            "libs/protocols/src/lib.rs",
            "user/src/a/tests.rs",
            "xtask/src/a.rs",
            "user/src/a.md",
        ] {
            assert!(modules(path, plain).is_empty(), "{path}");
        }
        for source in [
            "#[cfg(test)]\nmod tests { use adkos_protocols::lamp; }",
            "#[cfg(test)]\nuse adkos_protocols::lamp;",
            "#[cfg(kani)]\nfn f() { adkos_protocols::lamp::go() }",
        ] {
            assert!(modules("user/src/a.rs", source).is_empty(), "{source}");
        }
    }

    #[test]
    fn a_line_names_a_row_and_a_user() {
        assert_eq!(
            row(" unblocks CFG-A7, the setup of a server"),
            Some("CFG-A7")
        );
        for wrong in [
            "",
            " unblocks CFG-A7",
            " unblocks CFG-A7, ",
            " unblocks later, a program",
            " unblocks CFG-, a program",
            " unblocks cfg-7, a program",
            " CFG-A7, a program",
        ] {
            assert_eq!(row(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn an_unused_protocol_stays_at_level_0() {
        let later = "protocol lamp = 90 @since(0) {\n    @1 go();\n    @2 stop() @since(1);\n}\n";
        let alone = texts(&[("idl/lamp.adl", later)]);
        let (_, problems) = unused(&alone).unwrap();
        assert!(problems[0].contains("level 1"), "{problems:?}");
        let served = texts(&[
            ("idl/lamp.adl", later),
            ("user/src/a.rs", "use adkos_protocols::lamp;"),
        ]);
        assert_eq!(unused(&served).unwrap(), (vec![], vec![]));
    }

    #[test]
    fn the_line_matches_the_use() {
        let marked = format!("// Unused: unblocks AV-15, the sound service\n{PLAIN}");
        let wrong = format!("// Unused: one day\n{PLAIN}");
        let user = ("user/src/a.rs", "use adkos_protocols::lamp;");
        let waiting = texts(&[("idl/lamp.adl", &marked)]);
        let expected = Unused {
            name: "lamp",
            unblocks: Some("AV-15"),
        };
        assert_eq!(unused(&waiting).unwrap(), (vec![expected], vec![]));
        let stale = texts(&[("idl/lamp.adl", &marked), user]);
        assert!(unused(&stale).unwrap().1[0].contains("remove"));
        let unclear = texts(&[("idl/lamp.adl", &wrong)]);
        assert!(unused(&unclear).unwrap().1[0].contains("unblocks <row>"));
    }

    #[test]
    fn only_a_row_lets_one_more_be_unused() {
        let plain = [Unused {
            name: "lamp",
            unblocks: None,
        }];
        let waiting = [Unused {
            name: "lamp",
            unblocks: Some("AV-15"),
        }];
        let before = |names: &[&str]| {
            names
                .iter()
                .map(|&name| name.to_owned())
                .collect::<BTreeSet<_>>()
        };
        assert!(added(&plain, &before(&["fan"]))[0].starts_with("idl/lamp.adl: it is new"));
        assert!(added(&plain, &before(&["fan", "lamp"])).is_empty());
        assert!(added(&waiting, &before(&[])).is_empty());
    }
}
