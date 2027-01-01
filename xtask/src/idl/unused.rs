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
use syn::{Attribute, Ident, ImplItem, Item, ItemUse, UseTree};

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
    let used_now = used(texts)?;
    let unused_now = unused(texts, &used_now);
    let mut problems = faults(texts, &used_now)?;
    if let Some(since) = since {
        let before = texts_at(&age::merge_base(since)?)?;
        problems.extend(added(&unused_now, &unused(&before, &used(&before)?)));
    }
    let names: Vec<&str> = unused_now.iter().map(|protocol| protocol.name).collect();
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

/// The protocols of `texts` that no program among them uses.
fn unused<'a>(texts: &'a [(String, String)], used: &BTreeSet<String>) -> Vec<Unused<'a>> {
    protocols(texts)
        .filter(|(name, _)| !used.contains(*name))
        .map(|(name, source)| Unused {
            name,
            unblocks: mark(source).and_then(row),
        })
        .collect()
}

/// What is wrong with the line or the level of each protocol of `texts`.
fn faults(texts: &[(String, String)], used: &BTreeSet<String>) -> Result<Vec<String>> {
    let mut faults = Vec::new();
    for (name, source) in protocols(texts) {
        let mark = mark(source);
        if used.contains(name) {
            if mark.is_some() {
                faults.push(format!(
                    "idl/{name}.adl: a program uses it now; remove `{MARK}`"
                ));
            }
            continue;
        }
        if mark.is_some_and(|line| row(line).is_none()) {
            faults.push(format!(
                "idl/{name}.adl: write `{MARK} unblocks <row>, <what will use it>`"
            ));
        }
        let protocol = parse(source).map_err(|error| format!("idl/{name}.adl:{error}"))?;
        let level = latest(&protocol);
        if level > 0 {
            faults.push(format!(
                "idl/{name}.adl: no program uses it, so it cannot reach level {level}: a level above 0 freezes the ones before it"
            ));
        }
    }
    Ok(faults)
}

/// The protocols of `now` that unblock no row, and that `before` lacks or
/// holds with the row they unblocked.
fn added(now: &[Unused<'_>], before: &[Unused<'_>]) -> Vec<String> {
    now.iter()
        .filter(|protocol| protocol.unblocks.is_none() && !before.contains(protocol))
        .map(|protocol| {
            format!(
                "idl/{}.adl: no program uses it outside tests and macros, and it is new or lost its last use or its `{MARK}` line; use it in this change, or write `{MARK} unblocks <row>, <what will use it>`",
                protocol.name
            )
        })
        .collect()
}

/// The protocols and the files that name [`CRATE`] at the commit `base`.
fn texts_at(base: &str) -> Result<Vec<(String, String)>> {
    let listed = age::git(&["ls-tree", "-r", "--name-only", base, "idl"])?;
    let users = age::git(&["grep", "--name-only", CRATE, base, "--", "*.rs"])?;
    let users = users.lines().filter_map(|line| line.split_once(':'));
    listed
        .lines()
        .filter(|path| protocol(path).is_some())
        .chain(users.map(|(_, path)| path).filter(|path| is_program(path)))
        .map(|path| {
            Ok((
                path.to_owned(),
                age::git(&["show", &format!("{base}:{path}")])?,
            ))
        })
        .collect()
}

/// The name and the source of each protocol of `texts`.
fn protocols(texts: &[(String, String)]) -> impl Iterator<Item = (&str, &str)> {
    texts
        .iter()
        .filter_map(|(path, source)| Some((protocol(path)?, source.as_str())))
}

/// What follows [`MARK`] in the source of a protocol.
fn mark(source: &str) -> Option<&str> {
    source
        .lines()
        .find_map(|line| line.trim().strip_prefix(MARK))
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
        && !is_test(Path::new(path))
}

/// Test modules and examples, also those named after what they test, such as
/// `time_tests.rs`.
fn is_test(path: &Path) -> bool {
    size::is_test_file(path)
        || path.components().any(|part| part.as_os_str() == "examples")
        || path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| stem.ends_with("_tests") || stem.ends_with("_props"))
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
        if !only_for_tests(attributes(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        let attributes = match item {
            ImplItem::Const(item) => &item.attrs[..],
            ImplItem::Fn(item) => &item.attrs,
            ImplItem::Type(item) => &item.attrs,
            _ => &[],
        };
        if !only_for_tests(attributes) {
            visit::visit_impl_item(self, item);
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

/// The attributes of `item`, if it can hold a path.
fn attributes(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(item) => &item.attrs,
        Item::Enum(item) => &item.attrs,
        Item::Fn(item) => &item.attrs,
        Item::Impl(item) => &item.attrs,
        Item::Mod(item) => &item.attrs,
        Item::Static(item) => &item.attrs,
        Item::Struct(item) => &item.attrs,
        Item::Trait(item) => &item.attrs,
        Item::Type(item) => &item.attrs,
        Item::Union(item) => &item.attrs,
        Item::Use(item) => &item.attrs,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::{added, faults, row, unused, used};

    const PLAIN: &str = "protocol lamp = 90 @since(0) {\n    @1 go();\n}\n";
    const LINE: &str = "// Unused: unblocks AV-15, the sound service\n";
    const USER: &str = "use adkos_protocols::lamp;";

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
            "libs/serve/src/lamp_tests.rs",
            "libs/fs/src/lamp_props.rs",
            "libs/serve/examples/a.rs",
            "xtask/src/a.rs",
            "user/src/a.md",
        ] {
            assert!(modules(path, plain).is_empty(), "{path}");
        }
        for source in [
            "#[cfg(test)]\nmod tests { use adkos_protocols::lamp; }",
            "#[cfg(test)]\nuse adkos_protocols::lamp;",
            "#[cfg(kani)]\nfn f() { adkos_protocols::lamp::go() }",
            "#[cfg(test)]\nconst A: u32 = adkos_protocols::lamp::GO;",
            "impl A {\n #[cfg(test)]\n fn f() { adkos_protocols::lamp::go() }\n}",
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

    /// The faults of a protocol `lamp` with this source, used or not.
    fn faults_of(source: &str, in_use: bool) -> Vec<String> {
        let user = ("user/src/a.rs", USER);
        let files = [("idl/lamp.adl", source), user];
        let texts = texts(if in_use { &files } else { &files[..1] });
        faults(&texts, &used(&texts).unwrap()).unwrap()
    }

    #[test]
    fn an_unused_protocol_stays_at_level_0() {
        let later = "protocol lamp = 90 @since(0) {\n    @1 go();\n    @2 stop() @since(1);\n}\n";
        assert!(faults_of(later, false)[0].contains("level 1"));
        assert!(faults_of(later, true).is_empty());
    }

    #[test]
    fn the_line_matches_the_use() {
        let marked = format!("{LINE}{PLAIN}");
        assert!(faults_of(&marked, false).is_empty());
        assert!(faults_of(&marked, true)[0].contains("remove"));
        let unclear = format!("// Unused: one day\n{PLAIN}");
        assert!(faults_of(&unclear, false)[0].contains("unblocks <row>"));
    }

    #[test]
    fn only_a_row_lets_one_more_be_unused() {
        let marked = format!("{LINE}{PLAIN}");
        let plain = texts(&[("idl/lamp.adl", PLAIN)]);
        let waiting = texts(&[("idl/lamp.adl", &marked)]);
        let served = texts(&[("idl/lamp.adl", PLAIN), ("user/src/a.rs", USER)]);
        let refused = |now: &[(String, String)], before: &[(String, String)]| {
            let (used_now, used_before) = (used(now).unwrap(), used(before).unwrap());
            !added(&unused(now, &used_now), &unused(before, &used_before)).is_empty()
        };
        for (now, before, expected) in [
            (&plain, &vec![], true),
            (&plain, &served, true),
            (&plain, &waiting, true),
            (&plain, &plain, false),
            (&waiting, &vec![], false),
            (&waiting, &served, false),
            (&served, &vec![], false),
        ] {
            assert_eq!(refused(now, before), expected, "{now:?} after {before:?}");
        }
    }
}
