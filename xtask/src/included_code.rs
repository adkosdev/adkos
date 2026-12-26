//! Every Rust file the base compiles is a tracked `.rs` file of its own, reached by a plain
//! `mod` line, so that every check that walks the `.rs` files sees all the code. The ways to
//! compile code from a file of any other name, such as a `.bin`, are refused:
//! - the word `include`, so the `include` macro under any name or path;
//! - assembly and link sections outside the architecture layers in `ARCH_LAYERS`, where each is
//!   reviewed, so no text or bytes read from a file become code anywhere else;
//! - what reads a file that no compiler lists: the assembler's `.include` and `.incbin`, the
//!   linker scripts' commands in `LINKER_WORDS`, and a Cargo configuration that names a linker
//!   or a flag other than those in `CARGO_FLAGS`, and the `link` attribute;
//! - `path = ...` in an attribute, `cfg_attr` included, an attribute holding a macro's `$`
//!   fragment, and a `$name[... = ...]` a macro may turn into one;
//! - a crate target that is not a tracked `.rs` file, a procedural macro, any build script but
//!   those in `BUILD_SCRIPTS`, and a path dependency outside the workspaces, from what cargo
//!   reports and the lock files.
//!
//! Rust files are read as tokens, so line breaks, comments and raw identifiers change nothing.
//! The tools (`xtask`, and `loom`, which compiles base files under its model) may name a
//! relative `.rs` file in `#[path]`: the checks read that file where it stands.

use std::collections::BTreeSet;
use std::path::Path;
use std::str::FromStr;

use proc_macro2::{Delimiter, Ident, Spacing, TokenStream, TokenTree};

use crate::{Result, build};

/// The tools, which never run in the base.
const TOOLS: &[&str] = &["xtask/", "loom/"];

/// The architecture layers, the only files that may hold assembly or link sections.
const ARCH_LAYERS: &[&str] = &[
    "boot/src/aarch64.rs",
    "boot/src/x86_64.rs",
    "boot/src/x86_64/",
    "core/src/arch/",
    "libs/adkos/src/arch/",
];

/// The words that assemble code or place bytes where code runs.
const ARCH_WORDS: &[&str] = &["asm", "global_asm", "naked_asm", "link_section"];

/// The words, in lower case, of the assembler's directives that read another file and of the
/// sections in which an object file asks the linker for one.
const ASSEMBLER_WORDS: &[&str] = &[".include", "incbin", ".deplibs", ".drectve"];

/// The macros that bring text from outside a file, which could hold one of those words.
const TEXT_MACROS: &[&str] = &["include_str", "include_bytes", "env", "option_env"];

/// The linker script commands that read or look for another file.
const LINKER_WORDS: &[&str] = &["INCLUDE", "INPUT", "GROUP", "STARTUP", "SEARCH_DIR"];

/// The compiler flags a tracked Cargo configuration may pass, `-C` with no linking option.
const CARGO_FLAGS: &[&str] = &["-C", "--cfg"];

/// What a tracked Cargo configuration may not hold: a linker and its arguments, another
/// compiler, configuration or source of crates, or an escape that could spell one of them.
const CARGO_WORDS: &[&str] = &["link", "rustc", "include", "source", "path", "\\"];

/// The workspaces whose crates cargo lists, each with its lock file.
const WORKSPACES: &[&str] = &[".", "fuzz", "loom"];

/// The build scripts allowed, each read in review: `core`'s passes its linker script.
const BUILD_SCRIPTS: &[&str] = &["core/build.rs"];

/// Fails with each tracked Rust file of `texts`, pairs of path and contents, that takes code
/// from another file, and with each crate that is not built from tracked `.rs` files.
pub fn check(texts: &[(String, String)]) -> Result {
    let mut found: Vec<String> = texts
        .iter()
        .flat_map(|(path, text)| {
            file_problems(path, text)
                .into_iter()
                .map(move |problem| format!("{path}: {problem}"))
        })
        .collect();
    found.extend(crate_problems(texts)?);
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "code taken from another file, or a name that could hide it: use a plain `mod` line \
             and a tracked `.rs` file, pass attributes to a macro as tokens it does not paste \
             into an attribute, and rename an item called `include` or after assembly:\n{}",
            found.join("\n")
        )
        .into())
    }
}

fn file_problems(path: &str, text: &str) -> Vec<String> {
    if is_rust_file(path) {
        rust_problems(text, Place::of(path))
    } else if has_extension(path, "ld") {
        linker_problems(text).map(String::from).collect()
    } else if is_cargo_config(path) {
        cargo_problems(text).map(String::from).collect()
    } else {
        Vec::new()
    }
}

/// What a file may hold beyond plain Rust.
#[derive(Clone, Copy)]
struct Place {
    is_tool: bool,
    is_arch_layer: bool,
}

impl Place {
    fn of(path: &str) -> Self {
        Self {
            is_tool: TOOLS.iter().any(|tool| path.starts_with(tool)),
            is_arch_layer: ARCH_LAYERS.iter().any(|layer| path.starts_with(layer)),
        }
    }
}

fn is_rust_file(path: &str) -> bool {
    has_extension(path, "rs")
}

fn has_extension(path: &str, extension: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|found| found == extension)
}

/// The words of a linker script that read another file, comments included.
fn linker_problems(script: &str) -> impl Iterator<Item = &'static str> {
    LINKER_WORDS.iter().copied().filter(|command| {
        script
            .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
            .any(|word| word == *command)
    })
}

fn is_cargo_config(path: &str) -> bool {
    let path = Path::new(path);
    path.ends_with(".cargo/config.toml") || path.ends_with(".cargo/config")
}

/// The lines of a Cargo configuration that could add a file to a build.
fn cargo_problems(config: &str) -> impl Iterator<Item = &str> {
    config
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter(|line| {
            let strange_flag = line.split(['"', '\'']).any(|text| {
                text.trim_start().starts_with(['-', '@']) && !CARGO_FLAGS.contains(&text)
            });
            strange_flag || CARGO_WORDS.iter().any(|word| line.contains(word))
        })
}

/// The directive that reads a file in a word or a text of `tokens`, with its escapes read and
/// in lower case, as the assembler reads its directives. In an architecture layer, also one an
/// assembler macro may build, except a label (`.L`).
fn assembler_problem(tokens: TokenStream, place: Place) -> Option<String> {
    let texts = texts(tokens);
    if let Some(word) = ASSEMBLER_WORDS
        .iter()
        .find(|word| texts.iter().any(|text| text.contains(**word)))
    {
        return Some(format!("`{word}`, which reads another file"));
    }
    texts
        .iter()
        .filter(|_| place.is_arch_layer)
        .flat_map(|text| text.split_whitespace())
        .find(|word| word.starts_with('.') && !word.starts_with(".l") && word.contains('\\'))
        .map(|word| format!("`{word}`, a directive an assembler macro builds"))
}

/// The words and texts of `tokens` in lower case, those within a `concat!` joined, without the
/// documentation.
fn texts(tokens: TokenStream) -> Vec<String> {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    let mut found = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        let text = match token {
            TokenTree::Group(group) if is_documentation(group) => continue,
            TokenTree::Group(group) => {
                let inner = texts(group.stream());
                match &tokens[..index] {
                    [.., TokenTree::Ident(name), bang]
                        if word(name) == "concat" && is_punct(Some(bang), '!') =>
                    {
                        found.push(inner.concat());
                    }
                    _ => found.extend(inner),
                }
                continue;
            }
            TokenTree::Literal(literal) => match syn::Lit::new(literal.clone()) {
                syn::Lit::Str(text) => text.value(),
                syn::Lit::Char(text) => text.value().to_string(),
                _ => continue,
            },
            TokenTree::Ident(ident) => word(ident),
            TokenTree::Punct(_) => continue,
        };
        found.push(text.to_ascii_lowercase());
    }
    found
}

/// Whether `group` is the `[doc = "..."]` a documentation comment stands for.
fn is_documentation(group: &proc_macro2::Group) -> bool {
    let tokens: Vec<TokenTree> = group.stream().into_iter().collect();
    matches!(&tokens[..], [TokenTree::Ident(name), equals, TokenTree::Literal(_)]
        if name == "doc" && is_punct(Some(equals), '='))
}

fn rust_problems(text: &str, place: Place) -> Vec<String> {
    match TokenStream::from_str(text) {
        Ok(tokens) => {
            let mut found = Vec::new();
            if !place.is_tool {
                found.extend(assembler_problem(tokens.clone(), place));
            }
            walk(tokens, place, &mut found);
            found
        }
        Err(error) => vec![format!("not Rust tokens: {error}")],
    }
}

/// Collects into `found` what in `tokens`, and in the groups within, takes code from a file.
fn walk(tokens: TokenStream, place: Place, found: &mut Vec<String>) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    for (index, token) in tokens.iter().enumerate() {
        let before = &tokens[..index];
        let after = &tokens[index + 1..];
        match token {
            TokenTree::Ident(ident) => found.extend(ident_problem(ident, before, after, place)),
            TokenTree::Group(group) => {
                if group.delimiter() == Delimiter::Bracket && attribute_mark(before) {
                    found.extend(attribute_problem(group.stream(), place));
                }
                walk(group.stream(), place, found);
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

fn ident_problem(
    ident: &Ident,
    before: &[TokenTree],
    after: &[TokenTree],
    place: Place,
) -> Option<String> {
    let word = word(ident);
    if names_a_local(before, after) {
        None
    } else if word == "include" {
        Some(String::from("the word `include`"))
    } else if ARCH_WORDS.contains(&word.as_str()) && !place.is_arch_layer {
        Some(format!("`{word}` outside an architecture layer"))
    } else if TEXT_MACROS.contains(&word.as_str()) && place.is_arch_layer {
        Some(format!("`{word}` in an architecture layer"))
    } else if is_punct(before.last(), '$') && bracket_with_equals(after.first()) {
        Some(format!(
            "`${ident}[... = ...]`, an attribute a macro may build"
        ))
    } else {
        None
    }
}

/// What in an attribute, and the groups within, names a file or comes from a macro.
fn attribute_problem(tokens: TokenStream, place: Place) -> Option<String> {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    tokens
        .iter()
        .enumerate()
        .find_map(|(index, token)| match token {
            TokenTree::Punct(punct) if punct.as_char() == '$' => {
                Some(String::from("an attribute built from a macro's fragment"))
            }
            TokenTree::Ident(ident) if word(ident) == "link" => {
                Some(String::from("a `link` attribute"))
            }
            TokenTree::Ident(ident) if word(ident) == "path" => match &tokens[index + 1..] {
                [TokenTree::Punct(equals), value, ..] if equals.as_char() == '=' => {
                    let named = value.to_string();
                    let allowed = place.is_tool && is_relative_rust_file(&named);
                    (!allowed).then(|| format!("`path = {named}` in an attribute"))
                }
                _ => None,
            },
            TokenTree::Group(group) => attribute_problem(group.stream(), place),
            _ => None,
        })
}

/// An identifier's word, without the `r#` of a raw identifier.
fn word(ident: &Ident) -> String {
    let text = ident.to_string();
    text.strip_prefix("r#").map(String::from).unwrap_or(text)
}

/// Whether the word between `before` and `after` declares or calls an item of the code's own,
/// as in `.include(`, `fn include`, `mod asm`, `let asm`, `let mut asm` or a field `asm: u8`.
/// Any other use of such a name is refused: rename the item.
fn names_a_local(before: &[TokenTree], after: &[TokenTree]) -> bool {
    let declares = match before {
        [.., TokenTree::Ident(again), TokenTree::Ident(last)] if last == "mut" => again == "let",
        [range @ .., TokenTree::Punct(punct)] if punct.as_char() == '.' => {
            !is_punct(range.last(), '.')
        }
        [.., TokenTree::Ident(last)] => last == "fn" || last == "mod" || last == "let",
        _ => false,
    };
    let is_field = matches!(after.first(),
        Some(TokenTree::Punct(colon)) if colon.as_char() == ':' && colon.spacing() == Spacing::Alone);
    declares || is_field
}

fn is_punct(token: Option<&TokenTree>, mark: char) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == mark)
}

/// Whether `token` is a bracket group holding `name = ...`, as an attribute would.
fn bracket_with_equals(token: Option<&TokenTree>) -> bool {
    let Some(TokenTree::Group(group)) = token else {
        return false;
    };
    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
    group.delimiter() == Delimiter::Bracket
        && inner
            .windows(2)
            .any(|pair| matches!(&pair[0], TokenTree::Ident(_)) && is_punct(Some(&pair[1]), '='))
}

/// Whether the tokens before a bracket group end in `#` or `#!`, making it an attribute.
fn attribute_mark(before: &[TokenTree]) -> bool {
    match before {
        [.., hash, bang] if is_punct(Some(bang), '!') => is_punct(Some(hash), '#'),
        [.., hash] => is_punct(Some(hash), '#'),
        [] => false,
    }
}

fn is_relative_rust_file(literal: &str) -> bool {
    let Some(path) = literal
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return false;
    };
    is_rust_file(path) && Path::new(path).is_relative()
}

/// The crates of every workspace, as cargo reads the manifests, that are not built from
/// tracked `.rs` files of their own, and the path dependencies outside the workspaces.
fn crate_problems(texts: &[(String, String)]) -> Result<Vec<String>> {
    let root = build::workspace();
    let tracked: BTreeSet<&str> = texts.iter().map(|(path, _)| path.as_str()).collect();
    let mut members = BTreeSet::new();
    let mut found = Vec::new();
    for workspace in WORKSPACES {
        for package in packages(&root.join(workspace))? {
            members.insert(package["name"].as_str().unwrap_or_default().to_owned());
            for target in package["targets"].as_array().into_iter().flatten() {
                let source = target["src_path"].as_str().unwrap_or_default();
                let file = Path::new(source)
                    .strip_prefix(&root)
                    .ok()
                    .map(|file| file.to_string_lossy().into_owned());
                let kinds: Vec<&str> = target["kind"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .collect();
                found.extend(target_problem(file.as_deref(), &kinds, &tracked, source));
            }
        }
    }
    for (path, text) in texts {
        if Path::new(path)
            .file_name()
            .is_some_and(|name| name == "Cargo.lock")
        {
            found.extend(
                local_crates(text)
                    .filter(|name| !members.contains(*name))
                    .map(|name| format!("{path}: path dependency `{name}` outside the workspaces")),
            );
        }
    }
    Ok(found)
}

/// The packages of the workspace at `directory`, as `cargo metadata` lists them.
fn packages(directory: &Path) -> Result<Vec<serde_json::Value>> {
    let output = build::cargo()
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
        ])
        .current_dir(directory)
        .output()?;
    if !output.status.success() {
        return Err(format!("cargo metadata in {} failed", directory.display()).into());
    }
    let mut metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    match metadata["packages"].take() {
        serde_json::Value::Array(packages) => Ok(packages),
        _ => Err("cargo metadata lists no packages".into()),
    }
}

/// The names of the packages of a lock file that come from no registry or repository, so
/// from a path.
fn local_crates(lock: &str) -> impl Iterator<Item = &str> {
    lock.split("[[package]]").skip(1).filter_map(|package| {
        let fields = || package.lines().map(str::trim);
        let name = fields().find_map(|line| line.strip_prefix("name = "))?;
        let sourced = fields().any(|line| line.starts_with("source = "));
        (!sourced).then(|| name.trim_matches('"'))
    })
}

fn target_problem(
    file: Option<&str>,
    kinds: &[&str],
    tracked: &BTreeSet<&str>,
    source: &str,
) -> Option<String> {
    let Some(file) = file.filter(|file| is_rust_file(file) && tracked.contains(file)) else {
        return Some(format!("crate target {source} is not a tracked `.rs` file"));
    };
    if kinds.contains(&"proc-macro") {
        Some(format!("{file}: a procedural macro"))
    } else if kinds.contains(&"custom-build") && !BUILD_SCRIPTS.contains(&file) {
        Some(format!("{file}: a build script not in `BUILD_SCRIPTS`"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(path: &str, text: &str) -> bool {
        !rust_problems(text, Place::of(path)).is_empty()
    }

    #[test]
    fn refuses_every_spelling_of_code_from_another_file() {
        for text in [
            "#[path = \"blob.bin\"]\nmod blob;\n",
            "#[path\n= \"blob.bin\"]\nmod blob;\n",
            "#[r#path = \"blob.bin\"]\nmod blob;\n",
            "#[path/**/= \"blob.bin\"]\nmod blob;\n",
            "#[cfg_attr(\n    all(),\n    path = \"x.bin\"\n)]\nmod arch;\n",
            "include!(\"code.bin\");\n",
            "include/**/!(\"code.bin\");\n",
            "core::include! { \"code.bin\" }\n",
            "use core::include as inc;\ninc!(\"code.bin\");\n",
            "macro_rules! m { ($i:ident) => { $i!(\"code.bin\"); } }\nm!(include);\n",
            "macro_rules! p { ($a:ident) => { #[$a = \"code.bin\"] mod b; } }\np!(path);\n",
            "macro_rules! p { ($a:ident) => { #[cfg_attr(all(), $a = \"b.bin\")] mod b; } }\n",
            "macro_rules! a { ($($a:tt)*) => { #[cfg_attr(all(), $($a)*)] mod b; } }\n",
            "macro_rules! m { ($h:tt, $k:ident, $v:literal) => { $h[$k = $v] mod b; } }\n",
            "core::arch::global_asm!(\".inc\\x62in \\\"payload.bin\\\"\");\n",
            "use core::arch::global_asm as g;\ng!(\"nop\");\n",
            "fn f() { let x = &mut include!(\"a.bin\"); }\n",
            "fn f() { let include = 1; let x = include; }\n",
            "#[unsafe(link_section = \".text\")]\nstatic CODE: [u8; 1] = [0xc3];\n",
        ] {
            assert!(refused("libs/a/src/lib.rs", text), "{text}");
        }
    }

    #[test]
    fn accepts_data_comments_strings_and_other_code() {
        for text in [
            "const KEY: &[u8] = include_bytes!(\"key.bin\");\n",
            "#![cfg_attr(docsrs, doc = include_str!(\"../README.md\"))]\n",
            "const FIXTURE: &str = include_str!(\"fixture.txt\");\n",
            "fn a() {} // include!(\"a.rs\")\n",
            "/// `#[path = \"a.bin\"]` hides code\nfn a() {}\n",
            "fn a() { let mut path = \"a\"; path = \"b\"; println!(\"{path}\", path = 1); }\n",
            "fn a(s: S) { s.include(1); foo_include!(1); }\nfn include() {}\n",
            "macro_rules! at { ($v:ident, $i:expr) => { $v[$i] } }\n",
            "fn f() { let asm = (include_bytes!(\"a.bin\")); }\n",
            "struct S { include: bool }\nmod asm;\n",
            "macro_rules! upto { ($v:ident, $n:expr) => { &$v[..=$n] } }\n",
        ] {
            assert!(!refused("libs/a/src/lib.rs", text), "{text}");
        }
    }

    #[test]
    fn assembly_belongs_to_the_architecture_layers() {
        let text = "core::arch::global_asm!(\"nop\");\n";
        assert!(!refused("core/src/arch/x86_64/entry.rs", text));
        assert!(refused("core/src/lib.rs", text));
    }

    #[test]
    fn tools_may_name_only_a_relative_rust_file() {
        assert!(!refused(
            "loom/src/lib.rs",
            "#[path = \"../a.rs\"]\nmod a;\n"
        ));
        assert!(refused(
            "loom/src/lib.rs",
            "#[path = \"../a.bin\"]\nmod a;\n"
        ));
        assert!(refused(
            "loom/src/lib.rs",
            "#[path = \"/opt/a.rs\"]\nmod a;\n"
        ));
        assert!(refused("xtask/src/a.rs", "include!(\"a.rs\");\n"));
        assert!(refused(
            "libs/a/src/lib.rs",
            "#[path = \"../a.rs\"]\nmod a;\n"
        ));
    }

    #[test]
    fn refuses_targets_that_are_not_tracked_rust_files() {
        let tracked = BTreeSet::from(["a/src/lib.rs", "a/build.rs", "core/build.rs"]);
        let problem = |file, kinds| target_problem(file, kinds, &tracked, "x").is_some();
        assert!(problem(Some("a/src/lib.txt"), &["lib"]));
        assert!(problem(Some("a/src/gen.rs"), &["lib"]));
        assert!(problem(None, &["lib"]));
        assert!(problem(Some("a/src/lib.rs"), &["proc-macro"]));
        assert!(problem(Some("a/build.rs"), &["custom-build"]));
        assert!(!problem(Some("core/build.rs"), &["custom-build"]));
        assert!(!problem(Some("a/src/lib.rs"), &["lib"]));
    }

    #[test]
    fn an_assembler_or_a_linker_that_reads_a_file_is_refused() {
        let arch = "core/src/arch/x86_64/entry.rs";
        for texts in [
            r#"".include \"b.s\"""#,
            r#"".INCBIN \"b\"""#,
            r#""\x2einc\u{62}in \"b\"""#,
            r#"concat!(".inc", "bin \"b\"")"#,
            r#"concat!(".", stringify!(incbin), " \"b\"")"#,
            r#"include_str!("payload.rs")"#,
            r#"".section .deplibs, \"MS\"""#,
            r#"".macro a b", ".inc\\b \"b\"", ".endm""#,
        ] {
            let text = format!("fn a() {{ asm!({texts}) }}");
            assert_eq!(rust_problems(&text, Place::of(arch)).len(), 1, "{text}");
        }
        assert!(rust_problems("asm!(\".Lskip\\\\@:\")", Place::of(arch)).is_empty());
        let elsewhere = Place::of("libs/a/src/lib.rs");
        for text in [
            "macro_rules! a { () => { \".incbin 'b'\" } }",
            "fn a() { for _ in 0..asm!(\"nop\") {} }",
            "#[link(name = \":../b.a\")] extern \"C\" {}",
        ] {
            assert_eq!(rust_problems(text, elsewhere).len(), 1, "{text}");
        }
        assert_eq!(file_problems("core/linker.ld", "INPUT(a.o)"), ["INPUT"]);
        let plain = "/// Uses no `.include` line.\nfn inc(binding: u8) {}\n\
                     const A: (&str, &str) = (\"The key.\", include_str!(\"a.txt\"));\n";
        assert!(rust_problems(plain, elsewhere).is_empty());
        let problems = |script| linker_problems(script).collect::<Vec<_>>();
        assert_eq!(problems("SECTIONS { INCLUDE a.ld }"), ["INCLUDE"]);
        assert_eq!(problems("INPUT(a.o)\nGROUP(b.a)"), ["INPUT", "GROUP"]);
        assert!(problems("SECTIONS { .text : { *(.INCLUDED_IN) } }").is_empty());
    }

    #[test]
    fn a_cargo_configuration_adds_no_file() {
        let refused = |config| cargo_problems(config).count() == 1;
        for line in [
            "rustflags = [\"-C\", \"link-arg=e.o\"]",
            "rustflags = ['-Clink-arg=e.o']",
            "rustflags = \"-L there\"",
            "rustflags = [\"-C\", \"\\u006cink-arg=e.o\"]",
            "rustflags = [\"@flags\"]",
            "rustflags = \" -L there\"",
            "[source.crates-io]",
            "linker = \"ld\"",
            "rustc-wrapper = \"a\"",
            "include = [\"other.toml\"]",
        ] {
            assert!(refused(line), "{line}");
        }
        assert!(!refused(
            "# links\nrustflags = [\"-C\", \"code-model=kernel\"]"
        ));
        assert!(!file_problems("user/.cargo/config", "linker = 'a'").is_empty());
        assert!(!file_problems(".cargo/config.toml", "linker = 'a'").is_empty());
    }

    #[test]
    fn a_lock_names_its_path_dependencies() {
        let lock = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n\
                    [[package]]\nname = \"b\"\nversion = \"1.0.0\"\n\
                    source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(local_crates(lock).collect::<Vec<_>>(), ["a"]);
    }

    #[test]
    fn the_tree_takes_no_code_from_another_file() -> Result {
        check(&crate::tracked::texts(&build::workspace())?)
    }
}
