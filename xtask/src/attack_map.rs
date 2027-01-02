//! Every production source file of the system says, in its own `//! Attack:`
//! line ([`ATTACK`]), how it is attacked: the fuzz targets, mutant globs,
//! power-cut tests, loom tests or Kani proofs that throw hostile input at it,
//! or why nothing from outside reaches it, or the queued work that will attack
//! it. Every on-disk format in `docs/naming.md` names its fuzz target in
//! [`formats`]. A file or a format
//! without an answer fails `ci-fast`, and so does an answer whose attack is
//! gone. A file that answers the requests of a protocol names a fuzz target, since
//! one message that ends a shared service ends it for all its clients.
//!
//! Only the files and formats in [`STARTING_PENDING`] may wait for their
//! attack: anything new comes with one, and the list only shrinks. The check
//! sees a file that waits without being on the list; review refuses a name
//! added to it. Test and proof modules are left out only when their parent
//! declares them under `cfg(test)` or `cfg(kani)`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::{Result, guarantees, power_cuts, size};

const NAMING: &str = "docs/naming.md";
const MUTANTS: &str = ".cargo/mutants.toml";
const ROOTS: &[&str] = &[
    "boot/src",
    "core/src",
    "kernel/src",
    "libs/adkos/src",
    "user/src",
];
const LIBS: &str = "libs";
/// Crates whose tests may attack code of another crate.
const SHARED_TEST_CRATES: &[&str] = &["fuzz", "loom"];
/// Names whose use shows that a file reads what another program, a disk or
/// a device wrote.
const OUTSIDE_INPUT: &[&str] = &[
    "adkos_wire",
    "adkos_serve",
    "adkos_protocols",
    "adkos_fs",
    "adkos_vault",
    "adkos_gpt",
    "adkos_hid",
    "Registers::map",
    "Dma::allocate",
    "virtio::",
    "adkos_iommu",
];
/// The queues whose rows may own a pending attack.
const QUEUES: &[&str] = &["COB-", "AUD-", "LF-", "PRE-", "FR-"];

/// How a file or a format meets hostile input.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    /// The attacks: `fuzz <target>`, `mutants <glob>` or `<file>::<test>`.
    Attacked(Vec<String>),
    /// Why nothing from outside the trusted code reaches it.
    NoOutsideInput(String),
    /// The row of the work queue that will attack it, and how.
    Pending(String, String),
}

use Answer::{Attacked, NoOutsideInput, Pending};

/// How each source file starts its answer, in its own module documentation:
///
/// - ``//! Attack: `fuzz <target>`, `<file>::<test>` `` for the attacks;
/// - `//! Attack: none, <why nothing from outside reaches it>`;
/// - `//! Attack: pending <row>, <how it will be attacked>`.
///
/// The answer may go on over the following doc lines, up to a blank one.
/// Keeping it in the file means that a new file brings its answer and a
/// removed one takes it away, with no shared list to edit.
const ATTACK: &str = "//! Attack:";

/// The answer `source` writes in its leading comments and attributes,
/// `None` if it writes none there, or why it cannot be read.
fn written_answer(source: &str) -> std::result::Result<Option<Answer>, String> {
    let lines: Vec<&str> = source
        .lines()
        .map(str::trim)
        .take_while(|line| line.is_empty() || line.starts_with("//") || line.starts_with("#!"))
        .collect();
    let mut starts = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.starts_with(ATTACK));
    let Some((first, line)) = starts.next() else {
        return Ok(None);
    };
    if starts.next().is_some() {
        return Err(format!("has two `{ATTACK}` lines"));
    }
    let mut text = line[ATTACK.len()..].trim().to_owned();
    for more in lines[first + 1..]
        .iter()
        .map_while(|line| line.strip_prefix("//! "))
    {
        text.push(' ');
        text.push_str(more.trim());
    }
    parse_answer(text.trim()).map(Some)
}

/// An answer from the text after `Attack:`.
fn parse_answer(text: &str) -> std::result::Result<Answer, String> {
    if let Some(reason) = text.strip_prefix("none, ") {
        return Ok(NoOutsideInput(reason.to_owned()));
    }
    if let Some(rest) = text.strip_prefix("pending ") {
        let (row, plan) = rest
            .split_once(", ")
            .ok_or_else(|| format!("`{text}` needs a row and a plan"))?;
        return Ok(Pending(row.to_owned(), plan.to_owned()));
    }
    let pieces: Vec<&str> = text.split('`').collect();
    let attacks: Vec<String> = pieces
        .iter()
        .skip(1)
        .step_by(2)
        .map(|attack| (*attack).to_owned())
        .collect();
    let joints_are_commas = pieces.iter().step_by(2).enumerate().all(|(index, joint)| {
        let outer = index == 0 || index == pieces.len() / 2;
        if outer {
            joint.is_empty()
        } else {
            *joint == ", "
        }
    });
    if pieces.len().is_multiple_of(2) || !joints_are_commas {
        return Err(format!(
            "cannot read `{text}`: write `none, <why>`, `pending <row>, <how>` or attacks in backticks separated by commas"
        ));
    }
    Ok(Attacked(attacks))
}

fn attacked(attacks: &[&str]) -> Answer {
    Attacked(attacks.iter().map(|attack| (*attack).to_owned()).collect())
}

fn pending(row: &str, plan: &str) -> Answer {
    Pending(row.to_owned(), plan.to_owned())
}

/// One answer for each format in `docs/naming.md`: a fuzz target that reads
/// it, why the system never reads it, or the row that will fuzz it.
fn formats() -> Vec<(&'static str, Answer)> {
    let release = || pending("COB-4", "fuzz the boot handoff and the release index");
    let vault = || attacked(&["fuzz volume_header"]);
    vec![
        ("adkfs", attacked(&["fuzz fs_v7_structures", "fuzz fs_v7_volume"])),
        ("GPT", attacked(&["fuzz gpt_table"])),
        ("adkos-crypt5", vault()),
        ("adkos-keys-2", release()),
        ("adkos-boot-3", release()),
        ("adkos-slot-2", release()),
        ("adkos-program-1", release()),
        (
            "adkos-signed-1",
            NoOutsideInput(
                "planned; no code reads it yet, and its reader lands with its fuzz target".to_owned(),
            ),
        ),
        ("adkos-phrase-1", attacked(&["fuzz sealed_phrase"])),
        (
            "adkos-report-1",
            NoOutsideInput(
                "written by the test mode for people; only `cargo xtask report` reads it, on a developer's machine".to_owned(),
            ),
        ),
        ("adkos-crypt", vault()),
        ("adkos-crypt2", vault()),
        ("adkos-crypt3", vault()),
        ("adkos-crypt4", vault()),
    ]
}

/// The files and formats that were waiting for an attack when this map
/// began. Nothing joins it; an entry leaves when its attack lands.
const STARTING_PENDING: &[&str] = &[
    "adkos-boot-3",
    "adkos-keys-2",
    "adkos-program-1",
    "adkos-slot-2",
    "boot/src/enrol.rs",
    "boot/src/handoff.rs",
    "boot/src/iommu.rs",
    "boot/src/main.rs",
    "boot/src/release.rs",
    "boot/src/slots.rs",
    "boot/src/uefi.rs",
    "boot/src/usb.rs",
    "core/src/arch/x86_64/interrupts.rs",
    "core/src/arch/x86_64/ioapic.rs",
    "core/src/arch/x86_64/iommu.rs",
    "core/src/arch/x86_64/mod.rs",
    "core/src/arch/x86_64/user.rs",
    "core/src/iommu.rs",
    "core/src/pc.rs",
    "core/src/pci.rs",
    "core/src/user.rs",
    "kernel/src/lib.rs",
    "kernel/src/topology.rs",
    "libs/adkos/src/app.rs",
    "libs/adkos/src/input.rs",
    "libs/adkos/src/lib.rs",
    "libs/adkos/src/protocol.rs",
    "libs/adkos/src/screen.rs",
    "libs/adkos/src/socket.rs",
    "libs/console/src/editor.rs",
    "libs/console/src/lib.rs",
    "libs/crypto/src/blake2b.rs",
    "libs/crypto/src/lib.rs",
    "libs/crypto/src/p256.rs",
    "libs/crypto/src/sha256.rs",
    "libs/gpt/src/installed.rs",
    "libs/iommu/src/amd.rs",
    "libs/iommu/src/amd/format.rs",
    "libs/iommu/src/entry.rs",
    "libs/iommu/src/faults.rs",
    "libs/iommu/src/lib.rs",
    "libs/protocols/src/block.rs",
    "libs/protocols/src/device.rs",
    "libs/protocols/src/input.rs",
    "libs/protocols/src/install.rs",
    "libs/protocols/src/lane.rs",
    "libs/protocols/src/process.rs",
    "libs/protocols/src/screen.rs",
    "libs/protocols/src/socket.rs",
    "libs/protocols/src/volume.rs",
    "libs/shell/src/lib.rs",
    "libs/sign/src/ed25519.rs",
    "libs/sign/src/lib.rs",
    "libs/sign/src/mldsa.rs",
    "libs/sign/src/sha512.rs",
    "libs/sign/src/slhdsa.rs",
    "libs/tpm/src/probe.rs",
    "user/src/account.rs",
    "user/src/bin/ahci.rs",
    "user/src/bin/block.rs",
    "user/src/bin/display.rs",
    "user/src/bin/echo.rs",
    "user/src/bin/fault.rs",
    "user/src/bin/fetch.rs",
    "user/src/bin/files.rs",
    "user/src/bin/hello.rs",
    "user/src/bin/input.rs",
    "user/src/bin/install.rs",
    "user/src/bin/net.rs",
    "user/src/bin/nvme.rs",
    "user/src/bin/ping.rs",
    "user/src/bin/pong.rs",
    "user/src/bin/selftest.rs",
    "user/src/bin/shout.rs",
    "user/src/bin/stress.rs",
    "user/src/bin/xhci.rs",
    "user/src/block.rs",
    "user/src/install.rs",
    "user/src/report.rs",
    "user/src/tpm.rs",
    "user/src/virtio.rs",
];

/// Where the IDL generates the code that reads what a client asks.
const GENERATED: &str = "libs/protocols/src/";
/// The servers that no fuzz target runs yet, in the debt entry
/// `volume-requests-not-fuzzed`. Nothing joins it.
const NOT_FUZZED: &[&str] = &[
    "user/src/volume_desk.rs",
    "user/src/volume_desk/settling.rs",
];

/// Whether `source` reads what a client asks, with the code the IDL
/// generates, however it names a request.
fn serves(source: &str) -> bool {
    let source = source.replace("::<'_>", "");
    let mut words = source.split_whitespace();
    let mut names = vec!["Request"];
    while let Some(word) = words.next() {
        if word.ends_with("Request") && words.next() == Some("as") {
            names.extend(
                words
                    .next()
                    .map(|name| name.trim_end_matches([',', ';', '}'])),
            );
        }
    }
    let squeezed: String = source.split_whitespace().collect();
    let is_read = |name| squeezed.contains(&format!("{name}::decode"));
    let mut typed = squeezed.split("decode::<").skip(1);
    names.into_iter().any(is_read)
        || typed.any(|rest| {
            rest.split('>')
                .next()
                .is_some_and(|of| of.contains("Request"))
        })
}

/// Whether the fuzz target `name` builds messages of a protocol.
fn sends_requests(workspace: &Path, name: &str) -> bool {
    let target = workspace.join(format!("fuzz/fuzz_targets/{name}.rs"));
    std::fs::read_to_string(target).is_ok_and(|source| source.contains("adkos_protocols::"))
}

/// A server that a client's message could end, for all its other clients,
/// with no fuzz target that sends it any; or a name of `not_fuzzed` that has
/// one now, or serves nothing.
fn server_problems(
    sources: &[(String, String)],
    not_fuzzed: &[&str],
    sends_requests: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let is_fuzzed = |source: &str| match written_answer(source) {
        Ok(Some(Attacked(attacks))) => attacks
            .iter()
            .filter_map(|attack| attack.strip_prefix("fuzz "))
            .any(sends_requests),
        // Those that wait are on a list of their own, and the rest already fail.
        _ => true,
    };
    let unfuzzed: Vec<&str> = sources
        .iter()
        .filter(|(path, source)| !path.starts_with(GENERATED) && serves(source))
        .filter(|(_, source)| !is_fuzzed(source))
        .map(|(path, _)| path.as_str())
        .collect();
    let new = unfuzzed.iter().filter(|path| !not_fuzzed.contains(path));
    let gone = not_fuzzed.iter().filter(|path| !unfuzzed.contains(path));
    new.map(|path| format!("{path} answers requests: name the `fuzz` target that sends it any"))
        .chain(
            gone.map(|path| {
                format!("{path} is fuzzed or serves nothing: remove it from NOT_FUZZED")
            }),
        )
        .collect()
}

/// What the checks read from the repository.
struct Tree {
    /// Each production source file, relative to the workspace, with its text.
    sources: Vec<(String, String)>,
    /// The formats `docs/naming.md` lists.
    formats: Vec<String>,
    /// The `examine_globs` of `.cargo/mutants.toml` that no `exclude_globs`
    /// of it turns off.
    mutant_globs: Vec<String>,
}

pub fn check(workspace: &Path) -> Result {
    let tree = Tree::read(workspace)?;
    let exists =
        |path: &str, attack: &str| attack_exists(workspace, &tree.mutant_globs, path, attack);
    let mut problems = problems(&tree, &formats(), STARTING_PENDING, &exists);
    problems.extend(server_problems(&tree.sources, NOT_FUZZED, &|name| {
        sends_requests(workspace, name)
    }));
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n").into())
    }
}

/// Code lines per answer, the share that is attacked, and what each queue
/// row still owes, so that the nightly report shows each row's gap shrink.
pub fn report(workspace: &Path) -> Result {
    let tree = Tree::read(workspace)?;
    let (mut attacked, mut closed) = (0, 0);
    for (_, source) in &tree.sources {
        let lines = size::code_lines(source);
        match written_answer(source) {
            Ok(Some(Attacked(_))) => attacked += lines,
            Ok(Some(NoOutsideInput(_))) => closed += lines,
            Ok(Some(Pending(..)) | None) | Err(_) => {}
        }
    }
    let rows = pending_by_row(&tree.sources);
    let pending: usize = rows.values().map(|gap| gap.lines).sum();
    let exposed = attacked + pending;
    println!("attacked          {attacked:>6} lines");
    println!("no outside input  {closed:>6} lines");
    println!("pending           {pending:>6} lines");
    println!(
        "attacked share    {:>5.1} % of the code that reads outside input",
        percent(attacked, exposed)
    );
    println!("pending by row:");
    for (row, gap) in rows {
        println!("  {row:<20}{:>4} files {:>6} lines", gap.files, gap.lines);
    }
    Ok(())
}

/// Where files that state no queue row are counted.
const NO_READABLE_ANSWER: &str = "no readable answer";

/// What one queue row still owes: the files that wait for its attack and
/// their code lines.
#[derive(Debug, Default, PartialEq, Eq)]
struct Gap {
    files: usize,
    lines: usize,
}

/// The gap of each row that `sources` name in a pending answer, by row; a
/// file with no answer, or with one that cannot be read, counts under
/// `no readable answer`.
fn pending_by_row(sources: &[(String, String)]) -> BTreeMap<String, Gap> {
    let mut rows = BTreeMap::<String, Gap>::new();
    for (_, source) in sources {
        let row = match written_answer(source) {
            Ok(Some(Pending(row, _))) => row,
            Ok(None) | Err(_) => NO_READABLE_ANSWER.to_owned(),
            Ok(Some(Attacked(_) | NoOutsideInput(_))) => continue,
        };
        let gap = rows.entry(row).or_default();
        gap.files += 1;
        gap.lines += size::code_lines(source);
    }
    rows
}

#[expect(
    clippy::cast_precision_loss,
    reason = "line counts stay far below 2^52"
)]
fn percent(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        100.0
    } else {
        part as f64 * 100.0 / whole as f64
    }
}

impl Tree {
    fn read(workspace: &Path) -> Result<Self> {
        let mut sources = Vec::new();
        for root in source_roots(workspace)? {
            for path in size::rust_files(&workspace.join(&root))? {
                let relative = path.strip_prefix(workspace)?;
                let name = relative.to_string_lossy().replace('\\', "/");
                sources.push((name, fs::read_to_string(&path)?));
            }
        }
        let gated = gated_modules(&sources);
        sources.retain(|(path, _)| !is_gated(&gated, path));
        sources.sort();
        let naming = fs::read_to_string(workspace.join(NAMING))?;
        let mutants = fs::read_to_string(workspace.join(MUTANTS))?;
        Ok(Self {
            sources,
            formats: power_cuts::listed_formats(&naming)
                .into_iter()
                .map(String::from)
                .collect(),
            mutant_globs: mutant_globs(&mutants),
        })
    }
}

/// `boot`, `core`, `kernel` and `user` sources, and each library's.
fn source_roots(workspace: &Path) -> Result<Vec<String>> {
    let mut roots: Vec<String> = ROOTS.iter().map(|root| (*root).to_owned()).collect();
    for entry in fs::read_dir(workspace.join(LIBS))? {
        let entry = entry?;
        if entry.path().join("src").is_dir() {
            roots.push(format!(
                "{LIBS}/{}/src",
                entry.file_name().to_string_lossy()
            ));
        }
    }
    Ok(roots)
}

/// The module paths, such as `libs/fs/src/props`, that their parent
/// declares only for tests or Kani proofs. Only a declaration at the start
/// of a line outside block comments counts, with its gate among the whole
/// attribute lines just above, and a name also declared without a gate is
/// not gated.
fn gated_modules(sources: &[(String, String)]) -> Vec<String> {
    let mut gated = Vec::new();
    for (path, source) in sources {
        let lines = top_level_lines(source);
        let mut ungated = Vec::new();
        let mut found = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let Some(name) = declared_module(line) else {
                continue;
            };
            let mut attributes = lines[..index]
                .iter()
                .rev()
                .take_while(|line| line.starts_with("#[") && line.ends_with(']'));
            if attributes.any(|attribute| is_test_gate(attribute)) {
                found.push(name);
            } else {
                ungated.push(name);
            }
        }
        let directory = module_directory(path);
        found.retain(|name| !ungated.contains(name));
        gated.extend(found.into_iter().map(|name| format!("{directory}/{name}")));
    }
    gated
}

/// The lines of `source`, with those outside block comments that start
/// indented, inside an inline module or another item, left blank.
fn top_level_lines(source: &str) -> Vec<&str> {
    let mut in_comment = false;
    source
        .lines()
        .map(|line| {
            let starts_comment = line.trim_start().starts_with("/*");
            let shown = !in_comment && !starts_comment && !line.starts_with(char::is_whitespace);
            if starts_comment || in_comment {
                in_comment = !line.contains("*/");
            }
            if shown { line.trim_end() } else { "" }
        })
        .collect()
}

/// `name` in `mod name;` or `mod name {`, public or not.
fn declared_module(line: &str) -> Option<&str> {
    let (visibility, rest) = line.split_once("mod ")?;
    let is_visibility = matches!(visibility, "" | "pub " | "pub(crate) " | "pub(super) ");
    let rest = is_visibility.then_some(rest)?;
    let name = rest.trim_end_matches([';', '{']).trim();
    (rest.ends_with(';') || rest.ends_with('{')).then_some(name)
}

/// `#[cfg(test)]` or `#[cfg(kani)]` exactly: a condition that merely names
/// `test`, such as `any(test, feature = "x")`, can still build the module
/// into the base.
fn is_test_gate(attribute: &str) -> bool {
    matches!(attribute, "#[cfg(test)]" | "#[cfg(kani)]")
}

/// Where the children of the module in `path` live: beside `lib.rs`,
/// `main.rs` and `mod.rs`, and under `name/` for `name.rs`.
fn module_directory(path: &str) -> &str {
    let (directory, file) = path.rsplit_once('/').unwrap_or(("", path));
    if matches!(file, "lib.rs" | "main.rs" | "mod.rs") {
        directory
    } else {
        path.trim_end_matches(".rs")
    }
}

/// Whether `path`, or a module it is inside, is a gated module.
fn is_gated(gated: &[String], path: &str) -> bool {
    let module = path.trim_end_matches(".rs");
    gated.iter().any(|gate| {
        module == gate
            || module
                .strip_prefix(gate.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// The globs `cargo mutants` examines: it leaves out what `exclude_globs`
/// covers, even when `examine_globs` names it.
fn mutant_globs(mutants: &str) -> Vec<String> {
    let excluded = quoted_list(mutants, "exclude_globs = ");
    let covers = |excluded: &str, glob: &str| match excluded.strip_suffix("**") {
        Some(directory) => glob.starts_with(directory),
        None => glob == excluded,
    };
    let mut examined = quoted_list(mutants, "examine_globs = ");
    examined.retain(|glob| !excluded.iter().any(|excluded| covers(excluded, glob)));
    examined
}

/// The quoted entries of the list that `start` opens.
pub fn quoted_list(mutants: &str, start: &str) -> Vec<String> {
    let Some((_, rest)) = mutants.split_once(start) else {
        return Vec::new();
    };
    let list = rest.split_once(']').map_or(rest, |(list, _)| list);
    list.split('"')
        .skip(1)
        .step_by(2)
        .map(String::from)
        .collect()
}

/// Whether `attack` names a fuzz target, a mutant glob that examines `path`,
/// or a test of the same crate, outside its plain unit tests, that exists.
fn attack_exists(workspace: &Path, mutant_globs: &[String], path: &str, attack: &str) -> bool {
    if let Some(glob) = attack.strip_prefix("mutants ") {
        return mutant_globs.iter().any(|listed| listed == glob) && glob_matches(glob, path);
    }
    let fits = match attack.split_once("::") {
        _ if attack.starts_with("fuzz ") => true,
        Some((file, _)) => {
            let crate_of_test = crate_of(file);
            SHARED_TEST_CRATES.contains(&crate_of_test)
                || crate_of_test == crate_of(path) && !file.ends_with("/tests.rs")
        }
        None => false,
    };
    fits && guarantees::test_problem(workspace, attack).is_none()
}

/// A glob of `.cargo/mutants.toml`: a whole path, or a directory and `*.rs`.
pub fn glob_matches(glob: &str, path: &str) -> bool {
    match glob.strip_suffix("/*.rs") {
        Some(directory) => path
            .rsplit_once('/')
            .is_some_and(|(parent, _)| parent == directory),
        None => glob == path,
    }
}

/// `libs/fs` for a library's file, `kernel` for the others.
fn crate_of(path: &str) -> &str {
    let mut parts = path.splitn(3, '/');
    let first = parts.next().unwrap_or_default();
    match (first, parts.next()) {
        (LIBS, Some(library)) => &path[..LIBS.len() + 1 + library.len()],
        _ => first,
    }
}

/// Every way the tree and the answers disagree.
fn problems(
    tree: &Tree,
    formats: &[(&str, Answer)],
    starting_pending: &[&str],
    exists: &dyn Fn(&str, &str) -> bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut answers: Vec<(&str, Answer)> = Vec::new();
    for (path, source) in &tree.sources {
        match written_answer(source) {
            Err(why) => problems.push(format!("{path}: {why}")),
            Ok(None) => problems.push(format!(
                "{path} has no `{ATTACK}` line: name its attack, or why nothing from outside reaches it"
            )),
            Ok(Some(answer)) => {
                if matches!(answer, NoOutsideInput(_))
                    && let Some(marker) = OUTSIDE_INPUT.iter().find(|marker| source.contains(*marker))
                {
                    problems.push(format!("{path} uses `{marker}`, so it reads outside input"));
                }
                answers.push((path, answer));
            }
        }
    }
    let mut names: Vec<&str> = formats.iter().map(|(name, _)| *name).collect();
    names.sort_unstable();
    for pair in names.windows(2).filter(|pair| pair[0] == pair[1]) {
        problems.push(format!("{} has two rows", pair[0]));
    }
    for name in &tree.formats {
        if !formats.iter().any(|(format, _)| format == name) {
            problems.push(format!(
                "`{name}` in {NAMING} has no fuzz target or reason in xtask/src/attack_map.rs"
            ));
        }
    }
    for (format, _) in formats {
        if !tree.formats.iter().any(|name| name == format) {
            problems.push(format!("`{format}` is not listed in {NAMING}"));
        }
    }
    for (format, answer) in formats {
        if let Attacked(attacks) = answer
            && let Some(other) = attacks.iter().find(|attack| !attack.starts_with("fuzz "))
        {
            problems.push(format!("`{format}` needs a fuzz target, not `{other}`"));
        }
    }
    answers.extend(formats.iter().cloned());
    for (name, answer) in &answers {
        problems.extend(answer_problems(name, answer, starting_pending, exists));
    }
    for name in starting_pending {
        let still = answers
            .iter()
            .any(|(entry, answer)| entry == name && matches!(answer, Pending(..)));
        if !still {
            problems.push(format!(
                "{name} is no longer pending: remove it from STARTING_PENDING"
            ));
        }
    }
    problems
}

fn answer_problems(
    name: &str,
    answer: &Answer,
    starting_pending: &[&str],
    exists: &dyn Fn(&str, &str) -> bool,
) -> Vec<String> {
    match answer {
        Attacked(attacks) if attacks.is_empty() => vec![format!("{name} is attacked by nothing")],
        Attacked(attacks) => attacks
            .iter()
            .filter(|attack| !exists(name, attack))
            .map(|attack| format!("{name}: no such attack: `{attack}`"))
            .collect(),
        NoOutsideInput(reason) if reason.split_whitespace().count() < 3 => {
            vec![format!("{name} needs a reason, not `{reason}`")]
        }
        Pending(row, _) if !is_row(row) => vec![format!("{name}: `{row}` is not a queued row")],
        Pending(_, plan) if plan.split_whitespace().count() < 3 => {
            vec![format!(
                "{name} needs to say how it will be attacked, not `{plan}`"
            )]
        }
        Pending(..) if !starting_pending.contains(&name) => vec![format!(
            "{name} cannot wait for its attack: only the starting list may, so it lands with a fuzz target, mutants or a proof"
        )],
        NoOutsideInput(_) | Pending(..) => Vec::new(),
    }
}

/// `COB-2`, `LF-11` and the like.
fn is_row(row: &str) -> bool {
    QUEUES.iter().any(|prefix| {
        row.strip_prefix(prefix).is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(sources: &[(&str, &str)], formats: &[&str]) -> Tree {
        Tree {
            sources: sources
                .iter()
                .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
                .collect(),
            formats: formats.iter().map(|format| (*format).to_owned()).collect(),
            mutant_globs: Vec::new(),
        }
    }

    fn only_fuzz_a(_: &str, attack: &str) -> bool {
        attack == "fuzz a"
    }

    #[test]
    fn a_matching_tree_has_no_problems() {
        let tree = tree(
            &[
                ("libs/a/src/lib.rs", "//! Attack: `fuzz a`\nuse adkos_wire;"),
                (
                    "libs/a/src/b.rs",
                    "//! Parses.\n//!\n//! Attack: pending COB-2, fuzz the\n//! disk answers\n",
                ),
            ],
            &["fmt-1"],
        );
        let formats = [("fmt-1", attacked(&["fuzz a"]))];
        let problems = problems(&tree, &formats, &["libs/a/src/b.rs"], &only_fuzz_a);
        assert_eq!(problems, Vec::<String>::new());
    }

    #[test]
    fn pending_files_are_counted_under_their_row() {
        let sources: Vec<(String, String)> = [
            ("a.rs", "//! Attack: pending COB-2, fuzz it\nfn a() {}\n"),
            (
                "b.rs",
                "//! Attack: pending COB-2, fuzz it\nfn b() {}\nfn c() {}\n",
            ),
            ("c.rs", "//! Attack: pending PRE-2, generated\nfn d() {}\n"),
            ("d.rs", "//! Attack: `fuzz a`\nfn e() {}\n"),
            ("e.rs", "//! Attack: none, reads nothing\nfn f() {}\n"),
            ("f.rs", "fn g() {}\n"),
            ("g.rs", "//! Attack: pending COB-2\nfn h() {}\n"),
        ]
        .iter()
        .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
        .collect();
        let gap = |files, lines| Gap { files, lines };
        let expected = BTreeMap::from([
            ("COB-2".to_owned(), gap(2, 3)),
            ("PRE-2".to_owned(), gap(1, 1)),
            (NO_READABLE_ANSWER.to_owned(), gap(2, 2)),
        ]);
        assert_eq!(pending_by_row(&sources), expected);
    }

    #[test]
    fn answers_are_read_from_the_module_documentation() {
        let read = |source: &str| written_answer(source);
        assert_eq!(
            read("//! Attack: `fuzz a`, `b.rs::c`\n"),
            Ok(Some(attacked(&["fuzz a", "b.rs::c"])))
        );
        assert_eq!(
            read("//! Attack: `fuzz a`,\n//! `mutants b/*.rs`\n//!\n//! More.\n"),
            Ok(Some(attacked(&["fuzz a", "mutants b/*.rs"])))
        );
        assert_eq!(
            read("//! Attack: none, counts its own\n//! ticks only\n"),
            Ok(Some(NoOutsideInput("counts its own ticks only".to_owned())))
        );
        assert_eq!(
            read("//! Attack: pending LF-9, test programs leave\n"),
            Ok(Some(pending("LF-9", "test programs leave")))
        );
        assert_eq!(
            read("//! Attack:\n//! `fuzz a`\n"),
            Ok(Some(attacked(&["fuzz a"])))
        );
        assert_eq!(read("//! Other docs.\nfn a() {}\n"), Ok(None));
        assert_eq!(
            read("fn a() {}\nmod b {\n    //! Attack: `fuzz a`\n}\n"),
            Ok(None)
        );
    }

    #[test]
    fn unreadable_answers_fail() {
        for source in [
            "//! Attack: fuzz a\n",
            "//! Attack: `fuzz a` `fuzz b`\n",
            "//! Attack: `fuzz a`, and more\n",
            "//! Attack: `fuzz a\n",
            "//! Attack: pending LF-9\n",
            "//! Attack: `fuzz a`\n//! Attack: `fuzz a`\n",
        ] {
            assert!(written_answer(source).is_err(), "{source}");
        }
    }

    #[test]
    fn a_server_that_no_fuzz_target_sends_requests_fails() {
        let serves = "\nfn serve() { echo::Request::decode(header) }\n";
        let answering = |attack: &str| format!("//! Attack: {attack}\n{serves}");
        let told = |path: &str, source: String, not_fuzzed: &[&str]| {
            server_problems(&[(path.to_owned(), source)], not_fuzzed, &|name| {
                name == "a"
            })
        };
        let mutants = "`mutants user/src/a.rs`";
        let path = "user/src/a.rs";
        assert_eq!(told(path, answering(mutants), &[]).len(), 1);
        assert!(told(path, answering(mutants), &[path]).is_empty());
        let fuzzed = format!("{mutants}, `fuzz a`");
        assert!(told(path, answering(&fuzzed), &[]).is_empty());
        assert_eq!(told(path, answering(&fuzzed), &[path]).len(), 1);
        assert!(told(path, answering("pending LF-9, it goes"), &[]).is_empty());
        assert!(told("libs/protocols/src/a.rs", answering(mutants), &[]).is_empty());
        let client = format!("//! Attack: {mutants}\n");
        assert!(told(path, client, &[]).is_empty());
        let rings = answering(&format!("{mutants}, `fuzz rings`"));
        assert_eq!(told(path, rings, &[]).len(), 1);
    }

    #[test]
    fn a_server_is_one_however_it_names_a_request() {
        for source in [
            "echo::Request::decode(header)",
            "use echo::Request as Asked; Asked::decode(header)",
            "use echo::{Kind, Request as Asked}; Asked::decode(header)",
            "Request::<'_>::decode(header)",
            "let read = Request::decode;",
            "wire::decode::<UnlockRequest>(body)",
            "wire::decode::<UnlockRequest<'_>>(body)",
            "Request::\n    decode(header)",
        ] {
            assert!(serves(source), "{source}");
        }
        for source in [
            "Header::decode(bytes); Request::Get(get).encode(1)",
            "use echo::Request as Call; Response::decode(header); Call::Get(get)",
            "wire::decode::<GetResponse>(body)",
        ] {
            assert!(!serves(source), "{source}");
        }
    }

    #[test]
    fn a_file_without_an_answer_fails() {
        let tree = tree(&[("libs/a/src/new.rs", "")], &[]);
        let problems = problems(&tree, &[], &[], &only_fuzz_a);
        assert!(problems[0].starts_with("libs/a/src/new.rs has no `//! Attack:` line"));
    }

    #[test]
    fn a_file_that_imports_the_wire_format_reads_outside_input() {
        let tree = tree(
            &[(
                "user/src/a.rs",
                "//! Attack: none, only its own state\nuse adkos_wire::Header;",
            )],
            &[],
        );
        let problems = problems(&tree, &[], &[], &only_fuzz_a);
        assert_eq!(
            problems,
            ["user/src/a.rs uses `adkos_wire`, so it reads outside input"]
        );
    }

    #[test]
    fn a_removed_fuzz_target_fails() {
        let tree = tree(&[("libs/a/src/lib.rs", "//! Attack: `fuzz gone`\n")], &[]);
        let problems = problems(&tree, &[], &[], &only_fuzz_a);
        assert_eq!(problems, ["libs/a/src/lib.rs: no such attack: `fuzz gone`"]);
    }

    #[test]
    fn a_new_parser_cannot_wait_for_its_attack() {
        let tree = tree(
            &[(
                "libs/a/src/parse.rs",
                "//! Attack: pending COB-2, fuzz the disk answers\n",
            )],
            &[],
        );
        let problems = problems(&tree, &[], &[], &only_fuzz_a);
        assert!(problems[0].starts_with("libs/a/src/parse.rs cannot wait"));
    }

    #[test]
    fn the_starting_list_shrinks_when_an_attack_lands() {
        let tree = tree(&[("libs/a/src/lib.rs", "//! Attack: `fuzz a`\n")], &[]);
        let problems = problems(&tree, &[], &["libs/a/src/lib.rs"], &only_fuzz_a);
        assert_eq!(
            problems,
            ["libs/a/src/lib.rs is no longer pending: remove it from STARTING_PENDING"]
        );
    }

    #[test]
    fn a_format_without_a_fuzz_target_fails() {
        let tree = tree(&[], &["fmt-2"]);
        let missing = problems(&tree, &[], &[], &only_fuzz_a);
        assert!(missing[0].starts_with("`fmt-2` in docs/naming.md has no fuzz target"));
        let formats = [("fmt-2", pending("COB-4", "fuzz the boot handoff"))];
        let waiting = problems(&tree, &formats, &[], &only_fuzz_a);
        assert!(waiting[0].starts_with("fmt-2 cannot wait"));
    }

    #[test]
    fn rows_name_a_queue_and_a_number() {
        assert!(is_row("COB-2") && is_row("LF-11") && is_row("FR-6"));
        assert!(!is_row("COB-") && !is_row("later") && !is_row("LF-1a"));
    }

    #[test]
    fn only_modules_declared_for_tests_or_proofs_are_left_out() {
        let source = |path: &str, text: &str| (path.to_owned(), text.to_owned());
        let sources = [
            source(
                "libs/a/src/lib.rs",
                "mod proofs;\n#[cfg(test)]\npub(super) mod props;\n#[cfg(test)]\n#[allow(x)]\nmod tests {\n}\n",
            ),
            source(
                "libs/a/src/area.rs",
                "#[cfg(kani)]\nmod proofs;\n#[cfg(not(test))]\nmod real;\n\
                 #[cfg(any(test, feature = \"x\"))]\nmod either;\n#[cfg(feature = \"testing\")]\nmod feature;\n\
                 #[cfg(test)]\n#[inline] fn f() {}\nmod after_item;\n\
                 #[cfg(test)]\nmod twice;\n#[cfg(not(test))]\nmod twice;\n\
                 mod outer {\n    #[cfg(test)]\n    mod inner;\n}\n\
                 /*\n#[cfg(test)]\nmod commented;\n*/\n",
            ),
        ];
        let gated = gated_modules(&sources);
        assert_eq!(
            gated,
            [
                "libs/a/src/props",
                "libs/a/src/tests",
                "libs/a/src/area/proofs"
            ]
        );
        assert!(is_gated(&gated, "libs/a/src/props.rs"));
        assert!(is_gated(&gated, "libs/a/src/tests/pci_tests.rs"));
        assert!(is_gated(&gated, "libs/a/src/area/proofs.rs"));
        assert!(!is_gated(&gated, "libs/a/src/proofs.rs"));
        assert!(!is_gated(&gated, "libs/a/src/area/real.rs"));
        assert!(!is_gated(&gated, "libs/a/src/testsuite.rs"));
    }

    #[test]
    fn a_mutant_glob_covers_only_the_files_it_names() {
        assert!(glob_matches(
            "libs/net/src/tcp/*.rs",
            "libs/net/src/tcp/receive.rs"
        ));
        assert!(glob_matches("libs/abi/src/lib.rs", "libs/abi/src/lib.rs"));
        assert!(!glob_matches(
            "libs/net/src/tcp/*.rs",
            "libs/net/src/tcp.rs"
        ));
        assert!(!glob_matches("libs/abi/src/lib.rs", "libs/fs/src/lib.rs"));
    }

    #[test]
    fn tests_attack_only_their_own_crate() {
        assert_eq!(crate_of("libs/fs/src/props.rs"), "libs/fs");
        assert_eq!(crate_of("kernel/src/process/fuzz.rs"), "kernel");
        assert_eq!(crate_of("loom/src/tests.rs"), "loom");
    }

    #[test]
    fn a_format_with_two_rows_fails() {
        let tree = tree(&[], &["fmt-1"]);
        let formats = [
            ("fmt-1", attacked(&["fuzz a"])),
            ("fmt-1", attacked(&["fuzz a"])),
        ];
        let problems = problems(&tree, &formats, &[], &only_fuzz_a);
        assert_eq!(problems, ["fmt-1 has two rows"]);
    }

    #[test]
    fn a_format_is_attacked_only_by_a_fuzz_target() {
        let tree = tree(&[], &["fmt-3"]);
        let formats = [("fmt-3", attacked(&["fuzz a", "libs/a/src/proofs.rs::p"]))];
        let problems = problems(&tree, &formats, &[], &|_, _| true);
        assert_eq!(
            problems,
            ["`fmt-3` needs a fuzz target, not `libs/a/src/proofs.rs::p`"]
        );
    }

    #[test]
    fn a_mutant_glob_that_is_also_excluded_attacks_nothing() {
        let mutants =
            "examine_globs = [\n    \"a/*.rs\",\n    \"b.rs\",\n]\nexclude_globs = [\"c.rs\"]\n";
        assert_eq!(mutant_globs(mutants), ["a/*.rs", "b.rs"]);
        for (excluded, left) in [("a/**", "b.rs"), ("b.rs", "a/*.rs")] {
            assert_eq!(mutant_globs(&mutants.replace("c.rs", excluded)), [left]);
        }
    }
}
