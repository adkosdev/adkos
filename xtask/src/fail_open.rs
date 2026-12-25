//! Fail closed on missing evidence: production code that turns an absent
//! value into `true`, in the forms `syntax` lists, is where "no data" can
//! quietly become "trusted" or "fine". Each such site is listed below with why `true` is
//! right there; a new one fails until it is listed, and an entry whose site
//! is gone fails too, so the list only ever matches the code.

mod syntax;

use std::fs;
use std::path::Path;

use crate::Result;
use crate::size::{is_test_file, rust_files};

const SOURCE_ROOTS: &[&str] = &["boot", "core", "kernel", "libs", "user"];

/// Files compiled only for tests, through a `#[cfg(test)] mod` line.
const TEST_ONLY: &[&str] = &["libs/fs/src/props.rs", "libs/gpt/src/power_cuts.rs"];

/// The sites allowed to turn an absent value into `true`: the file, a part
/// of the site (see [`fail_open_sites`]), and why.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "user/src/volume_desk/release.rs",
        "(Some(_), None) => true,",
        "`true` withholds the machine secret: a volume that recorded a release, opened by one whose values are unknown, fails closed",
    ),
    (
        "kernel/src/topology.rs",
        "roots.is_none_or(|roots| roots.contains(bus))",
        "without the firmware's list of root buses, a bus no bridge claims is taken as one, as a machine with several root buses needs; bridges are then never left out, so no group is split",
    ),
    (
        "libs/acpi/src/lib.rs",
        "is_none_or(|(fadt, _)| has_keyboard_controller(fadt))",
        "without a FADT the PS/2 controller is driven as before ACPI said anything; it only hands the trusted input driver two fixed ports",
    ),
    (
        "libs/acpi/src/lib.rs",
        "flags.is_none_or(|flags| flags & KEYBOARD_CONTROLLER != 0)",
        "a FADT too short to hold the 8042 flag does not say, and is read like one older than ACPI 2.0",
    ),
    (
        "boot/src/slots.rs",
        "map_or(true, |len| len > capacity)",
        "a length past u64 is too long: refused",
    ),
    (
        "core/src/user.rs",
        "is_none_or(|pci| crate::iommu::map",
        "memory for no device needs no IOMMU mapping",
    ),
    (
        "core/src/user.rs",
        "let cleared = device.is_none_or",
        "a process with no device has no IOMMU domain to clear",
    ),
    (
        "core/src/iommu.rs",
        "let Some(Remapper { engine, unit, .. }) = owner(units, lost, source(pci))",
        "only no-iommu or test mode give DMA to a device no unit serves, and then nothing is mapped",
    ),
    (
        "core/src/iommu.rs",
        "iommu.clear(unit, source(pci))).is_none_or",
        "a device no unit serves has no domain; its bus mastering is already off",
    ),
    (
        "core/src/arch/x86_64/isolation.rs",
        "leaf(template, outside, false, || None).is_none_or",
        "no entry means the kernel is not mapped there",
    ),
    (
        "core/src/arch/x86_64/user.rs",
        "translate(self.root, page).is_none_or",
        "a page that does not translate is unmapped",
    ),
    (
        "kernel/src/process.rs",
        "end.is_none_or(|end| end >",
        "an end that overflows is out of range: refused",
    ),
    (
        "kernel/src/lib.rs",
        ".is_none_or(|(pci, base)| probe_isolation(platform, pci, base))",
        "no probe device, or an image not built for the scenarios: nothing to probe, and the report counts DMA isolation as untested",
    ),
    (
        "kernel/src/lib.rs",
        "no domain\"); if !platform.iommu().0 { return true; } platform.distrust_iommu(); return false; };",
        "with an IOMMU a probe that could not run distrusts it; without one there is nothing to trust",
    ),
    (
        "kernel/src/process/ipc.rs",
        ".unwrap_or(true),",
        "a channel already gone wakes its waiter, which then sees it closed",
    ),
    (
        "kernel/src/process/ipc.rs",
        "self.exit(id).is_none_or",
        "a process already gone wakes its waiter as exited",
    ),
    (
        "kernel/src/process/memory.rs",
        "let Some(process) = self.processes.get_mut(call.id)",
        "a process unknown to the system has nothing left to unmap",
    ),
    (
        "kernel/src/process/memory.rs",
        "self.level(target, free).is_none_or",
        "a target already gone wakes its waiter",
    ),
    (
        "libs/iommu/src/lib.rs",
        "is_none_or(|end| end > self.address_limit())",
        "an end that overflows is out of range: refused",
    ),
    (
        "libs/iommu/src/amd.rs",
        "checked_add(bytes).is_none_or(|end| end > LIMIT)",
        "an end that overflows is out of range: refused",
    ),
    (
        "libs/acpi/src/lib.rs",
        "_ => true,",
        "a region whose end overflows counts as shared with every other, so it is not used",
    ),
    (
        "libs/gpt/src/lib.rs",
        "[Some(_), Some(_)] | [None, None] => return true",
        "with both copies, or neither, there is no missing copy to write from the other",
    ),
    (
        "libs/serve/src/block.rs",
        "(true, None) if inline.len() == data.len()",
        "a write without a page brings its data in the message, checked to be whole",
    ),
    (
        "libs/secure-boot/src/staging.rs",
        "is_none_or(|newest| header.generation > newest.generation)",
        "the first valid copy is the newest so far",
    ),
    (
        "libs/secure-boot/src/der.rs",
        "digits.first().is_none_or(|&byte| byte & 0x80 != 0)",
        "DER writes zero with a leading zero byte",
    ),
    (
        "libs/secure-boot/src/measured.rs",
        "let Some((variable, value)) = noted_value(&parsed)",
        "a variable the check does not track makes no Secure Boot claim",
    ),
    (
        "libs/shell/src/records.rs",
        "pick.is_none_or(",
        "no field list picked: every field is shown, which hides nothing",
    ),
    (
        "libs/shell/src/grammar.rs",
        "self.items.first().is_none_or(",
        "no first item: the list is empty",
    ),
    (
        "libs/shell/src/lib.rs",
        "grant.is_none_or(|path|",
        "a launch with no grant asks for nothing",
    ),
    (
        "libs/shell/src/lib.rs",
        "field.is_none_or(|kind| kind == \"dir\")",
        "new without a kind makes a directory",
    ),
    (
        "libs/shell/src/lib.rs",
        "(Some(\"desc\"), None) => true",
        "the word desc, with nothing after it, asks for a descending sort",
    ),
    (
        "libs/fs/src/lib.rs",
        "None => true",
        "an unsealed volume has no seal to check; mount_sealed is the path that needs one",
    ),
    (
        "libs/fs/src/lib.rs",
        "is_none_or(|end| end > MAX_FILE)",
        "an end that overflows is out of range: refused",
    ),
    (
        "libs/fs/src/lib.rs",
        "is_none_or(|end| end > MAX_FILE)",
        "an end that overflows is out of range: refused",
    ),
    (
        "libs/fs/src/seal.rs",
        "let Some(seal) = &self.seal",
        "an unsealed volume has no seal to check; mount_sealed is the path that needs one",
    ),
    (
        "libs/adkos/src/lib.rs",
        "is_none_or(|end| end > self.len)",
        "an end that overflows is out of range: refused",
    ),
    (
        "libs/adkos/src/lib.rs",
        "is_none_or(|end| end > self.len)",
        "an end that overflows is out of range: refused",
    ),
    (
        "user/src/block.rs",
        "( Ok(ReadResponse { data: Bytes(read), .. }), None, ) if read.len() == data.len()",
        "a read without a page brings its data in the answer, checked to be whole",
    ),
    (
        "user/src/bin/shout.rs",
        "!after.is_some_and(|after| holds(&after, &text))",
        "no copy after the write fails the test, as a wrong one does",
    ),
    (
        "user/src/bin/ping.rs",
        "let Some(rate) = measure::cycles_per_microsecond()",
        "without a cycle counter there is nothing to time",
    ),
    (
        "user/src/bin/ping.rs",
        "let Some(timed) = timed",
        "without a cycle counter there is nothing to time; the round trips already passed",
    ),
    (
        "user/src/bin/ping.rs",
        "let Some(busy) = busy",
        "without a cycle counter there is nothing to time; the round trips already passed",
    ),
    (
        "user/src/bin/net.rs",
        "asked.is_none_or(|at|",
        "never asked yet means due now",
    ),
];

pub fn check(workspace: &Path) -> Result {
    let mut sites = Vec::new();
    for root in SOURCE_ROOTS {
        for file in rust_files(&workspace.join(root))? {
            let path = file.strip_prefix(workspace)?;
            if is_test_file(path) || TEST_ONLY.iter().any(|test| path == Path::new(test)) {
                continue;
            }
            let name = path.to_string_lossy().replace('\\', "/");
            let source = fs::read_to_string(&file)?;
            sites.extend(
                fail_open_sites(&source)
                    .map_err(|error| format!("{name}: {error}"))?
                    .into_iter()
                    .map(|line| (name.clone(), line)),
            );
        }
    }
    let unlisted: Vec<String> = sites
        .iter()
        .filter(|(file, line)| !ALLOWED.iter().any(|entry| allows(entry, file, line)))
        .map(|(file, line)| format!("  {file}: {line}"))
        .collect();
    if !unlisted.is_empty() {
        return Err(format!(
            "these lines turn a missing value into `true`: fail closed, or list them in xtask/src/fail_open.rs with why `true` is right:\n{}",
            unlisted.join("\n")
        )
        .into());
    }
    let miscounted: Vec<String> = ALLOWED
        .iter()
        .filter(|entry| {
            listed(entry)
                != sites
                    .iter()
                    .filter(|(file, line)| allows(entry, file, line))
                    .count()
        })
        .map(|(file, part, _)| format!("  {file}: {part}"))
        .collect();
    if !miscounted.is_empty() {
        return Err(format!(
            "xtask/src/fail_open.rs lists these as many times as they appear, and they no longer do: list each new site, or remove the gone ones:\n{}",
            miscounted.join("\n")
        )
        .into());
    }
    println!("fail-open: {} sites, all listed with a reason", sites.len());
    Ok(())
}

/// How many times `entry` is listed: once for each site it allows.
fn listed(entry: &(&str, &str, &str)) -> usize {
    ALLOWED
        .iter()
        .filter(|other| (other.0, other.1) == (entry.0, entry.1))
        .count()
}

fn allows((file, part, _): &(&str, &str, &str), site_file: &str, line: &str) -> bool {
    *file == site_file && line.contains(part)
}

/// The places of `source` outside its tests that turn a missing value into
/// `true`, each by its lines, trimmed and joined with spaces.
fn fail_open_sites(source: &str) -> syn::Result<Vec<String>> {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let sites = syntax::fail_open_lines(source)?;
    Ok(sites
        .into_iter()
        .map(|(first, last)| lines[first - 1..last].join(" "))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sites(body: &str) -> Vec<String> {
        fail_open_sites(&format!("fn f() -> bool {{\n{body}\n}}")).unwrap()
    }

    #[test]
    fn a_default_of_true_is_a_site_however_it_is_written() {
        for source in [
            "x.is_none_or(|x| x > 1)",
            "!x.is_some_and(f)",
            "!(x.is_ok_and(f))",
            "x.map_or(true, f)",
            "x.map_or(\n(true),\nf)",
            "x.map_or_else(|| true, f)",
            "x.unwrap_or(true)",
            "x.unwrap_or_else(|| true)",
            "x.unwrap_or_else(|_| { log(); true })",
            "assert!(x.unwrap_or(true), \"text\")",
            "certain!(let y = 1; x.unwrap_or(true))",
            "matches!(q, Some(y) if y.is_none_or(f))",
            "Option::is_none_or(x, f)",
            "x.map_or(true && c, f)",
        ] {
            assert_eq!(sites(source).len(), 1, "{source}");
        }
    }

    #[test]
    fn an_arm_that_gives_true_for_a_missing_value_is_a_site() {
        for arms in [
            "None => true, Some(x) => x",
            "Some(x) => x, None => return true",
            "Err(_error) => Ok(true), Ok(x) => x",
            "(Some(1), None) => { log(); true } _ => false",
            "None | Some(0) => if y { true } else { false }, Some(x) => x",
            "Some(1) => false, _ => true",
            "Some(1) => false, other => unsafe { true }",
            "Some(1) => false, _ if y => true, None => false",
            "(Some(a), Some(b)) => a == b, (None, Some(_)) => false, _ => true",
            "(Some(a), Some(b)) => a == b, (_, _) => true",
            "None if z => false, Some(x) => x, _ => true",
            "None => break true, Some(x) => x",
            "Err(_) => c || true, Ok(x) => x",
            "Err(Gone) => false, _ => match y { 1 => true, _ => false }",
        ] {
            assert_eq!(sites(&format!("match q {{ {arms} }}")).len(), 1, "{arms}");
        }
    }

    #[test]
    fn a_let_whose_missing_side_gives_true_is_a_site() {
        assert_eq!(sites("if let None = x { true } else { false }").len(), 1);
        assert_eq!(sites("if let Err(e) = x { return true; }").len(), 1);
        assert_eq!(sites("if let Some(x) = y { x } else { true }").len(), 1);
        assert_eq!(
            sites("if a && let Ok(x) = y { x } else if b { true } else { false }").len(),
            1
        );
        let source = "let Some(probe) = functions\n    .iter()\n    .find(f)\nelse {\n    if f {\n        return Ok(true);\n    }\n    return Ok(false);\n};";
        assert_eq!(
            sites(source),
            [
                "let Some(probe) = functions .iter() .find(f) else { if f { return Ok(true); } return Ok(false); };"
            ]
        );
    }

    #[test]
    fn a_pattern_over_several_lines_is_joined() {
        let source =
            "match q {\n    (\n        None,\n        1,\n    ) => true,\n    _ => false,\n}";
        assert_eq!(sites(source), ["( None, 1, ) => true,"]);
    }

    #[test]
    fn failing_closed_is_not_a_site() {
        for source in [
            "x.is_some_and(f)",
            "!x.is_empty()",
            "x.map_or(false, |x| true)",
            "x.unwrap_or(1)",
            "match q { Some(_) => true, None => false }",
            "match q { Some(1) => true, _ => false }",
            "match q { Some(1) => false, None => false, _ => true }",
            "match q { None | Some(1) => false, _ => true }",
            "match q { 1 => false, _ => true }",
            "if let None = x { false } else { true }",
            "if let Some(x) = y { true } else { false }",
            "if a { false } else { true }",
            "let Some(x) = y else { return false; };",
            "let Some(x) = y else { z.retain(|z| { return true; }); return false; };",
            "let Shape(x) = y else { return true; };",
        ] {
            assert_eq!(sites(source), [""; 0], "{source}");
        }
    }

    #[test]
    fn only_code_built_for_tests_is_left_out() {
        for (gate, count) in [
            ("#[cfg(test)]", 0),
            ("#[cfg(kani)]", 0),
            ("#[cfg(any(test, kani))]", 0),
            ("#[test]", 0),
            ("#[cfg(not(test))]", 1),
            ("#[cfg(feature = \"test\")]", 1),
            ("#[inline]", 1),
        ] {
            let method = "fn f() { x.is_none_or(g); }";
            for source in [
                format!("{gate}\n{method}"),
                format!("{gate}\nmod m {{ {method} }}"),
                format!("{gate}\nimpl T {{ {method} }}"),
                format!("impl T {{\n{gate}\n{method} }}"),
            ] {
                assert_eq!(fail_open_sites(&source).unwrap().len(), count, "{source}");
            }
        }
    }

    #[test]
    fn a_file_that_does_not_parse_is_an_error() {
        assert!(fail_open_sites("fn f( {").is_err());
    }

    #[test]
    fn trusting_an_iommu_whose_probe_could_not_run_is_not_allowed() {
        let site = "let Some((allowed, blocked)) = platform.probe_isolation(pci, base) else { return true; };";
        assert_eq!(sites(site), [site]);
        assert!(
            !ALLOWED
                .iter()
                .any(|entry| allows(entry, "kernel/src/lib.rs", site))
        );
    }
}
