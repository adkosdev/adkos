//! Fail closed on missing evidence: production code that turns an absent
//! value into `true` (`is_none_or`, `map_or(true, ..)`, `unwrap_or(true)`,
//! `None => true`, `Err(_) => true`, or a `let Some(..)` or `let Ok(..)`
//! whose `else` returns `true`) is where "no data" can quietly become
//! "trusted" or "fine". Each such site is listed below with why `true` is
//! right there; a new one fails until it is listed, and an entry whose site
//! is gone fails too, so the list only ever matches the code.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::size::{is_test_file, production_lines, rust_files};

const SOURCE_ROOTS: &[&str] = &["boot", "core", "kernel", "libs", "user"];

/// Files compiled only for tests, through a `#[cfg(test)] mod` line.
const TEST_ONLY: &[&str] = &["libs/gpt/src/power_cuts.rs"];

/// The forms that turn an absent value into `true` on one line.
const FORMS: &[&str] = &[
    "is_none_or(",
    "map_or(true",
    "map_or_else(|| true",
    "unwrap_or(true)",
    "unwrap_or_else(|| true)",
    "unwrap_or_else(|_| true)",
];

/// The sites allowed to turn an absent value into `true`: the file, a part
/// of the line (for a `let ... else`, of the `let` line), and why.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "kernel/src/topology.rs",
        ".is_none_or(|roots| u8::try_from(bus).is_ok_and(|bus| roots.contains(bus)))",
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
                    .into_iter()
                    .map(|line| (name.clone(), line.to_owned())),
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

/// The production lines of `source` that turn a missing value into `true`;
/// for a `let ... else` whose block returns `true`, its `let` line.
fn fail_open_sites(source: &str) -> Vec<&str> {
    let lines: Vec<&str> = production_lines(source)
        .into_iter()
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .collect();
    let mut sites = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let previous = index.checked_sub(1).map_or("", |before| lines[before]);
        if FORMS.iter().any(|form| line.contains(form))
            || line.contains("else { return true")
            || (line.contains("=> true") && (line.contains("None") || line.contains("Err(")))
            || (*line == "true," && previous.ends_with("map_or("))
        {
            sites.push(*line);
        } else if line.ends_with("else {") && returns_true(&lines[index + 1..]) {
            sites.extend(let_line(&lines[..=index]));
        }
    }
    sites
}

/// The `let` line of the `let Some(..)` or `let Ok(..) ... else {` that
/// `lines` end with, whose `else` is the missing value or the error, or
/// `None` when it is not one, such as `} else {`.
fn let_line<'a>(lines: &[&'a str]) -> Option<&'a str> {
    let (&last, before) = lines.split_last()?;
    let missing = |line: &&str| line.starts_with("let Some(") || line.starts_with("let Ok(");
    if last.starts_with("let ") {
        return Some(last).filter(missing);
    }
    if last != "else {" {
        return None;
    }
    let statement = before
        .iter()
        .rev()
        .take_while(|line| !line.ends_with([';', '{', '}']));
    statement
        .last()
        .filter(|line| line.starts_with("let "))
        .copied()
}

/// Whether the block that `lines` start inside has a `return true;` of its own.
fn returns_true(lines: &[&str]) -> bool {
    let mut depth = 0_usize;
    for line in lines {
        if depth == 0 && *line == "return true;" {
            return true;
        }
        let opened = line.matches('{').count();
        let closed = line.matches('}').count();
        if closed > depth + opened {
            return false;
        }
        depth = depth + opened - closed;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_form_that_turns_a_missing_value_into_true_is_a_site() {
        let source = "fn a(x: Option<u8>) -> bool {\n    x.is_none_or(|x| x > 1)\n}\nlet y = z.map_or(true, f);\nlet w = v.unwrap_or(true);\nmatch q {\n    None => true,\n}\n";
        assert_eq!(fail_open_sites(source).len(), 4);
    }

    #[test]
    fn closures_split_lines_and_other_arms_that_give_true_are_sites() {
        let source = "x.unwrap_or_else(|| true)\ny.map_or(\ntrue,\nf)\nErr(_error) => true,\nNone | Some(0) => true,\nSome(_) => true,\n";
        assert_eq!(fail_open_sites(source).len(), 4);
    }

    #[test]
    fn a_let_else_that_returns_true_is_named_by_its_let_line() {
        let source = "let Some((allowed, blocked)) = platform.probe_isolation(probe) else {\n    let _ = writeln!(platform, \"unavailable\");\n    return true;\n};\nlet Some(probe) = functions\n    .iter()\n    .find(f)\nelse {\n    return true;\n};\n";
        assert_eq!(
            fail_open_sites(source),
            [
                "let Some((allowed, blocked)) = platform.probe_isolation(probe) else {",
                "let Some(probe) = functions"
            ]
        );
    }

    #[test]
    fn tests_comments_and_failing_closed_are_not_sites() {
        let source = "// x.is_none_or(f)\nlet a = x.is_some_and(f);\nlet Some(b) = c else {\n    return false;\n};\nif a {\n    b();\n} else {\n    return true;\n}\nlet Some(d) = e else {\n    if f {\n        return true;\n    }\n    return false;\n};\n#[cfg(test)]\nmod tests {\n    fn t() { x.is_none_or(f); }\n}\n";
        assert!(fail_open_sites(source).is_empty());
    }

    #[test]
    fn the_old_probe_that_trusted_a_probe_that_could_not_run_is_not_allowed() {
        let line = "let Some((allowed, blocked)) = platform.probe_isolation(probe) else {";
        assert!(
            !ALLOWED
                .iter()
                .any(|entry| allows(entry, "kernel/src/lib.rs", line))
        );
    }
}
