//! The `unsafe` ledger: every production file with `unsafe` sites is listed
//! with its exact count and a test that runs that code, so `unsafe` cannot
//! grow in a file, or appear in a new file or crate, without the pull
//! request raising the count here and naming what exercises it. A count
//! that drops must be lowered too, so the ledger only ever matches the code.
//! Every workspace crate other than those listed forbids `unsafe` outright.
//! The size budget still refuses any growth of the total without a reason.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::guarantees::test_problem;
use crate::size::{is_test_file, production_lines, rust_files, unsafe_sites};

const SOURCE_ROOTS: &[&str] = &["boot", "core", "kernel", "libs", "user"];

/// The crates allowed `unsafe`, by directory; every other workspace crate
/// must forbid it.
const UNSAFE_CRATES: &[&str] = &["boot", "core", "libs/adkos", "libs/heap", "user"];

/// Each file with `unsafe` sites outside tests, its count, and a test (in
/// the syntax of `docs/guarantees.md`) that runs that code: a boot
/// scenario, or a host test (Miri runs both that are named).
const LEDGER: &[(&str, usize, &str)] = &[
    (
        "boot/src/aarch64.rs",
        6,
        "scenario boots_the_signed_loader_on_aarch64",
    ),
    ("boot/src/arena.rs", 4, BOOTS),
    ("boot/src/handoff.rs", 1, BOOTS),
    (
        "boot/src/iommu.rs",
        4,
        "scenario isolates_device_dma_with_an_iommu",
    ),
    ("boot/src/main.rs", 2, BOOTS),
    ("boot/src/pci.rs", 2, BOOTS),
    (
        "boot/src/slots.rs",
        1,
        "scenario boots_the_base_from_ab_slots",
    ),
    ("boot/src/uefi.rs", 52, BOOTS),
    ("boot/src/usb.rs", 2, "scenario types_on_a_usb_keyboard"),
    ("boot/src/x86_64.rs", 7, BOOTS),
    ("boot/src/x86_64/port.rs", 1, BOOTS),
    (
        "core/src/arch/aarch64/entry.rs",
        3,
        "scenario boots_the_kernel_on_aarch64",
    ),
    (
        "core/src/arch/aarch64/heap.rs",
        3,
        "scenario boots_the_kernel_on_aarch64",
    ),
    (
        "core/src/arch/aarch64/mod.rs",
        1,
        "scenario boots_the_kernel_on_aarch64",
    ),
    (
        "core/src/arch/aarch64/pl011.rs",
        2,
        "scenario boots_the_kernel_on_aarch64",
    ),
    ("core/src/boot_info.rs", 1, BOOTS),
    (
        "core/src/heap.rs",
        5,
        "scenario boots_with_memory_above_4_gib",
    ),
    (
        "core/src/iommu.rs",
        9,
        "scenario isolates_device_dma_with_an_iommu",
    ),
    ("core/src/kasan.rs", 22, KASAN_BOOTS),
    ("core/src/pc.rs", 7, BOOTS),
    (
        "core/src/pci.rs",
        2,
        "scenario isolates_device_dma_with_an_iommu",
    ),
    ("core/src/scheduler.rs", 11, CPUS),
    ("core/src/screen.rs", 1, BOOTS),
    ("core/src/sync/lock.rs", 3, CPUS),
    ("core/src/user.rs", 5, PROGRAMS),
    ("core/src/arch/traits.rs", 4, PROGRAMS),
    (
        "core/src/arch/x86_64/apic.rs",
        5,
        "scenario uses_x2apic_when_the_cpu_has_it",
    ),
    ("core/src/arch/x86_64/context.rs", 10, PROGRAMS),
    ("core/src/arch/x86_64/entry.rs", 2, PROGRAMS),
    (
        "core/src/arch/x86_64/gdt.rs",
        2,
        "scenario stack_overflow_hits_the_guard_page",
    ),
    (
        "core/src/arch/x86_64/interrupts.rs",
        5,
        "scenario null_dereference_faults",
    ),
    (
        "core/src/arch/x86_64/ioapic.rs",
        2,
        "scenario types_on_a_usb_keyboard",
    ),
    (
        "core/src/arch/x86_64/isolation.rs",
        6,
        "scenario isolates_kernel_page_tables_on_intel",
    ),
    (
        "core/src/arch/x86_64/entropy.rs",
        2,
        "scenario boots_with_memory_above_4_gib",
    ),
    ("core/src/arch/x86_64/mod.rs", 31, CPUS),
    ("core/src/arch/x86_64/port.rs", 8, BOOTS),
    ("core/src/arch/x86_64/serial.rs", 5, BOOTS),
    ("core/src/arch/x86_64/smp.rs", 6, CPUS),
    (
        "core/src/arch/x86_64/speculation.rs",
        8,
        "scenario runs_no_programs_on_a_cpu_without_branch_controls",
    ),
    (
        "core/src/arch/x86_64/state.rs",
        2,
        "scenario sets_every_mode_of_a_cpu_itself",
    ),
    (
        "core/src/arch/x86_64/steal.rs",
        1,
        "scenario stays_idle_on_a_starved_host",
    ),
    ("core/src/arch/x86_64/trampoline.rs", 2, CPUS),
    (
        "core/src/arch/x86_64/user.rs",
        18,
        "scenario isolates_user_mode_with_smep_smap_and_umip",
    ),
    ("libs/adkos/src/arch/x86_64.rs", 3, PROGRAMS),
    (
        "libs/adkos/src/lib.rs",
        10,
        "libs/adkos/src/tests.rs::allocator_gives_each_thread_its_own_blocks",
    ),
    (
        "libs/adkos/src/region.rs",
        2,
        "libs/adkos/src/region.rs::every_access_stays_inside",
    ),
    (
        "libs/heap/src/lib.rs",
        10,
        "libs/heap/src/tests.rs::runs_freed_out_of_order_merge_into_one",
    ),
    ("user/src/bin/hello.rs", 1, PROGRAMS),
];

const BOOTS: &str = "scenario boots_to_kernel_with_256_mib";
/// The same boot, which `cargo xtask kasan` runs with the kernel under
/// KASAN, whose self-test makes each kind of bad access on purpose.
const KASAN_BOOTS: &str = BOOTS;
const CPUS: &str = "scenario boots_with_512_mib_and_4_cpus";
const PROGRAMS: &str = "scenario moves_programs_on_every_boot";

pub fn check(workspace: &Path) -> Result {
    let mut problems = Vec::new();
    let mut found = Vec::new();
    for root in SOURCE_ROOTS {
        for file in rust_files(&workspace.join(root))? {
            let path = file.strip_prefix(workspace)?;
            if is_test_file(path) {
                continue;
            }
            let sites = production_sites(&fs::read_to_string(&file)?);
            if sites > 0 {
                found.push((path.to_string_lossy().replace('\\', "/"), sites));
            }
        }
    }
    for (file, sites) in &found {
        match LEDGER.iter().find(|entry| entry.0 == file) {
            Some(&(_, listed, _)) if listed == *sites => {}
            Some(&(_, listed, _)) => problems.push(format!(
                "{file} has {sites} unsafe sites, the ledger says {listed}: update the count and say why in the pull request"
            )),
            None => problems.push(format!(
                "{file} has {sites} unsafe sites and no ledger entry: avoid unsafe, or list it with a test that runs it"
            )),
        }
    }
    for (file, _, test) in LEDGER {
        if !found.iter().any(|(path, _)| path == file) {
            problems.push(format!(
                "{file} is in the ledger but has no unsafe sites: remove it"
            ));
        }
        problems.extend(test_problem(workspace, test).map(|problem| format!("{file}: {problem}")));
    }
    problems.extend(unforbidden_crates(workspace)?);
    let listed: Vec<&str> = LEDGER.iter().map(|entry| entry.0).collect();
    problems.extend(crate::unsafe_api::problems(workspace, &listed)?);
    println!("unsafe: {} files in the ledger", LEDGER.len());
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("xtask/src/unsafe_ledger.rs:\n  {}", problems.join("\n  ")).into())
    }
}

/// Forms the size budget does not count as `unsafe` sites but that a
/// forbidding crate rejects, so the ledger counts them too.
const MORE_FORMS: &[&str] = &["unsafe trait", "global_asm!"];

/// The `unsafe` sites of `source` outside inline test and proof modules,
/// with [`MORE_FORMS`].
fn production_sites(source: &str) -> usize {
    let more = |line: &str| -> usize {
        MORE_FORMS
            .iter()
            .map(|form| line.matches(form).count())
            .sum()
    };
    production_lines(source)
        .into_iter()
        .filter(|line| !line.starts_with("//"))
        .map(|line| unsafe_sites(line) + more(line))
        .sum()
}

/// The workspace's crates that may not hold `unsafe` but do not forbid it
/// at their root (`src/lib.rs`, or `src/main.rs` for a program).
fn unforbidden_crates(workspace: &Path) -> Result<Vec<String>> {
    let manifest = fs::read_to_string(workspace.join("Cargo.toml"))?;
    let mut problems = Vec::new();
    for directory in members(&manifest) {
        if UNSAFE_CRATES.contains(&directory) {
            continue;
        }
        let root = ["src/lib.rs", "src/main.rs"]
            .iter()
            .map(|root| workspace.join(directory).join(root))
            .find(|root| root.is_file());
        let source = root
            .map(fs::read_to_string)
            .transpose()?
            .unwrap_or_default();
        if !source
            .lines()
            .any(|line| line.trim() == "#![forbid(unsafe_code)]")
        {
            problems.push(format!(
                "{directory} does not forbid unsafe: add #![forbid(unsafe_code)] to its crate root"
            ));
        }
    }
    Ok(problems)
}

/// The directories in the `members` list of the workspace's `manifest`.
fn members(manifest: &str) -> Vec<&str> {
    let line = manifest
        .lines()
        .find_map(|line| line.strip_prefix("members = ["))
        .unwrap_or_default();
    line.split(',')
        .map(|member| member.trim().trim_end_matches(']').trim().trim_matches('"'))
        .filter(|member| !member.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_in_test_modules_and_comments_are_not_counted() {
        let source = "unsafe fn a() {}\n// unsafe { b() }\n#[cfg(test)]\nmod tests {\n    fn t() { unsafe { c() } }\n}\nfn d() { unsafe { e() } }\n";
        assert_eq!(production_sites(source), 2);
    }

    #[test]
    fn assembly_and_unsafe_traits_count_as_sites() {
        assert_eq!(
            production_sites("global_asm!(\"nop\");\nunsafe trait A {}\n"),
            2
        );
    }

    #[test]
    fn members_are_read_from_the_workspace_manifest() {
        let manifest = "[workspace]\nmembers = [\"boot\", \"libs/abi\", \"xtask\"]\ndefault-members = [\"x\"]\n";
        assert_eq!(members(manifest), ["boot", "libs/abi", "xtask"]);
    }

    #[test]
    fn the_ledger_lists_each_file_once_and_only_in_crates_allowed_unsafe() {
        for (index, (file, sites, _)) in LEDGER.iter().enumerate() {
            assert!(*sites > 0, "{file}");
            assert!(
                LEDGER[..index].iter().all(|entry| entry.0 != *file),
                "{file}"
            );
            assert!(
                UNSAFE_CRATES
                    .iter()
                    .any(|directory| file.starts_with(&format!("{directory}/"))),
                "{file}"
            );
        }
    }
}
