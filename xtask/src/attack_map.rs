//! Every production source file of the system says how it is attacked: the
//! fuzz targets, mutant globs, power-cut tests, loom tests or Kani proofs
//! that throw hostile input at it, or why nothing from outside reaches it, or
//! the queued work that will attack it. Every on-disk format in
//! `docs/naming.md` names its fuzz target in the same way. A file or a format
//! without an answer fails `ci-fast`, and so does an answer whose attack is
//! gone.
//!
//! Only the files and formats in [`STARTING_PENDING`] may wait for their
//! attack: anything new comes with one, and the list only shrinks.

use std::fs;
use std::path::Path;

use crate::{Result, guarantees, power_cuts, size};

const NAMING: &str = "docs/naming.md";
const MUTANTS: &str = ".cargo/mutants.toml";
const ROOTS: [&str; 4] = ["boot/src", "core/src", "kernel/src", "user/src"];
const LIBS: &str = "libs";
/// File stems of test, property, proof and power-cut modules.
const TEST_STEMS: [&str; 5] = ["tests", "props", "proofs", "fuzz", "power_cuts"];
/// Names whose use shows that a file reads what another program, a disk or
/// a device wrote.
const OUTSIDE_INPUT: [&str; 10] = [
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
];
/// The queues whose rows may own a pending attack.
const ROWS: [&str; 5] = ["COB-", "AUD-", "LF-", "PRE-", "FR-"];

/// How a file or a format meets hostile input.
#[derive(Clone, Copy)]
enum Answer {
    /// The attacks: `fuzz <target>`, `mutants <glob>` or `<file>::<test>`.
    Attacked(&'static [&'static str]),
    /// Why nothing from outside the trusted code reaches it.
    NoOutsideInput(&'static str),
    /// The row of the work queue that will attack it, and how.
    Pending(&'static str, &'static str),
}

use Answer::{Attacked, NoOutsideInput, Pending};

const CPU_ONLY: Answer = NoOutsideInput("drives the processor or firmware state it set up itself");
const MODULES: Answer = NoOutsideInput("declares modules and re-exports, with no logic");
const REPORT: Answer =
    NoOutsideInput("formats values the system measured itself into the test-mode report");
const DEMO: Answer = Pending("LF-9", "test programs leave the release image");
const DEVICE: Answer = Pending(
    "COB-2",
    "fuzz what a hostile disk, USB controller or network card answers",
);
const SERVICE: Answer = Pending(
    "COB-3",
    "logic moved to libraries with host tests, fuzz and mutants",
);
const LOADER: Answer = Pending(
    "AUD-3",
    "logic moved to pure functions with host tests and Miri",
);
const RELEASE: Answer = Pending("COB-4", "fuzz the boot handoff and the release index");
const MUTANTS_LATER: Answer = Pending("COB-6", "mutants over the crate, every survivor killed");
const PROTOCOL_FUZZ: Answer = Pending(
    "PRE-2",
    "the IDL generates a fuzz target and a proof per protocol",
);
const ACCOUNTS: Answer = Pending("AUD-2", "account logic moved to a library with host tests");
const OWN_CRYPTO: Answer = Pending("AUD-1", "replaced by audited libraries");
const SECURE_BOOT: Answer = Pending("LF-11", "mutants over the crate, every survivor killed");
const FIRMWARE_TABLES: Answer = Pending("LF-8", "fuzz the firmware and disk tables");
const REGISTER_FIELDS: Answer = Pending(
    "LF-4",
    "register fields in library functions tested over their whole range",
);
const FS: Answer = Attacked(&["fuzz fs_image", "fuzz serve_file"]);
const NET_TCP: Answer = Attacked(&["fuzz net_frames", "mutants libs/net/src/tcp/*.rs"]);
const PROTOCOL: Answer = Attacked(&["fuzz protocols"]);
const PROCESS: Answer = Attacked(&[
    "mutants kernel/src/process/*.rs",
    "kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak",
]);
const VAULT: Answer = Attacked(&["fuzz vault_header"]);

/// One answer for each production source file, sorted by path.
#[rustfmt::skip]
const FILES: [(&str, Answer); 189] = [
    ("boot/src/arena.rs", NoOutsideInput("a bump allocator over memory the loader owns")),
    ("boot/src/enrol.rs", SECURE_BOOT),
    ("boot/src/handoff.rs", RELEASE),
    ("boot/src/iommu.rs", NoOutsideInput("programs the IOMMU from tables `libs/acpi` already parsed")),
    ("boot/src/main.rs", LOADER),
    ("boot/src/release.rs", RELEASE),
    ("boot/src/slots.rs", RELEASE),
    ("boot/src/uefi.rs", LOADER),
    ("boot/src/usb.rs", LOADER),
    ("boot/src/x86_64.rs", CPU_ONLY),
    ("core/src/arch/mod.rs", MODULES),
    ("core/src/arch/x86_64/apic.rs", CPU_ONLY),
    ("core/src/arch/x86_64/context.rs", CPU_ONLY),
    ("core/src/arch/x86_64/entry.rs", CPU_ONLY),
    ("core/src/arch/x86_64/gdt.rs", CPU_ONLY),
    ("core/src/arch/x86_64/interrupts.rs", LOADER),
    ("core/src/arch/x86_64/ioapic.rs", CPU_ONLY),
    ("core/src/arch/x86_64/iommu.rs", LOADER),
    ("core/src/arch/x86_64/isolation.rs", CPU_ONLY),
    ("core/src/arch/x86_64/mod.rs", LOADER),
    ("core/src/arch/x86_64/port.rs", CPU_ONLY),
    ("core/src/arch/x86_64/processor.rs", CPU_ONLY),
    ("core/src/arch/x86_64/serial.rs", CPU_ONLY),
    ("core/src/arch/x86_64/smp.rs", CPU_ONLY),
    ("core/src/arch/x86_64/speculation.rs", CPU_ONLY),
    ("core/src/arch/x86_64/trampoline.rs", CPU_ONLY),
    ("core/src/arch/x86_64/user.rs", LOADER),
    ("core/src/heap.rs", NoOutsideInput("the kernel's own allocator, fed only by kernel code")),
    ("core/src/iommu.rs", LOADER),
    ("core/src/kasan.rs", NoOutsideInput("shadow memory for kernel accesses, a debug build only")),
    ("core/src/log.rs", NoOutsideInput("writes kernel messages out, reads nothing")),
    ("core/src/main.rs", LOADER),
    ("core/src/pci.rs", LOADER),
    ("core/src/scheduler.rs", NoOutsideInput("orders threads by the kernel's own state")),
    ("core/src/screen.rs", LOADER),
    ("core/src/sync.rs", NoOutsideInput("locks used by kernel code only")),
    ("core/src/user.rs", LOADER),
    ("kernel/src/cores.rs", NoOutsideInput("counts the processors the kernel started")),
    ("kernel/src/lib.rs", Pending("AUD-4", "the boot split from the self-test, then host tests")),
    ("kernel/src/lock_times.rs", NoOutsideInput("measures the kernel's own lock hold times")),
    ("kernel/src/memory.rs", Attacked(&["kernel/src/memory.rs::large_runs_are_aligned_free_and_taken_whole"])),
    ("kernel/src/pci.rs", Attacked(&["fuzz pci_config", "kernel/src/pci.rs::the_msix_walk_ends_and_stays_inside_the_config_space"])),
    ("kernel/src/process.rs", Attacked(&["mutants kernel/src/process.rs", "kernel/src/process/proofs.rs::check_grants_only_held_rights"])),
    ("kernel/src/process/calls.rs", PROCESS),
    ("kernel/src/process/collect.rs", PROCESS),
    ("kernel/src/process/handles.rs", PROCESS),
    ("kernel/src/process/ipc.rs", PROCESS),
    ("kernel/src/process/launch.rs", PROCESS),
    ("kernel/src/process/memory.rs", PROCESS),
    ("kernel/src/process/query.rs", PROCESS),
    ("kernel/src/random.rs", NoOutsideInput("mixes processor and TPM entropy into a generator; parses nothing")),
    ("kernel/src/speculation.rs", NoOutsideInput("chooses CPU mitigations from the processor's own feature bits")),
    ("kernel/src/topology.rs", REGISTER_FIELDS),
    ("kernel/src/tpm.rs", REGISTER_FIELDS),
    ("libs/abi/src/lib.rs", Attacked(&["mutants libs/abi/src/lib.rs"])),
    ("libs/acpi/src/lib.rs", Attacked(&["mutants libs/acpi/src/lib.rs", "libs/acpi/src/proofs.rs::hostile_madt_entries_never_overrun"])),
    ("libs/acpi/src/smbios.rs", FIRMWARE_TABLES),
    ("libs/bootinfo/src/lib.rs", Attacked(&["libs/bootinfo/src/proofs.rs::covered_bytes_lie_inside_a_range"])),
    ("libs/console/src/editor.rs", SERVICE),
    ("libs/console/src/font.rs", NoOutsideInput("a built-in bitmap font")),
    ("libs/console/src/lib.rs", SERVICE),
    ("libs/crypto/src/aes.rs", OWN_CRYPTO),
    ("libs/crypto/src/argon2.rs", OWN_CRYPTO),
    ("libs/crypto/src/blake2b.rs", OWN_CRYPTO),
    ("libs/crypto/src/lib.rs", OWN_CRYPTO),
    ("libs/crypto/src/p256.rs", OWN_CRYPTO),
    ("libs/crypto/src/sha256.rs", OWN_CRYPTO),
    ("libs/elf/src/lib.rs", Attacked(&["mutants libs/elf/src/lib.rs"])),
    ("libs/fs/src/cache.rs", FS),
    ("libs/fs/src/journal.rs", FS),
    ("libs/fs/src/lib.rs", Attacked(&["fuzz fs_image", "libs/fs/src/props.rs::a_power_cut_keeps_whole_operations", "libs/fs/src/proofs.rs::a_hostile_descriptor_never_targets_the_journal"])),
    ("libs/fs/src/names.rs", FS),
    ("libs/fs/src/seal.rs", FS),
    ("libs/fs/src/superblock.rs", FS),
    ("libs/gpt/src/device_path.rs", FIRMWARE_TABLES),
    ("libs/gpt/src/installed.rs", MUTANTS_LATER),
    ("libs/gpt/src/lib.rs", Attacked(&["libs/gpt/src/proofs.rs::the_chosen_slot_is_bootable_and_highest", "libs/gpt/src/power_cuts.rs::a_cut_while_files_confirms_a_slot_keeps_a_table"])),
    ("libs/heap/src/lib.rs", NoOutsideInput("an allocator fed only by the program that links it")),
    ("libs/hid/src/lib.rs", Attacked(&["fuzz usb_descriptors", "libs/hid/src/proofs.rs::a_hostile_keyboard_never_gets_the_control_endpoint_or_empty_packets"])),
    ("libs/initrd/src/lib.rs", Attacked(&["mutants libs/initrd/src/lib.rs", "libs/initrd/src/proofs.rs::octal_fields_never_overflow"])),
    ("libs/iommu/src/amd.rs", MUTANTS_LATER),
    ("libs/iommu/src/amd/format.rs", MUTANTS_LATER),
    ("libs/iommu/src/entry.rs", MUTANTS_LATER),
    ("libs/iommu/src/faults.rs", MUTANTS_LATER),
    ("libs/iommu/src/lib.rs", MUTANTS_LATER),
    ("libs/keys/src/lib.rs", Attacked(&["libs/keys/src/proofs.rs::key_lists_from_disk_never_overrun"])),
    ("libs/net/src/dns.rs", Attacked(&["fuzz dns_answer", "mutants libs/net/src/dns.rs"])),
    ("libs/net/src/lib.rs", Attacked(&["fuzz net_frames", "libs/net/src/proofs.rs::hostile_ipv4_headers_stay_inside_the_frame"])),
    ("libs/net/src/tcp.rs", Attacked(&["fuzz net_frames", "mutants libs/net/src/tcp.rs"])),
    ("libs/net/src/tcp/receive.rs", NET_TCP),
    ("libs/net/src/tcp/segment.rs", NET_TCP),
    ("libs/protocols/src/account.rs", PROTOCOL),
    ("libs/protocols/src/audio.rs", PROTOCOL),
    ("libs/protocols/src/block.rs", Attacked(&["fuzz protocols", "fuzz serve_block"])),
    ("libs/protocols/src/clock.rs", PROTOCOL),
    ("libs/protocols/src/compute.rs", PROTOCOL),
    ("libs/protocols/src/device.rs", PROTOCOL),
    ("libs/protocols/src/echo.rs", Attacked(&["fuzz protocols", "fuzz wire_echo"])),
    ("libs/protocols/src/file.rs", Attacked(&["fuzz protocols", "fuzz serve_file"])),
    ("libs/protocols/src/input.rs", PROTOCOL),
    ("libs/protocols/src/install.rs", PROTOCOL),
    ("libs/protocols/src/lane.rs", PROTOCOL),
    ("libs/protocols/src/lib.rs", MODULES),
    ("libs/protocols/src/power_source.rs", PROTOCOL),
    ("libs/protocols/src/process.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/sample.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/screen.rs", PROTOCOL),
    ("libs/protocols/src/sensor.rs", PROTOCOL),
    ("libs/protocols/src/serial.rs", PROTOCOL),
    ("libs/protocols/src/socket.rs", Attacked(&["fuzz protocols", "fuzz serve_socket"])),
    ("libs/protocols/src/volume.rs", PROTOCOL),
    ("libs/report/src/cpu.rs", REPORT),
    ("libs/report/src/devices.rs", REPORT),
    ("libs/report/src/display.rs", REPORT),
    ("libs/report/src/lib.rs", REPORT),
    ("libs/report/src/spread.rs", REPORT),
    ("libs/report/src/timing.rs", REPORT),
    ("libs/report/src/tpm.rs", REPORT),
    ("libs/report/src/usb.rs", REPORT),
    ("libs/report/src/verdict.rs", REPORT),
    ("libs/ring/src/lib.rs", MODULES),
    ("libs/ring/src/ring.rs", Attacked(&["fuzz ring_ops", "libs/ring/src/proofs.rs::hostile_shared_words_never_break_the_ring", "loom/src/tests.rs::racing_producers_lose_nothing_and_never_tear_a_message"])),
    ("libs/secure-boot/src/der.rs", SECURE_BOOT),
    ("libs/secure-boot/src/enrol.rs", SECURE_BOOT),
    ("libs/secure-boot/src/lib.rs", SECURE_BOOT),
    ("libs/secure-boot/src/measured.rs", SECURE_BOOT),
    ("libs/secure-boot/src/replay.rs", SECURE_BOOT),
    ("libs/secure-boot/src/sign.rs", SECURE_BOOT),
    ("libs/secure-boot/src/staging.rs", SECURE_BOOT),
    ("libs/secure-boot/src/variable.rs", SECURE_BOOT),
    ("libs/serve/src/block.rs", Attacked(&["fuzz serve_block"])),
    ("libs/serve/src/file.rs", Attacked(&["fuzz serve_file"])),
    ("libs/serve/src/lib.rs", MODULES),
    ("libs/serve/src/socket.rs", Attacked(&["fuzz serve_socket"])),
    ("libs/shell/src/lib.rs", SERVICE),
    ("libs/sign/src/ed25519.rs", MUTANTS_LATER),
    ("libs/sign/src/lib.rs", MUTANTS_LATER),
    ("libs/sign/src/mldsa.rs", MUTANTS_LATER),
    ("libs/sign/src/sha512.rs", MUTANTS_LATER),
    ("libs/sign/src/slhdsa.rs", MUTANTS_LATER),
    ("libs/tpm/src/endorsement.rs", MUTANTS_LATER),
    ("libs/tpm/src/lib.rs", Attacked(&["fuzz tpm_responses", "libs/tpm/src/proofs.rs::the_declared_size_is_checked_before_use"])),
    ("libs/tpm/src/probe.rs", MUTANTS_LATER),
    ("libs/vault/src/area.rs", Attacked(&["fuzz vault_header", "libs/vault/src/area/props.rs::a_cut_replacement_leaves_the_old_header_or_the_new_one"])),
    ("libs/vault/src/attempts.rs", ACCOUNTS),
    ("libs/vault/src/lib.rs", VAULT),
    ("libs/vault/src/volume.rs", VAULT),
    ("libs/wire/src/arbitrary.rs", NoOutsideInput("builds fuzz inputs; compiled only with the `arbitrary` feature")),
    ("libs/wire/src/lib.rs", Attacked(&["fuzz protocols", "fuzz wire_echo", "mutants libs/wire/src/lib.rs", "libs/wire/src/proofs.rs::hostile_bytes_never_break_the_decoder"])),
    ("user/src/account.rs", ACCOUNTS),
    ("user/src/app.rs", PROTOCOL_FUZZ),
    ("user/src/arch/mod.rs", MODULES),
    ("user/src/arch/x86_64.rs", NoOutsideInput("the system call instruction, with the kernel's numbers")),
    ("user/src/bin/ahci.rs", DEVICE),
    ("user/src/bin/block.rs", DEVICE),
    ("user/src/bin/display.rs", PROTOCOL_FUZZ),
    ("user/src/bin/echo.rs", DEMO),
    ("user/src/bin/fault.rs", DEMO),
    ("user/src/bin/fetch.rs", DEMO),
    ("user/src/bin/files.rs", SERVICE),
    ("user/src/bin/hello.rs", DEMO),
    ("user/src/bin/input.rs", DEVICE),
    ("user/src/bin/install.rs", SERVICE),
    ("user/src/bin/net.rs", DEVICE),
    ("user/src/bin/nvme.rs", DEVICE),
    ("user/src/bin/ping.rs", DEMO),
    ("user/src/bin/pong.rs", DEMO),
    ("user/src/bin/selftest.rs", DEMO),
    ("user/src/bin/shell.rs", SERVICE),
    ("user/src/bin/shout.rs", DEMO),
    ("user/src/bin/stress.rs", DEMO),
    ("user/src/bin/users.rs", ACCOUNTS),
    ("user/src/bin/xhci.rs", DEVICE),
    ("user/src/block.rs", SERVICE),
    ("user/src/checks.rs", NoOutsideInput("assertions a program makes on its own state")),
    ("user/src/driver.rs", NoOutsideInput("a driver's start-up handshake with the kernel")),
    ("user/src/file.rs", PROTOCOL_FUZZ),
    ("user/src/input.rs", PROTOCOL_FUZZ),
    ("user/src/install.rs", SERVICE),
    ("user/src/lane.rs", PROTOCOL_FUZZ),
    ("user/src/lib.rs", LOADER),
    ("user/src/measure.rs", NoOutsideInput("reads the processor's clock")),
    ("user/src/nvme.rs", DEVICE),
    ("user/src/protocol.rs", PROTOCOL_FUZZ),
    ("user/src/report.rs", LOADER),
    ("user/src/screen.rs", PROTOCOL_FUZZ),
    ("user/src/socket.rs", PROTOCOL_FUZZ),
    ("user/src/tpm.rs", DEVICE),
    ("user/src/virtio.rs", DEVICE),
];

/// One answer for each format in `docs/naming.md`: a fuzz target that reads
/// it, why the system never reads it, or the row that will fuzz it.
#[rustfmt::skip]
const FORMATS: [(&str, Answer); 13] = [
    ("adkfs", Attacked(&["fuzz fs_image"])),
    ("GPT", FIRMWARE_TABLES),
    ("adkos-crypt4", VAULT),
    ("adkos-slots-1", VAULT),
    ("adkos-keys-2", RELEASE),
    ("adkos-boot-3", RELEASE),
    ("adkos-slot-2", RELEASE),
    ("adkos-program-1", RELEASE),
    ("adkos-signed-1", NoOutsideInput("planned; no code reads it yet, and its reader lands with its fuzz target")),
    ("adkos-report-1", NoOutsideInput("written by the test mode for people; the system never reads it back")),
    ("adkos-crypt", VAULT),
    ("adkos-crypt2", VAULT),
    ("adkos-crypt3", VAULT),
];

/// The files and formats that were waiting for an attack when this map
/// began. Nothing joins it; an entry leaves when its attack lands.
const STARTING_PENDING: [&str; 94] = [
    "GPT",
    "adkos-boot-3",
    "adkos-keys-2",
    "adkos-program-1",
    "adkos-slot-2",
    "boot/src/enrol.rs",
    "boot/src/handoff.rs",
    "boot/src/main.rs",
    "boot/src/release.rs",
    "boot/src/slots.rs",
    "boot/src/uefi.rs",
    "boot/src/usb.rs",
    "core/src/arch/x86_64/interrupts.rs",
    "core/src/arch/x86_64/iommu.rs",
    "core/src/arch/x86_64/mod.rs",
    "core/src/arch/x86_64/user.rs",
    "core/src/iommu.rs",
    "core/src/main.rs",
    "core/src/pci.rs",
    "core/src/screen.rs",
    "core/src/user.rs",
    "kernel/src/lib.rs",
    "kernel/src/topology.rs",
    "kernel/src/tpm.rs",
    "libs/acpi/src/smbios.rs",
    "libs/console/src/editor.rs",
    "libs/console/src/lib.rs",
    "libs/crypto/src/aes.rs",
    "libs/crypto/src/argon2.rs",
    "libs/crypto/src/blake2b.rs",
    "libs/crypto/src/lib.rs",
    "libs/crypto/src/p256.rs",
    "libs/crypto/src/sha256.rs",
    "libs/gpt/src/device_path.rs",
    "libs/gpt/src/installed.rs",
    "libs/iommu/src/amd.rs",
    "libs/iommu/src/amd/format.rs",
    "libs/iommu/src/entry.rs",
    "libs/iommu/src/faults.rs",
    "libs/iommu/src/lib.rs",
    "libs/protocols/src/process.rs",
    "libs/protocols/src/sample.rs",
    "libs/secure-boot/src/der.rs",
    "libs/secure-boot/src/enrol.rs",
    "libs/secure-boot/src/lib.rs",
    "libs/secure-boot/src/measured.rs",
    "libs/secure-boot/src/replay.rs",
    "libs/secure-boot/src/sign.rs",
    "libs/secure-boot/src/staging.rs",
    "libs/secure-boot/src/variable.rs",
    "libs/shell/src/lib.rs",
    "libs/sign/src/ed25519.rs",
    "libs/sign/src/lib.rs",
    "libs/sign/src/mldsa.rs",
    "libs/sign/src/sha512.rs",
    "libs/sign/src/slhdsa.rs",
    "libs/tpm/src/endorsement.rs",
    "libs/tpm/src/probe.rs",
    "libs/vault/src/attempts.rs",
    "user/src/account.rs",
    "user/src/app.rs",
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
    "user/src/bin/shell.rs",
    "user/src/bin/shout.rs",
    "user/src/bin/stress.rs",
    "user/src/bin/users.rs",
    "user/src/bin/xhci.rs",
    "user/src/block.rs",
    "user/src/file.rs",
    "user/src/input.rs",
    "user/src/install.rs",
    "user/src/lane.rs",
    "user/src/lib.rs",
    "user/src/nvme.rs",
    "user/src/protocol.rs",
    "user/src/report.rs",
    "user/src/screen.rs",
    "user/src/socket.rs",
    "user/src/tpm.rs",
    "user/src/virtio.rs",
];

/// What the checks read from the repository.
struct Tree {
    /// Each production source file, relative to the workspace, with its text.
    sources: Vec<(String, String)>,
    /// The formats `docs/naming.md` lists.
    formats: Vec<String>,
    /// The `examine_globs` of `.cargo/mutants.toml`.
    mutant_globs: Vec<String>,
}

pub fn check(workspace: &Path) -> Result {
    let tree = Tree::read(workspace)?;
    let exists = |name: &str| attack_exists(workspace, &tree.mutant_globs, name);
    let problems = problems(&tree, &FILES, &FORMATS, &STARTING_PENDING, &exists);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n").into())
    }
}

/// Code lines per answer and the share that is attacked.
pub fn report(workspace: &Path) -> Result {
    let tree = Tree::read(workspace)?;
    let (mut attacked, mut closed, mut pending) = (0, 0, 0);
    for (path, source) in &tree.sources {
        let lines = size::code_lines(source);
        match FILES
            .iter()
            .find(|(file, _)| file == path)
            .map(|(_, answer)| answer)
        {
            Some(Attacked(_)) => attacked += lines,
            Some(NoOutsideInput(_)) => closed += lines,
            Some(Pending(..)) | None => pending += lines,
        }
    }
    let exposed = attacked + pending;
    println!("attacked          {attacked:>6} lines");
    println!("no outside input  {closed:>6} lines");
    println!("pending           {pending:>6} lines");
    println!(
        "attacked share    {:>5.1} % of the code that reads outside input",
        percent(attacked, exposed)
    );
    Ok(())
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
                if !is_test_source(&name) {
                    sources.push((name, fs::read_to_string(&path)?));
                }
            }
        }
        sources.sort();
        let naming = fs::read_to_string(workspace.join(NAMING))?;
        let mutants = fs::read_to_string(workspace.join(MUTANTS))?;
        Ok(Self {
            sources,
            formats: power_cuts::listed_formats(&naming)
                .into_iter()
                .map(String::from)
                .collect(),
            mutant_globs: examine_globs(&mutants),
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

/// A test, property, proof, fuzz or power-cut module, or a file under one.
fn is_test_source(path: &str) -> bool {
    let parts: Vec<&str> = path.trim_end_matches(".rs").split('/').collect();
    let (stem, directories) = parts.split_last().unwrap_or((&"", &[]));
    TEST_STEMS.contains(stem)
        || directories
            .iter()
            .any(|directory| TEST_STEMS.contains(directory))
}

/// The quoted entries of the `examine_globs` list.
fn examine_globs(mutants: &str) -> Vec<String> {
    let Some((_, rest)) = mutants.split_once("examine_globs") else {
        return Vec::new();
    };
    let list = rest.split_once(']').map_or(rest, |(list, _)| list);
    list.split('"')
        .skip(1)
        .step_by(2)
        .map(String::from)
        .collect()
}

/// Whether `name` names a fuzz target, a mutant glob or a test that exists.
fn attack_exists(workspace: &Path, mutant_globs: &[String], name: &str) -> bool {
    match name.strip_prefix("mutants ") {
        Some(glob) => mutant_globs.iter().any(|listed| listed == glob),
        None => {
            (name.starts_with("fuzz ") || name.contains("::"))
                && guarantees::test_problem(workspace, name).is_none()
        }
    }
}

/// Every way the tree and the tables disagree.
fn problems(
    tree: &Tree,
    files: &[(&str, Answer)],
    formats: &[(&str, Answer)],
    starting_pending: &[&str],
    exists: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    for (path, source) in &tree.sources {
        match files.iter().find(|(file, _)| file == path) {
            None => problems.push(format!(
                "{path} has no row in xtask/src/attack_map.rs: name its attack, or why nothing from outside reaches it"
            )),
            Some((_, NoOutsideInput(_))) => {
                if let Some(marker) = OUTSIDE_INPUT.iter().find(|marker| source.contains(*marker)) {
                    problems.push(format!("{path} uses `{marker}`, so it reads outside input"));
                }
            }
            Some(_) => {}
        }
    }
    for (file, _) in files {
        if !tree.sources.iter().any(|(path, _)| path == file) {
            problems.push(format!(
                "{file} is in xtask/src/attack_map.rs but not in the tree"
            ));
        }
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
    for (name, answer) in files.iter().chain(formats) {
        problems.extend(answer_problems(name, *answer, starting_pending, exists));
    }
    for name in starting_pending {
        let still = files
            .iter()
            .chain(formats)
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
    answer: Answer,
    starting_pending: &[&str],
    exists: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    match answer {
        Attacked([]) => vec![format!("{name} is attacked by nothing")],
        Attacked(attacks) => attacks
            .iter()
            .filter(|attack| !exists(attack))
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
    ROWS.iter().any(|prefix| {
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

    fn only_fuzz_a(name: &str) -> bool {
        name == "fuzz a"
    }

    #[test]
    fn a_matching_tree_has_no_problems() {
        let tree = tree(
            &[
                ("libs/a/src/lib.rs", "use adkos_wire;"),
                ("libs/a/src/b.rs", ""),
            ],
            &["fmt-1"],
        );
        let files = [
            ("libs/a/src/lib.rs", Attacked(&["fuzz a"])),
            ("libs/a/src/b.rs", Pending("COB-2", "fuzz the disk answers")),
        ];
        let formats = [("fmt-1", Attacked(&["fuzz a"]))];
        let problems = problems(&tree, &files, &formats, &["libs/a/src/b.rs"], &only_fuzz_a);
        assert_eq!(problems, Vec::<String>::new());
    }

    #[test]
    fn a_file_without_a_row_fails() {
        let tree = tree(&[("libs/a/src/new.rs", "")], &[]);
        let problems = problems(&tree, &[], &[], &[], &only_fuzz_a);
        assert!(problems[0].starts_with("libs/a/src/new.rs has no row"));
    }

    #[test]
    fn a_row_without_a_file_fails() {
        let files = [("libs/a/src/gone.rs", NoOutsideInput("a pure counter here"))];
        let problems = problems(&tree(&[], &[]), &files, &[], &[], &only_fuzz_a);
        assert_eq!(
            problems,
            ["libs/a/src/gone.rs is in xtask/src/attack_map.rs but not in the tree"]
        );
    }

    #[test]
    fn a_file_that_imports_the_wire_format_reads_outside_input() {
        let tree = tree(&[("user/src/a.rs", "use adkos_wire::Header;")], &[]);
        let files = [("user/src/a.rs", NoOutsideInput("only its own state"))];
        let problems = problems(&tree, &files, &[], &[], &only_fuzz_a);
        assert_eq!(
            problems,
            ["user/src/a.rs uses `adkos_wire`, so it reads outside input"]
        );
    }

    #[test]
    fn a_removed_fuzz_target_fails() {
        let tree = tree(&[("libs/a/src/lib.rs", "")], &[]);
        let files = [("libs/a/src/lib.rs", Attacked(&["fuzz gone"]))];
        let problems = problems(&tree, &files, &[], &[], &only_fuzz_a);
        assert_eq!(problems, ["libs/a/src/lib.rs: no such attack: `fuzz gone`"]);
    }

    #[test]
    fn a_new_parser_cannot_wait_for_its_attack() {
        let tree = tree(&[("libs/a/src/parse.rs", "")], &[]);
        let files = [(
            "libs/a/src/parse.rs",
            Pending("COB-2", "fuzz the disk answers"),
        )];
        let problems = problems(&tree, &files, &[], &[], &only_fuzz_a);
        assert!(problems[0].starts_with("libs/a/src/parse.rs cannot wait"));
    }

    #[test]
    fn the_starting_list_shrinks_when_an_attack_lands() {
        let tree = tree(&[("libs/a/src/lib.rs", "")], &[]);
        let files = [("libs/a/src/lib.rs", Attacked(&["fuzz a"]))];
        let problems = problems(&tree, &files, &[], &["libs/a/src/lib.rs"], &only_fuzz_a);
        assert_eq!(
            problems,
            ["libs/a/src/lib.rs is no longer pending: remove it from STARTING_PENDING"]
        );
    }

    #[test]
    fn a_format_without_a_fuzz_target_fails() {
        let tree = tree(&[], &["fmt-2"]);
        let missing = problems(&tree, &[], &[], &[], &only_fuzz_a);
        assert!(missing[0].starts_with("`fmt-2` in docs/naming.md has no fuzz target"));
        let formats = [("fmt-2", Pending("COB-4", "fuzz the boot handoff"))];
        let waiting = problems(&tree, &[], &formats, &[], &only_fuzz_a);
        assert!(waiting[0].starts_with("fmt-2 cannot wait"));
    }

    #[test]
    fn rows_name_a_queue_and_a_number() {
        assert!(is_row("COB-2") && is_row("LF-11") && is_row("FR-6"));
        assert!(!is_row("COB-") && !is_row("later") && !is_row("LF-1a"));
    }

    #[test]
    fn test_modules_are_not_production_sources() {
        assert!(is_test_source("libs/fs/src/props.rs"));
        assert!(is_test_source("libs/vault/src/area/props.rs"));
        assert!(is_test_source("kernel/src/tests/pci_tests.rs"));
        assert!(is_test_source("libs/gpt/src/power_cuts.rs"));
        assert!(!is_test_source("libs/net/src/tcp/receive.rs"));
    }

    #[test]
    fn examine_globs_are_read_from_their_list_only() {
        let mutants =
            "examine_globs = [\n    \"a/*.rs\",\n    \"b.rs\",\n]\nexclude_globs = [\"c.rs\"]\n";
        assert_eq!(examine_globs(mutants), ["a/*.rs", "b.rs"]);
    }
}
