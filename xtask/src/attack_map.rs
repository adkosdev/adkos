//! Every production source file of the system says how it is attacked: the
//! fuzz targets, mutant globs, power-cut tests, loom tests or Kani proofs
//! that throw hostile input at it, or why nothing from outside reaches it, or
//! the queued work that will attack it. Every on-disk format in
//! `docs/naming.md` names its fuzz target in the same way. A file or a format
//! without an answer fails `ci-fast`, and so does an answer whose attack is
//! gone.
//!
//! Only the files and formats in [`STARTING_PENDING`] may wait for their
//! attack: anything new comes with one, and the list only shrinks. The check
//! sees a file that waits without being on the list; review refuses a name
//! added to it. Test and proof modules are left out only when their parent
//! declares them under `cfg(test)` or `cfg(kani)`.

use std::fs;
use std::path::Path;

use crate::{Result, guarantees, power_cuts, size};

const NAMING: &str = "docs/naming.md";
const MUTANTS: &str = ".cargo/mutants.toml";
const ROOTS: [&str; 4] = ["boot/src", "core/src", "kernel/src", "user/src"];
const LIBS: &str = "libs";
/// Crates whose tests may attack code of another crate.
const SHARED_TEST_CRATES: [&str; 2] = ["fuzz", "loom"];
/// Names whose use shows that a file reads what another program, a disk or
/// a device wrote.
const OUTSIDE_INPUT: [&str; 11] = [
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
const QUEUES: [&str; 5] = ["COB-", "AUD-", "LF-", "PRE-", "FR-"];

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
const PROCESS: Answer = Attacked(&[
    "mutants kernel/src/process/*.rs",
    "kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak",
]);
const VAULT: Answer = Attacked(&["fuzz vault_header"]);

/// One answer for each production source file, sorted by path.
#[rustfmt::skip]
const FILES: &[(&str, Answer)] = &[
    ("boot/src/arena.rs", NoOutsideInput("a bump allocator over memory the loader owns")),
    ("boot/src/enrol.rs", SECURE_BOOT),
    ("boot/src/handoff.rs", RELEASE),
    ("boot/src/iommu.rs", LOADER),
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
    ("core/src/arch/x86_64/ioapic.rs", REGISTER_FIELDS),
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
    ("core/src/entropy.rs", NoOutsideInput("feeds the kernel's layout pool from the CPU's own generators and jitter")),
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
    ("libs/acpi/src/io_apic.rs", Attacked(&["libs/acpi/src/io_apic.rs::no_reported_count_reaches_past_the_select_register"])),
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
    ("libs/fs/src/seal.rs", MUTANTS_LATER),
    ("libs/fs/src/superblock.rs", FS),
    ("libs/gpt/src/device_path.rs", FIRMWARE_TABLES),
    ("libs/gpt/src/installed.rs", MUTANTS_LATER),
    ("libs/gpt/src/lib.rs", Attacked(&["libs/gpt/src/proofs.rs::the_chosen_slot_is_bootable_and_highest", "libs/gpt/src/power_cuts.rs::a_cut_while_files_confirms_a_slot_keeps_a_table"])),
    ("libs/heap/src/lib.rs", NoOutsideInput("an allocator fed only by the program that links it")),
    ("libs/hid/src/lib.rs", Attacked(&["fuzz usb_descriptors", "libs/hid/src/proofs.rs::a_hostile_keyboard_never_gets_the_control_endpoint_or_empty_packets"])),
    ("libs/initrd/src/lib.rs", Attacked(&["mutants libs/initrd/src/lib.rs", "libs/initrd/src/proofs.rs::octal_fields_never_overflow"])),
    ("libs/iommu/src/amd.rs", MUTANTS_LATER),
    ("libs/iommu/src/amd/format.rs", MUTANTS_LATER),
    ("libs/iommu/src/amd/registers.rs", Attacked(&["libs/iommu/src/amd/registers.rs::every_pointer_lands_on_an_entry_inside_the_ring", "libs/iommu/src/amd/registers.rs::every_ring_length_is_read_from_its_own_bits"])),
    ("libs/iommu/src/entry.rs", MUTANTS_LATER),
    ("libs/iommu/src/faults.rs", MUTANTS_LATER),
    ("libs/iommu/src/lib.rs", MUTANTS_LATER),
    ("libs/keys/src/lib.rs", Attacked(&["libs/keys/src/proofs.rs::key_lists_from_disk_never_overrun"])),
    ("libs/net/src/dns.rs", Attacked(&["fuzz dns_answer", "mutants libs/net/src/dns.rs"])),
    ("libs/net/src/lib.rs", Attacked(&["fuzz net_frames", "libs/net/src/proofs.rs::hostile_ipv4_headers_stay_inside_the_frame"])),
    ("libs/net/src/tcp.rs", Attacked(&["fuzz net_frames", "mutants libs/net/src/tcp.rs"])),
    ("libs/net/src/tcp/receive.rs", NET_TCP),
    ("libs/net/src/tcp/segment.rs", NET_TCP),
    ("libs/protocols/src/account.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/audio.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/block.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/clock.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/compute.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/device.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/echo.rs", Attacked(&["fuzz wire_echo"])),
    ("libs/protocols/src/file.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/input.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/install.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/lane.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/lib.rs", MODULES),
    ("libs/protocols/src/power_source.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/process.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/screen.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/sensor.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/serial.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/socket.rs", PROTOCOL_FUZZ),
    ("libs/protocols/src/volume.rs", PROTOCOL_FUZZ),
    ("libs/report/src/cpu.rs", REPORT),
    ("libs/report/src/devices.rs", REPORT),
    ("libs/report/src/display.rs", REPORT),
    ("libs/report/src/lib.rs", NoOutsideInput("formats the test-mode report; its parser runs only in `cargo xtask report`, on reports a developer chose")),
    ("libs/report/src/proofs.rs", REPORT),
    ("libs/report/src/spread.rs", REPORT),
    ("libs/report/src/timing.rs", REPORT),
    ("libs/report/src/tpm.rs", REPORT),
    ("libs/report/src/usb.rs", REPORT),
    ("libs/report/src/verdict.rs", REPORT),
    ("libs/report/src/verdict/text.rs", REPORT),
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
    ("libs/shell/src/grammar.rs", Attacked(&["fuzz shell_line"])),
    ("libs/shell/src/lib.rs", SERVICE),
    ("libs/shell/src/records.rs", Attacked(&["fuzz shell_records"])),
    ("libs/shell/src/units.rs", Attacked(&["fuzz shell_line"])),
    ("libs/sign/src/ed25519.rs", MUTANTS_LATER),
    ("libs/sign/src/lib.rs", MUTANTS_LATER),
    ("libs/sign/src/mldsa.rs", MUTANTS_LATER),
    ("libs/sign/src/sha512.rs", MUTANTS_LATER),
    ("libs/sign/src/slhdsa.rs", MUTANTS_LATER),
    ("libs/tpm/src/endorsement.rs", MUTANTS_LATER),
    ("libs/tpm/src/lib.rs", Attacked(&["fuzz tpm_responses", "libs/tpm/src/proofs.rs::the_declared_size_is_checked_before_use"])),
    ("libs/tpm/src/probe.rs", MUTANTS_LATER),
    ("libs/vault/src/account.rs", Attacked(&["mutants libs/vault/src/account.rs"])),
    ("libs/vault/src/area.rs", Attacked(&["fuzz vault_header", "libs/vault/src/area/props.rs::a_cut_replacement_leaves_the_old_header_or_the_new_one"])),
    ("libs/vault/src/attempts.rs", ACCOUNTS),
    ("libs/vault/src/items.rs", Attacked(&["fuzz vault_items", "mutants libs/vault/src/items.rs"])),
    ("libs/vault/src/keyring.rs", Attacked(&["mutants libs/vault/src/keyring.rs", "libs/vault/tests/keys_leave_wiped.rs::keys_that_leave_the_ring_leave_no_copy"])),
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
const FORMATS: &[(&str, Answer)] = &[
    ("adkfs", Attacked(&["fuzz fs_image"])),
    ("GPT", FIRMWARE_TABLES),
    ("adkos-crypt4", VAULT),
    ("adkos-slots-1", VAULT),
    ("adkos-keys-2", RELEASE),
    ("adkos-boot-3", RELEASE),
    ("adkos-slot-2", RELEASE),
    ("adkos-program-1", RELEASE),
    ("adkos-signed-1", NoOutsideInput("planned; no code reads it yet, and its reader lands with its fuzz target")),
    ("adkos-report-1", NoOutsideInput("written by the test mode for people; only `cargo xtask report` reads it, on a developer's machine")),
    ("adkos-crypt", VAULT),
    ("adkos-crypt2", VAULT),
    ("adkos-crypt3", VAULT),
];

/// The files and formats that were waiting for an attack when this map
/// began. Nothing joins it; an entry leaves when its attack lands.
const STARTING_PENDING: [&str; 112] = [
    "GPT",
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
    "libs/fs/src/seal.rs",
    "libs/gpt/src/device_path.rs",
    "libs/gpt/src/installed.rs",
    "libs/iommu/src/amd.rs",
    "libs/iommu/src/amd/format.rs",
    "libs/iommu/src/entry.rs",
    "libs/iommu/src/faults.rs",
    "libs/iommu/src/lib.rs",
    "libs/protocols/src/account.rs",
    "libs/protocols/src/audio.rs",
    "libs/protocols/src/block.rs",
    "libs/protocols/src/clock.rs",
    "libs/protocols/src/compute.rs",
    "libs/protocols/src/device.rs",
    "libs/protocols/src/file.rs",
    "libs/protocols/src/input.rs",
    "libs/protocols/src/install.rs",
    "libs/protocols/src/lane.rs",
    "libs/protocols/src/power_source.rs",
    "libs/protocols/src/process.rs",
    "libs/protocols/src/screen.rs",
    "libs/protocols/src/sensor.rs",
    "libs/protocols/src/serial.rs",
    "libs/protocols/src/socket.rs",
    "libs/protocols/src/volume.rs",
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
    let exists =
        |path: &str, attack: &str| attack_exists(workspace, &tree.mutant_globs, path, attack);
    let problems = problems(&tree, FILES, FORMATS, &STARTING_PENDING, &exists);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n").into())
    }
}

/// The row of `path`, if it has one.
fn answer_for(files: &[(&str, Answer)], path: &str) -> Option<Answer> {
    files
        .iter()
        .find(|(file, _)| *file == path)
        .map(|(_, answer)| *answer)
}

/// Code lines per answer and the share that is attacked.
pub fn report(workspace: &Path) -> Result {
    let tree = Tree::read(workspace)?;
    let (mut attacked, mut closed, mut pending) = (0, 0, 0);
    for (path, source) in &tree.sources {
        let lines = size::code_lines(source);
        match answer_for(FILES, path) {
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

/// The module paths, such as `libs/fs/src/props`, that their parent
/// declares only for tests or Kani proofs.
fn gated_modules(sources: &[(String, String)]) -> Vec<String> {
    let mut gated = Vec::new();
    for (path, source) in sources {
        let lines: Vec<&str> = source.lines().map(str::trim).collect();
        for (index, line) in lines.iter().enumerate() {
            let Some(name) = declared_module(line) else {
                continue;
            };
            let attributes = lines[..index]
                .iter()
                .rev()
                .take_while(|line| line.starts_with("#["));
            if attributes.clone().any(|attribute| is_test_gate(attribute)) {
                gated.push(format!("{}/{name}", module_directory(path)));
            }
        }
    }
    gated
}

/// `name` in `mod name;` or `mod name {`, public or not.
fn declared_module(line: &str) -> Option<&str> {
    let line = line.strip_prefix("pub ").unwrap_or(line);
    let rest = line.strip_prefix("mod ")?;
    let name = rest.trim_end_matches([';', '{']).trim();
    (rest.ends_with(';') || rest.ends_with('{')).then_some(name)
}

/// `#[cfg(test)]`, `#[cfg(kani)]` and the like, but not `not(test)`.
fn is_test_gate(attribute: &str) -> bool {
    attribute.starts_with("#[cfg(")
        && !attribute.contains("not(")
        && (attribute.contains("test") || attribute.contains("kani"))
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
fn glob_matches(glob: &str, path: &str) -> bool {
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

/// Every way the tree and the tables disagree.
fn problems(
    tree: &Tree,
    files: &[(&str, Answer)],
    formats: &[(&str, Answer)],
    starting_pending: &[&str],
    exists: &dyn Fn(&str, &str) -> bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut names: Vec<&str> = files.iter().chain(formats).map(|(name, _)| *name).collect();
    names.sort_unstable();
    for pair in names.windows(2).filter(|pair| pair[0] == pair[1]) {
        problems.push(format!("{} has two rows", pair[0]));
    }
    for (path, source) in &tree.sources {
        match answer_for(files, path) {
            None => problems.push(format!(
                "{path} has no row in xtask/src/attack_map.rs: name its attack, or why nothing from outside reaches it"
            )),
            Some(NoOutsideInput(_)) => {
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
    for (format, answer) in formats {
        if let Attacked(attacks) = answer
            && let Some(other) = attacks.iter().find(|attack| !attack.starts_with("fuzz "))
        {
            problems.push(format!("`{format}` needs a fuzz target, not `{other}`"));
        }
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
    exists: &dyn Fn(&str, &str) -> bool,
) -> Vec<String> {
    match answer {
        Attacked([]) => vec![format!("{name} is attacked by nothing")],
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
    fn only_modules_declared_for_tests_or_proofs_are_left_out() {
        let source = |path: &str, text: &str| (path.to_owned(), text.to_owned());
        let sources = [
            source(
                "libs/a/src/lib.rs",
                "mod proofs;\n#[cfg(test)]\nmod props;\n#[cfg(test)]\n#[allow(x)]\nmod tests {\n}\n",
            ),
            source(
                "libs/a/src/area.rs",
                "#[cfg(kani)]\nmod proofs;\n#[cfg(not(test))]\nmod real;\n",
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
    fn a_file_with_two_rows_fails() {
        let tree = tree(&[("libs/a/src/lib.rs", "")], &[]);
        let files = [
            ("libs/a/src/lib.rs", Attacked(&["fuzz a"])),
            ("libs/a/src/lib.rs", Attacked(&["fuzz a"])),
        ];
        let problems = problems(&tree, &files, &[], &[], &only_fuzz_a);
        assert_eq!(problems, ["libs/a/src/lib.rs has two rows"]);
    }

    #[test]
    fn a_format_is_attacked_only_by_a_fuzz_target() {
        let tree = tree(&[], &["fmt-3"]);
        let formats = [("fmt-3", Attacked(&["fuzz a", "libs/a/src/proofs.rs::p"]))];
        let problems = problems(&tree, &[], &formats, &[], &|_, _| true);
        assert_eq!(
            problems,
            ["`fmt-3` needs a fuzz target, not `libs/a/src/proofs.rs::p`"]
        );
    }

    #[test]
    fn examine_globs_are_read_from_their_list_only() {
        let mutants =
            "examine_globs = [\n    \"a/*.rs\",\n    \"b.rs\",\n]\nexclude_globs = [\"c.rs\"]\n";
        assert_eq!(examine_globs(mutants), ["a/*.rs", "b.rs"]);
    }
}
