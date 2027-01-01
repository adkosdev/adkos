use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use std::{env, fmt, fs};

use adkos_bytes::{Fields, le};

use crate::Result;
use crate::age;
use crate::build::{self, COMMAND_LINE_PATH, KERNEL_PATH, Profile};
use crate::ek::Issuer;
use crate::faults::{self, Fault};
use crate::firmware_keys;
use crate::interrupts;
use crate::qemu::{self, DISK_PASSWORD, Machine, Screen, Session};
use crate::slots;
use adkos_console::BootLog;
use adkos_gpt::Slot;
use adkos_vault::header::{Copies, Kind};

pub const PROTECTED_CPU: &str = "qemu64,+smep,+smap,+umip,+rdrand";
/// An Intel CPU without `IA32_ARCH_CAPABILITIES`, so open to Meltdown.
const MELTDOWN_CPU: &str = "qemu64,vendor=GenuineIntel,+smep,+smap";
/// A CPU without IBRS or IBPB, that does not say it runs under a hypervisor,
/// so the kernel cannot tell it from unpatched hardware.
const UNPROTECTED_CPU: &str = "qemu64,-hypervisor,-spec-ctrl";

/// QEMU 10 and later translate DMA from emulated devices behind an AMD IOMMU only with `dma-remap=on`; older versions always do and reject the option.
fn amd_iommu() -> &'static str {
    let help = std::process::Command::new("qemu-system-x86_64")
        .args(["-device", "amd-iommu,help"])
        .output();
    if help.is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("dma-remap")) {
        "amd-iommu,intremap=on,dma-remap=on"
    } else {
        "amd-iommu,intremap=on"
    }
}

type Check = fn(&Path) -> Result;

/// The boot scenarios, in name order, so that two new scenarios land in
/// different places of the list.
const SCENARIOS: &[(&str, Check)] = &[
    ("answers_what_a_day_asks", answers_what_a_day_asks),
    (
        "asks_for_the_password_with_little_memory",
        crate::little_memory::asks_for_the_password_with_little_memory,
    ),
    (
        "boots_after_an_interrupted_variable_write",
        boots_after_an_interrupted_variable_write,
    ),
    ("boots_on_one_cpu_when_asked", boots_on_one_cpu_when_asked),
    (
        "boots_over_and_over_in_test_mode",
        boots_over_and_over_in_test_mode,
    ),
    ("boots_the_base_from_ab_slots", boots_the_base_from_ab_slots),
    ("boots_the_install_image", boots_the_install_image),
    ("boots_the_kernel_on_aarch64", boots_the_kernel_on_aarch64),
    (
        "boots_the_signed_loader_on_aarch64",
        boots_the_signed_loader_on_aarch64,
    ),
    ("boots_to_kernel_with_256_mib", |esp| {
        boots(
            Machine::new(esp.to_path_buf()).memory(256),
            "cpus=1 online=1 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("boots_with_512_mib_and_4_cpus", |esp| {
        boots(
            Machine::new(esp.to_path_buf()).memory(512).cpus(4),
            "cpus=4 online=4 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    (
        "boots_with_an_empty_options_file",
        boots_with_an_empty_options_file,
    ),
    ("boots_with_memory_above_4_gib", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .memory(5120)
                .cpus(8)
                .option("-cpu", "max")
                .sata(),
            "cpus=8 online=8 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("boots_without_acpi", boots_without_acpi),
    (
        "drives_modern_virtio_behind_an_iommu",
        drives_modern_virtio_behind_an_iommu,
    ),
    (
        "drives_more_than_four_usb_controllers",
        drives_more_than_four_usb_controllers,
    ),
    (
        "enforces_the_base_security_floor",
        enforces_the_base_security_floor,
    ),
    (
        "enrols_its_own_secure_boot_key_with_a_tpm",
        enrols_its_own_secure_boot_key_with_a_tpm,
    ),
    (
        "finds_the_console_through_spcr",
        finds_the_console_through_spcr,
    ),
    (
        "forgets_what_was_typed_as_a_secret",
        forgets_what_was_typed_as_a_secret,
    ),
    (
        "gives_back_what_every_lifecycle_takes",
        gives_back_what_every_lifecycle_takes,
    ),
    ("isolates_device_dma_with_an_amd_iommu", |esp| {
        if qemu::version().is_some_and(|version| version < (10, 1)) {
            return skip(
                "QEMU before 10.1 never moves AMD-Vi's event log tail, so no blocked DMA shows",
            );
        }
        boots(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .iommu(Some(amd_iommu()))
                .option("-device", "edu"),
            "cpus=2 online=2 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("isolates_device_dma_with_an_iommu", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-device", "edu")
                .nvme_behind_a_root_port()
                .second_root(),
            "cpus=2 online=2 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("isolates_kernel_page_tables_on_intel", |esp| {
        boots_with(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-cpu", MELTDOWN_CPU),
            "cpus=2 online=2 io-apics=1 apic=any clock=acpi-pm",
            "adkos: protections nx=on smep=on smap=on",
        )
    }),
    ("isolates_user_mode_with_smep_smap_and_umip", |esp| {
        boots_with(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-cpu", PROTECTED_CPU),
            "cpus=2 online=2 io-apics=1 apic=any clock=acpi-pm",
            "adkos: protections nx=on smep=on smap=on umip=on",
        )
    }),
    (
        "keeps_late_dma_out_of_new_memory_behind_an_amd_iommu",
        keeps_late_dma_out_of_new_memory_behind_an_amd_iommu,
    ),
    (
        "keeps_late_dma_out_of_new_memory_behind_an_iommu",
        keeps_late_dma_out_of_new_memory_behind_an_iommu,
    ),
    (
        "keeps_late_dma_out_of_new_memory_without_an_iommu",
        keeps_late_dma_out_of_new_memory_without_an_iommu,
    ),
    (
        "keeps_no_frames_of_a_driver_killed_behind_an_iommu",
        keeps_no_frames_of_a_driver_killed_behind_an_iommu,
    ),
    (
        "keeps_no_registers_in_the_entry_pages",
        keeps_no_registers_in_the_entry_pages,
    ),
    ("keeps_smt_siblings_offline", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .memory(512)
                .cpus(4)
                .option("-smp", "4,sockets=1,cores=2,threads=2"),
            "cpus=4 online=2 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    (
        "keeps_the_firmware_parameters_from_the_system",
        keeps_the_firmware_parameters_from_the_system,
    ),
    (
        "keeps_users_encrypted_with_a_tpm",
        keeps_users_encrypted_with_a_tpm,
    ),
    (
        "keeps_users_sealed_with_a_crb_tpm",
        keeps_users_sealed_with_a_crb_tpm,
    ),
    ("kernel_code_is_read_only", |esp| {
        faults(
            esp,
            "code-write",
            &["exception page-fault code=0x3 ", " address=0xffffffff8"],
        )
    }),
    ("kernel_data_is_not_executable", |esp| {
        faults(
            esp,
            "data-execute",
            &["exception page-fault code=0x11 ", " address=0xffffffff8"],
        )
    }),
    (
        "kills_only_the_program_an_nmi_interrupts",
        kills_only_the_program_an_nmi_interrupts,
    ),
    ("lacks_memory_cleanly_below_the_least", |esp| {
        lacks_memory_cleanly_below_the_least(esp)
    }),
    (
        "leaves_virtio_disks_around_the_iommu_off_in_test_mode",
        leaves_virtio_disks_around_the_iommu_off_in_test_mode,
    ),
    ("moves_programs_on_every_boot", moves_programs_on_every_boot),
    ("null_dereference_faults", |esp| {
        faults(
            esp,
            "null-deref",
            &["exception page-fault code=0x0 ", " address=0x0"],
        )
    }),
    (
        "opens_a_disk_with_a_worn_header_copy",
        opens_a_disk_with_a_worn_header_copy,
    ),
    (
        "opens_by_the_recovery_code_when_the_tpm_fails",
        opens_by_the_recovery_code_when_the_tpm_fails,
    ),
    (
        "opens_the_disk_after_a_firmware_update",
        crate::firmware_update::opens_the_disk_after_a_firmware_update,
    ),
    ("opens_the_disk_with_the_least_memory", |esp| {
        opens_the_disk_with_the_least_memory(esp)
    }),
    (
        "proves_ahci_dma_blocked_in_test_mode",
        proves_ahci_dma_blocked_in_test_mode,
    ),
    (
        "proves_nvme_dma_blocked_in_test_mode",
        proves_nvme_dma_blocked_in_test_mode,
    ),
    (
        "proves_virtio_dma_blocked_in_test_mode",
        proves_virtio_dma_blocked_in_test_mode,
    ),
    (
        "raises_no_release_a_worn_header_copy_does_not_take",
        raises_no_release_a_worn_header_copy_does_not_take,
    ),
    (
        "raises_the_release_index_with_the_persistent_tpm_key",
        raises_the_release_index_with_the_persistent_tpm_key,
    ),
    (
        "reads_a_disk_that_refuses_its_new_seal_with_a_tpm",
        reads_a_disk_that_refuses_its_new_seal_with_a_tpm,
    ),
    (
        "reads_a_disk_that_takes_no_writes_with_a_tpm",
        reads_a_disk_that_takes_no_writes_with_a_tpm,
    ),
    (
        "reads_a_disk_that_takes_no_writes_without_a_tpm",
        reads_a_disk_that_takes_no_writes_without_a_tpm,
    ),
    ("reads_the_tpm_in_test_mode", reads_the_tpm_in_test_mode),
    (
        "reads_usb_storage_behind_a_hub",
        reads_usb_storage_behind_a_hub,
    ),
    ("refuses_a_cpu_without_no_execute", |esp| {
        let mut session = Machine::new(esp.to_path_buf())
            .option("-cpu", "qemu64,-nx")
            .boot()?;
        session.expect("adkos-boot: error: this CPU cannot mark pages no-execute")?;
        Ok(())
    }),
    (
        "refuses_a_tpm_chip_without_its_certificate",
        refuses_a_tpm_chip_without_its_certificate,
    ),
    (
        "refuses_a_tpm_on_interrupt_messages",
        refuses_a_tpm_on_interrupt_messages,
    ),
    (
        "refuses_an_amd_iommu_out_of_place",
        refuses_an_amd_iommu_out_of_place,
    ),
    (
        "refuses_an_intel_iommu_on_memory",
        refuses_an_intel_iommu_on_memory,
    ),
    (
        "refuses_dma_to_virtio_that_bypasses_the_iommu",
        refuses_dma_to_virtio_that_bypasses_the_iommu,
    ),
    ("refuses_dma_without_an_iommu", |esp| {
        refuses_dma(
            Machine::new(esp.to_path_buf()).iommu(None),
            "cpus=1 online=1 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("refuses_dma_without_interrupt_remapping", |esp| {
        let mut session = Machine::new(esp.to_path_buf())
            .iommu(Some("intel-iommu,intremap=off"))
            .boot()?;
        session.expect("adkos-boot: iommu units=1 ready to block")?;
        session.expect("adkos: iommu units=1 active=yes blocking=1 pre-boot=no translating=1")?;
        session.expect("adkos: interrupt remapping=no")?;
        session.expect("adkos: dma refused for ")?;
        Ok(())
    }),
    (
        "refuses_to_open_a_damaged_volume",
        refuses_to_open_a_damaged_volume,
    ),
    (
        "rejects_kernel_that_is_not_elf",
        rejects_kernel_that_is_not_elf,
    ),
    ("rejects_tampered_initrd", rejects_tampered_initrd),
    ("rejects_truncated_kernel", rejects_truncated_kernel),
    (
        "repeats_the_checks_without_losing_memory_in_a_long_test",
        repeats_the_checks_without_losing_memory_in_a_long_test,
    ),
    (
        "reports_a_silent_tpm_in_test_mode",
        reports_a_silent_tpm_in_test_mode,
    ),
    ("reports_an_nmi_in_an_entry", reports_an_nmi_in_an_entry),
    ("reports_missing_kernel", reports_missing_kernel),
    ("restarts_a_loader_that_hangs", restarts_a_loader_that_hangs),
    ("restarts_on_a_machine_check", restarts_on_a_machine_check),
    (
        "restarts_once_the_kernel_fails",
        restarts_once_the_kernel_fails,
    ),
    (
        "rests_in_little_memory",
        crate::little_memory::rests_in_little_memory,
    ),
    ("rests_when_idle", crate::rest::rests_when_idle),
    (
        "rotates_and_revokes_signing_keys",
        rotates_and_revokes_signing_keys,
    ),
    ("runs_no_programs_on_a_cpu_without_branch_controls", |esp| {
        let mut session = Machine::new(esp.to_path_buf())
            .option("-cpu", UNPROTECTED_CPU)
            .boot()?;
        session.expect("adkos: speculation ibrs=off")?;
        session.expect(
            "adkos: stopped: programs could read the kernel through its indirect branches",
        )?;
        Ok(())
    }),
    (
        "saves_the_report_without_an_iommu_in_test_mode",
        saves_the_report_without_an_iommu_in_test_mode,
    ),
    (
        "sends_no_stray_ahci_dma_without_an_iommu_in_test_mode",
        sends_no_stray_ahci_dma_without_an_iommu_in_test_mode,
    ),
    (
        "sends_no_stray_nvme_dma_without_an_iommu_in_test_mode",
        sends_no_stray_nvme_dma_without_an_iommu_in_test_mode,
    ),
    (
        "sets_every_mode_of_a_cpu_itself",
        sets_every_mode_of_a_cpu_itself,
    ),
    (
        "shows_every_check_in_selftest",
        shows_every_check_in_selftest,
    ),
    (
        "shows_the_boot_log_until_the_kernel_stops",
        shows_the_boot_log_until_the_kernel_stops,
    ),
    ("stack_overflow_hits_the_guard_page", |esp| {
        faults(esp, "stack-overflow", &["exception page-fault code=0x2"])
    }),
    (
        "stages_its_secure_boot_key_again_on_a_later_day_with_a_tpm",
        stages_its_secure_boot_key_again_on_a_later_day_with_a_tpm,
    ),
    ("stays_idle_on_a_starved_host", stays_idle_on_a_starved_host),
    (
        "stays_stopped_once_the_kernel_fails_in_test_mode",
        stays_stopped_once_the_kernel_fails_in_test_mode,
    ),
    (
        "stops_a_device_the_firmware_left_active",
        stops_a_device_the_firmware_left_active,
    ),
    (
        "stops_on_a_pci_segment_other_than_0",
        stops_on_a_pci_segment_other_than_0,
    ),
    (
        "survives_a_power_cut_at_every_flush",
        crate::flush_cuts::survives_a_power_cut_at_every_flush,
    ),
    (
        "survives_a_power_cut_changing_the_disk_password",
        crate::setup_cuts::survives_a_power_cut_changing_the_disk_password,
    ),
    (
        "survives_a_power_cut_in_the_first_setup_with_a_tpm",
        crate::setup_cuts::survives_a_power_cut_in_the_first_setup_with_a_tpm,
    ),
    (
        "survives_a_power_cut_sealing_to_a_new_tpm",
        crate::setup_cuts::survives_a_power_cut_sealing_to_a_new_tpm,
    ),
    (
        "survives_losing_the_tpm_after_the_first_setup",
        survives_losing_the_tpm_after_the_first_setup,
    ),
    (
        "survives_losing_the_tpm_in_the_first_setup",
        survives_losing_the_tpm_in_the_first_setup,
    ),
    (
        "throttles_passwords_on_a_full_volume",
        throttles_passwords_on_a_full_volume,
    ),
    ("types_on_a_usb_keyboard", types_on_a_usb_keyboard),
    (
        "types_on_a_usb_keyboard_beside_the_dma_probe",
        types_on_a_usb_keyboard_beside_the_dma_probe,
    ),
    (
        "uses_the_network_in_test_mode",
        uses_the_network_in_test_mode,
    ),
    ("uses_x2apic_when_the_cpu_has_it", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-cpu", "max,+x2apic"),
            "cpus=2 online=2 io-apics=1 apic=x2apic clock=acpi-pm",
        )
    }),
    ("uses_xapic_when_the_cpu_lacks_x2apic", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-cpu", "qemu64,-x2apic"),
            "cpus=2 online=2 io-apics=1 apic=xapic clock=acpi-pm",
        )
    }),
    (
        "wipes_the_memory_of_a_program_that_ended",
        wipes_the_memory_of_a_program_that_ended,
    ),
    (
        "writes_through_a_stop_with_a_write_in_flight",
        writes_through_a_stop_with_a_write_in_flight,
    ),
];

/// The name of every boot scenario.
pub fn names() -> impl Iterator<Item = &'static str> {
    SCENARIOS
        .iter()
        .chain(SHIPPED_SCENARIOS)
        .map(|(name, _)| *name)
}

/// A scenario that cannot run here: the host CPU lacks a feature, or a tool
/// is missing or too old. It fails the run in CI ([`skips_fail`]).
#[derive(Debug)]
struct Skipped {
    reason: String,
}

impl fmt::Display for Skipped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl std::error::Error for Skipped {}

pub fn skip(reason: &str) -> Result {
    let reason = reason.to_owned();
    Err(Box::new(Skipped { reason }))
}

/// Whether `error` says the check could not run here, where that is allowed
/// ([`skips_fail`]).
pub fn is_skipped(error: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    !skips_fail() && error.downcast_ref::<Skipped>().is_some()
}

/// Whether a skipped scenario fails the run: in CI, which sets `CI`, and
/// wherever `ADKOS_REQUIRE_TOOLS` is set, since a check that does not run
/// there would pass unseen.
pub fn skips_fail() -> bool {
    env::var_os("CI").is_some() || env::var_os("ADKOS_REQUIRE_TOOLS").is_some()
}

/// The scenarios that boot the image that ships, which has no test programs.
const SHIPPED_SCENARIOS: &[(&str, Check)] = &[
    ("keeps_the_serial_port_quiet", keeps_the_serial_port_quiet),
    ("runs_no_dma_probe", runs_no_dma_probe),
];
const FIRMWARE_MEMORY_MIB: u64 = 24;
const SCREEN_ATTEMPTS: usize = 20;
const ECHO_ATTEMPTS: usize = 20;
const SILENT_ATTEMPTS: usize = 4;
const STREAM_BYTES: usize = 100_000;
/// The slowest the release echo may stream, in kilobits per second: twice
/// the 1.6 Mbit/s that an echo sleeping until the next 10 ms timer tick
/// after each write of one segment reached on any machine.
const STREAM_FLOOR_KBIT: u64 = 3200;
const MIN_IDLE_PERCENT: u64 = 90;
const IDLE_WINDOWS: usize = 4;
/// The busy loops that share a core with the machine on a starved host.
const STARVED_LOOPS: usize = 4;
/// How many answers of the shell fill the screen of a machine that has just
/// opened its disk, so that each later answer scrolls it and costs the same.
const SCREEN_FILLING_ASKS: usize = 12;
/// Programs that use the network one after another: ten times the 64
/// mappings a process may hold at once, so that `net` must let go of each
/// one's lane, and a slot kept by each would run out ten times over.
const NETWORK_PROGRAMS: u32 = 640;
/// The time each of those programs adds to the session.
const NETWORK_PROGRAM_TIME: Duration = Duration::from_secs(2);
/// Channels to `net` that `crowd` asks for at once: more than ten times the
/// programs `net` serves at once, and ten times the 64 mappings a process may
/// hold.
const CROWD_ASKS: u32 = 640;
/// The time the runs of `crowd` add to the session.
const CROWD_TIME: Duration = Duration::from_secs(90);
/// How long the right password is left alone after too many wrong ones: half
/// again the machine's wait of a second, most of it with QEMU stopped.
const LOCKOUT_FROZEN: Duration = Duration::from_millis(1200);
const LOCKOUT_RUNNING: Duration = Duration::from_millis(300);
/// Rounds of [`gives_back_what_every_lifecycle_takes`] before it notes what
/// is held: the shell's heap and the file system's largest transaction reach
/// their size within them, but for one arena that the heap of `files` may take
/// later.
const LIFECYCLE_WARM_ROUNDS: u32 = 16;
/// Rounds it counts after that: more than the 64 mappings a process may hold
/// at once, so a mapping `files` kept would also run out, and enough that the
/// KiB a round [`gave_back`] lets go exceeds that arena, of 25 pages, and its
/// page table.
const LIFECYCLE_ROUNDS: u32 = 144;
/// The time each round adds to the session.
const LIFECYCLE_ROUND_TIME: Duration = Duration::from_secs(3);
const SLEEP_RANGE: Range<Duration> = Duration::from_millis(500)..Duration::from_secs(3);
/// The most a busy host adds to the upper limit of the sleep. The longest
/// sleep seen on a host with fewer free cores than the machine had CPUs was
/// 4.3 s.
const SLEEP_HOST_WAIT: Duration = Duration::from_secs(3);

/// The build the scenarios boot. Only in the release build is a rate a
/// measure of how the programs wait rather than of unoptimized code or of a
/// kernel slowed by KASAN, and each build needs its own least memory.
static PROFILE: Mutex<Profile> = Mutex::new(Profile::Debug);

/// Records the build the checks run against, for checks that differ by build.
pub fn note_profile(profile: Profile) {
    *PROFILE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = profile;
}

pub fn profile() -> Profile {
    *PROFILE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs every scenario. In CI a scenario that cannot run fails instead of
/// being skipped ([`skips_fail`]).
pub fn run_all(profile: Profile) -> Result {
    note_profile(profile);
    let shipped = build::system(profile, false)?;
    let shipped_results = run_shipped(&shipped);
    let esp = build::system(profile, true)?;
    let next = AtomicUsize::new(0);
    let finished: Mutex<Vec<Option<Result>>> = Mutex::new(SCENARIOS.iter().map(|_| None).collect());
    let cores = thread::available_parallelism().map_or(1, usize::from);
    let workers = scenarios_at_once(cores, qemu::has_kvm());
    thread::scope(|scope| {
        for _ in 0..workers.min(SCENARIOS.len()) {
            scope.spawn(|| {
                while let Some((name, check)) = SCENARIOS.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    let index = SCENARIOS.iter().position(|entry| entry.0 == *name);
                    let result = run_and_forget(&esp, name, *check);
                    if let (Some(index), Ok(mut finished)) = (index, finished.lock()) {
                        finished[index] = Some(result);
                    }
                }
            });
        }
    });
    let results: Vec<(&str, Result)> = SCENARIOS
        .iter()
        .zip(
            finished
                .into_inner()
                .map_err(|_| "a scenario thread panicked")?,
        )
        .map(|((name, _), result)| {
            (
                *name,
                result.unwrap_or_else(|| Err("scenario thread panicked".into())),
            )
        })
        .chain(shipped_results)
        .collect();
    report(&results)
}

/// Runs each scenario of the image that ships, all at once.
fn run_shipped(shipped: &Path) -> Vec<(&'static str, Result)> {
    thread::scope(|scope| {
        let running: Vec<_> = SHIPPED_SCENARIOS
            .iter()
            .map(|(name, check)| {
                let run = move || run_and_forget(shipped, name, *check);
                (*name, scope.spawn(run))
            })
            .collect();
        running
            .into_iter()
            .map(|(name, thread)| {
                let result = thread.join();
                (
                    name,
                    result.unwrap_or_else(|_| Err("scenario thread panicked".into())),
                )
            })
            .collect()
    })
}

/// How many scenarios `run_all` runs.
pub fn count() -> usize {
    SCENARIOS.len() + SHIPPED_SCENARIOS.len()
}

/// Runs the scenario called `name` alone.
pub fn run_one(profile: Profile, name: &str) -> Result {
    note_profile(profile);
    let named = |(known, _): &&(&str, Check)| *known == name;
    let shipped = SHIPPED_SCENARIOS.iter().find(named);
    let (_, check) = shipped
        .or_else(|| SCENARIOS.iter().find(named))
        .ok_or_else(|| format!("no scenario is called {name}"))?;
    let result = build::system(profile, shipped.is_none())
        .and_then(|esp| prepare(&esp, name))
        .and_then(|copy| timed(name, || check(&copy)));
    report(&[(name, result)])
}

/// Prints how each scenario ended and the totals; fails if one failed.
fn report(results: &[(&str, Result)]) -> Result {
    let (mut failed, mut not_run) = (0, 0);
    for (name, result) in results {
        match result {
            Ok(()) => println!("scenario {name} ... ok"),
            Err(error) if is_skipped(error.as_ref()) => {
                not_run += 1;
                println!("scenario {name} ... skipped: {error}");
            }
            Err(error) => {
                failed += 1;
                println!("scenario {name} ... FAILED\n{error}");
            }
        }
    }
    println!(
        "{} scenarios, {failed} failed, {not_run} skipped",
        results.len()
    );
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} boot scenarios failed").into())
    }
}

/// An image built as it ships, without the serial console the other
/// scenarios drive: the serial port shows the kernel's messages, with those
/// of its own user-mode check, but nothing a service writes, not even the
/// shell's disk prompt, and what is typed on it reaches no one.
/// After the kernel's own user-mode check, which runs in test mode on every
/// boot, its lines about a program's end and its audits carry no number the
/// program chose.
fn keeps_the_serial_port_quiet(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).boot()?;
    session.expect("adkos: drivers started")?;
    session.type_serial(&format!("{DISK_PASSWORD}\rrun hello\r"))?;
    thread::sleep(Duration::from_secs(5));
    for shell_files_and_users in [9, 14, 18] {
        session.reject(&format!("adkos: process {shell_files_and_users} says "))?;
    }
    if session.saw("adkos: check user-mode ok").is_none() {
        return Err("the kernel's user-mode check did not end".into());
    }
    let after_check = session
        .saw_all("adkos: ")
        .skip_while(|line| !line.contains("adkos: check user-mode ok"));
    for line in after_check {
        reject_chosen_number(line)?;
        if audit_detail(line) {
            return Err(format!("an audit carried a number: {line:?}").into());
        }
    }
    Ok(())
}

/// Whether an audit line goes on past its process number with another number.
fn audit_detail(line: &str) -> bool {
    line.split_once("adkos: audit process ")
        .map(|(_, rest)| rest.trim_start_matches(|c: char| c.is_ascii_digit()))
        .is_some_and(|event| event.contains(|c: char| c.is_ascii_digit()))
}

/// Fails if `line`, a kernel line about a process, carries an exit code, a
/// faulting address, a stack or a count of large pages.
fn reject_chosen_number(line: &str) -> Result {
    let Some((_, rest)) = line.split_once("adkos: process ") else {
        return Ok(());
    };
    let event = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    let chosen = ["code=", "address=", "stack=", "large-pages="];
    if !chosen.iter().any(|number| event.contains(number)) {
        return Ok(());
    }
    Err(format!("a number reached the serial port: {line:?}").into())
}

/// How many scenarios run at once: one per core with KVM. Without it QEMU
/// emulates each CPU of a guest on a thread of the host and most machines
/// here have two, so half as many run: a guest that waits for the host
/// counts the wait as its own work, and [`stays_idle`] fails.
fn scenarios_at_once(cores: usize, kvm: bool) -> usize {
    if kvm { cores } else { (cores / 2).max(1) }
}

/// The image that ships never runs the DMA probe, even with QEMU's `edu`
/// present: the probe writes to the registers a device declares, and any
/// device can report `edu`'s IDs. Nor does it give the `rtl8139` card to the
/// driver of the late DMA scenarios, even in test mode, where they do.
fn runs_no_dma_probe(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let mut session = Machine::new(esp.to_path_buf())
        .option("-device", "edu")
        .option("-device", "rtl8139,romfile=")
        .boot()?;
    session.sees("adkos: test mode, not secure")?;
    session.expect("adkos: drivers started")?;
    session.reject("adkos: driver fault for")?;
    session.reject("adkos: iommu mapped dma")?;
    session.reject("adkos: iommu probe")
}

/// Runs scenario `name` on a copy of `esp`, and removes the copy and the
/// disks and firmware state beside it once it passes, so that a run of
/// every scenario needs room for the failed ones only.
fn run_and_forget(esp: &Path, name: &str, check: Check) -> Result {
    let copy = prepare(esp, name)?;
    let result = timed(name, || check(&copy));
    if result.is_ok() {
        forget(&copy, name).map_err(|error| format!("removing {}: {error}", copy.display()))?;
    }
    result
}

/// The least time left that is no cause for concern: a scenario below it
/// needs no more than a machine half again as slow to run out of time.
const NEAR_LIMIT: Duration = Duration::from_secs(30);

/// Runs `check` and prints how long scenario `name` took and the least time
/// a wait of its machines had left, with a warning on the run's page in CI
/// below [`NEAR_LIMIT`]: a scenario that grows towards its time limit shows
/// before it runs into it.
fn timed(name: &str, check: impl FnOnce() -> Result) -> Result {
    let started = Instant::now();
    let _ = qemu::take_least_left();
    let result = check();
    let took = started.elapsed().as_secs();
    match qemu::take_least_left() {
        Some(left) => {
            println!(
                "time scenario {name} s={took} least-left-s={}",
                left.as_secs()
            );
            if left < NEAR_LIMIT {
                println!(
                    "::warning::scenario {name} came near its time limit: make it do less, not wait longer"
                );
            }
        }
        None => println!("time scenario {name} s={took} least-left-s=none"),
    }
    result
}

/// Removes the copy of a scenario's ESP and every file named after it in
/// the same directory (`<name>.scratch.img`, `<name>.tpm` and the like).
fn forget(copy: &Path, name: &str) -> Result {
    let directory = copy.parent().ok_or("a scenario copy has no directory")?;
    let prefix = format!("{name}.");
    fs::remove_dir_all(copy)?;
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let beside = path
            .file_name()
            .is_some_and(|file| file.to_string_lossy().starts_with(&prefix));
        if !beside {
            continue;
        }
        if path.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

pub fn prepare(esp: &Path, name: &str) -> Result<PathBuf> {
    let copy = build::target_directory().join("scenarios").join(name);
    if copy.exists() {
        fs::remove_dir_all(&copy)?;
    }
    let _ = fs::remove_file(copy.with_extension("ovmf-vars.fd"));
    for state in ["tpm", qemu::TAKEN_TPM] {
        let _ = fs::remove_dir_all(copy.with_extension(state));
    }
    copy_tree(esp, &copy)?;
    Ok(copy)
}

/// The kernel for `AArch64` starts on QEMU's `virt` board, described only by
/// its Devicetree, and logs the console UART and the virtio devices the blob
/// names on that UART.
fn boots_the_kernel_on_aarch64(esp: &Path) -> Result {
    if crate::qemu_aarch64::firmware().is_none() {
        return skip("AAVMF, edk2's `AArch64` firmware, is not installed");
    }
    build::use_aarch64_kernel(esp)?;
    let run = crate::qemu_aarch64::boot(esp, crate::qemu_aarch64::Description::Devicetree)?;
    for line in [
        "adkos-boot: starting kernel",
        "adkos: started on aarch64, console uart at 0x9000000",
        "adkos: virtio-mmio devices=32 left out=0",
        "adkos: virtio-mmio at 0xa003e00",
        "adkos: stopped",
    ] {
        if !run.console.iter().any(|printed| printed.contains(line)) {
            return Err(format!("no `{line}`:\n{}", run.console.join("\n")).into());
        }
    }
    Ok(())
}

/// The same signed loader, built for `AArch64`, boots on QEMU's `virt`
/// board with edk2's firmware: it reads the keys, checks the release's
/// signature over itself, the kernel and the initrd, maps a stand-in kernel
/// ([`crate::stub_kernel`]) and enters it, and the stand-in ends QEMU with
/// its own exit code, which only code that ran after the switch of tables
/// can do.
/// The same system with one byte of the kernel changed stops at the
/// signature.
fn boots_the_signed_loader_on_aarch64(esp: &Path) -> Result {
    if crate::qemu_aarch64::firmware().is_none() {
        return skip("AAVMF, edk2's `AArch64` firmware, is not installed");
    }
    let kernel = crate::stub_kernel::image();
    build::use_aarch64(esp, &kernel)?;
    let run = crate::qemu_aarch64::boot(esp, crate::qemu_aarch64::Description::Acpi)?;
    let printed = |line: &str| run.console.iter().any(|printed| printed.contains(line));
    for line in [
        LOADING_KERNEL,
        "adkos-boot: kernel and initrd signatures verified",
        "kaslr=yes",
        "adkos-boot: starting kernel",
    ] {
        if !printed(line) {
            return Err(format!("no `{line}`:\n{}", run.console.join("\n")).into());
        }
    }
    if run.exit_code != Some(crate::stub_kernel::EXIT_CODE) {
        return Err(format!(
            "the kernel did not exit with its code ({:?}):\n{}",
            run.exit_code,
            run.console.join("\n")
        )
        .into());
    }
    let mut changed = kernel;
    if let Some(byte) = changed.last_mut() {
        *byte ^= 1;
    }
    fs::write(esp.join(KERNEL_PATH), changed)?;
    let refused = crate::qemu_aarch64::boot(esp, crate::qemu_aarch64::Description::Acpi)?;
    let invalid = "adkos-boot: error: release signature is invalid";
    if !refused.console.iter().any(|line| line.contains(invalid)) || refused.exit_code.is_some() {
        return Err(format!(
            "a changed kernel was not refused:\n{}",
            refused.console.join("\n")
        )
        .into());
    }
    Ok(())
}

fn copy_tree(source: &Path, destination: &Path) -> Result {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn boot(esp: &Path, memory_mib: u32) -> Result<Session> {
    Machine::new(esp.to_path_buf()).memory(memory_mib).boot()
}

/// Checks the kernel's hardware line. `apic=any` accepts either APIC mode:
/// KVM offers x2APIC even on `qemu64`, TCG does not, and real machines have
/// it. The two `uses_*apic_*` scenarios pin each mode with `-cpu`.
fn expect_hardware(session: &mut Session, hardware: &str) -> Result {
    let Some((before, after)) = hardware.split_once("apic=any") else {
        session.expect(&format!("adkos: {hardware} timer=100 Hz"))?;
        return Ok(());
    };
    let line = session.expect(&format!("adkos: {before}apic="))?;
    let modes = ["xapic", "x2apic"].map(|mode| format!("{before}apic={mode}{after} timer=100 Hz"));
    if modes
        .iter()
        .any(|expected| line.contains(expected.as_str()))
    {
        Ok(())
    } else {
        Err(format!("unexpected hardware line {line:?}, wanted {hardware:?}").into())
    }
}

/// Boots a machine without ACPI and without an IOMMU, whose timer runs at the rate the loader
/// measured for the TSC, and sleeps on time. Without ACPI there is no MCFG table, so no ECAM region: the kernel
/// never falls back to the legacy configuration ports, sees no PCI device
/// and starts no driver, and the rest of the system still comes up.
fn boots_without_acpi(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "stress\n")?;
    let mut session = Machine::new(esp.to_path_buf())
        .iommu(None)
        .option("-machine", "acpi=off")
        .boot()?;
    session.expect("adkos-boot: pci config=none")?;
    session.expect("adkos: pci config=none")?;
    session.expect("adkos: console uart ports=0x3f8 from=scenario")?;
    expect_hardware(
        &mut session,
        "cpus=1 online=1 io-apics=0 apic=any clock=tsc",
    )?;
    session.sees("against=stall")?;
    let input = timer_input(&session)?;
    let plausible = QEMU_TIMER_HZ.saturating_sub(QEMU_TIMER_HZ / PAIRED_SHARE)
        ..=QEMU_TIMER_HZ.saturating_mul(STALL_MOST_STRETCH);
    if !plausible.contains(&input) {
        return Err(format!("timer input {input} Hz, outside {plausible:?}").into());
    }
    measures_the_tsc(&session)?;
    sleeps_on_time(&mut session, input)?;
    session.expect("adkos: check user-mode ok processes=7")?;
    let started = session.expect("adkos: drivers started ")?;
    if !started.contains(" pci=0 ") {
        return Err(format!("PCI devices seen without ECAM: {started:?}").into());
    }
    session.reject("panic")
}

/// Rates counted from paired readings stay within a hundredth, and a `Stall` measure never comes
/// out more than a hundredth low.
const PAIRED_SHARE: u64 = 100;
/// How many times too high a `Stall` measure may come out on a loaded host: the most seen is
/// 4.4, and a mistake of units in the loader or the kernel lands far beyond.
const STALL_MOST_STRETCH: u64 = 10;
/// QEMU's local APIC timer counts at 1 GHz, which the kernel divides by 16.
const QEMU_TIMER_HZ: u64 = 1_000_000_000 / 16;

/// The kernel's line that names the hardware and its timer.
const HARDWARE_LINE: &str = "adkos: cpus=";

/// The rate the kernel measured for its timer's input, read from the hardware line alone: other
/// lines carry an `input=` too, such as the initrd's size of its `input` program. Without ACPI
/// the loader's `Stall` measure of the TSC may only come out high (Known debt), so the rate is
/// checked from below there, and a sleep is timed by the machine's own clock.
fn timer_input(session: &Session) -> Result<u64> {
    let line = session
        .saw(HARDWARE_LINE)
        .ok_or("no hardware line in the log")?;
    timer_input_of(line).ok_or_else(|| format!("unreadable timer input: {line:?}").into())
}

/// The `input=` rate in Hz of a hardware line, if `line` holds one.
fn timer_input_of(line: &str) -> Option<u64> {
    let start = line.find(HARDWARE_LINE)?;
    line[start..]
        .split_whitespace()
        .find_map(|word| word.strip_prefix("input="))?
        .parse()
        .ok()
}

/// The kernel chose a rate for the TSC, which it can, as QEMU's counter keeps one rate, and
/// checked it against the loader's measure.
fn measures_the_tsc(session: &Session) -> Result {
    let line = session.saw("adkos: tsc ").ok_or("no TSC rate in the log")?;
    if !line.starts_with("adkos: tsc hz=")
        || line.starts_with("adkos: tsc hz=none")
        || !line.contains(" measured=loader:")
    {
        return Err(format!("the TSC rate was not checked against the loader's: {line:?}").into());
    }
    Ok(())
}

/// A calibration within a hundredth of QEMU's rate proves the kernel's measure of its timer
/// against the PM timer.
fn timer_input_matches_qemu(session: &Session) -> Result {
    let input = timer_input(session)?;
    if input.abs_diff(QEMU_TIMER_HZ) <= QEMU_TIMER_HZ / PAIRED_SHARE {
        Ok(())
    } else {
        Err(format!("timer input {input} Hz, expected about {QEMU_TIMER_HZ} Hz").into())
    }
}

/// Boots a machine whose SPCR table names the PC's second UART as the
/// console, so the kernel's lines reach the session only if it follows the
/// table rather than a fixed port.
fn finds_the_console_through_spcr(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).second_uart().boot()?;
    session.expect("adkos: console uart ports=0x2f8 from=spcr")?;
    session.expect("adkos: check user-mode ok processes=7")?;
    session.reject("panic")
}

fn refuses_dma(machine: Machine, hardware: &str) -> Result {
    let mut session = machine.boot()?;
    expect_hardware(&mut session, hardware)?;
    session.expect("adkos: check user-mode ok processes=7")?;
    session.expect("adkos: dma refused for ")?;
    let started = session.expect("adkos: drivers started ")?;
    if !started.contains(" isolated=0 ") {
        return Err(format!("drivers isolated without an IOMMU: {started:?}").into());
    }
    session.reject("panic")
}

/// Modern virtio disks and network cards that do not offer
/// `VIRTIO_F_ACCESS_PLATFORM` bypass QEMU's IOMMU, so behind one they are
/// isolated by nothing and get no DMA outside test mode, while the `NVMe`
/// disk beside them is isolated and gets it.
fn refuses_dma_to_virtio_that_bypasses_the_iommu(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).bypassing_virtio().boot()?;
    session.sees("adkos: iommu units=1 active=yes")?;
    session.sees("adkos: interrupt remapping=yes")?;
    for (driver, isolated) in [("block", "no"), ("nvme", "yes"), ("net", "no")] {
        let line = session.expect(&format!("adkos: driver {driver} for "))?;
        if !line.ends_with(&format!(" isolated={isolated}")) {
            return Err(format!("{driver} not isolated={isolated}: {line:?}").into());
        }
        if isolated == "no" {
            session.expect("adkos: dma refused for ")?;
        }
    }
    let started = session.expect("adkos: drivers started display=yes blocks=2 net=yes ")?;
    if !started.contains(" isolated=1 ") {
        return Err(format!("virtio around the IOMMU counted as isolated: {started:?}").into());
    }
    session.sees("nvme ok sectors=20480")?;
    session.reject("panic")
}

/// Modern virtio disks and a network card whose DMA goes through QEMU's
/// IOMMU are each isolated in a normal boot and work: `files` mounts the
/// virtio scratch disk. A legacy-only virtio device beside them gets no
/// driver.
fn drives_modern_virtio_behind_an_iommu(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf())
        .modern_virtio()
        .virtio_disk()
        .option(
            "-device",
            "virtio-blk-pci,drive=spare,disable-legacy=off,disable-modern=on",
        )
        .option("-drive", "if=none,id=spare,format=raw,file=null-co://")
        .boot()?;
    session.sees("adkos: iommu units=1 active=yes")?;
    for driver in ["block", "block", "net"] {
        let line = session.expect(&format!("adkos: driver {driver} for "))?;
        if !line.ends_with(" isolated=yes") {
            return Err(format!("{driver} not isolated: {line:?}").into());
        }
    }
    let started = session.expect("adkos: drivers started display=yes blocks=2 net=yes ")?;
    if !started.contains(" isolated=3 ") {
        return Err(format!("virtio not isolated: {started:?}").into());
    }
    session.sees("block ok sectors=20480 first=adkos-crypt5 serial=dkos")?;
    opens_the_scratch_disk(&mut session)?;
    let mounted = session.sees("adkos: process 14 says files ok disk=")?;
    if !mounted.ends_with(" lost=0 blocks=2048 formatted=no") {
        return Err(format!("unexpected mount {mounted:?}").into());
    }
    session.reject("dma refused")?;
    session.reject("panic")
}

/// The network service and `echo`, through a modern virtio card isolated by
/// the IOMMU, in test mode.
fn uses_the_network_in_test_mode(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest echo\n")?;
    let mut session = Machine::new(esp.to_path_buf()).modern_virtio().boot()?;
    session.expect("adkos: test mode, not secure: for diagnosis only")?;
    let line = session.expect("adkos: driver net for ")?;
    if !line.ends_with(" isolated=yes") {
        return Err(format!("net not isolated: {line:?}").into());
    }
    session.sees("shell ready, type help")?;
    session.reject("dma only-in-test-mode")?;
    uses_the_network(&mut session)?;
    session.reject("panic")
}

/// Boots `machine` in test mode with a modern virtio network card and its
/// echo on port 7, and returns once the echo listens and the self-test, which
/// measures and kills a service on purpose, ended its report. The network
/// driver and the echo lived through it.
pub fn boots_with_echo(machine: Machine) -> Result<Session> {
    fs::write(machine.esp().join(COMMAND_LINE_PATH), "selftest echo\n")?;
    let mut session = machine.modern_virtio().boot()?;
    session.expect(adkos_report::END)?;
    session.sees("says echo listening on tcp and udp port 7")?;
    session.reject("adkos: process 15 killed")?;
    session.reject("adkos: process 16 killed")?;
    Ok(session)
}

/// Free RAM, where firmware tables that lie place an IOMMU unit's registers.
const UNIT_ON_MEMORY: u64 = 0x0400_0000;

/// Adds an AMD-Vi unit beside a working VT-d unit, on free RAM, off a page boundary
/// and on the page before the VT-d unit, which its registers then cover:
/// the loader prepares nothing for it, the kernel does not start it, and without it interrupts may
/// not count as remapped.
fn refuses_an_amd_iommu_out_of_place(esp: &Path) -> Result {
    for base in [UNIT_ON_MEMORY, 0xfed8_0004, 0xfed8_f000] {
        let mut ivrs = vec![0; 12];
        ivrs.extend_from_slice(&[0x10, 0, 24, 0, 0, 0, 0, 0]);
        ivrs.extend_from_slice(&base.to_le_bytes());
        ivrs.extend_from_slice(&[0; 8]);
        let machine = Machine::new(esp.to_path_buf());
        let mut session = with_table(machine, esp, "IVRS", &ivrs)?.boot()?;
        session.expect("adkos-boot: iommu units=1 ready to block")?;
        session.expect("adkos: iommu units=2 active=yes blocking=1")?;
        session.expect("adkos: interrupt remapping=no")?;
        session.reject("panic")?;
    }
    Ok(())
}

/// Adds a VT-d unit on free RAM that reads as a unit with four-level tables: neither the loader
/// nor the kernel may drive it.
fn refuses_an_intel_iommu_on_memory(esp: &Path) -> Result {
    const CAPABILITY: &str = "loader,addr=0x4000008,data=0x400,data-len=8";
    let mut session = with_table(
        Machine::new(esp.to_path_buf()).iommu(None),
        esp,
        "DMAR",
        &dmar(0, UNIT_ON_MEMORY),
    )?
    .option("-device", CAPABILITY)
    .boot()?;
    session.expect("adkos-boot: iommu units=0 ready to block")?;
    session.expect("adkos: iommu units=1 active=no blocking=0")?;
    session.reject("panic")
}

/// Adds a TPM2 table that places a CRB started through ACPI where a write is an interrupt message:
/// `users` may not get that page. Under KVM the page may read as all ones, which is refused as a
/// CRB before its place is checked. Then, with a TPM, adds an HPET table that says a timer, which
/// can send any interrupt message, lies on the TPM's registers: `users` may not get those either.
fn refuses_a_tpm_on_interrupt_messages(esp: &Path) -> Result {
    let mut tpm = vec![0; 4];
    tpm.extend_from_slice(&0xfee0_1344_u64.to_le_bytes());
    tpm.extend_from_slice(&2_u32.to_le_bytes());
    let machine = Machine::new(esp.to_path_buf());
    let mut session = with_table(machine, esp, "TPM2", &tpm)?.boot()?;
    let refused = if qemu::has_kvm() { "" } else { "registers" };
    session.expect(&format!("adkos: tpm interface=none refused={refused}"))?;
    session.sees("disk locked: type its password")?;
    session.reject("panic")?;
    drop(session);
    if !qemu::has_tpm() {
        return Ok(());
    }
    let mut timer = vec![0; 8];
    timer.extend_from_slice(&0xfed4_0000_u64.to_le_bytes());
    timer.extend_from_slice(&[0; 4]);
    let machine = Machine::new(esp.to_path_buf()).tpm();
    let mut session = with_table(machine, esp, "HPET", &timer)?.boot()?;
    session.expect("adkos: tpm interface=none refused=registers")?;
    session.reject("panic")
}

/// `machine` with one more ACPI table, whose bytes after the header are `body`.
fn with_table(machine: Machine, esp: &Path, signature: &str, body: &[u8]) -> Result<Machine> {
    let path = esp.with_file_name(format!("{signature}.bin"));
    fs::write(&path, body)?;
    let table = format!("sig={signature},rev=1,data={}", path.display()).leak();
    Ok(machine.option("-acpitable", table))
}

/// The body of a DMAR table with one unit, at `base`, which serves every device of `segment`.
fn dmar(segment: u8, base: u64) -> Vec<u8> {
    let mut body = vec![47, 0];
    body.resize(12, 0);
    body.extend_from_slice(&[0, 0, 16, 0, 1, 0, segment, 0]);
    body.extend_from_slice(&base.to_le_bytes());
    body
}

/// Adds a DMAR table whose only VT-d unit sits on PCI segment 1, which the kernel cannot reach.
fn stops_on_a_pci_segment_other_than_0(esp: &Path) -> Result {
    let machine = Machine::new(esp.to_path_buf()).iommu(None);
    let mut session = with_table(machine, esp, "DMAR", &dmar(1, 0xfed9_0000))?.boot()?;
    session.expect(
        "adkos: stopped: devices on a PCI segment other than 0 could reach memory (Ok(Some(1)))",
    )?;
    session.reject("adkos: iommu units=")
}

pub fn boots(machine: Machine, hardware: &str) -> Result {
    boots_with(machine, hardware, "adkos: protections nx=")
}

/// With the `one-cpu` option the other CPUs never start, and the system does all with one.
fn boots_on_one_cpu_when_asked(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "one-cpu\n")?;
    let mut session = Machine::new(esp.to_path_buf()).cpus(4).boot()?;
    expect_hardware(
        &mut session,
        "cpus=4 online=1 io-apics=1 apic=any clock=acpi-pm",
    )?;
    session.expect("adkos: check threads ok count=16 cpus=1")?;
    session.expect(LOCKED_PROMPT)?;
    session.settle()?;
    session.reject("adkos: cpus that did not start")?;
    no_panic_or_exception(&session)
}

/// An options file emptied rather than removed is a boot without options, not a file the loader
/// cannot read.
fn boots_with_an_empty_options_file(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "")?;
    let mut session = Machine::new(esp.to_path_buf()).boot()?;
    session.expect("adkos-boot: starting kernel").map(drop)
}

/// As [`boots`], on a machine reset `after` that long into a first boot:
/// the boot that follows finds the hardware as the first one left it.
pub fn boots_after_a_reset(machine: Machine, hardware: &str, after: Duration) -> Result {
    boots_from(
        machine.restarts(),
        hardware,
        "adkos: protections nx=",
        |session| {
            thread::sleep(after);
            session.reset()
        },
    )
}

/// The two pages OVMF (edk2-stable202511 to 202601) reads at every start for
/// the memory map, CPU count and images to boot of an IGVM file, whether or
/// not one is in use, and hands to the system as free RAM. A warm reset keeps
/// RAM, so bytes the system left there steer or crash the next boot in the
/// firmware. The number of 64-bit words the two pages hold.
const FIRMWARE_PARAMETERS: (u64, usize) = (0x81_2000, 2 * 4096 / 8);

/// A pattern some OVMF debug builds (without the IGVM feature, such as
/// edk2-stable202402 on Ubuntu 24.04) write over all free memory at every
/// start. It is not a map OVMF would act on, so it stands for a page the
/// kernel did not touch, beside all zeros.
const FREE_MEMORY_FILL: u64 = 0x5aa5_5aa5_5aa5_5aa5;

/// The loader reserves and clears [`FIRMWARE_PARAMETERS`] at every start, as
/// OVMF does from edk2-stable202602, so the kernel never hands those pages to
/// a program and nothing the system does reaches the next firmware through
/// them. Boots, resets, and reads them back once the second boot's loader has
/// run: each page is either zero (the loader cleared it) or the firmware's own
/// free-memory fill, never the kernel's data. Without the fix, on OVMF that
/// gives these pages as free RAM (edk2-stable202511 to 202601, which the CI's
/// nightly runs), the kernel fills them and the check fails; on older OVMF the
/// firmware's fill masks the difference and the check passes.
fn keeps_the_firmware_parameters_from_the_system(esp: &Path) -> Result {
    let (address, words) = FIRMWARE_PARAMETERS;
    let mut session = Machine::new(esp.to_path_buf())
        .memory(128)
        .restarts()
        .boot()?;
    session.expect("adkos: hello from the kernel")?;
    session.reset()?;
    session.expect("disk locked: type its password or recovery code")?;
    let untouched = |&word: &u64| word == 0 || word == FREE_MEMORY_FILL;
    if session.words(address, words)?.iter().all(untouched) {
        return Ok(());
    }
    Err("the kernel used the firmware's parameter pages as free memory".into())
}

const LOADING_KERNEL: &str = "adkos-boot: loading \\adkos\\kernel";

/// A reset while the firmware writes a UEFI variable leaves a variable it
/// never marked valid. The next boot rewrites the firmware's whole variable
/// store, which takes minutes on QEMU's emulated flash with a busy host, and
/// still reaches the kernel, even when its time runs out during the rewrite;
/// the variable is gone after it.
fn boots_after_an_interrupted_variable_write(esp: &Path) -> Result {
    let machine = Machine::new(esp.to_path_buf());
    let variables = machine.variables();
    let mut store = fs::read(qemu::Firmware::locate()?.variables)?;
    let Some(variable) = interrupt_a_variable_write(&mut store) else {
        return skip("the firmware's variable store is not an empty authenticated OVMF store");
    };
    fs::write(&variables, &store)?;
    let mut session = machine.boot()?;
    session.run_out_of_time_in_the_firmware()?;
    loads_kernel(&mut session, false, false)?;
    session.expect("adkos: hello from the kernel")?;
    drop(session);
    let after = fs::read(&variables)?;
    if after
        .windows(variable.len())
        .any(|window| window == variable)
    {
        return Err("the firmware kept the variable it never marked valid".into());
    }
    Ok(())
}

/// The GUID that names an authenticated variable store, as stored.
const AUTHENTICATED_STORE: [u8; 16] = [
    0x78, 0x2c, 0xf3, 0xaa, 0x7b, 0x94, 0x9a, 0x43, 0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92,
];

/// Writes into an empty OVMF variable store (an `EFI_FIRMWARE_VOLUME` whose
/// `VARIABLE_STORE_HEADER` names authenticated variables) a variable as a
/// reset left one in this firmware: its 60-byte header, its name and part of
/// its data written, and its state never set, so the firmware finds bytes
/// that are neither a variable nor free space and must rewrite the store.
/// Returns those bytes, or `None` for another kind of store.
fn interrupt_a_variable_write(store: &mut [u8]) -> Option<Vec<u8>> {
    const SIGNATURE: usize = 0x28;
    const HEADER_LENGTH: usize = 0x30;
    const STORE_HEADER: usize = 0x1c;
    if store.get(SIGNATURE..SIGNATURE + 4)? != b"_FVH" {
        return None;
    }
    let length = store.get(HEADER_LENGTH..HEADER_LENGTH + 2)?;
    let length = usize::from(length[0]) | usize::from(length[1]) << 8;
    if store.get(length..length + 16)? != AUTHENTICATED_STORE {
        return None;
    }
    let first = (length + STORE_HEADER).next_multiple_of(4);
    let name: Vec<u8> = "adkos\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut variable = vec![0xaa, 0x55, 0xff, 0x00];
    variable.extend(3_u32.to_le_bytes());
    variable.extend([0; 8 + 16 + 4]);
    variable.extend(u32::try_from(name.len()).ok()?.to_le_bytes());
    variable.extend(1024_u32.to_le_bytes());
    variable.extend([0x5a; 16]);
    variable.extend(&name);
    variable.extend([0; 512]);
    let room = store
        .get_mut(first..first + variable.len())
        .filter(|room| room.iter().all(|&byte| byte == 0xff))?;
    room.copy_from_slice(&variable);
    Some(variable)
}

fn loads_kernel(session: &mut Session, rdrand: bool, huge_pages: bool) -> Result {
    session.expect(LOADING_KERNEL)?;
    session.expect("adkos-boot: kernel and initrd signatures verified (ed25519 + ml-dsa-65)")?;
    let placed = session.expect("adkos-boot: kernel at 0x")?;
    if rdrand && !placed.ends_with("kaslr=yes") {
        return Err(format!("no KASLR on a CPU with RDRAND: {placed:?}").into());
    }
    let window = session.expect("adkos-boot: physical window ")?;
    if huge_pages && window.contains(" 0 in 1 GiB pages") {
        return Err(format!("no 1 GiB pages on a CPU that has them: {window:?}").into());
    }
    session.expect("adkos-boot: starting kernel")?;
    Ok(())
}

/// The loader and the kernel reach PCI through ECAM, the kernel before its first walk, so the
/// walk that stops the firmware's bus mastering finds the functions q35 leaves on.
fn stops_firmware_dma(session: &mut Session) -> Result {
    if session.saw("adkos-boot: pci config=ecam").is_none() {
        return Err("the loader found no ECAM region".into());
    }
    session.expect("adkos: pci config=ecam")?;
    let line = session.expect("adkos: bus mastering stopped functions=")?;
    let stopped = line
        .rsplit('=')
        .next()
        .and_then(|count| count.trim().parse::<u32>().ok());
    match stopped {
        Some(count) if count > 0 => Ok(()),
        _ => Err(format!("the firmware's bus mastering was not stopped: {line:?}").into()),
    }
}

/// A CPU open to Meltdown must run user code with page table isolation.
fn isolates_on_meltdown(speculation: &str, meltdown: bool) -> Result {
    if meltdown && !speculation.contains(" kpti=on") {
        return Err(
            format!("no page table isolation on a CPU open to Meltdown: {speculation:?}").into(),
        );
    }
    Ok(())
}

/// How often the machine is stopped to look at its CPU, and how many looks at
/// its entry stack must find it as expected.
const ENTRY_LOOKS: usize = 200;
const ENTRY_LOOKS_EXPECTED: usize = 3;

/// The entry stack, which every process on a CPU open to Meltdown can read,
/// is empty while the CPU idles in the kernel, and holds only the frame of
/// its last return while a program runs.
fn keeps_no_registers_in_the_entry_pages(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf())
        .option("-cpu", MELTDOWN_CPU)
        .boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.expect("says shell ready")?;
    finds_no_registers(&session, false)?;
    session.type_serial("run fault 5\r")?;
    finds_no_registers(&session, true)
}

/// Every CPU has the modes that the kernel sets, no local descriptor table
/// and no breakpoint, though the image left others on first, and a program
/// that uses `syscall` or `sysenter` is killed.
fn sets_every_mode_of_a_cpu_itself(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf())
        .cpus(2)
        .option(
            "-cpu",
            "qemu64,vendor=GenuineIntel,+smep,+smap,+rdtscp,+spec-ctrl",
        )
        .boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.expect("says shell ready")?;
    session.sees("adkos: check cpu-state ok")?;
    let registers = session.registers()?;
    if let Some(wrong) = registers.mode_not_set(2) {
        return Err(format!("{wrong}:\n{registers}").into());
    }
    session.type_serial("run fault 12\rrun fault 13\r")?;
    kills_the_fault(&mut session, 12)?;
    kills_the_fault(&mut session, 13)?;
    session.reject("adkos: exception")
}

/// The shell runs `fault number` and says that it was killed as it must.
fn kills_the_fault(session: &mut Session, number: u64) -> Result {
    session.expect(&format!("process 9 says > run fault {number}"))?;
    let line = session.expect("process 9 says killed ")?;
    ended_by(faults::run(number)?, &line)
}

fn ended_by(fault: &Fault, line: &str) -> Result {
    if fault.killed(line) {
        Ok(())
    } else {
        Err(format!("{}, not so: {line}", fault.ending()).into())
    }
}

/// An NMI that arrives while a program runs, on the fault stack and with the
/// page tables of user mode loaded, ends that program and nothing else.
fn kills_only_the_program_an_nmi_interrupts(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf())
        .option("-cpu", MELTDOWN_CPU)
        .boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.expect("says shell ready")?;
    session.type_serial("run fault 5\r")?;
    session.expect("process 9 says > run fault 5")?;
    finds_no_registers(&session, true)?;
    let stopped_at = stops_in_user_mode(&session)?;
    session.monitor("nmi")?;
    session.monitor("cont")?;
    session
        .expect("killed non-maskable-interrupt")
        .map_err(|error| format!("{error}\nthe NMI was raised at:\n{stopped_at}"))?;
    session.type_serial("get sys mem free\r")?;
    session.expect("process 9 says > get sys mem free")?;
    session.reject("adkos: exception")
}

/// Leaves the machine stopped with the CPU in user mode and no interrupt on its
/// way in. An NMI raised while it runs, or while KVM still has to deliver an
/// interrupt that the CPU took, may land in the kernel instead, which then
/// fails, as it should. Returns the registers and the interrupts of the CPU as
/// it stopped, for the message of a failure.
fn stops_in_user_mode(session: &Session) -> Result<String> {
    for _ in 0..ENTRY_LOOKS {
        session.monitor("stop")?;
        let registers = session.registers_of_first_cpu()?;
        let printed = session.monitor(interrupts::ASK)?;
        if registers.in_user_mode() && !interrupts::being_served(&printed)? {
            return Ok(format!("{registers}{printed}"));
        }
        session.monitor("cont")?;
        thread::sleep(Duration::from_millis(37));
    }
    Err(format!("{ENTRY_LOOKS} looks never found the CPU in user mode with no interrupt").into())
}

/// Looks at the entry stack until enough looks found the CPU in user mode or
/// idle in the kernel, as asked. A look that finds the kernel with a frame
/// there may have stopped a stub halfway, so it counts for neither.
fn finds_no_registers(session: &Session, user_mode: bool) -> Result {
    let mut found = 0;
    for _ in 0..ENTRY_LOOKS {
        let (in_user_mode, words) = entry_stack(session)?;
        let (below, frame) = words.split_at(words.len().saturating_sub(FRAME_WORDS));
        let halfway = !in_user_mode && frame.iter().any(|&word| word != 0);
        if !halfway && let Some(place) = below.iter().rposition(|&word| word != 0) {
            return Err(format!("entry stack word {place} is left, user={in_user_mode}").into());
        }
        found += usize::from(!halfway && in_user_mode == user_mode);
        if found == ENTRY_LOOKS_EXPECTED {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(37));
    }
    Err(format!("{found} looks of {ENTRY_LOOKS} were as expected, user={user_mode}").into())
}

/// The words of the frame that `iretq` reads.
const FRAME_WORDS: usize = 5;

/// Whether the stopped CPU was in user mode, and its entry stack up to the
/// address where the task state starts it.
fn entry_stack(session: &Session) -> Result<(bool, Vec<u64>)> {
    session.monitor("stop")?;
    let registers = session.registers_of_first_cpu()?;
    let task_state = registers
        .task_state()
        .ok_or("the monitor shows no task state")?;
    let top = *guest_words(session, task_state + 4, 1)?
        .first()
        .ok_or("the task state has no entry stack")?;
    let bottom = top & !4095;
    let words = guest_words(session, bottom, (top - bottom) / 8)?;
    session.monitor("cont")?;
    Ok((registers.in_user_mode(), words))
}

/// The `count` words of the guest from the virtual `address`.
fn guest_words(session: &Session, address: u64, count: u64) -> Result<Vec<u64>> {
    let shown = session.monitor(&format!("x /{count}gx {address:#x}"))?;
    let words: Vec<_> = shown
        .lines()
        .filter_map(|line| line.split_once(": 0x"))
        .flat_map(|(_, words)| words.split_whitespace())
        .filter_map(|word| u64::from_str_radix(word.trim_start_matches("0x"), 16).ok())
        .collect();
    if words.len() as u64 == count {
        Ok(words)
    } else {
        Err(format!(
            "the monitor shows {} of {count} words: {shown}",
            words.len()
        )
        .into())
    }
}

/// Every IOMMU unit the kernel found was already translating through the loader's tables.
fn loader_blocked_every_unit(session: &Session) -> Result {
    let Some(line) = session.saw("adkos: iommu units=") else {
        return Ok(());
    };
    let field = |name: &str| {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix(name))
            .map(str::to_owned)
    };
    if field("units=") == field("translating=") {
        Ok(())
    } else {
        Err(format!("the loader left an IOMMU unit unblocked: {line:?}").into())
    }
}

/// A root port that offers ACS must have it turned on.
fn root_port_isolates(session: &Session, root_port: bool) -> Result {
    let acs = session.saw("adkos: pci acs=");
    if !root_port || acs.is_some_and(|line| !line.ends_with("acs=0")) {
        Ok(())
    } else {
        Err(format!("the root port's ACS is not on: {acs:?}").into())
    }
}

fn isolation_holds(session: &Session, root_port: bool) -> Result {
    loader_blocked_every_unit(session)?;
    root_port_isolates(session, root_port)
}

/// Checks that each process of the kernel's `user-mode` check ended as it
/// must: `hello`, `ping` and `pong` exit, and each `fault` run is killed.
fn user_processes_ended_right(session: &mut Session) -> Result {
    for (id, fault, outcome) in [
        (1, None, "exited code=0"),
        (2, Some(1), " code=0x5 address=0xffff800000000000"),
        (3, Some(2), " code=0x0"),
        (4, Some(3), " code=0x7 address="),
        (5, None, "exited code=0"),
        (6, None, "exited code=0"),
        (7, Some(4), " code=0x0"),
    ] {
        let line = session.expect(&format!("adkos: process {id} code="))?;
        if let Some(number) = fault {
            ended_by(faults::run(number)?, &line)?;
        }
        if !line.contains(outcome) {
            return Err(format!("process {id} did not end with {outcome:?}: {line}").into());
        }
    }
    Ok(())
}

fn boots_with(machine: Machine, hardware: &str, protections: &str) -> Result {
    boots_from(machine, hardware, protections, |_| Ok(()))
}

/// How many files [`survives_a_power_cut`] and [`writes_through`] write.
pub const CUT_FILES: usize = 24;
/// The line with which the `files` service says it mounted the volume.
pub const MOUNTED: &str = "adkos: process 14 says files ok disk=";
/// What starts every line the shell writes.
pub const SHELL_SAYS: &str = "adkos: process 9 says ";
/// What the shell may take to read one file back on a slow emulated CPU.
const READ_TIME: Duration = Duration::from_secs(4);

/// A file a mishap may strike half written: its name and its text.
fn cut_file(index: usize) -> (String, String) {
    (format!("cut-{index}"), format!("whole-{index}-").repeat(6))
}

/// Writes [`CUT_FILES`] files on a first boot and cuts the power `after`
/// that long into the write of file number `file`. The boot that follows,
/// from the disk as the cut left it, mounts the same volume, holds the files
/// the shell had finished and no file out of order ([`first_misplaced`]),
/// and writes again.
///
/// The cut freezes the machine and ends QEMU, so every block the guest had
/// written lands whole, flushed or not: this checks the volume at any moment
/// between two block writes, through the real driver, encryption and
/// services. It does not check that the flushes are where they must be, nor
/// a sector torn in half; the property tests of `adkfs` cut there.
pub fn survives_a_power_cut(machine: Machine, file: usize, after: Duration) -> Result {
    let (finished, _) = writes_until_the_cut(machine.clone(), file, after)?;
    holds_what_was_finished(machine, finished)
}

/// As [`survives_a_power_cut`], with a second cut on the boot that follows
/// the first, while the disk opens and the volume mounts and recovers from
/// the first cut: `permille` thousandths of the time the first boot took
/// from its password to its mount after the password is typed, so that the
/// cut lands in the same part of the work on a fast host and a slow one.
/// The boot after both holds what the shell had finished before the first
/// cut, as if the recovery had never been cut.
pub fn survives_a_cut_while_it_recovers(
    machine: Machine,
    file: usize,
    after: Duration,
    permille: u32,
) -> Result {
    let (finished, mount) = writes_until_the_cut(machine.clone(), file, after)?;
    let mut session = machine.clone().kept_disk().boot()?;
    opens_the_scratch_disk(&mut session)?;
    thread::sleep(mount * permille / 1000);
    cut_the_power(&mut session)?;
    drop(session);
    holds_what_was_finished(machine, finished)
}

/// Writes every cut file, cuts the power once the shell finished them, and
/// flips `flips` bits of the encrypted volume between that boot and the
/// next, in sectors the volume had written, as a disk whose cells rot does;
/// `seed` picks them. The next boot reads what [`reads_whole_or_refused`]
/// requires; a failure names the bits flipped.
pub fn survives_rotten_bits(machine: Machine, flips: usize, seed: u64) -> Result {
    let (mut session, _) = writes_up_to(machine.clone(), CUT_FILES - 1)?;
    session.allow(READ_TIME * u32::try_from(CUT_FILES)?);
    holds_every_file_whole(&mut session)?;
    cut_the_power(&mut session)?;
    drop(session);
    let rotten = rot(&machine.disk(), flips, seed)?;
    reads_whole_or_refused(machine)
        .map_err(|error| format!("after flipping the bits at {rotten:?}: {error}").into())
}

/// Boots from the disk a previous boot left and opens it, whether the
/// volume then mounts or is refused: each cut file reads back as its whole
/// text alone or as one error line, never as other content, neither the
/// shell nor `files` is killed, and nothing faults.
fn reads_whole_or_refused(machine: Machine) -> Result {
    let mut session = machine.kept_disk().boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.allow(READ_TIME * u32::try_from(CUT_FILES)?);
    for index in 0..CUT_FILES {
        session.type_serial(&format!("get /{}\r", cut_file(index).0))?;
    }
    let said = shell_said(&mut session)?;
    for index in 0..CUT_FILES {
        whole_or_refused(&said, index)?;
    }
    lives_on(&session)
}

/// Checks that the cut file `index` read back, among the lines the shell
/// `said`, as its whole text alone or as one error line.
fn whole_or_refused(said: &[&str], index: usize) -> Result {
    let (name, text) = cut_file(index);
    let answer = only_answer(said, &format!("> get /{name}"));
    if answer.is_some_and(|answer| answer == text || answer.starts_with("error: ")) {
        Ok(())
    } else {
        Err(format!("{name} came back as {answer:?}: the shell said {said:?}").into())
    }
}

/// Neither the shell nor `files` was killed, and nothing faulted.
fn lives_on(session: &Session) -> Result {
    for service in ["adkos: process 9 killed", "adkos: process 14 killed"] {
        session.reject(service)?;
    }
    session.reject("panic")?;
    session.reject("exception")
}

/// Asks the shell for something only the kernel answers, waits for it, and
/// returns every line the shell said until then: the answers to every
/// command typed before.
fn shell_said(session: &mut Session) -> Result<Vec<&str>> {
    session.type_serial("get sys release --json\r")?;
    session.expect("says {\"name\":\"release\",\"keys\":")?;
    Ok(session
        .saw_all(SHELL_SAYS)
        .filter_map(|line| line.split_once(SHELL_SAYS))
        .map(|(_, said)| said)
        .collect())
}

/// The first sector of the second copy of the volume header.
const SECOND_COPY: u64 = (adkos_vault::header::COPY / adkos_gpt::BLOCK) as u64;

/// A disk that lost the second copy of its header, and refuses to write the
/// sector where that copy begins or one past its end, still opens, reads and
/// writes, and says what the header was left like.
fn opens_a_disk_with_a_worn_header_copy(esp: &Path) -> Result {
    for (sector, said) in [
        (SECOND_COPY, "files cannot replace the volume header"),
        (
            SECOND_COPY + 1024,
            "files replaced the volume header, but the disk keeps an old copy",
        ),
    ] {
        let disk = qemu::scratch_disk(esp, false)?;
        let mut image = fs::read(&disk)?;
        let start = usize::try_from(SECOND_COPY)? * adkos_gpt::BLOCK;
        image
            .get_mut(start..start + adkos_gpt::BLOCK)
            .ok_or("the disk has no second copy")?
            .fill(0);
        fs::write(&disk, image)?;
        let error = qemu::DiskError {
            refused: qemu::Refused::Write(Some(sector)),
            once: false,
        };
        let machine = Machine::new(esp.to_path_buf()).kept_disk();
        let mut session = machine.disk_error(error).boot()?;
        opens_the_scratch_disk(&mut session)?;
        session.sees(&format!("adkos: process 14 says {said}"))?;
        session.sees(MOUNTED)?;
        session.type_serial("set /worn text=still\rget /worn\r")?;
        session.expect(&format!("{SHELL_SAYS}still"))?;
        lives_on(&session)?;
    }
    Ok(())
}

/// The sectors of a block of the file system.
const BLOCK_SECTORS: usize = adkos_fs::v7::BLOCK / adkos_gpt::BLOCK;

/// The sectors the volume holds first: its superblock, the tree above its
/// first blocks and the start of its journal, which every commit and every
/// mount touch.
const FIRST_HELD_SECTORS: usize = 128;

/// Opens the disk, then writes and reads every cut file while the disk
/// fails every read or every write of one sector, or a flush, once or every
/// time ([`qemu::DiskError`]). `pick` picks the flush, or the sector among the
/// first ones the volume holds or among the free ones just past them, which
/// the new files take. Each write answers `ok` or an error, and only an error
/// after one whose flush the disk refuses for good; each file reads back whole
/// or as an error, never as other content; neither the shell nor `files` is
/// killed and nothing faults. The next boot, from a disk that no longer fails,
/// mounts the same volume and holds whole every file whose write answered
/// `ok`, and every other one whole or not at all. QEMU loses nothing in a flush
/// it refuses: the tests of `adkos-fs` check what a disk may lose then.
pub fn survives_a_disk_error(machine: Machine, failing: Failing, once: bool, pick: u64) -> Result {
    let image = qemu::scratch_disk(machine.esp(), false)?;
    let sector = failing_sector(&fs::read(image)?, pick)?;
    let refused = match failing {
        Failing::Read => qemu::Refused::Read(Some(sector)),
        Failing::Write => qemu::Refused::Write(Some(sector)),
        Failing::Flush => qemu::Refused::Flush(1 + u32::try_from(pick % DRAWN_FLUSHES)?),
    };
    let error = qemu::DiskError { refused, once };
    writes_and_reads_through(machine.clone().kept_disk().disk_error(error))
        .and_then(|written| {
            if failing == Failing::Flush && !once {
                only_the_first(&written)?;
                if written.len() == CUT_FILES {
                    return Err("the disk refused no flush of a write".into());
                }
            }
            holds_what_was_written(machine, &written)
        })
        .map_err(|error| format!("with {refused:?} failing: {error}").into())
}

/// What a disk fails to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failing {
    Read,
    Write,
    Flush,
}

/// Which flush fails is drawn among this many: the few that opening the volume
/// takes and most of those of the cut files, which take one each.
const DRAWN_FLUSHES: u64 = 24;

/// Checks that the cut files whose write answered `ok` are those before the
/// first one refused, on a disk that refuses each from some moment on.
fn only_the_first(written: &[usize]) -> Result {
    if !written.iter().copied().eq(0..written.len()) {
        return Err(format!("only the writes {written:?} answered ok").into());
    }
    Ok(())
}

/// Boots from the disk a previous boot left: every cut file in `written` reads
/// back whole, and every other one whole or as an error.
fn holds_what_was_written(machine: Machine, written: &[usize]) -> Result {
    reads_back(&mut boots_with_the_volume(machine)?, written)
}

/// Boots from the disk a previous boot left, which mounts as the same volume.
fn boots_with_the_volume(machine: Machine) -> Result<Session> {
    let mut session = machine.kept_disk().boot()?;
    opens_the_scratch_disk(&mut session)?;
    let mounted = session.sees(MOUNTED)?;
    if !mounted.ends_with(" formatted=no") {
        return Err(format!("the next boot lost the volume: {mounted:?}").into());
    }
    Ok(session)
}

/// Every cut file in `written` reads back whole, and every other one whole or
/// as an error.
fn reads_back(session: &mut Session, written: &[usize]) -> Result {
    session.allow(READ_TIME * u32::try_from(CUT_FILES)?);
    for index in 0..CUT_FILES {
        session.type_serial(&format!("get /{}\r", cut_file(index).0))?;
    }
    let said = shell_said(session)?;
    for index in 0..CUT_FILES {
        let (name, text) = cut_file(index);
        let answer = only_answer(&said, &format!("> get /{name}"));
        if written.contains(&index) && answer != Some(text.as_str()) {
            return Err(format!(
                "{name}'s write answered ok, and it does not read back: the shell said {said:?}"
            )
            .into());
        }
        whole_or_refused(&said, index)?;
    }
    lives_on(session)
}

/// Boots `machine`, opens its disk, writes and reads every cut file and
/// checks the answers; returns the files whose write answered `ok`.
fn writes_and_reads_through(machine: Machine) -> Result<Vec<usize>> {
    let mut session = machine.boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.expect(&format!("{SHELL_SAYS}shell ready"))?;
    for index in 0..CUT_FILES {
        let (name, text) = cut_file(index);
        session.type_serial(&format!("set /{name} text={text}\r"))?;
    }
    answers_each_file(&mut session)
}

/// Reads every cut file, whose writes were typed, and checks the answers to
/// both; returns the files whose write answered `ok`.
fn answers_each_file(session: &mut Session) -> Result<Vec<usize>> {
    session.allow(2 * READ_TIME * u32::try_from(CUT_FILES)?);
    for index in 0..CUT_FILES {
        session.type_serial(&format!("get /{}\r", cut_file(index).0))?;
    }
    let said = shell_said(session)?;
    let mut written = Vec::new();
    for index in 0..CUT_FILES {
        let (name, text) = cut_file(index);
        match only_answer(&said, &format!("> set /{name} text={text}")) {
            Some("ok") => written.push(index),
            Some(answer) if answer.starts_with("error: ") => {}
            answer => {
                return Err(
                    format!("{name}'s write answered {answer:?}: the shell said {said:?}").into(),
                );
            }
        }
        whole_or_refused(&said, index)?;
    }
    lives_on(session)?;
    Ok(written)
}

/// The sector [`survives_a_disk_error`] fails, from the disk `image`.
fn failing_sector(image: &[u8], pick: u64) -> Result<u64> {
    let held = held_sectors(image);
    let last = *held.last().ok_or("the volume holds no sector")?;
    let index = usize::try_from(pick >> 1)?;
    let first = held.get(..FIRST_HELD_SECTORS).unwrap_or(&held);
    let sector = if pick & 1 == 1 {
        last + 1 + index % CUT_FILES * BLOCK_SECTORS
    } else {
        first[index % first.len()]
    };
    Ok(u64::try_from(sector)?)
}

/// The sectors of the volume's header, before its file system.
const HEADER_SECTORS: usize = 2 * adkos_vault::header::COPY / adkos_gpt::BLOCK;

/// The sectors of the volume past its header area that hold anything but
/// zeros, in the disk `image`.
fn held_sectors(image: &[u8]) -> Vec<usize> {
    image
        .as_chunks::<{ adkos_gpt::BLOCK }>()
        .0
        .iter()
        .enumerate()
        .skip(HEADER_SECTORS)
        .filter(|(_, sector)| sector.iter().any(|&byte| byte != 0))
        .map(|(index, _)| index)
        .collect()
}

/// The line the shell `said` after `echo`, when the echo of the next
/// command follows it, so that no second line of output hides behind it.
fn only_answer<'a>(said: &[&'a str], echo: &str) -> Option<&'a str> {
    let asked = said.iter().position(|said| *said == echo)?;
    match said.get(asked + 1..asked + 3)? {
        [answer, next] if next.starts_with("> ") => Some(answer),
        _ => None,
    }
}

/// Flips `flips` bits of the disk image at `path`, in sectors of the
/// volume past its header area that hold anything but zeros, picked by
/// `seed`; returns the bit offsets it flipped.
fn rot(path: &Path, flips: usize, seed: u64) -> Result<Vec<usize>> {
    const SECTOR: usize = adkos_gpt::BLOCK;
    let mut image = fs::read(path)?;
    let written = held_sectors(&image);
    if written.is_empty() {
        return Err("the volume wrote no sector".into());
    }
    let mut state = seed;
    let mut rotten = Vec::new();
    for _ in 0..flips {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let pick = usize::try_from(state >> 33)?;
        let sector = written[pick % written.len()];
        let bit = sector * SECTOR * 8 + (pick / written.len()) % (SECTOR * 8);
        image[bit / 8] ^= 1 << (bit % 8);
        rotten.push(bit);
    }
    fs::write(path, image)?;
    Ok(rotten)
}

/// Freezes the machine for good, as a power cut does: the disk keeps what
/// the machine had written. Fails if the machine had already gone wrong.
fn cut_the_power(session: &mut Session) -> Result {
    session.monitor("stop")?;
    session.drain()?;
    session.reject("panic")?;
    session.reject("exception")
}

/// Boots from the disk a cut left and checks that the volume mounts as it
/// was, holds the `finished` files whole and no file out of order
/// ([`first_misplaced`]), and writes again.
fn holds_what_was_finished(machine: Machine, finished: usize) -> Result {
    let mut session = machine.kept_disk().boot()?;
    opens_the_scratch_disk(&mut session)?;
    let mounted = session.sees(MOUNTED)?;
    if !mounted.ends_with(" formatted=no") {
        return Err(format!("the cut cost the volume: {mounted:?}").into());
    }
    session.allow(READ_TIME * u32::try_from(CUT_FILES)?);
    let kept = kept_files(&mut session)?;
    if let Some(index) = first_misplaced(&kept, finished) {
        return Err(format!(
            "cut-{index} is out of place: the shell finished {finished} files and the volume holds {kept:?}"
        )
        .into());
    }
    session.type_serial("set /after-the-cut text=written\rget /after-the-cut\r")?;
    session.expect(&format!("{SHELL_SAYS}written"))?;
    session.reject("panic")?;
    session.reject("exception")
}

/// Boots, types the writes and cuts the power; returns how many writes the
/// shell had finished, as it echoes a command only once the one before is
/// done, and how long the boot took from its password to its mount.
fn writes_until_the_cut(
    machine: Machine,
    file: usize,
    after: Duration,
) -> Result<(usize, Duration)> {
    let (mut session, mount) = writes_up_to(machine, file)?;
    thread::sleep(after);
    cut_the_power(&mut session)?;
    let started = session.saw_all(&format!("{SHELL_SAYS}> set /cut-")).count();
    Ok((started.saturating_sub(1), mount))
}

/// Boots, opens the scratch disk, types the writes of every cut file and
/// returns once the shell starts the write of file number `file`, with how
/// long the boot took from its password to its mount.
fn writes_up_to(machine: Machine, file: usize) -> Result<(Session, Duration)> {
    let mut session = machine.boot()?;
    opens_the_scratch_disk(&mut session)?;
    let typed = Instant::now();
    session.sees(MOUNTED)?;
    let mount = typed.elapsed();
    for index in 0..CUT_FILES {
        let (name, text) = cut_file(index);
        session.type_serial(&format!("set /{name} text={text}\r"))?;
    }
    session.expect(&format!("{SHELL_SAYS}> set /{} ", cut_file(file).0))?;
    Ok((session, mount))
}

/// Writes [`CUT_FILES`] files and lets `mishap` strike the running machine
/// once the shell starts the write of file number `file`; the writes left
/// and the reads get a [`READ_TIME`] each after it. The shell then
/// finishes every write, reads every file back whole and writes again, no
/// process is killed or restarted from the mishap on, and the machine
/// neither faults nor restarts. The next boot, from the disk the first left,
/// holds every file whole too: a mishap the machine lives through costs no
/// data.
pub fn writes_through(
    machine: Machine,
    file: usize,
    mishap: impl FnOnce(&mut Session) -> Result,
) -> Result {
    let (mut session, _) = writes_up_to(machine.clone(), file)?;
    let ended_before = processes_ended(&session);
    mishap(&mut session)?;
    session.allow(2 * READ_TIME * u32::try_from(CUT_FILES)?);
    holds_every_file_whole(&mut session)?;
    session.type_serial("set /after-the-mishap text=written\rget /after-the-mishap\r")?;
    session.expect(&format!("{SHELL_SAYS}written"))?;
    if processes_ended(&session) != ended_before {
        return Err("a process was killed or restarted from the mishap on".into());
    }
    started_once(&session)?;
    session.reject("panic")?;
    session.reject("exception")?;
    drop(session);
    let mut session = machine.kept_disk().boot()?;
    opens_the_scratch_disk(&mut session)?;
    let mounted = session.sees(MOUNTED)?;
    if !mounted.ends_with(" formatted=no") {
        return Err(format!("the next boot lost the volume: {mounted:?}").into());
    }
    session.allow(READ_TIME * u32::try_from(CUT_FILES)?);
    holds_every_file_whole(&mut session)
}

/// Takes the disk out `after` the shell starts the write of file number
/// `file`. Each write answers `ok` or an error, and only an error from the
/// first one refused on, as does one more after them all; each file reads back
/// whole or as an error, neither the shell nor `files` is killed and nothing
/// faults. The next boot, with the disk back, holds whole every file whose
/// write answered `ok`, and every other one whole or not at all.
pub fn survives_losing_the_disk(machine: Machine, file: usize, after: Duration) -> Result {
    let (mut session, _) = writes_up_to(machine.clone().nvme_behind_a_root_port(), file)?;
    thread::sleep(after);
    session.pull_the_disk()?;
    let written = answers_each_file(&mut session)?;
    session.type_serial("set /after-the-loss text=lost\r")?;
    session.expect(&format!("{SHELL_SAYS}error: "))?;
    drop(session);
    only_the_first(&written)?;
    holds_what_was_written(machine, &written)
}

/// Fills the disk once the cut file number `file` is written. Each one after
/// it then finds no room, nor does a new content for the first one, and the
/// small files there read back whole. Once one of the largest files is
/// removed, those refused are written, and the next boot holds them all.
pub fn survives_a_full_disk(machine: Machine, file: usize) -> Result {
    let mut session = machine.clone().boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.expect(&format!("{SHELL_SAYS}shell ready"))?;
    writes_every_one(&mut session, 0..=file)?;
    fills_the_volume(&mut session)?;
    let replacing = format!("set /{} text=new", cut_file(0).0);
    if is_forced(&mut session, &replacing)? {
        return Err("a file was replaced on a full disk".into());
    }
    let refused = file + 1..CUT_FILES;
    for index in refused.clone() {
        if writes_cut_file(&mut session, index)? {
            return Err(format!("cut-{index} had room on a full disk").into());
        }
    }
    let written: Vec<usize> = (0..=file).collect();
    reads_back(&mut session, &written)?;
    holds_what_filled_it(&mut session)?;
    if !is_forced(&mut session, &format!("rm /f{}", FILLING_FILES - 1))? {
        return Err("a full disk had no room to remove a file".into());
    }
    writes_every_one(&mut session, refused)?;
    drop(session);
    let mut session = boots_with_the_volume(machine)?;
    reads_back(&mut session, &(0..CUT_FILES).collect::<Vec<_>>())?;
    holds_what_filled_it(&mut session)
}

/// Writes the cut files `indexes`, for which there is room.
fn writes_every_one(session: &mut Session, indexes: impl IntoIterator<Item = usize>) -> Result {
    for index in indexes {
        if !writes_cut_file(session, index)? {
            return Err(format!("cut-{index} had no room").into());
        }
    }
    Ok(())
}

/// Writes the cut file `index`, and says whether there was room for it.
fn writes_cut_file(session: &mut Session, index: usize) -> Result<bool> {
    let (name, text) = cut_file(index);
    session.allow(READ_TIME);
    is_done(session, &format!("set /{name} text={text}"))
}

/// How many lines say that a process was killed or restarted.
pub fn processes_ended(session: &Session) -> usize {
    session.saw_all(" killed ").count() + session.saw_all(" restarted ").count()
}

fn holds_every_file_whole(session: &mut Session) -> Result {
    let files = kept_files(session)?;
    match files.iter().position(|file| *file != Kept::Whole) {
        Some(index) => Err(format!("cut-{index} is not whole: {files:?}").into()),
        None => Ok(()),
    }
}

/// Limits the scratch disk to `iops` operations a second, reads and writes
/// together; 0 lifts the limit.
pub fn throttle_the_disk(session: &Session, iops: u64) -> Result {
    session.monitor(&format!("block_set_io_throttle scratch 0 0 0 {iops} 0 0"))?;
    let block = session.monitor("info block scratch")?;
    let set = match iops {
        0 => !block.contains("I/O throttling:"),
        _ => block.contains(&format!(" iops={iops} ")),
    };
    if set {
        Ok(())
    } else {
        Err(format!("QEMU did not set the disk to {iops} operations a second: {block:?}").into())
    }
}

/// How long [`writes_through_a_stop_with_a_write_in_flight`] stops the
/// machine: longer than the disk driver waits for a write.
const STOP_WITH_A_WRITE: Duration = Duration::from_secs(5);

/// A machine that stands still while its `NVMe` disk, slowed to one operation
/// a second, most likely holds a write, as one whose host runs other work,
/// finds the write done when it runs again and keeps its disk: its clock
/// jumped past the driver's limit for a write meanwhile.
fn writes_through_a_stop_with_a_write_in_flight(esp: &Path) -> Result {
    writes_through(Machine::new(esp.to_path_buf()), CUT_FILES / 2, |session| {
        throttle_the_disk(session, 1)?;
        thread::sleep(Duration::from_millis(300));
        session.allow(STOP_WITH_A_WRITE);
        session.freeze(STOP_WITH_A_WRITE)?;
        throttle_the_disk(session, 0)
    })
}

/// How much of a file [`survives_a_power_cut`] or [`writes_through`] wrote
/// is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kept {
    Whole,
    Missing,
}

/// What a file of `text` is, from the size the volume lists for it, if it
/// lists it, and from what the shell printed of it, if anything; nothing if
/// it holds anything but its text, a part of it too.
fn kept(size: Option<usize>, printed: Option<&str>, text: &str) -> Option<Kept> {
    let Some(size) = size else {
        return Some(Kept::Missing);
    };
    let is_whole = size == text.len() && printed == Some(text);
    is_whole.then_some(Kept::Whole)
}

/// The first file that breaks the order the volume keeps: whole files, then
/// missing ones, with every file the shell had `finished` whole.
fn first_misplaced(kept: &[Kept], finished: usize) -> Option<usize> {
    (0..kept.len()).find(|&index| {
        let before = index
            .checked_sub(1)
            .map_or(Kept::Whole, |before| kept[before]);
        kept[index] < before || (index < finished && kept[index] != Kept::Whole)
    })
}

/// What the volume holds of each file, as `ls` sizes it and `get` prints it.
fn kept_files(session: &mut Session) -> Result<Vec<Kept>> {
    session.type_serial("ls / --json\r")?;
    for index in 0..CUT_FILES {
        session.type_serial(&format!("get /{}\r", cut_file(index).0))?;
    }
    session.type_serial("get sys release --json\r")?;
    session.expect("says {\"name\":\"release\",\"keys\":")?;
    let said: Vec<&str> = session
        .saw_all(SHELL_SAYS)
        .filter_map(|line| line.split_once(SHELL_SAYS))
        .map(|(_, said)| said)
        .collect();
    (0..CUT_FILES)
        .map(|index| {
            let (name, text) = cut_file(index);
            kept(listed_size(&said, &name), printed(&said, &name), &text)
                .ok_or_else(|| format!("{name} is torn: the shell said {said:?}").into())
        })
        .collect()
}

/// The size `ls --json` gave for the file `name`, among the lines the shell
/// `said`.
fn listed_size(said: &[&str], name: &str) -> Option<usize> {
    let listed = format!("{{\"name\":\"{name}\",\"kind\":\"file\",\"size\":\"");
    said.iter()
        .find_map(|said| said.strip_prefix(&listed))
        .and_then(|rest| rest.split('"').next())
        .and_then(|size| size.parse().ok())
}

/// What `get` printed of the file `name`: the line after the command's echo,
/// unless that is the next echo, as after an empty file, or an error.
fn printed<'a>(said: &[&'a str], name: &str) -> Option<&'a str> {
    let echo = format!("> get /{name}");
    let asked = said.iter().position(|said| *said == echo)?;
    said.get(asked + 1)
        .copied()
        .filter(|said| !said.starts_with("> ") && !said.starts_with("error: "))
}

/// Checks a whole boot, from the lines that come after `start` returns.
fn boots_from(
    machine: Machine,
    hardware: &str,
    protections: &str,
    start: impl FnOnce(&mut Session) -> Result,
) -> Result {
    let memory_mib = machine.memory_mib();
    let probed = machine.uses("edu");
    let disk = if machine.uses("ide-hd") {
        ("ahci", "QEMU HARDDISK")
    } else {
        ("nvme", "QEMU NVMe Ctrl")
    };
    let huge_pages = machine.uses("max") && memory_mib > 4096;
    let rdrand = ["max", "max,+x2apic", PROTECTED_CPU]
        .into_iter()
        .any(|cpu| machine.uses(cpu));
    let meltdown = machine.uses(MELTDOWN_CPU);
    let root_port = machine.uses(qemu::ROOT_PORT);
    let roots = if machine.uses(qemu::SECOND_ROOT) {
        "00,40"
    } else {
        "00"
    };
    fs::write(machine.esp().join(COMMAND_LINE_PATH), "stress\n")?;
    let mut session = machine.boot()?;
    start(&mut session)?;
    loads_kernel(&mut session, rdrand, huge_pages)?;
    stops_firmware_dma(&mut session)?;
    session.expect("adkos: console uart ports=0x3f8 from=spcr")?;
    session.expect(protections)?;
    isolates_on_meltdown(&session.expect("adkos: speculation ibrs=")?, meltdown)?;
    checks_kernel_page_tables(&mut session)?;
    session.expect("adkos: hello from the kernel")?;
    isolation_holds(&session, root_port)?;
    session.sees(&format!("adkos: pci roots={roots}"))?;
    if let Some(warning) = session.saw("doesn't support requested feature") {
        return skip(warning);
    }
    let report = session.expect("adkos: memory usable=")?;
    session.expect("adkos: frames free=")?;
    session.expect("adkos: check memory ok")?;
    session.expect("adkos: check heap ok")?;
    expect_hardware(&mut session, hardware)?;
    if hardware.contains("clock=acpi-pm") {
        session.sees("against=pm-timer")?;
        timer_input_matches_qemu(&session)?;
    }
    measures_the_tsc(&session)?;
    sleeps_on_time(&mut session, QEMU_TIMER_HZ)?;
    let online = hardware
        .split("online=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_default();
    session.expect(&format!("adkos: check threads ok count=16 cpus={online}"))?;
    session.expect("adkos: initrd files=22 hello=")?;
    user_processes_ended_right(&mut session)?;
    session.expect("adkos: check user-mode ok processes=7 aslr=yes")?;
    session.sees("adkos: process 1 large-pages=2")?;
    for attempt in 1..=2 {
        session.sees(&format!("adkos: process 4 restarted {attempt} of 2"))?;
    }
    for line in [
        "adkos: process 1 says hello from user mode",
        "adkos: audit process 1 denied duplicate on handle 2",
        "adkos: audit process 1 denied widening handle 3",
        "adkos: audit process 1 used bad handle 2 to write",
        "adkos: process 6 says pong got a console handle",
        "adkos: audit process 5 used bad handle 2 to transfer",
        "adkos: audit process 5 denied transfer on handle 32770",
        "adkos: process 5 says ping got 3 pongs",
        "adkos: process 6 says pong read 10 ring messages",
    ] {
        if session.saw(line).is_none() {
            return Err(format!("missing {line:?}").into());
        }
    }
    survives_user_stress(&mut session)?;
    let legacy = if hardware.contains("io-apics=0") {
        0
    } else {
        2
    };
    starts_drivers(&mut session, probed, disk, legacy)?;
    uses_the_console(&mut session)?;
    stays_idle(&mut session)?;
    session.sees("adkos: idle")?;
    session.sees("adkos: loader to drivers ms=")?;
    session.reject("panic")?;
    session.reject("exception")?;
    session.reject("user root differs")?;
    started_once(&session)?;
    let available_mib =
        available_kib(&report).ok_or_else(|| format!("unreadable report {report:?}"))? / 1024;
    let installed = u64::from(memory_mib);
    if available_mib <= installed && available_mib + FIRMWARE_MEMORY_MIB >= installed {
        Ok(())
    } else {
        Err(
            format!("kernel reports {available_mib} MiB usable out of {installed} MiB installed")
                .into(),
        )
    }
}

/// A machine that [`Machine::restarts`] would boot again after a triple
/// fault, and that boot could pass the checks the first one left.
fn started_once(session: &Session) -> Result {
    match session.saw_all(LOADING_KERNEL).count() {
        1 => Ok(()),
        starts => Err(format!("the machine restarted on its own: {starts} boots").into()),
    }
}

/// The kernel's sleep of a second on its own clock, from the line that announces it to the line
/// that ends it, lasts a second of the machine's clock: the host's time, scaled by how far the
/// timer's measured `input_hz`, measured against the same clock, lies from QEMU's.
fn sleeps_on_time(session: &mut Session, input_hz: u64) -> Result {
    session.expect("adkos: sleeping 1000 ms")?;
    let (asleep, waiting_before) = (Instant::now(), host_cpu_wait());
    let woke = session.expect("adkos: woke after ")?;
    let slept = on_machine_clock(asleep.elapsed(), input_hz);
    let waited = host_cpu_wait().saturating_sub(waiting_before);
    if !woke_after_the_sleep(&woke) {
        return Err(format!("the kernel woke before its sleep ended: {woke:?}").into());
    }
    if sleep_limits(waited).contains(&slept) {
        Ok(())
    } else {
        Err(format!(
            "a 1 s sleep took {slept:?}, outside {:?} ({waited:?} of it with a host task waiting for a CPU)",
            sleep_limits(waited)
        )
        .into())
    }
}

/// Whether the line `adkos: woke after <n> ms` says the sleep lasted its
/// second at least: the clock may pass it while the machine waits for its
/// next interrupt.
fn woke_after_the_sleep(line: &str) -> bool {
    line.rsplit_once("woke after ")
        .and_then(|(_, rest)| rest.strip_suffix(" ms"))
        .and_then(|ms| ms.trim().parse::<u64>().ok())
        .is_some_and(|ms| ms >= 1000)
}

fn on_machine_clock(host: Duration, input_hz: u64) -> Duration {
    let nanos =
        host.as_nanos().saturating_mul(u128::from(QEMU_TIMER_HZ)) / u128::from(input_hz.max(1));
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// How long the sleep may take when some task of the host `waited` that long
/// for a CPU meanwhile. A busy host may not let the machine run, so its wait
/// is added to the upper limit, up to `SLEEP_HOST_WAIT`: an idle host waits
/// a few milliseconds and keeps the limit of 3 s, and on any host a sleep of
/// 6 s fails.
fn sleep_limits(waited: Duration) -> Range<Duration> {
    SLEEP_RANGE.start..SLEEP_RANGE.end + waited.min(SLEEP_HOST_WAIT)
}

/// How long, since the host started, some task of it has waited for a CPU;
/// zero on a host that does not count it.
fn host_cpu_wait() -> Duration {
    let pressure = fs::read_to_string("/proc/pressure/cpu").unwrap_or_default();
    cpu_wait(&pressure).unwrap_or_default()
}

/// The total of the `some` line of Linux's `/proc/pressure/cpu`, which is in
/// microseconds.
fn cpu_wait(pressure: &str) -> Option<Duration> {
    let some = pressure.lines().find(|line| line.starts_with("some "))?;
    let total = some
        .split_whitespace()
        .find_map(|word| word.strip_prefix("total="))?;
    total.parse().ok().map(Duration::from_micros)
}

/// With the `stress` boot option, six processes make system calls in a loop
/// for half a second while the timer preempts them and moves them between
/// CPUs, and each must exit with 0.
fn survives_user_stress(session: &mut Session) -> Result {
    for id in 20..=25 {
        let line = session.expect(&format!("adkos: process {id} code="))?;
        if !line.ends_with(" exited code=0") {
            return Err(format!("stress process {id} failed: {line}").into());
        }
    }
    session.expect("adkos: check stress ok processes=6")?;
    Ok(())
}

/// `disk` is the scratch disk's driver and the model QEMU reports for it;
/// every scratch disk has the serial number `adkos`, of which the driver
/// shows only the end. The ESP and the network card are legacy-only virtio
/// devices, which no driver takes.
fn starts_drivers(
    session: &mut Session,
    probed: bool,
    (disk, model): (&str, &str),
    legacy: usize,
) -> Result {
    let started = session.expect("adkos: drivers started display=yes blocks=1 net=no pci=")?;
    let interrupts = 1 + legacy;
    if !started.ends_with(&format!(" interrupts={interrupts}")) {
        return Err(format!("drivers lack interrupts: {started:?}").into());
    }
    session.sees("adkos: iommu units=1 active=yes")?;
    session.sees("adkos: interrupt remapping=yes")?;
    if probed {
        session.sees("adkos: iommu mapped dma=yes stray dma blocked=yes")?;
    }
    if !started.contains(" isolated=1 ") {
        return Err(format!("drivers not isolated as expected: {started:?}").into());
    }
    session.sees(&format!(
        "{disk} ok sectors=20480 first=adkos-crypt5 serial=dkos cache=volatile model={model}"
    ))?;
    opens_the_scratch_disk(session)?;
    session.sees("adkos: process 18 says users ok tpm=no")?;
    let mounted = session.sees("adkos: process 14 says files ok disk=")?;
    if !mounted.ends_with(" lost=0 blocks=2048 formatted=no") {
        return Err(format!("unexpected mount {mounted:?}").into());
    }
    Ok(())
}

fn uses_the_console(session: &mut Session) -> Result {
    session.reject("nothing gets a date")?;
    let shown = session.sees("adkos: process 7 says display ok ")?;
    let field = |name: &str| {
        shown
            .split(name)
            .nth(1)
            .and_then(|value| value.split([' ', 'x']).next())
            .ok_or_else(|| format!("unreadable display line {shown:?}"))
    };
    let number = |name: &str| -> Result<usize> {
        let value = field(name)?;
        Ok(value
            .parse()
            .map_err(|_| format!("unreadable {name}{value}"))?)
    };
    let rows = shown
        .split("text=")
        .nth(1)
        .and_then(|text| text.split(['x', ' ']).nth(1))
        .and_then(|rows| rows.parse::<usize>().ok())
        .ok_or_else(|| format!("unreadable display line {shown:?}"))?;
    let display = Display {
        scale: number("scale=")?,
        margin: number("margin=")?,
        rows,
    };
    let width = field("display ok ")?.to_owned();
    let typed = "ls proc | where id > 7 | sort id desc | pick id";
    let lines = [
        "shell ready, type help",
        &format!("> {typed}"),
        "id",
        "20",
        "18",
        "14",
        "10",
        "9",
        "8",
        "> help dev",
        "fields: name kind base count",
        "> get dev display width",
        width.as_str(),
        "> ls net",
        "error: only get net dns <name>, set net dns server=<address>:<port> and ping <host>:<port> are built",
        "> rm /",
        "error: the root cannot be moved or removed",
        "> new notes kind=dir",
        "ok",
        "> set notes/a.txt text=\"hola adkos\"",
        "ok",
        "> cd notes",
        "> get a.txt",
        "hola adkos",
        "> ls | pick name kind size",
        "name   kind  size",
        "a.txt  file  10",
        "> cd ..",
        "> rm notes",
        "error: the directory is not empty; rm what it holds first",
        "> rm notes/a.txt",
        "ok",
        "> new more kind=dir",
        "ok",
        "> rm more",
        "ok",
        "> ls | pick name",
        "name",
        "bin",
        "notes",
    ];
    session.sees(&format!("adkos: process 9 says {}", lines[0]))?;
    session.press_keys(&format!("{typed}\n"))?;
    for line in &lines[1..9] {
        session.sees(&format!("adkos: process 9 says {line}"))?;
    }
    session.type_serial("help dev\rget dev display width\rls net\rrm /\r")?;
    session.type_serial(
        "new notes kind=dir\rset notes/a.txt text=\"hola adkos\"\rcd notes\rget a.txt\r",
    )?;
    session.type_serial(
        "ls | pick name kind size\rcd ..\rrm notes --force\rrm notes/a.txt --force\rnew more kind=dir\rrm more --force\rls | pick name\r",
    )?;
    for line in &lines[9..] {
        session.sees(&format!("adkos: process 9 says {line}"))?;
    }
    shows(session, &display, &lines)?;
    leaves_the_framebuffer_to_display(session)?;
    runs_programs(session)?;
    stops_a_program(session)
}

/// A program that never ends gives the console back when Ctrl+C is typed on
/// either line. The keys typed before it are forgotten, and those after it
/// make the next line.
fn stops_a_program(session: &mut Session) -> Result {
    session.type_serial("run fault 5\rget sys lost\r\x03get sys mem free\r")?;
    session.expect("process 9 says > run fault 5")?;
    session.expect("process 9 says stopped")?;
    session.expect("process 9 says > get sys mem free")?;
    session.type_serial("run fault 5\r")?;
    session.expect("process 9 says > run fault 5")?;
    session.press_keys("\x03")?;
    session.expect("process 9 says stopped")?;
    session.press_keys("get sys mem free\n")?;
    session.expect("process 9 says > get sys mem free")?;
    presses_the_keys_of_every_keyboard(session)?;
    session.reject("> get sys lost")
}

/// The keypad and the key that European keyboards add write, and Tab, which
/// a line does not hold, is not lost with no word.
fn presses_the_keys_of_every_keyboard(session: &mut Session) -> Result {
    session.press_keys("get *+<\n")?;
    session.expect("process 9 says > get *+<")?;
    session.press_keys("rm lost\tname\n")?;
    session.expect("process 9 says error: nothing was done: the line has")?;
    session.press_keys("set dev input layout=es\n")?;
    session.expect("process 9 says the keyboard layout is es")?;
    session.press_keys("get ñ´e@\n")?;
    session.expect("process 9 says > get \\u{f1}\\u{e9}@")?;
    session.type_serial("set dev input layout=us\r")?;
    session.expect("process 9 says the keyboard layout is us")?;
    Ok(())
}

fn runs_programs(session: &mut Session) -> Result {
    session.type_serial("run hello\rrun fault 1\rrun fault 7\rrun fault 8\rrun fault 11\rrun fault 11\rrun net\rrun fault x\rrun /bin/hello\rrun /bin/bad\rrun /bin/none\r")?;
    for line in [
        "process 9 says > run hello",
        "process 100 says hello from user mode",
        "process 9 says exited code=0",
    ] {
        session.expect(line)?;
    }
    for number in [1, 7, 8] {
        kills_the_fault(session, number)?;
    }
    for line in [
        "process 9 says > run fault 11",
        "process 9 says exited code=11",
        "process 9 says > run fault 11",
        "process 9 says exited code=11",
        "process 9 says > run net",
        "process 9 says error: no command or program has that name",
        "process 9 says > run fault x",
        "process 9 says error: a program takes one number for now, as in run hello 3",
        "process 9 says > run /bin/hello",
        "says hello from user mode",
        "process 9 says exited code=0",
        "process 9 says > run /bin/bad",
        "adkos: audit process 9 loaded an unsigned program",
        "process 9 says error: the program's signature does not verify",
        "process 9 says > run /bin/none",
        "process 9 says error: no such file or directory",
    ] {
        session.expect(line)?;
    }
    session.type_serial("run hello memory=1M\r")?;
    for line in [
        "process 9 says > run hello memory=1M",
        "exceeded its memory budget",
        "process 9 says exited code=255",
    ] {
        session.expect(line)?;
    }
    session.type_serial(
        "set /shout.txt text=hola\rrun shout with /shout.txt\rget /shout.txt\rrun shout\r",
    )?;
    let told = "says shout was told the date ";
    let line = session.expect(told)?;
    is_now(line.rsplit(' ').next().unwrap_or_default().parse()?)?;
    for line in [
        "says shout mapped a copy of its file",
        "says shout wrote its file",
        "process 9 says exited code=0",
        "process 9 says HOLA!",
        "says shout was given no file",
        "process 9 says exited code=1",
    ] {
        session.expect(line)?;
    }
    let long = "/nombre-de-archivo-largo-de-mas-de-27-bytes.txt";
    session.type_serial(&format!(
        "mv /shout.txt {long}\rget {long}\rmv {long} /users/x\rget /shout.txt\r"
    ))?;
    for line in [
        "process 9 says ok",
        "process 9 says HOLA",
        "process 9 says error: that place is kept by the users service; the shell cannot reach it",
        "process 9 says error: no such file or directory; ls shows what is there",
    ] {
        session.expect(line)?;
    }
    copies_and_saves_files(session)
}

/// `>` saves an answer to a new file or after the end of one, and `cp`
/// copies a file, into a directory too; `--dry` shows the file it would
/// replace.
fn copies_and_saves_files(session: &mut Session) -> Result {
    session.type_serial(concat!(
        "ls proc | first 1 > procs.txt\rget procs.txt\r",
        "cp procs.txt again.txt\rcp procs.txt again.txt --dry\r",
        "get sys mem free --append > again.txt\rls | where name = again.txt\r",
        "new kept kind=dir\rcp procs.txt kept\rls kept | pick name\r",
    ))?;
    for line in [
        "process 9 says > ls proc | first 1 > procs.txt",
        "process 9 says ok",
        "process 9 says id ",
        "process 9 says ok",
        "process 9 says /again.txt",
        "process 9 says --dry: nothing changed",
        "process 9 says ok",
        "process 9 says again.txt  file",
        "process 9 says ok",
        "process 9 says ok",
        "process 9 says procs.txt",
    ] {
        session.expect(line)?;
    }
    dates_a_new_file(session)?;
    dates_by_the_time_set(session)?;
    asks_before_destroying(session)?;
    acts_on_patterns(session)?;
    keeps_a_web_server(session)
}

/// The most seconds between the date of a file and the host's clock: the shell
/// shows whole minutes, and the clock of the machine lags by its start.
const DATE_LAG: u64 = 180;

/// A file made now has the date of the host, whose clock the machine's is.
fn dates_a_new_file(session: &mut Session) -> Result {
    session.type_serial("new dated.txt text=x\rls dated.txt | pick modified\r")?;
    session.expect("process 9 says ok")?;
    session.expect("process 9 says modified")?;
    let line = session.expect("process 9 says 20")?;
    let shown = line.split_whitespace().last().unwrap_or_default();
    let dated = age::seconds(&format!("{shown}:00")).ok_or("unreadable date")?;
    is_now(dated)
}

/// The owner sets the time, and the files changed and the programs run from then
/// on are told the new one.
fn dates_by_the_time_set(session: &mut Session) -> Result {
    const LATER: &str = "2031-02-03T04:0";
    session.type_serial(&format!(
        "set sys time now=2025-12-31T23:59\r{DISK_PASSWORD}\r"
    ))?;
    session.expect("process 9 says error: the time cannot be before 2026")?;
    session.type_serial(&format!(
        "set sys time now={LATER}5\rhunter2\rset sys time now={LATER}5\r{DISK_PASSWORD}\r"
    ))?;
    session.expect("process 9 says error: wrong password")?;
    session.expect(&format!("process 9 says it was {LATER}5 in UTC"))?;
    session
        .type_serial("get sys time now\rnew later.txt text=x\rls later.txt | pick modified\r")?;
    for line in [LATER, "ok", "modified", LATER] {
        session.expect(&format!("process 9 says {line}"))?;
    }
    session.type_serial("run shout\r")?;
    let told = session.expect("says shout was told the date ")?;
    let told: u64 = told.rsplit(' ').next().unwrap_or_default().parse()?;
    let set = age::seconds(&format!("{LATER}5:00")).ok_or("unreadable date")?;
    if !(set..=set.saturating_add(DATE_LAG)).contains(&told) {
        return Err(format!("a program is told {told} once {set} is set").into());
    }
    session.expect("process 9 says exited code=1")?;
    Ok(())
}

/// Whether `dated`, in seconds since 1970, is the time of the host, or nearly.
fn is_now(dated: u64) -> Result {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs();
    if now.abs_diff(dated) > DATE_LAG {
        return Err(format!("the machine tells {dated} at {now}").into());
    }
    Ok(())
}

/// A destructive step shows what it touches and goes ahead only once the
/// person types yes, or with `--force`.
fn asks_before_destroying(session: &mut Session) -> Result {
    answers(
        session,
        "ls proc | first 1 > again.txt",
        "replace it",
        "yes",
    )?;
    session.expect("process 9 says ok")?;
    answers(session, "rm kept/procs.txt", "remove it", "no")?;
    session.expect("process 9 says nothing changed")?;
    session.type_serial(concat!(
        "get kept/procs.txt\rrm kept/procs.txt --force\rls kept | count\r",
        "mv procs.txt .\rset procs.txt text=x --dry\r",
    ))?;
    for line in [
        "process 9 says id ",
        "process 9 says ok",
        "process 9 says count=0",
        "process 9 says error: the target is the file itself",
        "process 9 says /procs.txt",
        "process 9 says --dry: nothing changed",
    ] {
        session.expect(line)?;
    }
    session.type_serial("help\rhelp user\rhelp user ana hunter2\r")?;
    for line in [
        "rm <path>: removes a file, an empty directory, or what a * pattern matches (destructive)",
        "process 9 says levels: normal runs at once",
        "rm user <name>: removes it; type its name back to confirm (irreversible)",
        "process 9 says > help user ana",
        "process 9 says error: help takes nothing more",
    ] {
        session.expect(line)?;
    }
    if session.saw("hunter2").is_some() {
        return Err("a word after the name in help user reached the log".into());
    }
    Ok(())
}

/// Types `line`, waits for the question it asks, and answers it.
fn answers(session: &mut Session, line: &str, question: &str, answer: &str) -> Result {
    session.type_serial(&format!("{line}\r"))?;
    session.expect(&format!("process 9 says {question}? type yes"))?;
    session.type_serial(&format!("{answer}\r"))
}

/// A `*` in the last name acts on every entry it matches: `ls` filters by
/// name, `cp` copies each into a directory and asks before it replaces a
/// file there, and `rm` lists them and their count, then removes them only
/// once the person types yes.
fn acts_on_patterns(session: &mut Session) -> Result {
    session.type_serial(concat!(
        "new logs kind=dir\rnew logs/a.log text=a\rnew logs/b.log text=b\r",
        "new logs/c.txt text=c\rls logs/*.log | count\r",
        "new old kind=dir\rcp logs/*.log old\r",
    ))?;
    for line in [
        "process 9 says count=2",
        "process 9 says /logs/a.log",
        "process 9 says 2 match",
        "process 9 says done for 2 of 2",
    ] {
        session.expect(line)?;
    }
    answers(session, "rm logs/*.log", "remove them", "no")?;
    session.expect("process 9 says nothing changed")?;
    session.type_serial("cp logs/*.log old\r")?;
    session.expect("process 9 says 2 of them replace a file in /old")?;
    session.expect("process 9 says replace them? type yes")?;
    session.type_serial("yes\r")?;
    session.expect("process 9 says done for 2 of 2")?;
    session.type_serial("rm logs/*.log --dry\r")?;
    session.expect("process 9 says --dry: nothing changed")?;
    answers(session, "rm logs/*.log", "remove them", "yes")?;
    session.expect("process 9 says done for 2 of 2")?;
    session.type_serial(concat!(
        "ls logs | pick name\rls old | count\rrm logs/*.zip\r",
        "cp logs/*.txt logs/c.txt\rmv logs/*.txt old\rls old/*.txt | count\r",
    ))?;
    for line in [
        "process 9 says c.txt",
        "process 9 says count=2",
        "process 9 says error: nothing in /logs matches",
        "process 9 says error: /logs/c.txt is no directory",
        "process 9 says done for 1 of 1",
        "process 9 says count=1",
    ] {
        session.expect(line)?;
    }
    Ok(())
}

/// What a person who keeps a web server types every day, as far as the
/// shell can write it yet: move into its directory, keep a copy of its
/// configuration before changing it, put that back, and see what takes the most room and find files by name,
/// both in one directory until `--deep` is built.
fn keeps_a_web_server(session: &mut Session) -> Result {
    session.type_serial(concat!(
        "new srv kind=dir\rnew srv/www kind=dir\rnew srv/www/web.conf text=listen-80\r",
        "new srv/www/access.log text=GET-index-GET-about-GET-contact\rcd srv/www\r",
        "ls | sort size desc | first 1 | pick name size\r",
    ))?;
    for line in [
        "process 9 says > ls | sort size desc | first 1 | pick name size",
        "process 9 says name        size",
        "process 9 says access.log  31",
    ] {
        session.expect(line)?;
    }
    session.type_serial(concat!(
        "cp web.conf web.conf.bak\rset web.conf text=listen-443 --force\r",
        "ls | where name like *.conf* | count\r",
        "ls | where name like *.conf* | sort name | pick name\r",
        "get web.conf.bak\r",
        "cp web.conf.bak web.conf --force\rget web.conf\rcd /\r",
    ))?;
    for line in [
        "process 9 says > cp web.conf web.conf.bak",
        "process 9 says ok",
        "process 9 says count=2",
        "process 9 says web.conf",
        "process 9 says web.conf.bak",
        "process 9 says > get web.conf.bak",
        "process 9 says listen-80",
        "process 9 says > cp web.conf.bak web.conf --force",
        "process 9 says ok",
        "process 9 says > get web.conf",
        "process 9 says listen-80",
    ] {
        session.expect(line)?;
    }
    Ok(())
}

fn uses_the_network(session: &mut Session) -> Result {
    session.sees(
        "adkos: process 15 says net ok mac=52:54:00:12:34:56 ip=10.0.2.15 mask=255.255.255.0 router=10.0.2.2",
    )?;
    session.sees("adkos: process 15 says net neighbor 10.0.2.2 mac=52:55:0a:00:02:02")?;
    session.sees("adkos: process 16 says echo listening on tcp and udp port 7")?;
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut answer = [0; 64];
    let echo = ("127.0.0.1", session.echo_port()?);
    for _ in 0..ECHO_ATTEMPTS {
        socket.send_to(b"hello adkos", echo)?;
        if let Ok(len) = socket.recv(&mut answer) {
            if &answer[..len] != b"hello adkos" {
                return Err(format!("udp echo answered {:?}", &answer[..len]).into());
            }
            streams(session)?;
            connects_out(session)?;
            return resolves_and_lends(session);
        }
    }
    Err("no udp echo from the guest".into())
}

/// How long the connection kept through the drop may take to echo once the
/// link is back, as QEMU's side retransmits what was sent while it was out.
const LINK_BACK_TIME: Duration = Duration::from_secs(60);
/// What the connection kept through the drop sends while the link is out.
const SENT_DURING_THE_DROP: &[u8] = b"sent during the drop";

/// Boots in test mode with a modern virtio network card the IOMMU isolates,
/// sees the UDP echo answer, opens a TCP connection whose echo answers
/// once, and pulls the network cable for `down`: the echo stays silent
/// meanwhile, and the connection sends.
/// Once the cable is back, the UDP echo answers again, the connection
/// either echoes what it sent or ends with an error within
/// [`LINK_BACK_TIME`], never hangs, and a new connection streams; no
/// process is killed or restarted from the drop on, and nothing faults.
pub fn reconnects_after_the_link_drops(machine: Machine, down: Duration) -> Result {
    let mut session = boots_with_echo(machine)?;
    echoes_udp(&session)?;
    let mut connection = TcpStream::connect(("127.0.0.1", session.stream_port()?))?;
    connection.set_read_timeout(Some(LINK_BACK_TIME))?;
    echoes_on(&mut connection, b"before the drop")?;
    let ended_before = processes_ended(&session);
    session.monitor("set_link net off")?;
    let pulled = Instant::now();
    connection.write_all(SENT_DURING_THE_DROP)?;
    no_echo(&session)?;
    thread::sleep(down.saturating_sub(pulled.elapsed()));
    session.monitor("set_link net on")?;
    session.allow(down + 2 * LINK_BACK_TIME);
    echoes_udp(&session)?;
    echoes_or_ends(&mut connection)?;
    stream_once(&mut session)?;
    if processes_ended(&session) != ended_before {
        return Err("a process was killed or restarted while the link was out".into());
    }
    session.reject("panic")?;
    session.reject("exception")
}

/// `connection` echoes `sent` whole.
fn echoes_on(connection: &mut TcpStream, sent: &[u8]) -> Result {
    connection.write_all(sent)?;
    let mut answer = vec![0; sent.len()];
    connection.read_exact(&mut answer)?;
    if answer == sent {
        Ok(())
    } else {
        Err(format!("tcp echo answered {answer:?}").into())
    }
}

/// The connection kept through the drop, within [`LINK_BACK_TIME`],
/// echoes [`SENT_DURING_THE_DROP`] whole, or ends with an error after
/// echoing only its first bytes, or closes before it echoes a byte. A wrong
/// echo fails, and so do a close in the middle of the echo and a connection
/// that stays silent.
fn echoes_or_ends(connection: &mut TcpStream) -> Result {
    let deadline = Instant::now() + LINK_BACK_TIME;
    let mut answer = Vec::new();
    let mut chunk = [0; 64];
    while answer.len() < SENT_DURING_THE_DROP.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        connection.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        match connection.read(&mut chunk) {
            Ok(0) if answer.is_empty() => return Ok(()),
            Ok(0) => return Err(format!("the kept connection closed after {answer:?}").into()),
            Ok(len) => answer.extend_from_slice(&chunk[..len]),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(format!("the kept connection hung for {LINK_BACK_TIME:?}").into());
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
        if !SENT_DURING_THE_DROP.starts_with(&answer) {
            return Err(format!("the kept connection echoed {answer:?}").into());
        }
    }
    Ok(())
}

/// The UDP echo answers within [`ECHO_ATTEMPTS`] tries.
pub fn echoes_udp(session: &Session) -> Result {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut answer = [0; 64];
    let echo = ("127.0.0.1", session.echo_port()?);
    for _ in 0..ECHO_ATTEMPTS {
        socket.send_to(b"hello adkos", echo)?;
        if let Ok(len) = socket.recv(&mut answer) {
            return if &answer[..len] == b"hello adkos" {
                Ok(())
            } else {
                Err(format!("udp echo answered {:?}", &answer[..len]).into())
            };
        }
    }
    Err("no udp echo from the guest".into())
}

fn no_echo(session: &Session) -> Result {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut answer = [0; 64];
    let echo = ("127.0.0.1", session.echo_port()?);
    for _ in 0..SILENT_ATTEMPTS {
        socket.send_to(b"hello adkos", echo)?;
        if let Ok(len) = socket.recv(&mut answer) {
            return Err(format!("port 7 answered {:?} without echo", &answer[..len]).into());
        }
    }
    Ok(())
}

/// The latest moment a TPM is lost after the first user's passwords are
/// typed: past the sealing, the format and `shell ready` on an emulated
/// machine, so that a draw loses it before, during or after them.
pub const LATEST_TPM_LOSS: Duration = Duration::from_secs(8);

/// What fails in a TPM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Broken {
    /// It answers nothing.
    Chip,
    /// It answers errors.
    Storage,
}

/// The TPM fails as soon as the first user's passwords are typed.
fn survives_losing_the_tpm_in_the_first_setup(esp: &Path) -> Result {
    survives_losing_the_tpm(
        Machine::new(esp.to_path_buf()),
        Broken::Chip,
        Duration::ZERO,
    )
}

/// The TPM fails [`LATEST_TPM_LOSS`] after the first user's passwords are
/// typed, when the disk is set up unless the host is slow.
fn survives_losing_the_tpm_after_the_first_setup(esp: &Path) -> Result {
    survives_losing_the_tpm(
        Machine::new(esp.to_path_buf()),
        Broken::Chip,
        LATEST_TPM_LOSS,
    )
}

/// Boots a new machine with a TPM, types the first user's name and
/// passwords, and `after` that the TPM fails: as a chip that breaks, when
/// swtpm is killed and QEMU fails every later TPM command, or as one that can
/// store nothing ([`Machine::take_the_tpm_storage`]). The shell gets ready and
/// answers a command, with what it lists or an error, nothing faults and no
/// process is killed or restarted from the passwords on. On the next
/// boot, with the TPM back, the machine either asks for a new disk again,
/// since nothing was sealed, or opens the disk it sealed with the password;
/// either way the TPM is then used again and the shell answers.
pub fn survives_losing_the_tpm(machine: Machine, broken: Broken, after: Duration) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let machine = machine.tpm();
    let mut session = machine.clone().boot()?;
    session.expect(NEW_DISK_PROMPT)?;
    let ended_before = processes_ended(&session);
    session.type_serial(&format!("ana\r{DISK_PASSWORD}\r{DISK_PASSWORD}\r"))?;
    let lost_at = Instant::now() + after;
    let shown = session.expect_within(after, RECOVERY_CODE)?;
    if let Some(line) = &shown {
        types_the_end_back(&mut session, line)?;
        thread::sleep(lost_at.saturating_duration_since(Instant::now()));
    }
    match broken {
        Broken::Chip => session.pull_the_tpm()?,
        Broken::Storage => machine.take_the_tpm_storage()?,
    }
    session.allow(after);
    if shown.is_none() {
        let line = first_of(&mut session, &[RECOVERY_CODE, SHELL_READY])?;
        if line.contains(RECOVERY_CODE) {
            types_the_end_back(&mut session, &line)?;
        }
    }
    session.sees("adkos: process 9 says shell ready")?;
    answers_a_command(&mut session)?;
    session.settle()?;
    if processes_ended(&session) != ended_before {
        return Err("a process was killed or restarted after the passwords were typed".into());
    }
    session.reject("panic")?;
    session.reject("exception")?;
    drop(session);
    if broken == Broken::Storage {
        machine.return_the_tpm_storage()?;
    }
    let mut session = machine.kept_disk().boot()?;
    opens_or_makes_the_disk(&mut session)?;
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    session.sees("adkos: process 9 says shell ready")?;
    if answers_a_command(&mut session)?.is_none() {
        return Err("the shell cannot list the disk though the TPM is back".into());
    }
    session.settle()?;
    session.reject("panic")?;
    session.reject("exception")
}

/// A TPM that answers errors since its storage failed, or that does not start,
/// keeps the disk locked though the password is right, says what to do, and
/// lets the recovery code open it. The next boot, with the TPM as it was,
/// opens it with the password.
fn opens_by_the_recovery_code_when_the_tpm_fails(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let machine = Machine::new(esp.to_path_buf()).tpm();
    let mut session = machine.clone().boot()?;
    session.expect(NEW_DISK_PROMPT)?;
    let code = makes_the_disk(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    session.settle()?;
    drop(session);
    let machine = machine.kept_disk();
    let mut session = machine.clone().boot()?;
    session.sees(LOCKED_PROMPT)?;
    machine.take_the_tpm_storage()?;
    opens_only_by_the_recovery_code(&mut session, &code)?;
    drop(session);
    machine.return_the_tpm_storage()?;
    let mut session = machine.clone().boot()?;
    session.expect("adkos-boot: random bytes for the kernel tpm=yes")?;
    session.pull_the_tpm()?;
    session.sees("adkos: process 18 says users tpm not started reason=")?;
    opens_only_by_the_recovery_code(&mut session, &code)?;
    drop(session);
    let mut session = machine.boot()?;
    opens_the_disk(&mut session, DISK_PASSWORD)?;
    session.expect("adkos: process 9 says disk open")?;
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    lives_on(&session)
}

/// The locked disk refuses [`DISK_PASSWORD`], though it is right, and opens by
/// its recovery `code`.
fn opens_only_by_the_recovery_code(session: &mut Session, code: &str) -> Result {
    session.sees(LOCKED_PROMPT)?;
    session.type_serial(&format!("{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says error: unavailable")?;
    session.expect("adkos: process 9 says type the disk recovery code, ")?;
    opens_the_disk(session, code)?;
    session.expect("adkos: process 9 says disk open")?;
    session.sees("adkos: process 9 says shell ready")?;
    if answers_a_command(session)?.is_none() {
        return Err("the shell lists nothing of the disk the recovery code opened".into());
    }
    lives_on(session)
}

/// Answers the boot's first question: a new disk is made for ana with
/// [`DISK_PASSWORD`], a locked one opened with it and mounted as it was.
fn opens_or_makes_the_disk(session: &mut Session) -> Result {
    let asked = first_of(session, &[NEW_DISK_PROMPT, LOCKED_PROMPT])?;
    let made = asked.contains(NEW_DISK_PROMPT);
    if made {
        makes_the_disk(session)?;
    } else {
        session.type_serial(&format!("{DISK_PASSWORD}\r"))?;
    }
    let mounted = session.sees("adkos: process 14 says files ok disk=0 ")?;
    let formatted = if made {
        " formatted=yes"
    } else {
        " formatted=no"
    };
    if mounted.ends_with(formatted) {
        Ok(())
    } else {
        Err(format!("unexpected mount {mounted:?}").into())
    }
}

/// The shell answers how many entries `ls /` lists, which on a new disk is
/// none, or says an error, which is told as nothing.
fn answers_a_command(session: &mut Session) -> Result<Option<usize>> {
    session.type_serial("ls / | count\r")?;
    session.expect("adkos: process 9 says > ls / | count")?;
    let answer = session.expect("adkos: process 9 says ")?;
    if answer.contains(" says error: ") {
        return Ok(None);
    }
    let listed = answer
        .split_once(" says count=")
        .and_then(|(_, count)| count.trim_end().parse().ok());
    listed
        .map(Some)
        .ok_or_else(|| format!("the shell answered ls with {answer:?}").into())
}

/// Waits for the first line that holds one of `patterns`.
pub fn first_of(session: &mut Session, patterns: &[&str]) -> Result<String> {
    loop {
        let line = session
            .expect("")
            .map_err(|error| format!("waiting for one of {patterns:?}: {error}"))?;
        if patterns.iter().any(|pattern| line.contains(pattern)) {
            return Ok(line);
        }
    }
}

/// How many times [`opens_or_lacks_memory`] types the right password: one
/// past the three wrong attempts in a row that need no wait, so that an
/// attempt without memory counted as a wrong one makes the last one wait.
const LOW_MEMORY_ATTEMPTS: usize = 4;
/// What `users` says when it had no memory to stretch the typed secret.
const NO_MEMORY_FOR_THE_SECRET: &str =
    "adkos: process 18 says users had no memory to check the secret";
/// The last line the loader writes before it returns to the firmware.
const LOADER_STOPPED: &str = "adkos-boot: stopped";
/// What the kernel writes before it stops when the memory left for the
/// services cannot start one of them.
const KERNEL_STOPPED_FOR_MEMORY: &str = "adkos: stopped: not enough memory: ";
/// What the shell says when `users` ended before it could answer, as when
/// its share of the memory ran out as it began.
const USERS_UNREACHABLE: &str =
    "adkos: process 9 says error: the users service could not be reached";
/// What `users` says when `files` serves no volume, as when it or the driver
/// of the volume's disk ran out of memory.
const USERS_WITHOUT_STORAGE: &str = "says users unavailable reason=no storage";
/// How the driver of the volume's disk, without the memory it needs, says
/// why it ends.
const DISK_DRIVER_OUT_OF_MEMORY: &str = "says nvme failed at memory: NoMemory";
/// What the kernel says when `files` asks for more than its share of the
/// memory: without it `files` ends as it begins, before it serves the volume.
const FILES_OUT_OF_MEMORY: &str = "adkos: audit process 14 exceeded its memory budget";
/// How every line of `files` begins.
const FILES_SAY: &str = "adkos: process 14 says files ";
/// What `files` says when it had no memory to open the channel to a disk, instead
/// of that the disk holds nothing.
const FILES_LACK_MEMORY: &str = "adkos: process 14 says files failed at memory: NoMemory";
/// What `files` says before it looks at the disks when the time service, which
/// may lack memory too, did not answer.
const FILES_WITHOUT_TIME: &str = "files was not told the time, so no date is right until it is";
/// What `files` says when no disk it could look at holds a file system.
const FILES_FOUND_NOTHING: &str = "files found no file system";
/// The least memory, in MiB, on which each build opens the disk on the
/// first right password and the shell answers, on one CPU in QEMU with
/// OVMF: debug, release and KASAN. Each is [`LEAST_MEMORY_HEADROOM_MIB`]
/// above what was measured (142, 133 and 175 MiB). Stretching a disk
/// password takes 64 MiB, which `users` gets where it is at most four fifths of
/// the memory the services share.
const LEAST_MEMORY_MIB: [u32; 3] = [146, 137, 179];
/// How far above the measured least [`LEAST_MEMORY_MIB`] is declared.
const LEAST_MEMORY_HEADROOM_MIB: u32 = 4;
/// How much of that headroom must be left everywhere but in the merge
/// queue. What a boot needs changes by about 1 MiB from one to the next and
/// grows with the programs, so the change that uses the headroom up fails
/// on its own, before the queue fails at random for the others.
const LEAST_MEMORY_SPARE_MIB: u32 = 2;
/// Sizes around the one, about 90 MiB, where the shares of a KASAN build,
/// whose shadow takes about 11.5 MiB, begin to be enough to start every
/// service, though not to open the disk.
const KASAN_STARTS_MIB: [u32; 2] = [89, 92];

/// The least memory on which `profile` opens the disk and answers.
const fn least_memory_mib(profile: Profile) -> u32 {
    of_build(LEAST_MEMORY_MIB, profile)
}

/// The value for `profile` of a list for the debug, release and KASAN builds.
pub const fn of_build([debug, release, kasan]: [u32; 3], profile: Profile) -> u32 {
    match profile {
        Profile::Debug => debug,
        Profile::Release => release,
        Profile::Kasan => kasan,
    }
}

/// Whether a machine of `mib` may stop for lack of memory for its services,
/// or lose `users` as it begins, in `profile`: only below its least memory.
const fn may_fall_short(profile: Profile, mib: u32) -> bool {
    mib < least_memory_mib(profile)
}

/// The memory sizes below its least that a boot of `profile` must fail
/// cleanly on: one MiB below what was measured, and under KASAN where the
/// services begin to start.
fn below_the_least(profile: Profile) -> Vec<u32> {
    let measured = least_memory_mib(profile).saturating_sub(LEAST_MEMORY_HEADROOM_MIB);
    let mut sizes = Vec::from([measured.saturating_sub(1)]);
    if profile == Profile::Kasan {
        sizes.extend(KASAN_STARTS_MIB);
    }
    sizes
}

/// Where a machine with the least memory of `profile` boots: at it in the
/// merge queue, and [`LEAST_MEMORY_SPARE_MIB`] below it anywhere else.
const fn least_memory_booted(profile: Profile, in_merge_queue: bool) -> u32 {
    let least = least_memory_mib(profile);
    if in_merge_queue {
        least
    } else {
        least.saturating_sub(LEAST_MEMORY_SPARE_MIB)
    }
}

/// With the least memory its build needs, less what must be spare of it,
/// the disk opens on the first right password and the shell answers.
fn opens_the_disk_with_the_least_memory(esp: &Path) -> Result {
    let mib = least_memory_booted(profile(), crate::in_merge_queue());
    opens_the_disk_with(esp, mib).map_err(|error| {
        format!("{error}; if the programs grew, measure again what LEAST_MEMORY_MIB declares")
            .into()
    })
}

/// With `mib` of memory the disk opens on the first right password and the
/// shell answers.
fn opens_the_disk_with(esp: &Path, mib: u32) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).memory(mib).boot()?;
    let first = first_of(&mut session, LOW_MEMORY_OUTCOMES)?;
    if first.contains(USERS_WITHOUT_STORAGE) {
        has_no_disk(&mut session, false).map_err(|error| format!("with {mib} MiB: {error}"))?;
    }
    if !first.contains(LOCKED_PROMPT) {
        return Err(format!("with {mib} MiB the machine went on to {first:?}").into());
    }
    match opens_with_the_password(&mut session)? {
        Answer::Opened => {}
        Answer::NoMemory => {
            return Err(format!("with {mib} MiB `users` lacks memory to open the disk").into());
        }
        Answer::UsersEnded => {
            return Err(format!("with {mib} MiB `users` ended before it opened the disk").into());
        }
    }
    if answers_a_command(&mut session)?.is_none_or(|listed| listed == 0) {
        return Err(format!("with {mib} MiB the shell does not list what the disk holds").into());
    }
    session.settle()?;
    no_panic_or_exception(&session)
}

/// Below the least memory its build needs, every boot fails cleanly or
/// still works: the loader or the kernel stops and says why, or the disk
/// stays closed and the shell says so, and nothing hangs.
fn lacks_memory_cleanly_below_the_least(esp: &Path) -> Result {
    for mib in below_the_least(profile()) {
        opens_or_lacks_memory(Machine::new(esp.to_path_buf()).memory(mib))
            .map_err(|error| format!("with {mib} MiB: {error}"))?;
    }
    Ok(())
}

/// The lines that end a low-memory boot's wait for the disk's prompt.
pub const LOW_MEMORY_OUTCOMES: &[&str] = &[
    LOCKED_PROMPT,
    LOADER_STOPPED,
    KERNEL_STOPPED_FOR_MEMORY,
    USERS_UNREACHABLE,
    USERS_WITHOUT_STORAGE,
];

/// Boots a machine with less memory than the system is built for. Either the loader stops with an error of its own, or, where
/// [`may_fall_short`], the kernel stops and says which service the memory
/// left cannot start, or the shell says `users` cannot be reached and the
/// disk stays closed, or the disk's driver or `files` had no memory and
/// `users` says that it has no storage, or the shell asks for the disk's password: then,
/// typed right up to [`LOW_MEMORY_ATTEMPTS`] times, it either opens the
/// disk and the shell answers a command, or `users` says each time that it
/// had no memory, which counts as no attempt, and the shell says the disk
/// is unavailable and asks again, or, where [`may_fall_short`], `users`
/// ends and the shell says the disk stays closed. It is never taken for a
/// wrong password, never makes the next attempt wait, and nothing panics
/// or faults.
pub fn opens_or_lacks_memory(machine: Machine) -> Result {
    let short_allowed = may_fall_short(profile(), machine.memory_mib());
    let mut session = machine.boot()?;
    let first = first_of(&mut session, LOW_MEMORY_OUTCOMES)?;
    if first.contains(LOADER_STOPPED) {
        session
            .saw("adkos-boot: error: ")
            .ok_or("the loader stopped without an error")?;
        return Ok(());
    }
    if first.contains(KERNEL_STOPPED_FOR_MEMORY) {
        if !short_allowed {
            return Err(format!("the kernel stopped with enough memory: {first:?}").into());
        }
        session.settle()?;
        session.reject("adkos: drivers started")?;
        return no_panic_or_exception(&session);
    }
    if first.contains(USERS_UNREACHABLE) {
        return stays_closed(&mut session, short_allowed);
    }
    if first.contains(USERS_WITHOUT_STORAGE) {
        return has_no_disk(&mut session, short_allowed);
    }
    for _ in 0..LOW_MEMORY_ATTEMPTS {
        match opens_with_the_password(&mut session)? {
            Answer::Opened => {
                if answers_a_command(&mut session)? == Some(0) {
                    return Err("the shell lists nothing of what the disk holds".into());
                }
                break;
            }
            Answer::NoMemory => {}
            Answer::UsersEnded => return stays_closed(&mut session, short_allowed),
        }
    }
    session.settle()?;
    session.reject("error: wrong password")?;
    session.reject("error: too many attempts")?;
    no_panic_or_exception(&session)
}

/// After the shell said it cannot reach `users`, which only a machine
/// short of memory may: the shell says the disk stays closed, and nothing
/// panics or faults.
fn stays_closed(session: &mut Session, short_allowed: bool) -> Result {
    if !short_allowed {
        return Err("users ended with enough memory".into());
    }
    session.sees(&format!("{SHELL_SAYS}the disk stays closed"))?;
    session.settle()?;
    no_panic_or_exception(session)
}

/// After `users` said it has no storage, which only a machine short of
/// memory may: the disk's driver said it had no memory, or `files` said so or
/// went past its share and gave no other reason, the shell still starts, and
/// nothing panics or faults.
fn has_no_disk(session: &mut Session, short_allowed: bool) -> Result {
    let cause = session
        .saw(DISK_DRIVER_OUT_OF_MEMORY)
        .or_else(|| session.saw(FILES_OUT_OF_MEMORY))
        .or_else(|| session.saw(FILES_LACK_MEMORY))
        .ok_or("users has no storage, and neither the disk's driver nor files lacked memory")?;
    if !short_allowed {
        return Err(format!(
            "the volume was not served on a machine with enough memory: {cause:?}"
        )
        .into());
    }
    session.sees(&format!("{SHELL_SAYS}shell ready"))?;
    session.settle()?;
    let driver_ended = session.saw(DISK_DRIVER_OUT_OF_MEMORY).is_some();
    let mut said = session.saw_all(FILES_SAY);
    if let Some(line) = said.find(|line| goes_on(line, driver_ended)) {
        return Err(format!("memory ran out, and files went on to {line:?}").into());
    }
    no_panic_or_exception(session)
}

/// Whether `line` shows that `files` went on without the volume: it says
/// anything but that it lacks memory, that it was not told the time or, once
/// the disk's driver ended for lack of memory, that it found no disk to serve.
fn goes_on(line: &str, driver_ended: bool) -> bool {
    let without_disk = driver_ended && line.contains(FILES_FOUND_NOTHING);
    let without_memory = line.contains(FILES_LACK_MEMORY) || line.contains(FILES_WITHOUT_TIME);
    !(without_disk || without_memory)
}

pub fn no_panic_or_exception(session: &Session) -> Result {
    session.reject("panic")?;
    session.reject("exception")
}

/// How the shell answered the right password on a machine low on memory.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// The disk is mounted and the shell ready.
    Opened,
    /// `users` had no memory for it, and the shell said so and asked again.
    NoMemory,
    /// `users` ended, and the shell said it cannot reach it.
    UsersEnded,
}

/// Types [`DISK_PASSWORD`] at the locked disk's prompt and reads how the
/// shell answered; any answer but those of [`Answer`] fails.
pub fn opens_with_the_password(session: &mut Session) -> Result<Answer> {
    session.type_serial(&format!("{DISK_PASSWORD}\r"))?;
    let shell_error = format!("{SHELL_SAYS}error: ");
    let answer = first_of(
        session,
        &[
            MOUNTED,
            NO_MEMORY_FOR_THE_SECRET,
            USERS_UNREACHABLE,
            shell_error.as_str(),
        ],
    )?;
    if answer.contains(MOUNTED) {
        session.sees(&format!("{SHELL_SAYS}shell ready"))?;
        return Ok(Answer::Opened);
    }
    if answer.contains(USERS_UNREACHABLE) {
        return Ok(Answer::UsersEnded);
    }
    if !answer.contains(NO_MEMORY_FOR_THE_SECRET) {
        return Err(format!("the right password was answered with {answer:?}").into());
    }
    let refused = session.expect(SHELL_SAYS)?;
    if !refused.trim_end().ends_with("says error: unavailable") {
        return Err(format!("the shell answered a lack of memory with {refused:?}").into());
    }
    session.expect(LOCKED_PROMPT)?;
    Ok(Answer::NoMemory)
}

/// The CPUs settle: within a few windows of 2 seconds, they are at least
/// `MIN_IDLE_PERCENT` idle under KVM. Under emulation the guest's fixed work
/// stretches with a loaded host, so there the busy time need only stay under
/// three quarters of one CPU's: a busy loop keeps a whole CPU busy, wherever
/// the scheduler moves it. Several windows, because the display may still be
/// drawing what a long run of programs printed; a busy loop fails them all.
fn stays_idle(session: &mut Session) -> Result {
    session.type_serial("get sys release --json\r")?;
    session.expect("says {\"name\":\"release\",\"keys\":\"1\",\"floor\":\"0\"}")?;
    session.type_serial("get sys secureboot --json\r")?;
    session.expect("says {\"name\":\"secureboot\",\"enabled\":\"0\",\"setup\":")?;
    let emulated = !qemu::has_kvm();
    let mut usage = || -> Result<CpuUsage> {
        session.type_serial("get sys cpu --json\r")?;
        let line = session.expect("says {\"name\":\"cpu\",\"busy\":")?;
        CpuUsage::parse(&line).ok_or_else(|| format!("unreadable cpu line {line:?}").into())
    };
    let mut before = usage()?;
    let mut windows = Vec::new();
    for _ in 0..IDLE_WINDOWS {
        std::thread::sleep(Duration::from_secs(2));
        let after = usage()?;
        let window = after.since(&before);
        if window.settled(emulated) {
            if !windows.is_empty() {
                println!("cpus idle after busy windows {windows:?}");
            }
            return Ok(());
        }
        windows.push(window);
        before = after;
    }
    Err(format!("cpus stayed busy: milliseconds per window {windows:?}").into())
}

/// Busy and idle milliseconds of the CPUs that tick, and how many they are.
#[derive(Debug, PartialEq, Eq)]
struct CpuUsage {
    busy: u64,
    idle: u64,
    cpus: u64,
}

impl CpuUsage {
    /// Reads `{"name":"cpu","busy":"B","idle":"I","cpus":"N"}`.
    fn parse(line: &str) -> Option<Self> {
        let field = |name: &str| {
            line.split_once(&format!("\"{name}\":\""))?
                .1
                .split('"')
                .next()?
                .parse()
                .ok()
        };
        Some(Self {
            busy: field("busy")?,
            idle: field("idle")?,
            cpus: field("cpus")?,
        })
    }

    /// The time counted after `before`.
    fn since(&self, before: &Self) -> Self {
        Self {
            busy: self.busy.saturating_sub(before.busy),
            idle: self.idle.saturating_sub(before.idle),
            cpus: self.cpus,
        }
    }

    /// Whether the CPUs settled in this window: `MIN_IDLE_PERCENT` idle, or
    /// under emulation busy for less than three quarters of one CPU.
    fn settled(&self, emulated: bool) -> bool {
        let total = self.busy + self.idle;
        if total == 0 {
            return false;
        }
        if emulated {
            self.cpus > 0 && self.busy * self.cpus * 4 < total * 3
        } else {
            self.idle * 100 >= total * MIN_IDLE_PERCENT
        }
    }
}

/// A machine that answers `get sys cpu --json` once in each window of the
/// idle check, its screen already full so that every answer scrolls it,
/// stays idle on a host that runs it on one core beside `STARVED_LOOPS` busy
/// loops, as a host busy with other work does: the time KVM makes it wait
/// for that core mid-answer is stolen, not its own work. KVM only: under
/// emulation no hypervisor reports stolen time.
fn stays_idle_on_a_starved_host(esp: &Path) -> Result {
    if !qemu::has_kvm() {
        return skip("only KVM reports the time it steals from a machine");
    }
    let mut session = Machine::new(esp.to_path_buf()).boot()?;
    session.sees("adkos: stolen time left out of the cpu time")?;
    session.sees("adkos: idle")?;
    opens_the_scratch_disk(&mut session)?;
    for _ in 0..SCREEN_FILLING_ASKS {
        session.type_serial("get sys cpu --json\r")?;
        session.expect("says {\"name\":\"cpu\",\"busy\":")?;
    }
    let _crowd = session.crowd(STARVED_LOOPS)?;
    stays_idle(&mut session)
}

/// Streams `STREAM_BYTES` through the echo and back. In release, the echo
/// must also beat `STREAM_FLOOR_KBIT` in the faster of two tries, so that a
/// wait for the clock on its path, which caps every try whatever the
/// machine's speed, fails here while one slow moment of the host does not.
fn streams(session: &mut Session) -> Result {
    let mut kbit = stream_once(session)?;
    if profile() == Profile::Release && kbit < STREAM_FLOOR_KBIT {
        kbit = kbit.max(stream_once(session)?);
        if kbit < STREAM_FLOOR_KBIT {
            return Err(
                format!("tcp echo streamed {kbit} kbit/s, under {STREAM_FLOOR_KBIT}").into(),
            );
        }
    }
    Ok(())
}

/// Streams `STREAM_BYTES` through the echo once, and returns the rate.
pub fn stream_once(session: &mut Session) -> Result<u64> {
    let sent: Vec<u8> = (0..=u8::MAX).cycle().take(STREAM_BYTES).collect();
    let started = Instant::now();
    let mut stream = TcpStream::connect(("127.0.0.1", session.stream_port()?))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(&sent)?;
    stream.shutdown(Shutdown::Write)?;
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed)?;
    if echoed != sent {
        return Err(format!("tcp echo returned {} of {STREAM_BYTES} bytes", echoed.len()).into());
    }
    let kbit = kilobits_per_second(STREAM_BYTES, started.elapsed());
    println!("tcp echo streamed {kbit} kbit/s");
    session.sees("adkos: process 15 says net tcp 10.0.2.2:")?;
    session.sees(&format!(" closed received={STREAM_BYTES}"))?;
    Ok(kbit)
}

/// `bytes` moved in `during`, in kilobits per second.
fn kilobits_per_second(bytes: usize, during: Duration) -> u64 {
    let bits = u128::try_from(bytes).unwrap_or(u128::MAX).saturating_mul(8);
    let kbit = bits.saturating_mul(1000) / during.as_micros().max(1);
    u64::try_from(kbit).unwrap_or(u64::MAX)
}

/// A port of the host that listens answers a `ping`, and one that does not
/// is refused.
pub fn connects_out(session: &mut Session) -> Result {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let host = thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut sent = Vec::new();
        stream.read_to_end(&mut sent)?;
        Ok(sent)
    });
    session.type_serial(&format!("ping 10.0.2.2:{port}\r"))?;
    session.sees(&format!(
        "adkos: process 15 says net tcp 10.0.2.2:{port} connected"
    ))?;
    session.sees(&format!("adkos: process 9 says port {port} answered in "))?;
    let sent = host.join().map_err(|_| "host server panicked")??;
    if !sent.is_empty() {
        return Err(format!("a ping sent {sent:?}").into());
    }
    session.type_serial("ping 10.0.2.2:1\r")?;
    session.sees("adkos: process 9 says error: the peer closed the connection")?;
    Ok(())
}

/// Answers one query, finding only `adkos.test` and the names `crowd` floods
/// `net` with.
pub fn answer_dns(socket: &UdpSocket) -> std::io::Result<()> {
    let mut query = [0; 512];
    let (len, from) = socket.recv_from(&mut query)?;
    let query = &query[..len];
    let mut labels = Vec::new();
    let mut at = 12;
    while let Some(&size) = query.get(at).filter(|&&size| size > 0) {
        labels
            .push(String::from_utf8_lossy(&query[at + 1..at + 1 + usize::from(size)]).into_owned());
        at += 1 + usize::from(size);
    }
    let name = labels.join(".");
    let known = name == "adkos.test" || name.starts_with("flood");
    let mut reply = Vec::from(&query[..2]);
    reply.extend([
        0x81,
        if known { 0x80 } else { 0x83 },
        0,
        1,
        0,
        u8::from(known),
        0,
        0,
        0,
        0,
    ]);
    reply.extend_from_slice(&query[12..len]);
    if known {
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 10, 0, 2, 2]);
    }
    socket.send_to(&reply, from).map(drop)
}

fn resolves_and_lends(session: &mut Session) -> Result {
    let dns = UdpSocket::bind("127.0.0.1:0")?;
    dns.set_read_timeout(Some(Duration::from_millis(200)))?;
    let dns_port = dns.local_addr()?.port();
    let serving = Arc::new(());
    let served = Arc::downgrade(&serving);
    let resolver = thread::spawn(move || {
        let mut answered = 0;
        while served.strong_count() > 0 {
            answered += u32::from(answer_dns(&dns).is_ok());
        }
        answered
    });
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let host = thread::spawn(move || -> std::io::Result<()> {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            let mut asked = Vec::new();
            let mut byte = [0];
            while asked.last() != Some(&b'\n') && stream.read(&mut byte)? == 1 {
                asked.push(byte[0]);
            }
            if !asked.is_empty() {
                stream.write_all(b"hello ")?;
                stream.write_all(&asked)?;
            }
        }
        Ok(())
    });
    session.type_serial(&format!(
        "set net dns server=10.0.2.2:{dns_port}\rget net dns adkos.test\rget net dns nowhere.test\r"
    ))?;
    session.type_serial(&format!(
        "set net dns server=10.0.2.2:9\rget net dns adkos.test\rset net dns server=10.0.2.2:{dns_port}\r"
    ))?;
    session.type_serial(&format!(
        "ping adkos.test:{port}\rrun fetch {port} with net\rrun fetch {port}\r"
    ))?;
    for line in [
        "process 9 says ok",
        "process 9 says adkos.test 10.0.2.2",
        "process 9 says error: the name has no address",
        "process 9 says ok",
        "process 9 says error: the name has no address",
        "process 9 says ok",
        &format!("process 9 says port {port} answered in "),
        "says fetch resolved adkos.test to 10.0.2.2",
        "says fetch got hello fetch",
        "process 9 says exited code=0",
        "says fetch was given no network",
        "process 9 says exited code=1",
    ] {
        session.expect(line)?;
    }
    serves_program_after_program(session, port)?;
    host.join().map_err(|_| "host server panicked")??;
    drop(serving);
    let answered = resolver.join().map_err(|_| "dns server panicked")?;
    if answered < 2 {
        return Err(format!("the dns server answered {answered} queries").into());
    }
    Ok(())
}

/// Runs `fetch` against a closed port in program after program, each with
/// its own lane to `net`, then `crowd`, and then `fetch` once more against
/// `port`, which `net` must still serve. Past the first
/// [`LIFECYCLE_WARM_ROUNDS`] programs and a first `crowd`, which let `net`
/// reach its size, the rest and a second `crowd` must give back every
/// handle, process and page they took ([`gave_back`]).
fn serves_program_after_program(session: &mut Session, port: u16) -> Result {
    session.allow(NETWORK_PROGRAM_TIME * NETWORK_PROGRAMS);
    for round in 1..=LIFECYCLE_WARM_ROUNDS {
        fetches_from_a_closed_port(session, round)
            .map_err(|error| format!("warm round {round}: {error}"))?;
    }
    refuses_a_crowd_cleanly(session).map_err(|error| format!("warm crowd: {error}"))?;
    let before = held(session)?;
    for round in LIFECYCLE_WARM_ROUNDS + 1..=NETWORK_PROGRAMS {
        fetches_from_a_closed_port(session, round)?;
    }
    refuses_a_crowd_cleanly(session)?;
    gave_back(
        &before,
        &held(session)?,
        NETWORK_PROGRAMS - LIFECYCLE_WARM_ROUNDS,
    )?;
    session.type_serial(&format!("run fetch {port} with net\r"))?;
    session.expect("says fetch got hello fetch")?;
    session.expect("process 9 says exited code=0")?;
    Ok(())
}

/// Runs `fetch` against a closed port, which ends it with code 2.
fn fetches_from_a_closed_port(session: &mut Session, round: u32) -> Result {
    session.type_serial("run fetch 1 with net\r")?;
    let line = session.expect("process 9 says exited code=")?;
    if !line.contains("code=2") {
        return Err(format!("network program {round} ended with {line}").into());
    }
    Ok(())
}

/// Runs `crowd`, which opens a lane on too little memory, leaves every
/// answer `net` can queue for it unread, and then holds as many channels
/// to `net` as it can get: first [`CROWD_ASKS`], which learns how many
/// programs `net` serves at once, then exactly that many and one more.
/// Past the limit each ask is refused at once instead of left unanswered,
/// and every run gets a channel again after letting go.
fn refuses_a_crowd_cleanly(session: &mut Session) -> Result {
    session.allow(CROWD_TIME);
    let served = crowd(session, CROWD_ASKS)?;
    if served == 0 || served >= CROWD_ASKS / 10 {
        return Err(format!("net served {served} programs at once").into());
    }
    for asks in [served, served + 1] {
        if crowd(session, asks)? != served {
            return Err(format!("net served a different number of {asks} programs").into());
        }
    }
    Ok(())
}

/// Runs `crowd` with `asks` and returns how many channels it held, once it
/// checked that the rest were refused.
fn crowd(session: &mut Session, asks: u32) -> Result<u32> {
    session.type_serial(&format!("run crowd {asks} memory=4M with net\r"))?;
    let line = session.expect("says crowd held ")?;
    let said = line.split_once("crowd held ").map_or("", |(_, said)| said);
    let counts: Vec<u32> = said
        .split(' ')
        .filter_map(|word| word.trim_end_matches(',').parse().ok())
        .collect();
    let [held, refused] = counts[..] else {
        return Err(format!("unreadable crowd line {line:?}").into());
    };
    if held + refused != asks {
        return Err(format!("crowd asked {asks} times but said {line:?}").into());
    }
    session.expect("says crowd got a network again")?;
    session.expect("process 9 says exited code=0")?;
    Ok(held)
}

/// The grid of the display service, as its first line reports it.
struct Display {
    scale: usize,
    margin: usize,
    rows: usize,
}

/// Checks every pixel of `lines` against the font, where the grid shows
/// them: the newest, above the prompt on the last row, once they no longer
/// fit. A pixel counts as drawn when it differs from the background.
fn shows(session: &Session, display: &Display, lines: &[&str]) -> Result {
    let scale = display.scale;
    let (width, height) = (adkos_console::WIDTH * scale, adkos_console::HEIGHT * scale);
    let shown = &lines[(lines.len() + 1).saturating_sub(display.rows)..];
    let drawn = |screen: &Screen, x: usize, y: usize| {
        let (x, y) = (display.margin + x, display.margin + y);
        screen.rgb(x, y) != Some(adkos_console::BACKGROUND)
    };
    let matches = |screen: &Screen| {
        shown.iter().enumerate().all(|(row, line)| {
            line.chars().enumerate().all(|(column, character)| {
                let glyph = adkos_console::glyph(character);
                (0..height).all(|y| {
                    (0..width).all(|x| {
                        drawn(screen, column * width + x, row * height + y)
                            == (adkos_console::coverage(glyph, scale, x, y) > 0)
                    })
                })
            })
        })
    };
    for _ in 0..SCREEN_ATTEMPTS {
        if matches(&session.screen()?) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(format!("the screen does not show {lines:?}").into())
}

/// A kernel that stops before it starts any program leaves on the screen,
/// pixel by pixel, what it wrote to the serial port since the boot screen
/// started.
fn shows_the_boot_log_until_the_kernel_stops(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf())
        .option("-cpu", UNPROTECTED_CPU)
        .boot()?;
    session.expect("adkos: stopped: programs could read the kernel through")?;
    let (width, height) = session.screen()?.size();
    let mut expected = BTreeMap::new();
    let mut pixel = |x, y, color| {
        expected.insert((x, y), color);
    };
    let mut log = BootLog::new(width, height).ok_or("the screen is too small")?;
    log.clear(&mut pixel);
    for line in session.after("adkos: table zone=") {
        log.write(line.as_bytes(), &mut pixel);
        log.write(b"\n", &mut pixel);
    }
    for _ in 0..SCREEN_ATTEMPTS {
        let screen = session.screen()?;
        if expected
            .iter()
            .all(|(&(x, y), &color)| screen.rgb(x, y) == Some(color))
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err("the screen does not show the boot log".into())
}

/// Two USB controllers are each driven, and keys typed on the second of the
/// two keyboards on the second reach the shell: QEMU types on the keyboard
/// it made last.
fn types_on_a_usb_keyboard(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf())
        .option("-device", "qemu-xhci,id=usb")
        .option("-device", "qemu-xhci,id=second")
        .option("-device", "usb-kbd,bus=second.0")
        .option("-device", "usb-kbd,bus=second.0")
        .boot()?;
    session.sees("adkos: process 17 says xhci ok ports=8")?;
    session.sees("adkos: process 26 says xhci ok ports=8")?;
    session.sees("adkos: process 26 says xhci keyboard port=5 slot=1")?;
    session.sees("adkos: process 26 says xhci keyboard port=6 slot=2")?;
    opens_the_scratch_disk(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    session.sees("adkos: process 18 says users ok")?;
    session.press_keys("get sys mem free\n")?;
    session.sees("adkos: process 26 says xhci first key slot=2")?;
    session.sees("adkos: process 9 says > get sys mem free")?;
    session.press_keys("run fault 5\n")?;
    session.sees("adkos: process 9 says > run fault 5")?;
    session.press_keys("\x03")?;
    session.sees("adkos: process 9 says stopped")?;
    presses_the_keys_of_every_keyboard(&mut session)?;
    session.reject("panic")
}

/// The DMA probe, function 0 of a device whose function 2 is a USB
/// controller, shares that controller's IOMMU group: it runs before any
/// device gets a domain, sees a stray DMA blocked and gives its place back,
/// so the controller still gets a domain of its own and its keyboard types.
fn types_on_a_usb_keyboard_beside_the_dma_probe(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf())
        .option("-device", "edu,addr=0x11.0,multifunction=on")
        .option("-device", "qemu-xhci,id=beside,addr=0x11.2")
        .option("-device", "usb-kbd,bus=beside.0")
        .boot()?;
    session.sees("adkos: iommu mapped dma=yes stray dma blocked=yes")?;
    session.sees("adkos: driver xhci for 00:11.2 process=17 isolated=yes")?;
    session.sees("adkos: process 17 says xhci keyboard port=")?;
    opens_the_scratch_disk(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    session.press_keys("get sys mem free\n")?;
    session.sees("adkos: process 17 says xhci first key")?;
    session.reject("panic")
}

/// The process ids of the `xhci` drivers of
/// [`drives_more_than_four_usb_controllers`], in the order of their
/// controllers: the fifth, 29, has the keyboard.
const USB_DRIVERS: [u32; 7] = [17, 26, 27, 28, 29, 30, 31];

/// Six USB controllers each get their driver, and a keyboard on the fifth
/// types into the shell. Two more are function 2 of a device whose function
/// 1 is missing: the one beside the sixth controller shares its IOMMU group,
/// which that controller's driver holds, so it gets none; the one beside a
/// device no driver takes gets its own.
fn drives_more_than_four_usb_controllers(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf())
        .option("-device", "qemu-xhci,id=usb1")
        .option("-device", "qemu-xhci,id=usb2")
        .option("-device", "qemu-xhci,id=usb3")
        .option("-device", "qemu-xhci,id=usb4")
        .option("-device", "qemu-xhci,id=keyboard")
        .option("-device", "usb-kbd,bus=keyboard.0")
        .option(
            "-device",
            "qemu-xhci,id=shared,addr=0x10.0,multifunction=on",
        )
        .option("-device", "qemu-xhci,id=past,addr=0x10.2")
        .option("-device", "pci-testdev,addr=0x11.0,multifunction=on")
        .option("-device", "qemu-xhci,id=alone,addr=0x11.2")
        .boot()?;
    session.sees("adkos: pci 00:10.2 1b36:000d class=0c0330")?;
    session.sees("adkos: pci 00:11.2 1b36:000d class=0c0330")?;
    session.sees("adkos: driver xhci for 00:11.2 ")?;
    for id in USB_DRIVERS {
        session.sees(&format!("adkos: process {id} says xhci ok ports=8"))?;
    }
    session.sees("adkos: process 29 says xhci keyboard port=")?;
    opens_the_scratch_disk(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    session.press_keys("get sys mem free\n")?;
    session.sees("adkos: process 29 says xhci first key")?;
    session.sees("adkos: process 9 says > get sys mem free")?;
    session.reject("adkos: driver xhci for 00:10.2 ")?;
    session.reject("panic")?;
    let driven = session.saw_all("adkos: driver xhci for ").count();
    if driven == USB_DRIVERS.len() {
        Ok(())
    } else {
        Err(format!("{driven} xhci drivers started, not {}", USB_DRIVERS.len()).into())
    }
}

/// Booted from an install image, a disk with a base slot but no data
/// partition, on a machine without an IOMMU, the loader measures it into
/// PCR 13 and `install` runs in place of `files` and `users`, its disks
/// driven with DMA after the kernel warns of it: no disk is opened, and the shell is ready without one.
/// `sys/machine` says the machine has a TPM and no IOMMU, so `check sys`
/// and `install disk` in `strict` and `unproven-tpm` modes stop, and say to install with
/// `mode=no-iommu`. `ls disk`
/// lists both disks, the install image's own the one holding the slot the
/// loader booted, each serial number cut to the end that tells it from the
/// other's. `install disk mode=no-iommu` writes the other once confirmed, and
/// that disk then boots as an installed one, its mode measured into PCR 13
/// and warned of by the kernel, and is set up and sealed in that mode, with
/// a warning that its TPM, a chip with no EK certificate, is unproven; the
/// firmware forgets its boot options first, which OVMF would otherwise try
/// its own shell before. Last, the install image erases that disk.
fn boots_the_install_image(esp: &Path) -> Result {
    let target = esp.with_extension("target.img");
    fs::File::create(&target)?.set_len(5 << 29)?;
    let machine = Machine::new(esp.to_path_buf())
        .tpm()
        .certified_by(None)
        .kept_disk()
        .other_disk(target.clone())
        .modern_virtio()
        .virtio_disk()
        .iommu(None);
    let disk = machine.disk();
    crate::slots::write_install_image(&disk, esp)?;
    let mut session = machine.boot()?;
    session.sees("adkos-boot: install image measured into pcr 13")?;
    session.sees(NO_IOMMU_WARNING)?;
    session.sees("adkos: process 9 says shell ready")?;
    session.type_serial("ls sys machine --json\r")?;
    session.sees(
        "adkos: process 9 says {\"name\":\"machine\",\"tpm\":\"yes\",\"iommu\":\"no\",\"remapping\":\"no\"",
    )?;
    session
        .type_serial("ls disk --json | pick name serial own\rls disk --json | where own = no\r")?;
    session
        .sees("adkos: process 9 says {\"name\":\"virtio0\",\"serial\":\"et01\",\"own\":\"no\"}")?;
    session
        .sees("adkos: process 9 says {\"name\":\"virtio1\",\"serial\":\"dkos\",\"own\":\"yes\"}")?;
    session.sees("adkos: process 9 says {\"name\":\"virtio0\",\"size\":\"2684354560\",\"serial\":\"et01\",\"own\":\"no\",\"model\":")?;
    session
        .type_serial("check sys\rinstall disk virtio0\rinstall disk virtio0 mode=unproven-tpm\r")?;
    for _ in 0..3 {
        session.expect("adkos: process 9 says error: no IOMMU with interrupt remapping")?;
    }
    session.type_serial(
        "install disk virtio1 mode=no-iommu\rinstall disk virtio0 mode=no-iommu --dry\r",
    )?;
    session.sees("adkos: process 9 says error: that is the install image's own disk")?;
    session.sees("adkos: process 9 says kind=esp first=2048 sectors=")?;
    session.sees("adkos: process 9 says kind=data first=")?;
    session.type_serial("install disk virtio0 mode=no-iommu\r")?;
    session.expect("adkos: process 9 says no-iommu mode, not secure")?;
    session.expect(
        "adkos: process 9 says this erases virtio0 (2684354560 bytes); to go on, type the end",
    )?;
    session.type_serial("0000\r")?;
    session.sees("adkos: process 9 says error: what was typed does not name that disk")?;
    session.type_serial("install disk virtio0 mode=no-iommu\r")?;
    session.expect("adkos: process 9 says no-iommu mode, not secure")?;
    session.expect("adkos: process 9 says this erases virtio0")?;
    session.type_serial("et01\r")?;
    session.sees("adkos: process 9 says installed on virtio0")?;
    session.reject("process 18 says")?;
    drop(session);
    copied_the_image(&disk, &target, slots::image(esp)?.len())?;
    fs::rename(&target, &disk)?;
    let installed = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    fs::remove_file(installed.variables())?;
    let mut session = installed.boot()?;
    session.sees("adkos-boot: mode no-iommu measured into pcr 13")?;
    session.reject("install image")?;
    session.sees(NO_IOMMU_WARNING)?;
    let (_, code) = sets_up_the_disk(&mut session)?;
    session.sees("adkos: process 18 says users tpm unverified chip=maybe reason=no certificate")?;
    session.sees("adkos: process 18 says users sealed bank=")?;
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    drop(session);
    opens_and_refuses_another_mode(esp, &disk, &code)?;
    erases_the_installed_disk(esp, &disk, &target)
}

/// The install image erases the disk installed at `disk`, moved to `target`,
/// once its end is typed: neither copy of its volume's header is left, and its
/// table, primary and backup, holds no partition.
fn erases_the_installed_disk(esp: &Path, disk: &Path, target: &Path) -> Result {
    fs::rename(disk, target)?;
    let headers = slots::volume_headers(target)?;
    if !headers.iter().any(|&byte| byte != 0) {
        return Err("the installed disk has no volume to erase".into());
    }
    let machine = Machine::new(esp.to_path_buf())
        .tpm()
        .certified_by(None)
        .kept_disk()
        .other_disk(target.to_path_buf())
        .modern_virtio()
        .virtio_disk()
        .iommu(None);
    fs::remove_file(machine.variables())?;
    let at = slots::header_sector(target, 0)?;
    slots::write_install_image(disk, esp)?;
    let mut session = machine.boot()?;
    session.sees("adkos: process 9 says shell ready")?;
    session.type_serial("erase disk virtio1\rerase disk virtio0 --dry\r")?;
    session.sees("adkos: process 9 says error: that is the install image's own disk")?;
    session.expect("adkos: process 9 says virtio0 holds an adkos volume")?;
    session.type_serial("erase disk virtio0\r")?;
    session.expect("adkos: process 9 says this erases virtio0 (2684354560 bytes)")?;
    session.type_serial("0000\r")?;
    session.sees("adkos: process 9 says error: what was typed does not name that disk")?;
    if slots::volume_headers(target)? != headers {
        return Err("the disk changed before it was confirmed".into());
    }
    session.type_serial("erase disk virtio0\r")?;
    session.expect("adkos: process 9 says this erases virtio0")?;
    session.type_serial("et01\r")?;
    session.sees("adkos: process 9 says erased virtio0")?;
    session.type_serial("erase disk virtio0 --dry\r")?;
    session.expect("adkos: process 9 says virtio0 holds no adkos volume")?;
    drop(session);
    slots::is_erased(target, at)
}

/// The disk installed in `no-iommu` mode at `disk` opens with its password
/// on its next boot, on a machine without an IOMMU; once its data partition says `strict`, the password is
/// refused as it is with boot options, and the recovery code opens the disk
/// without offering to seal it again in that mode.
fn opens_and_refuses_another_mode(esp: &Path, disk: &Path, code: &str) -> Result {
    let machine = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    let mut session = machine.iommu(None).boot()?;
    opens_the_disk(&mut session, DISK_PASSWORD)?;
    session.expect("adkos: process 9 says disk open")?;
    drop(session);
    slots::set_mode(disk, adkos_gpt::installed::Mode::Strict)?;
    let mut session = Machine::new(esp.to_path_buf()).tpm().kept_disk().boot()?;
    session.reject("measured into pcr 13")?;
    opens_the_disk(&mut session, DISK_PASSWORD)?;
    session.reject(NO_IOMMU_WARNING)?;
    session.expect(
        "adkos: process 9 says error: boot options keep the tpm secret: remove them or type the recovery code",
    )?;
    opens_the_disk(&mut session, code)?;
    session.expect("adkos: process 9 says disk open")?;
    session.reject(RESEAL_PROMPT)
}

/// Fails unless `target` holds the ESP of the install image at `image` and,
/// in base slot A, its first `slot` bytes: both disks start them at the
/// same sectors, since the ESP is as large on both.
fn copied_the_image(image: &Path, target: &Path, slot: usize) -> Result {
    let esp_bytes = u64::from(crate::fat::SECTORS) * 512;
    let slot_at = 2048 * 512 + esp_bytes;
    let read = |path: &Path, at: u64, len: usize| -> Result<Vec<u8>> {
        let mut bytes = vec![0; len];
        std::os::unix::fs::FileExt::read_exact_at(&fs::File::open(path)?, &mut bytes, at)?;
        Ok(bytes)
    };
    for (at, len) in [(2048 * 512, usize::try_from(esp_bytes)?), (slot_at, slot)] {
        if read(image, at, len)? != read(target, at, len)? {
            return Err(format!("the installed disk differs from the image at byte {at}").into());
        }
    }
    Ok(())
}

/// With `long=1` besides `selftest`, the boot times for a minute how late a
/// program wakes, then repeats its checks of programs for another, which kill some, start one again and take all the memory
/// they may have, and loses no page; the boot log keeps none of their
/// lines, and `selftest` shows the outcome with the other checks.
fn repeats_the_checks_without_losing_memory_in_a_long_test(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest long=1\n")?;
    let mut session = Machine::new(esp.to_path_buf()).cpus(2).boot()?;
    session.allow(Duration::from_mins(2));
    session.expect("adkos: check wakes ok processes=5 seconds=60")?;
    session.expect("adkos: long test minutes=1")?;
    session.expect("adkos: process 4 restarted 2 of 2")?;
    session.expect("adkos: check long ok minutes=1 rounds=")?;
    session.expect("adkos: time long ms=")?;
    session.expect("adkos: process 19 says ok   long")?;
    session.expect("adkos: process 19 says selftest done checks=10 failed=0")?;
    session.expect("says shell ready").map(drop)
}

/// How many boots the run of the scenario below asks for.
const RUN: usize = 10;

/// With `loop=10` besides `selftest`, the machine restarts by itself until it
/// booted ten times, each boot's report on the stick tells the run so far, the
/// TPM learns of every restart, and the last boot leaves the machine on with the shell ready.
fn boots_over_and_over_in_test_mode(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    fs::write(
        esp.join(COMMAND_LINE_PATH),
        format!("selftest loop={RUN}\n"),
    )?;
    let [log, stick] = ["tpm.log", "stick.img"].map(|name| esp.with_extension(name));
    fs::write(&stick, reports_stick()?)?;
    let mut session = Machine::new(esp.to_path_buf())
        .cpus(2)
        .crb_tpm()
        .tpm_log(log.clone())
        .stick(stick.clone())
        .restarts()
        .boot()?;
    session.allow(Duration::from_mins(3));
    for boot in 1..=RUN {
        session.expect("adkos-boot: kernel at")?;
        session.expect(&format!("adkos: loop boots={RUN}"))?;
        session.expect("adkos: process 9 says shell ready")?;
        session.expect(&format!("adkos: process 19 says loop boot={boot}/{RUN}"))?;
        session.expect("adkos: process 19 says report saved")?;
        if boot < RUN {
            session.expect("adkos: restarting the machine")?;
        }
    }
    session.expect("adkos: loop ended")?;
    session.press_keys("get sys mem free\n")?;
    session.expect("adkos: process 9 says > get sys mem free")?;
    if session.triple_faulted() {
        return Err("the reset register does not restart the machine".into());
    }
    tells_the_tpm_of_each_restart(&fs::read_to_string(&log)?)?;
    let image = fs::read(&stick)?;
    let reports = saved_reports(&image[REPORTS_ZONE.start * adkos_gpt::BLOCK..])?;
    if reports.len() != RUN {
        return Err(format!("the stick holds {} reports, not {RUN}", reports.len()).into());
    }
    let last = reports.last().ok_or("no report")?;
    if !tells_the_whole_run(last) {
        return Err(format!("the last report does not tell the run:\n{last}").into());
    }
    let kept = build::target_directory().join("reports");
    fs::create_dir_all(&kept)?;
    fs::write(kept.join("loop.txt"), last.as_bytes())?;
    Ok(())
}

/// Whether in `log`, the TPM's, the last command of each boot says that the
/// machine restarts, so that no boot counts towards the TPM's lockout.
fn tells_the_tpm_of_each_restart(log: &str) -> Result {
    let commands = crate::firmware_update::commands(log);
    let [startup, shutdown] = [adkos_tpm::startup(), adkos_tpm::shutdown()];
    let told = commands.iter().filter(|command| **command == shutdown);
    let last = commands
        .windows(2)
        .filter(|pair| pair[0] == shutdown)
        .all(|pair| pair[1] == startup);
    if told.count() != RUN || !last || commands.last() != Some(&shutdown) {
        return Err("a boot of the run ends without a TPM shutdown as its last command".into());
    }
    Ok(())
}

/// Whether `report` tells a run of [`RUN`] boots that were all ready with no
/// failed check, and how long the fastest, the mean and the slowest took.
fn tells_the_whole_run(report: &str) -> bool {
    let Some(parsed) = adkos_report::parse(report) else {
        return false;
    };
    let fields: BTreeMap<&str, &str> = parsed
        .sections
        .iter()
        .filter(|(name, _)| *name == "boots")
        .flat_map(|(_, fields)| fields.iter().copied())
        .collect();
    let time = |key| fields.get(key)?.parse::<u64>().ok();
    let times = ["fastest-ms", "mean-ms", "slowest-ms"].map(time);
    adkos_report::BOOTS_KEYS
        .iter()
        .all(|key| fields.contains_key(key))
        && fields.get("boot") == Some(&format!("{RUN}/{RUN}").as_str())
        && fields.get("failed") == Some(&"0")
        && fields.get("not-ready") == Some(&"0")
        && times.is_sorted()
        && times[0] > Some(0)
        && parsed.log.is_empty()
}

/// With the `selftest` boot option, the boot warns that it is in test mode,
/// serves no disk, starts no `files` or `users`, and `selftest` reads the boot
/// log and shows each check the boot reports, the stress check among them,
/// then a summary; the shell is ready only after the report is saved, on
/// the stick of the second of two USB controllers, and its summary written to
/// the console. A keyboard on the controller whose driver was crashed then
/// types into the shell.
/// Without the `echo` option, nothing listens on port 7 although `net` runs.
fn shows_every_check_in_selftest(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let machine = Machine::new(esp.to_path_buf())
        .cpus(2)
        .option("-device", "qemu-xhci,id=empty")
        .bypassing_virtio()
        .usb_storage()
        .kept_disk();
    let stick = machine.disk();
    fs::write(&stick, reports_stick()?)?;
    let mut session = machine.boot()?;
    session.expect("adkos: machine QEMU ")?;
    session.expect("adkos: firmware clock 20")?;
    session.sees("adkos: board ")?;
    session.sees("adkos: cpu ")?;
    session.sees("adkos: tpm interface=none table=no")?;
    session.sees("adkos: pci groups=")?;
    session.expect("adkos: secure-boot off")?;
    session.sees("adkos: test mode, not secure: for diagnosis only")?;
    session.expect("adkos: pci 00:00.0 8086:29c0 class=060000")?;
    let checks = [
        "page-tables",
        "cpu-state",
        "memory",
        "heap",
        "threads",
        "user-mode",
        "stress",
        "wakes",
    ];
    for check in checks {
        session.sees(&format!("adkos: process 19 says ok   {check}"))?;
    }
    session.sees("adkos: time drivers ms=")?;
    session.sees("adkos: process 19 says selftest time ms=")?;
    session.sees("adkos: process 19 says selftest done checks=9 failed=0")?;
    session.sees("adkos: process 19 says verdict strict=no no-iommu=no unproven-tpm=no")?;
    session.sees(&format!(
        "adkos: process 26 says xhci reports zone sectors={}",
        REPORTS_ZONE.end - REPORTS_ZONE.start
    ))?;
    session.sees("adkos: process 17 says xhci found no reports zone")?;
    session.sees("adkos: process 26 says xhci iommu blocked-dma=yes")?;
    session.reject("says block ")?;
    session.expect("adkos: process 19 says report saved")?;
    session.expect("adkos: process 26 restarted 1 of 13")?;
    session.expect("adkos: process 26 restarted 10 of 13")?;
    session.expect("adkos: process 19 says restart attack: xhci crashed and came back 10 times")?;
    session.expect("adkos: process 19 says after the crash: report saved")?;
    session.expect(&format!("adkos: process 19 says {}", adkos_report::BEGIN))?;
    session.expect("adkos: process 19 says arch=x86_64")?;
    session.expect("adkos: process 19 says stress=ok")?;
    session.expect("adkos: process 19 says [totals]")?;
    session.expect(&format!("adkos: process 19 says {}", adkos_report::END))?;
    session.expect("shell ready, type help")?;
    session.press_keys("get sys mem free\n")?;
    session.sees("adkos: process 26 says xhci first key")?;
    session.sees("adkos: process 9 says > get sys mem free")?;
    session.reject("adkos: process 14 says files")?;
    session.reject("adkos: process 18 says users")?;
    session.sees("adkos: process 15 says net ok")?;
    session.reject("echo listening")?;
    no_echo(&session)?;
    session.reject("panic")?;
    let image = fs::read(&stick)?;
    let reports = saved_reports(&image[REPORTS_ZONE.start * adkos_gpt::BLOCK..])?;
    let [first, report] = &reports[..] else {
        return Err(format!("the stick holds {} reports, not 2", reports.len()).into());
    };
    if !first.contains(&format!("\nrestart={}\n", adkos_report::CRASH_FOLLOWS)) {
        return Err(format!("the first report tells the crash:\n{first}").into());
    }
    let kept = build::target_directory().join("reports");
    fs::create_dir_all(&kept)?;
    fs::write(kept.join("selftest.txt"), report.as_bytes())?;
    if !summarizes_this_boot(report) {
        return Err(format!("the stick holds no report of this boot:\n{report}").into());
    }
    Ok(())
}

/// The texts of the records in the reports `zone`, in order.
fn saved_reports(mut zone: &[u8]) -> Result<Vec<String>> {
    let mut reports = Vec::new();
    while let Some((header, text)) = zone.split_at_checked(adkos_gpt::BLOCK)
        && header.starts_with(b"adkos-report-1\0\0")
    {
        let length = usize::try_from(le::u64(header[16..24].try_into()?))?;
        let report = text.get(..length).ok_or("report runs past the zone")?;
        reports.push(String::from_utf8_lossy(report).into_owned());
        zone = text
            .get(length.next_multiple_of(adkos_gpt::BLOCK)..)
            .unwrap_or_default();
    }
    Ok(reports)
}

/// Whether `report` is in the report format, has every header, timing and
/// memory key, so that rewording a line of the log they come from fails
/// here, names the build and the machine, has every check passed, lists the devices with their drivers
/// (the stick's controller isolated and its stray DMA blocked, the virtio
/// disk whose DMA goes around the IOMMU off, the virtio network card whose
/// DMA goes around it not isolated and so given DMA only in test mode), the
/// USB hub and stick,
/// the screen and how long drawing on it took, the processor's vendor and
/// protections, how long the drivers took to start, its timings each split
/// into ten repetitions, the kernel entries of a round trip, the heap
/// allocations of a system call, the memory the base uses, the stick's
/// driver back from a crash, the marks of the boot in their order, no TPM and so a verdict that misses only it, and the display as
/// missing a driver, and ends with the boot log.
fn summarizes_this_boot(report: &str) -> bool {
    let Some(parsed) = adkos_report::parse(report) else {
        return false;
    };
    let field = |section: &str, key: &str| {
        parsed
            .sections
            .iter()
            .filter(|(name, _)| *name == section)
            .flat_map(|(_, fields)| fields)
            .find(|(found, _)| *found == key)
            .map(|(_, value)| *value)
    };
    let every = |section, keys: &[&str]| keys.iter().all(|key| field(section, key).is_some());
    every("header", adkos_report::HEADER_KEYS)
        && every("timing", adkos_report::TIMING_KEYS)
        && every("memory", adkos_report::MEMORY_KEYS)
        && field("header", "commit").is_some_and(|commit| commit.len() == 12)
        && field("header", "arch") == Some("x86_64")
        && field("header", "mode") == Some("test")
        && field("header", "machine").is_some_and(|machine| machine.starts_with("QEMU "))
        && field("checks", "stress") == Some("ok")
        && field("checks", "locks") == Some("ok")
        && field("totals", "checks") == Some("9")
        && field("totals", "failed") == Some("0")
        && field("devices", "00:04.0")
            == Some("1b36:000d class=0c03 kind=usb driver=xhci isolated=yes")
        && field("devices", "00:02.0").is_some_and(|disk| disk.ends_with("driver=block off"))
        && field("devices", "00:03.0")
            .is_some_and(|card| card.ends_with("driver=net isolated=no dma=test-only"))
        && field("verdict", "dma-refused") == Some("00:03.0: DMA only in test mode, not isolated")
        && field("missing", "00:01.0").is_some_and(|display| display.starts_with("display: "))
        && field("missing", "00:03.0").is_none()
        && field("usb", "00:05.0").is_some_and(|usb| {
            usb.starts_with("blocked-dma=yes ") && usb.ends_with("reports-zone=yes")
        })
        && field("usb", "00:05.0/5").is_some_and(|hub| hub.ends_with("use=hub ports=8"))
        && field("usb", "00:05.0/5.2")
            .is_some_and(|stick| stick.ends_with("interfaces=08.06.50 use=storage flush=accepted"))
        && field("display", "text").is_some_and(|text| text.contains('x'))
        && field("display", "scroll-16-ms").is_some()
        && field("cpu", "vendor").is_some_and(|vendor| vendor != "unknown")
        && field("cpu", "protections").is_some_and(|protections| protections.contains("nx"))
        && field("timing", "firmware-ms") == Some("none")
        && [
            "loader-to-kernel-ms",
            "loader-to-hardware-ms",
            "loader-to-drivers-ms",
        ]
        .map(|mark| field("timing", mark).and_then(|ms| ms.parse::<u32>().ok()))
        .is_sorted_by(|before, after| before.is_some() && before <= after)
        && field("timing", "syscall-ns").is_some_and(ten_repetitions)
        && field("timing", "unlock-ns").is_some_and(ten_repetitions)
        && field("timing", "disk-password-us").is_some_and(ten_repetitions)
        && field("timing", "tpm-answer-ns") == Some("none")
        && field("memory", "ecc") == Some("multi-bit")
        && field("memory", "ecc-modules") == Some("0/1")
        && field("timing", "xts-4k-ns").is_some_and(ten_repetitions)
        && field("proofs", "crypto").is_some_and(|crypto| crypto.starts_with("computed:"))
        && field("proofs", "handles").is_some_and(|handles| handles.starts_with("attack:"))
        && field("timing", "ipc-rtt-ns").is_some_and(ten_repetitions)
        && field("timing", "ipc-busy-rtt-ns").is_some_and(ten_repetitions)
        && field("timing", "ipc-ping-entries").is_some_and(entered)
        && field("timing", "ipc-pong-entries").is_some_and(entered)
        && field("timing", "user-mode-allocations").is_some_and(ten_repetitions)
        && field("timing", "stress-allocations").is_some_and(ten_repetitions)
        && field("timing", "user-mode-wake-here").is_some_and(|wait| wait != "none")
        && field("timing", "verw-cycles").is_some_and(ten_repetitions)
        && field("timing", "memory-map-ns").is_some_and(ten_repetitions)
        && field("timing", "service-restart-ns").is_some_and(ten_repetitions)
        && field("timing", "xhci-restarts-ms").is_some_and(ten_repetitions)
        && field("timing", "cr3-cycles").is_some_and(ten_repetitions)
        && field("timing", "bhi-cycles").is_some_and(ten_repetitions)
        && field("timing", "user-mode-lock-hold").is_some_and(ten_repetitions)
        && field("timing", "stress-lock-wait").is_some_and(ten_repetitions)
        && field("timing", "busy-wake-ns").is_some_and(waited_for_a_turn)
        && field("tpm", "interface") == Some("none")
        && field("verdict", "strict") == Some("no")
        && field("proofs", "cpu").is_some_and(cleared_at_every_switch)
        && field("proofs", "memory").is_some_and(|memory| memory.starts_with("attack:"))
        && field("proofs", "interrupts")
            .is_some_and(|forged| forged.starts_with("untested: the USB stick"))
        && field("proofs", "restart").is_some_and(|restart| restart.starts_with("attack:"))
        && field("verdict", "tpm").is_some()
        && field("verdict", "iommu").is_none()
        && parsed.log.contains("adkos: machine QEMU ")
}

/// Whether the `cpu` proof saw no register change and, on a CPU with IBPB, as
/// a virtual one has only on some hosts, IBPB after every switch.
fn cleared_at_every_switch(cpu: &str) -> bool {
    let counts: Option<(u64, u64)> = cpu
        .split_once("IBPB after ")
        .and_then(|(_, rest)| rest.split_once(" switches,")?.0.split_once(" of "))
        .and_then(|(cleared, count)| Some((cleared.parse().ok()?, count.parse().ok()?)));
    cpu.starts_with("read: ")
        && match counts {
            Some((cleared, count)) => count > 0 && cleared >= count,
            None => cpu.ends_with("CPU without IBPB, leaks not tested"),
        }
}

/// Whether an average count of kernel entries shows at least one entry.
fn entered(entries: &str) -> bool {
    entries.contains('.') && entries != "0.00"
}

/// Whether a program that woke while every CPU was busy was late by a turn of
/// another, 10 ms, on average, as it is without priorities; if not, nothing
/// kept the CPUs busy.
fn waited_for_a_turn(late: &str) -> bool {
    let mean = late
        .split_once("avg:")
        .and_then(|(_, rest)| rest.split(',').next()?.parse::<u64>().ok());
    ten_repetitions(late) && mean.is_some_and(|mean| mean >= 10_000_000)
}

/// Whether a timing shows the spread of ten repetitions.
fn ten_repetitions(spread: &str) -> bool {
    spread.starts_with("min:") && spread.contains(",near:") && spread.contains("/10,p99:")
}

/// Test mode reaches machines the base does not support: without an IOMMU
/// the USB controller still gets DMA, and the report is saved. Its driver
/// is not crashed, since nothing would hold its DMA while it is down.
fn saves_the_report_without_an_iommu_in_test_mode(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let machine = Machine::new(esp.to_path_buf())
        .iommu(None)
        .usb_storage()
        .kept_disk();
    fs::write(machine.disk(), reports_stick()?)?;
    let mut session = machine.boot()?;
    session.expect("adkos: test mode, not secure: for diagnosis only")?;
    session.expect("adkos: dma only-in-test-mode=")?;
    session.expect("adkos: process 19 says report saved")?;
    session.expect(&format!(
        "adkos: process 19 says restart={}",
        adkos_report::NOT_CRASHED
    ))?;
    session.expect("shell ready, type help")?;
    session.reject("adkos: process 17 restarted")?;
    session.reject("dma refused")?;
    Ok(())
}

/// A driver that dies while its network card can still write to its memory,
/// on a machine without an IOMMU to hold the card back, is started again. A
/// packet sent before the new driver resets the card lands in no memory given
/// out since, and one sent after lands where the new driver asked.
fn keeps_late_dma_out_of_new_memory_without_an_iommu(esp: &Path) -> Result {
    keeps_late_dma_out_of_new_memory(boot_with_a_late_card(esp, None)?, NEW_DMA_AT)
}

/// The same behind an IOMMU, which frees the dead driver's memory: the new
/// driver gets none of its bus addresses, so the card reaches nothing.
fn keeps_late_dma_out_of_new_memory_behind_an_iommu(esp: &Path) -> Result {
    keeps_late_dma_out_of_new_memory(
        boot_with_a_late_card(esp, Some(qemu::INTEL_IOMMU))?,
        NEW_DMA_AT,
    )
}

/// The same with AMD's tables, whose large pages have a format of their own.
/// QEMU from 10.2 until 11.1 takes one for its first 4 KiB, over and over, so
/// the new packet lands there; no other tables would send it there.
fn keeps_late_dma_out_of_new_memory_behind_an_amd_iommu(esp: &Path) -> Result {
    keeps_late_dma_out_of_new_memory(
        boot_with_a_late_card(esp, Some(amd_iommu()))?,
        if repeats_large_amd_pages(&qemu_version()?) {
            "0x0"
        } else {
            NEW_DMA_AT
        },
    )
}

/// Where in its large buffer `fault` asks the card for the new packet.
const NEW_DMA_AT: &str = "0x123000";

/// What `qemu-system-x86_64 --version` prints.
fn qemu_version() -> Result<String> {
    let output = std::process::Command::new("qemu-system-x86_64")
        .arg("--version")
        .output()?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Whether the QEMU that prints `version` gives each 4 KiB of a large page of
/// an AMD IOMMU the first 4 KiB of its memory.
fn repeats_large_amd_pages(version: &str) -> bool {
    let number = version.split_whitespace().nth(3).unwrap_or_default();
    let mut parts = number.split('.').map(|part| part.parse::<u32>().ok());
    let release = (parts.next().flatten(), parts.next().flatten());
    ((Some(10), Some(2))..(Some(11), Some(1))).contains(&release)
}

fn keeps_late_dma_out_of_new_memory(
    (mut session, network): (Session, TcpListener),
    new_at: &str,
) -> Result {
    session.sees("adkos: process 6 restarted 1 of 3")?;
    let (mut card, _) = network.accept()?;
    for ready in ["an early packet", "a late packet", "a new packet"] {
        session.sees(&format!("adkos: process 6 says ready for {ready}"))?;
        card.write_all(&broadcast())?;
    }
    let landed = session.sees("adkos: process 6 says late dma ")?;
    if !landed.ends_with(&format!("late dma held back, new dma at {new_at}")) {
        return Err(landed.into());
    }
    session.sees("adkos: process 6 large-pages=1")?;
    session.reject("panic")
}

/// A machine with `iommu`, if any, whose network card only gets the packets
/// the scenario sends, once it accepts the card's connection.
fn boot_with_a_late_card(
    esp: &Path,
    iommu: Option<&'static str>,
) -> Result<(Session, TcpListener)> {
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let network = TcpListener::bind("127.0.0.1:0")?;
    let connect = format!("socket,id=late,connect={}", network.local_addr()?).leak();
    let session = Machine::new(esp.to_path_buf())
        .iommu(iommu)
        .option("-netdev", connect)
        .option("-device", "rtl8139,netdev=late,romfile=")
        .boot()?;
    Ok((session, network))
}

/// A packet every card receives, as QEMU's socket network takes it: its
/// length, then its bytes.
fn broadcast() -> Vec<u8> {
    let mut packet = u32::to_be_bytes(60).to_vec();
    packet.resize(64, 0xff);
    packet
}

/// Where the firmware left the card writing: free memory once the system
/// runs.
const FIRMWARE_BUFFER: u32 = 0x300_0000;

/// A card the firmware left receiving, as after a network boot, on a machine
/// without an IOMMU, writes nothing to memory before its driver takes any.
fn stops_a_device_the_firmware_left_active(esp: &Path) -> Result {
    let (mut session, network) = boot_with_a_late_card(esp, None)?;
    session.sees("adkos-boot: loading")?;
    let devices = session.monitor("info pci")?;
    let ports = devices
        .split_once("10ec:8139")
        .and_then(|(_, card)| card.split_once("BAR0: I/O at 0x"))
        .and_then(|(_, base)| u16::from_str_radix(base.split(' ').next()?, 16).ok())
        .ok_or("the card has no ports")?;
    for (register, size, value) in [
        (0x30, 'w', FIRMWARE_BUFFER),
        (0x37, 'b', 1 << 3),
        (0x44, 'w', 1 << 3),
    ] {
        session.monitor(&format!("o /{size} {:#x} {value:#x}", ports + register))?;
    }
    session.sees("adkos: process 6 says ready for an early packet")?;
    let (mut card, _) = network.accept()?;
    card.write_all(&broadcast())?;
    session.sees("adkos: process 6 says ready for a late packet")?;
    let memory = session.monitor(&format!("xp /4wx {FIRMWARE_BUFFER:#x}"))?;
    if memory.contains("0xffffffff 0xffffffff") {
        return Err("the card wrote the packet to memory before its driver took any".into());
    }
    session.reject("panic")
}

/// Behind an IOMMU the kernel does not set the frames of a killed driver
/// aside: only a device nothing holds back costs the machine that memory.
fn keeps_no_frames_of_a_driver_killed_behind_an_iommu(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let mut session = Machine::new(esp.to_path_buf())
        .option("-device", "rtl8139,romfile=")
        .boot()?;
    session.sees("adkos: process 6 restarted 1 of 3")?;
    session.reject("keeps its frames")?;
    session.reject("panic")
}

/// In test mode the `nvme` driver only shows the IOMMU blocking its
/// controller's DMA: it points the admin completion queue at an address no
/// domain maps and sends one `GET FEATURES`, which moves no data, then
/// shuts the controller down; the disk is left as it was and nothing
/// serves it.
fn proves_nvme_dma_blocked_in_test_mode(esp: &Path) -> Result {
    let machine = Machine::new(esp.to_path_buf()).nvme_behind_a_root_port();
    disk_in_test_mode(machine, "nvme iommu blocked-dma=yes", |session| {
        session.sees("dma=attack: blocked for nvme 1/1")?;
        session.sees("dma-map-cycles=min:")?;
        Ok(())
    })
}

/// Without an IOMMU test mode still gives the `NVMe` controller DMA, so
/// `nvme` never even resets it, and says the proof was not made.
fn sends_no_stray_nvme_dma_without_an_iommu_in_test_mode(esp: &Path) -> Result {
    let machine = Machine::new(esp.to_path_buf()).iommu(None);
    disk_in_test_mode(machine, "nvme iommu blocked-dma=untested", |session| {
        session.reject("dma=attack:")
    })
}

/// In test mode the `ahci` driver only shows the IOMMU blocking its
/// controller's DMA: it points the port's received FIS area at an address no
/// domain maps and sends one `CHECK POWER MODE`, which moves no data, then
/// stops the port; the disk is left as it was and nothing serves it.
fn proves_ahci_dma_blocked_in_test_mode(esp: &Path) -> Result {
    let machine = Machine::new(esp.to_path_buf()).sata();
    disk_in_test_mode(machine, "ahci iommu blocked-dma=yes", |session| {
        session.sees("dma=attack: blocked for ahci 1/1")?;
        session.sees("dma-map-cycles=min:")?;
        Ok(())
    })
}

/// Without an IOMMU `ahci` never even takes the controller from the
/// firmware, and says the proof was not made.
fn sends_no_stray_ahci_dma_without_an_iommu_in_test_mode(esp: &Path) -> Result {
    let machine = Machine::new(esp.to_path_buf()).iommu(None).sata();
    disk_in_test_mode(machine, "ahci iommu blocked-dma=untested", |session| {
        session.reject("dma=attack:")
    })
}

/// In test mode the virtio `block` drivers of the ESP and the scratch disk
/// only show the IOMMU blocking their device's DMA: each sends one
/// `GET_ID`, which moves no disk data, with its status byte at an address no
/// domain maps, then resets the device; nothing serves either disk.
fn proves_virtio_dma_blocked_in_test_mode(esp: &Path) -> Result {
    let machine = Machine::new(esp.to_path_buf())
        .modern_virtio()
        .virtio_disk();
    disk_in_test_mode(machine, "block iommu blocked-dma=yes", |session| {
        let shown = session.sees("dma=attack: blocked for ")?;
        if !shown.contains("block 2/2") {
            return Err(format!("not every virtio disk showed it: {shown:?}").into());
        }
        session.sees("dma-map-cycles=min:")?;
        Ok(())
    })
}

/// In test mode a virtio disk whose DMA goes around the IOMMU, where no
/// stray DMA could be shown blocked, stays off like any disk of a closed
/// boot: no driver starts for it and it is unchanged.
fn leaves_virtio_disks_around_the_iommu_off_in_test_mode(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let machine = Machine::new(esp.to_path_buf())
        .bypassing_virtio()
        .virtio_disk()
        .kept_disk();
    let disk: Vec<u8> = (0..=u8::MAX)
        .cycle()
        .take(qemu::SCRATCH_SECTORS * 512)
        .collect();
    let path = machine.disk();
    fs::write(&path, &disk)?;
    let mut session = machine.boot()?;
    session.expect("adkos: test mode, not secure: for diagnosis only")?;
    for _ in 0..2 {
        let line = session.expect("adkos: driver block for ")?;
        if !line.ends_with(" off") {
            return Err(format!("a disk around the IOMMU was driven: {line:?}").into());
        }
    }
    session.expect("shell ready, type help")?;
    session.reject("says block ")?;
    session.reject("panic")?;
    drop(session);
    if fs::read(&path)? != disk {
        return Err("test mode changed the disk".into());
    }
    Ok(())
}

/// Boots `machine`, with a disk of known bytes, in test mode, and checks
/// that its driver says `said`, then `check`, that nothing serves the disk
/// and that the disk is unchanged.
fn disk_in_test_mode(
    machine: Machine,
    said: &str,
    check: impl FnOnce(&mut Session) -> Result,
) -> Result {
    fs::write(machine.esp().join(COMMAND_LINE_PATH), "selftest\n")?;
    let machine = machine.kept_disk();
    let disk: Vec<u8> = (0..=u8::MAX)
        .cycle()
        .take(qemu::SCRATCH_SECTORS * 512)
        .collect();
    let path = machine.disk();
    fs::write(&path, &disk)?;
    let mut session = machine.boot()?;
    session.expect("adkos: test mode, not secure: for diagnosis only")?;
    session.expect(&format!("says {said}"))?;
    session.expect("shell ready, type help")?;
    check(&mut session)?;
    let driver = said.split(' ').next().unwrap_or(said);
    session.reject(&format!("{driver} failed at "))?;
    session.reject("adkos: process 14 says files")?;
    drop(session);
    if fs::read(&path)? != disk {
        return Err("test mode changed the disk".into());
    }
    Ok(())
}

/// The sectors of the reports zone on the stick `reports_stick` writes.
const REPORTS_ZONE: Range<usize> = 1024..4000;
const STICK_SECTORS: usize = 4096;

/// A blank stick whose partition table lists only a reports zone.
fn reports_stick() -> Result<Vec<u8>> {
    let block = adkos_gpt::BLOCK;
    let mut entries = vec![0; 128 * 128];
    let last = u64::try_from(REPORTS_ZONE.end - 1)?;
    let first = u64::try_from(REPORTS_ZONE.start)?;
    adkos_gpt::entry(
        &mut entries,
        0,
        adkos_gpt::REPORTS,
        [1; 16],
        (first, last),
        0,
    )
    .ok_or("bad reports entry")?;
    let sectors = u64::try_from(STICK_SECTORS)?;
    let layout = adkos_gpt::Layout {
        current: 1,
        alternate: sectors - 1,
        first_usable: 34,
        last_usable: sectors - 34,
        entries: 2,
        disk: [2; 16],
    };
    let mut header = [0; adkos_gpt::BLOCK];
    adkos_gpt::seal(&layout, &mut header, &entries).ok_or("bad partition table")?;
    let mut image = vec![0; STICK_SECTORS * block];
    image[block..2 * block].copy_from_slice(&header);
    image[2 * block..2 * block + entries.len()].copy_from_slice(&entries);
    Ok(image)
}

fn reads_usb_storage_behind_a_hub(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).usb_storage().boot()?;
    session.sees("adkos: process 17 says xhci hub port=5 ports=8")?;
    session.sees("adkos: process 17 says xhci keyboard port=5.1")?;
    session.sees(&format!(
        "adkos: process 17 says xhci storage port=5.2 blocks={} flush=accepted first=adkos.cr",
        qemu::SCRATCH_SECTORS
    ))?;
    session.sees("adkos: process 9 says shell ready")?;
    session.press_keys("get sys mem free\n")?;
    session.sees("adkos: process 9 says > get sys mem free")?;
    session.reject("panic")
}

/// Test mode reads the TPM with questions that change nothing in it, the
/// machine fits `strict` (and so not `no-iommu`, since it has an IOMMU),
/// and the report names the TPM's interface, maker, lockout counter and
/// banks, says that its EK certificate chains to a CA `users` trusts, and
/// replays its event log. On a stick, each report says whether the loader
/// (PCR 4) and the Secure Boot state (PCR 7) are those of the one before.
/// Reading the boot counter is timed once a normal boot has made it.
fn reads_the_tpm_in_test_mode(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let stick = esp.with_extension("stick.img");
    fs::write(&stick, reports_stick()?)?;
    let machine = || {
        Machine::new(esp.to_path_buf())
            .crb_tpm()
            .stick(stick.clone())
    };
    let mut session = machine().boot()?;
    session.expect("adkos: process 19 says verdict strict=yes no-iommu=no unproven-tpm=yes")?;
    session.expect("adkos: process 19 says report saved")?;
    for line in [
        "tpm-answer-ns=min:",
        "tpm-counter-ns=none",
        "[tpm]",
        "interface=crb",
        "place=chip or processor",
        "started=yes",
        "vendor=",
        "lockout=",
        "banks=sha256",
        "ek-cert-p256=",
        "ek-chain=proven",
        "event-log=yes",
        "replay=matches",
        "pcr4=first",
        "pcr7=first",
    ] {
        session.expect(&format!("adkos: process 19 says {line}"))?;
    }
    drop(session);
    marks_the_report(machine(), "same")?;
    let loader = esp.join(build::LOADER_PATH);
    fs::write(&loader, with_another_timestamp(&fs::read(&loader)?)?)?;
    build::sign_images_with(esp, &build::signing_seed()?)?;
    marks_the_report(machine(), "changed")?;
    fs::write(esp.join(COMMAND_LINE_PATH), "")?;
    let mut session = machine().boot()?;
    sets_up_the_disk(&mut session)?;
    drop(session);
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let mut session = machine().boot()?;
    session.expect("adkos: process 19 says tpm-counter-ns=min:")?;
    Ok(())
}

/// Boots `machine` in test mode with a stick that has a report of it, whose
/// loader is the `same` or `changed`.
fn marks_the_report(machine: Machine, loader: &str) -> Result {
    let mut session = machine.boot()?;
    for line in ["report saved", &format!("pcr4={loader}"), "pcr7=same"] {
        session.expect(&format!("adkos: process 19 says {line}"))?;
    }
    Ok(())
}

/// A TPM that stops answering once the kernel has found it leaves the report
/// with the step at which it failed, and the rest of the report whole.
fn reports_a_silent_tpm_in_test_mode(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let mut session = Machine::new(esp.to_path_buf()).tpm().boot()?;
    session.expect("adkos: tpm interface=fifo")?;
    session.silence_the_tpm()?;
    for line in [
        "selftest done checks=9 failed=0",
        "verdict strict=no no-iommu=no unproven-tpm=no",
        "  tpm: the TPM did not answer",
        "[tpm]",
        "interface=fifo",
        "place=chip",
        "unreachable=no answer",
        "event-log=yes",
        "replay=unchecked",
        "--- adkos report end ---",
    ] {
        session.expect(&format!("adkos: process 19 says {line}"))?;
    }
    session.sees("shell ready, type help")?;
    Ok(())
}

fn keeps_users_sealed_with_a_crb_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let mut session = Machine::new(esp.to_path_buf()).crb_tpm().boot()?;
    let (code, _) = sets_up_the_disk(&mut session)?;
    session.sees("adkos: process 18 says users sealed bank=sha256 aes=256")?;
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    session.sees("adkos: process 18 says users lockout set")?;
    signing_key(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    hands_over_the_event_log(&mut session)?;
    unlocks_the_first_user(&mut session)?;
    session.type_serial("set ~/notes text=\"top secret\"\rset ~/token text=sync --keep\r")?;
    session.type_serial("lock user ana\rget ~/token\rget ~/notes\r")?;
    session.type_serial(&format!(
        "unlock user ana recovery\r{code}\rmarlin58reef\rmarlin58reef\r"
    ))?;
    session
        .type_serial("get ~/notes\rget ~/token\rlock user ana\runlock user ana\rmarlin58reef\r")?;
    for line in [
        "locked ana",
        "error: no user is unlocked",
        "error: no user is unlocked",
        "> unlock user ana recovery",
        "recovery key for ana:",
        "new password for ana:",
        "type it again:",
        "recovered ana",
        "top secret",
        "sync",
        "locked ana",
        "unlocked ana",
    ] {
        session.expect(&format!("adkos: process 9 says {line}"))?;
    }
    drop(session);
    raises_the_release_index(esp)?;
    opens_after_a_cut_raise(esp)
}

/// A release that raises the security floor raises the TPM's release index
/// once the disk opens, and the disk then opens with the TPM again; the
/// lockout auth that setup gave the TPM stays, so no open sets another.
fn raises_the_release_index(esp: &Path) -> Result {
    build::sign_release(esp, &build::signing_seed()?, (1, 1))?;
    let disk = Machine::new(esp.to_path_buf()).disk();
    slots::write_slots(&disk, &[(&slots::image(esp)?, slot(1, 0, true))])?;
    for expected in ["users release raised keys=1 floor=1", "users ok tpm=yes"] {
        let mut session = Machine::new(esp.to_path_buf())
            .crb_tpm()
            .kept_disk()
            .boot()?;
        opens_the_disk(&mut session, DISK_PASSWORD)?;
        session.expect("adkos: process 9 says disk open")?;
        session.sees(&format!("adkos: process 18 says {expected}"))?;
        session.reject("users lockout")?;
    }
    Ok(())
}

/// The release index's writer persists in the TPM, so a raise needs
/// neither the blob the volume header keeps nor its parse: with the blob's
/// private part garbled under its recorded name and the header's MAC made
/// again, as a compromised `files`, which holds the volume key, could store
/// it, the index is still raised. With the persistent object evicted too,
/// as another system on the machine could, only the garbled blob is left
/// and the index stays: then, on every boot, the disk opens with the
/// password but the machine secret is withheld, so no account opens under
/// values the TPM does not hold.
fn raises_the_release_index_with_the_persistent_tpm_key(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let mut session = Machine::new(esp.to_path_buf()).crb_tpm().boot()?;
    let (_, code) = sets_up_the_disk(&mut session)?;
    signing_key(&mut session)?;
    session.reject("users secure boot key not persistent")?;
    drop(session);
    let disk = Machine::new(esp.to_path_buf()).disk();
    slots::change_volume_header(&disk, |copies| garbled_writer_key(copies, &code))?;
    let raise = |values, expected: &str, refused: &str, machine: &str, lags: bool| -> Result {
        build::sign_release(esp, &build::signing_seed()?, values)?;
        slots::write_slots(&disk, &[(&slots::image(esp)?, slot(1, 0, true))])?;
        let mut session = Machine::new(esp.to_path_buf())
            .crb_tpm()
            .kept_disk()
            .boot()?;
        opens_the_disk(&mut session, DISK_PASSWORD)?;
        session.expect("adkos: process 9 says disk open")?;
        session.sees(&format!("adkos: process 18 says {expected}"))?;
        session.reject(refused)?;
        session.sees(&format!("adkos: process 18 says {machine}"))?;
        let warning = "users warning release index lags the release seen";
        if lags {
            session.sees(&format!("adkos: process 18 says {warning}"))?;
        } else {
            session.reject(warning)?;
        }
        Ok(())
    };
    raise(
        (1, 1),
        "users release raised keys=1 floor=1",
        "release kept",
        "users ok tpm=yes",
        false,
    )?;
    let evicted = qemu::tpm_command(esp, &adkos_tpm::evict())?;
    adkos_tpm::done(&evicted).map_err(|code| format!("eviction refused: {code:#x}"))?;
    for _ in 0..2 {
        raise(
            (2, 2),
            "users release kept reason=",
            "release raised",
            "users unavailable reason=release not raised",
            true,
        )?;
    }
    Ok(())
}

/// While the disk refuses the header a raise needs, `files` opens the volume
/// with the one it has, and the index is not raised and no account opens;
/// once the disk takes it, the next boot raises the index.
fn raises_no_release_a_worn_header_copy_does_not_take(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let machine = || Machine::new(esp.to_path_buf()).crb_tpm();
    let mut session = machine().boot()?;
    sets_up_the_disk(&mut session)?;
    drop(session);
    build::sign_release(esp, &build::signing_seed()?, (1, 1))?;
    let disk = machine().disk();
    slots::write_slots(&disk, &[(&slots::image(esp)?, slot(1, 0, true))])?;
    let worn = qemu::DiskError {
        refused: qemu::Refused::Write(Some(slots::header_sector(&disk, 1)?)),
        once: false,
    };
    let mut session = machine().kept_disk().disk_error(worn).boot()?;
    opens_the_disk(&mut session, DISK_PASSWORD)?;
    session.expect("adkos: process 9 says disk open")?;
    session.sees("adkos: process 14 says files cannot replace the volume header")?;
    session.sees("adkos: process 18 says users unavailable reason=release not raised")?;
    session.reject("users release raised")?;
    drop(session);
    let mut session = machine().kept_disk().boot()?;
    opens_the_disk(&mut session, DISK_PASSWORD)?;
    session.expect("adkos: process 9 says disk open")?;
    session.sees("adkos: process 14 says files replaced the volume header")?;
    session.sees("adkos: process 18 says users release raised keys=1 floor=1")?;
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    Ok(())
}

/// What replaces the header in `copies` by one with the private part of the
/// release index writer's blob garbled, its public part and so its name kept,
/// authenticated under the volume key the recovery `code` opens.
fn garbled_writer_key(copies: &Copies<'_>, code: &str) -> Result<(usize, Vec<u8>)> {
    let code = adkos_vault::disk_secret::parse_code(code.as_bytes()).ok_or("bad recovery code")?;
    let key = copies
        .claims()
        .recover(code.expose())
        .ok_or("the recovery code does not open the volume")?;
    let proved = copies.prove(key.expose()).ok_or("forged volume header")?;
    let mut header = proved.header().clone();
    let mut blob = header
        .record(Kind::WriterKey, 0)
        .ok_or("no writer key")?
        .to_vec();
    for byte in blob.get_mut(8..40).ok_or("short writer key")? {
        *byte ^= 0x5a;
    }
    header.set_record(Kind::WriterKey, 0, blob);
    let replaced = proved.replace(&header, key.expose());
    Ok(replaced.ok_or("volume header too large")?)
}

/// While the release index still holds the values before an update, as a
/// device on the TPM's bus failing every raise can keep it, the release
/// before the update gets past the loader once the variable store is
/// cleared, and opens the disk with the password; the header records the
/// update's values (record 13), so it gets no machine secret and no account
/// opens under it.
fn withholds_from_the_release_before(esp: &Path) -> Result {
    build::sign_release(esp, &build::signing_seed()?, (1, 1))?;
    let machine = Machine::new(esp.to_path_buf()).crb_tpm().kept_disk();
    slots::write_slots(&machine.disk(), &[(&slots::image(esp)?, slot(1, 0, true))])?;
    fs::remove_file(machine.variables())?;
    let mut older = machine.boot()?;
    opens_the_disk(&mut older, DISK_PASSWORD)?;
    older.expect("adkos: process 9 says disk open")?;
    older.sees("adkos: process 18 says users unavailable reason=newer release seen")?;
    older.reject("users release raised")
}

/// A raise cut short by a power loss after `files` stored the raised header,
/// before the TPM's release index holds the raised values, needs no recovery
/// code: the seal opens under either the values the index holds or the
/// raised ones, so the next boot of the update opens with the password
/// alone and raises the index (after the release before it is refused its
/// machine secret in between), and the boot after opens with the raised values and seals the
/// header to them alone. Stopping the machine once `files` reports the
/// header races `users` raising the index; a lost race leaves the index
/// raised, so the next boot raises nothing and the scenario fails: the race
/// can cause a false failure, never a false pass.
fn opens_after_a_cut_raise(esp: &Path) -> Result {
    build::sign_release(esp, &build::signing_seed()?, (2, 2))?;
    let disk = Machine::new(esp.to_path_buf()).disk();
    slots::write_slots(&disk, &[(&slots::image(esp)?, slot(1, 0, true))])?;
    let boot = || Machine::new(esp.to_path_buf()).crb_tpm().kept_disk().boot();
    let mut cut = boot()?;
    opens_the_disk(&mut cut, DISK_PASSWORD)?;
    cut.sees("adkos: process 14 says files replaced the volume header")?;
    cut.monitor("stop")?;
    cut.reject("users release raised")?;
    drop(cut);
    withholds_from_the_release_before(esp)?;
    build::sign_release(esp, &build::signing_seed()?, (2, 2))?;
    slots::write_slots(&disk, &[(&slots::image(esp)?, slot(1, 0, true))])?;
    let mut raised = boot()?;
    opens_the_disk(&mut raised, DISK_PASSWORD)?;
    raised.expect("adkos: process 9 says disk open")?;
    raised.sees("adkos: process 18 says users release raised keys=1 floor=2")?;
    drop(raised);
    for replaced in [true, false] {
        let mut after = boot()?;
        opens_the_disk(&mut after, DISK_PASSWORD)?;
        after.expect("adkos: process 9 says disk open")?;
        after.sees("adkos: process 18 says users ok tpm=yes")?;
        after.sees("adkos: process 18 says users secure boot key")?;
        after.reject("users release raised")?;
        if replaced {
            after.sees("adkos: process 14 says files replaced the volume header")?;
        } else {
            after.reject("files replaced the volume header")?;
        }
    }
    Ok(())
}

/// The loader read the Secure Boot state, off on the test firmware, and
/// copied a non-empty TPM event log for the kernel.
fn hands_over_the_event_log(session: &mut Session) -> Result {
    session.type_serial("get sys secureboot --json\r")?;
    let line = session.expect("says {\"name\":\"secureboot\",\"enabled\":\"0\",\"setup\":")?;
    let log = line
        .rsplit_once("\"log\":\"")
        .and_then(|(_, len)| len.split('"').next()?.parse::<u64>().ok());
    match log {
        Some(len) if len > 0 => Ok(()),
        _ => Err(format!("no TPM event log in {line:?}").into()),
    }
}

/// Answers the first boot's questions on a new encrypted disk: no name and
/// a password too weak for the disk are refused, then `ana` is created with
/// [`DISK_PASSWORD`]. Returns her recovery key and the disk's recovery code.
pub fn sets_up_the_disk(session: &mut Session) -> Result<(String, String)> {
    let asked = NEW_DISK_PROMPT;
    session.expect(asked)?;
    session.type_serial("\r")?;
    session.expect("adkos: process 9 says error: type a name")?;
    session.expect(asked)?;
    session.type_serial("ana\rhunter2\rhunter2\r")?;
    session.expect("adkos: process 9 says password for ana, which also opens the disk:")?;
    session.expect("adkos: process 9 says error: weak password")?;
    session.expect(asked)?;
    session.type_serial(&format!("ana\r{DISK_PASSWORD}\r{DISK_PASSWORD}2\r"))?;
    session.expect("adkos: process 9 says error: passwords differ")?;
    session.expect(asked)?;
    session.type_serial(&format!("ana\r{DISK_PASSWORD}\r{DISK_PASSWORD}\r"))?;
    let shown = shown_code(session, RECOVERY_CODE, 79)?;
    session.type_serial(&format!("{}\r", &shown[..9]))?;
    session.expect("adkos: process 9 says error: that is not the end of the code")?;
    let disk = shown_code(session, RECOVERY_CODE, 79)?;
    types_the_end_back(session, &disk)?;
    session.expect("adkos: process 9 says created ana")?;
    let recovery = shown_code(session, "adkos: process 9 says recovery key ", 49)?;
    let mounted = session.sees("adkos: process 14 says files ok disk=0 ")?;
    if !(mounted.contains(" lost=0 blocks=") && mounted.ends_with(" formatted=yes")) {
        return Err(format!("unexpected mount {mounted:?}").into());
    }
    Ok((recovery, disk))
}

/// Three wrong passwords for ana are refused, the fourth must wait, and the
/// wait ends, which leaves ana unlocked.
fn waits_after_three_wrong_passwords(session: &mut Session) -> Result {
    session.type_serial(
        "unlock user ana\ra\runlock user ana\rb\runlock user ana\rc\runlock user ana\rd\r",
    )?;
    for line in [
        "error: wrong password",
        "error: wrong password",
        "error: wrong password",
        "error: too many attempts, wait",
    ] {
        session.expect(&format!("adkos: process 9 says {line}"))?;
    }
    unlocks_once_the_wait_ends(session)
}

/// The right password for ana is taken once the wait is over on the host's
/// clock, even when the host ran other work instead of the machine for most of
/// it: the machine's clock counts that time too, not only the timer interrupts
/// it got.
fn unlocks_once_the_wait_ends(session: &mut Session) -> Result {
    session.freeze(LOCKOUT_FROZEN)?;
    thread::sleep(LOCKOUT_RUNNING);
    session.type_serial(&format!("unlock user ana\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says password for ana:")?;
    let answer = session.expect("adkos: process 9 says ")?;
    if answer.ends_with("says unlocked ana") {
        Ok(())
    } else {
        Err(format!("the right password after the wait got: {answer}").into())
    }
}

/// Unlocks the first user, whom setting up the disk leaves locked, which
/// gives the shell their session.
pub fn unlocks_the_first_user(session: &mut Session) -> Result {
    session.type_serial(&format!("unlock user ana\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says unlocked ana")?;
    Ok(())
}

/// Bob's first unlock: a wrong code is refused, and the right one lets him
/// set his own password and shows him his recovery key, and answers that key.
fn claims_a_new_account(session: &mut Session, first: &str) -> Result<String> {
    let says = |line: &str| format!("adkos: process 9 says {line}");
    session.type_serial(&format!(
        "unlock user bob\rnot-the-code\runlock user bob\r{first}\rbobpass1\rbobpass1\r"
    ))?;
    for line in [
        "password for bob:",
        "error: wrong password",
        "first unlock: your own password for bob:",
        "unlocked bob",
    ] {
        session.expect(&says(line))?;
    }
    shown_code(session, &says("recovery key "), 49)
}

/// Bob replaces his recovery key `old` with his password: a wrong password
/// is refused, and afterwards only the new key recovers the account.
fn renews_the_recovery_key(session: &mut Session, old: &str) -> Result {
    let says = |line: &str| format!("adkos: process 9 says {line}");
    session.type_serial("new user bob recovery\rbobpass3\rnew user bob recovery\rbobpass1\r")?;
    for line in [
        "to replace the recovery key of bob, their password:",
        "error: wrong password",
        "new recovery key for bob, the old one no longer works",
    ] {
        session.expect(&says(line))?;
    }
    let new = shown_code(session, &says("recovery key "), 49)?;
    if new == old {
        return Err("the recovery key was not replaced".into());
    }
    session.type_serial(&format!(
        "unlock user bob recovery\r{old}\rbobpass3\rbobpass3\runlock user bob recovery\r{new}\rbobpass1\rbobpass1\r"
    ))?;
    session.expect(&says("error: wrong password"))?;
    session.expect(&says("recovered bob"))?;
    Ok(())
}

/// In `strict`, a TPM that may be a chip of its own is refused before the
/// first seal when it holds no certificate for its endorsement key, or one
/// from a CA nobody trusts, as a device on its bus answering for the TPM
/// could: the disk is not set up. Once the disk's data partition says
/// `unproven-tpm`, the loader measures that mode, the kernel warns of it
/// and the same TPM seals the disk, with a warning that it is unproven;
/// once it says `strict` again, the password is refused, as with boot
/// options.
fn refuses_a_tpm_chip_without_its_certificate(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    for (issuer, reason) in [
        (None, "no certificate"),
        (Some(Issuer::Stranger), "certificate untrusted"),
    ] {
        let _ = fs::remove_dir_all(esp.with_extension("tpm"));
        let mut session = Machine::new(esp.to_path_buf())
            .tpm()
            .certified_by(issuer)
            .boot()?;
        session.expect("adkos: process 9 says new disk: type the first user's name")?;
        session.type_serial(&format!("ana\r{DISK_PASSWORD}\r{DISK_PASSWORD}\r"))?;
        session.sees(&format!(
            "adkos: process 18 says users tpm refused chip=maybe reason={reason}"
        ))?;
        session.sees("reason=tpm unproven")?;
        session.reject("users sealed")?;
        session.reject("created ana")?;
    }
    let machine = || {
        Machine::new(esp.to_path_buf())
            .tpm()
            .certified_by(Some(Issuer::Stranger))
            .kept_disk()
    };
    let disk = machine().disk();
    slots::set_mode(&disk, adkos_gpt::installed::Mode::UnprovenTpm)?;
    let mut session = machine().boot()?;
    session.sees("adkos-boot: mode unproven-tpm measured into pcr 13")?;
    session.sees(UNPROVEN_TPM_WARNING)?;
    session.reject(NO_IOMMU_WARNING)?;
    sets_up_the_disk(&mut session)?;
    session.sees(
        "adkos: process 18 says users tpm unverified chip=maybe reason=certificate untrusted",
    )?;
    session.sees("adkos: process 18 says users sealed bank=")?;
    drop(session);
    slots::set_mode(&disk, adkos_gpt::installed::Mode::Strict)?;
    let mut session = machine().boot()?;
    session.reject("measured into pcr 13")?;
    opens_the_disk(&mut session, DISK_PASSWORD)?;
    session.expect(
        "adkos: process 9 says error: boot options keep the tpm secret: remove them or type the recovery code",
    )?;
    session.reject("users sealed")
}

/// Types the name and password of the first user of a new disk, `ana` with
/// [`DISK_PASSWORD`], and then the end of the recovery code the shell shows,
/// which it answers.
pub fn makes_the_disk(session: &mut Session) -> Result<String> {
    session.type_serial(&format!("ana\r{DISK_PASSWORD}\r{DISK_PASSWORD}\r"))?;
    let code = shown_code(session, RECOVERY_CODE, 79)?;
    types_the_end_back(session, &code)?;
    Ok(code)
}

/// Types the end of the recovery code that `line` ends with.
pub fn types_the_end_back(session: &mut Session, line: &str) -> Result {
    let end = line.trim_end().rsplit('-').next().unwrap_or_default();
    session.type_serial(&format!("{end}\r"))
}

/// The code a line that starts with `prefix` shows, of `len` characters.
pub fn shown_code(session: &mut Session, prefix: &str, len: usize) -> Result<String> {
    let line = session.expect(prefix)?;
    line.rsplit(' ')
        .next()
        .filter(|code| code.len() == len)
        .map(str::to_owned)
        .ok_or_else(|| format!("no code in {line:?}").into())
}

/// The loader measures into the TPM and draws random bytes from it, which
/// reach the kernel.
fn uses_the_tpm_at_boot(session: &mut Session) -> Result {
    for line in [
        "adkos-boot: release index measured into pcr 14",
        "adkos-boot: signing key measured into pcr 12",
        "adkos-boot: random bytes for the kernel tpm=yes",
        "adkos: random bytes from the loader=yes",
    ] {
        session.sees(line)?;
    }
    Ok(())
}

fn keeps_users_encrypted_with_a_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let machine = Machine::new(esp.to_path_buf()).tpm();
    let disk = machine.disk();
    let mut session = machine.boot()?;
    uses_the_tpm_at_boot(&mut session)?;
    let (_, code) = sets_up_the_disk(&mut session)?;
    session.sees("adkos: process 18 says users sealed bank=sha384 aes=256")?;
    session.reject("users tpm unverified")?;
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    let key = signing_key(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    unlocks_the_first_user(&mut session)?;
    session.reject("says net ok")?;
    session.type_serial(
        "set ~/notes text=\"top secret\"\rget ~/notes\rlock user ana\rget ~/notes\r",
    )?;
    session.type_serial(&format!(
        "unlock user ana\rwrong\runlock user ana\r{DISK_PASSWORD}\r"
    ))?;
    session.type_serial("get ~/notes\rget /users/ana/key\rls / | where name = users | count\r")?;
    let says = |line: &str| format!("adkos: process 9 says {line}");
    for line in [
        "> set ~/notes",
        "stored notes sealed=",
        "> get ~/notes",
        "top secret",
        "> lock user ana",
        "locked ana",
        "> get ~/notes",
        "error: no user is unlocked",
        "> unlock user ana",
        "password for ana:",
        "error: wrong password",
        "> unlock user ana",
        "unlocked ana",
        "> get ~/notes",
        "top secret",
        "> get /users/ana/key",
        "error: that place is kept by the users service; the shell cannot reach it",
        "> ls / | where name = users | count",
        "count=0",
    ] {
        session.expect(&says(line))?;
    }
    session.reject("> set ~/notes text")?;
    waits_after_three_wrong_passwords(&mut session)?;
    session.type_serial(&format!(
        "set user ana password\r{DISK_PASSWORD}\rmarlin58reef\rmarlin58reef\rlock user ana\runlock user ana\r{DISK_PASSWORD}\r"
    ))?;
    session.type_serial("unlock user ana\rmarlin58reef\rget ~/notes\r")?;
    for line in [
        "> set user ana password",
        "old password for ana:",
        "password changed for ana",
        "locked ana",
        "error: wrong password",
        "unlocked ana",
        "top secret",
    ] {
        session.expect(&says(line))?;
    }
    session.type_serial("run shout with ~/notes\rget ~/notes\r")?;
    session.expect("says shout wrote its file")?;
    for line in ["exited code=0", "TOP SECRET!"] {
        session.expect(&says(line))?;
    }
    asks_before_changing_an_item(&mut session)?;
    proves_who_creates_and_removes_accounts(&mut session, &code)?;
    for secret in [
        "hunter2",
        DISK_PASSWORD,
        "marlin58reef",
        "bobpass1",
        "bobpass2",
        "bobpass3",
        "panic",
    ] {
        session.reject(secret)?;
    }
    nothing_in_clear(
        &disk,
        &[
            b"top secret",
            b"secret plans",
            b"adkfs",
            b"users",
            b"notes",
            DISK_PASSWORD.as_bytes(),
            code.as_bytes(),
        ],
    )?;
    drop(session);
    reboots_with_the_same_and_a_new_tpm(esp, &code, &key)
}

/// Files of an account that do not fit on one page of `files`, which holds
/// 8, so that removing the account takes several.
const MORE_THAN_A_PAGE: usize = 13;

/// `set` on an item that exists and `rm` ask first: only `yes` replaces or
/// erases it.
fn asks_before_changing_an_item(session: &mut Session) -> Result {
    let says = |line: &str| format!("adkos: process 9 says {line}");
    for (line, question, answer, then) in [
        (
            "set ~/notes text=other",
            "replace it",
            "no",
            "nothing changed",
        ),
        ("get ~/notes", "", "", "TOP SECRET!"),
        (
            "set ~/notes text=other",
            "replace it",
            "yes",
            "stored notes sealed=",
        ),
        ("rm ~/notes", "remove it", "", "nothing changed"),
        ("get ~/notes", "", "", "other"),
        ("rm ~/notes", "remove it", "yes", "erased notes"),
        ("rm ~/notes", "", "", "error: not found"),
        ("get ~/notes", "", "", "error: not found"),
    ] {
        session.type_serial(&format!("{line}\r"))?;
        if !question.is_empty() {
            session.expect(&says("~/notes"))?;
            session.expect(&says(&format!("{question}? type yes")))?;
            session.type_serial(&format!("{answer}\r"))?;
        }
        session.expect(&says(then))?;
    }
    Ok(())
}

/// Creating an account takes the disk password or the disk recovery code,
/// and removing one also its own password; anything else is refused and
/// logged by `users`. The owner gets only a one-use code: the user sets
/// their own password at the first unlock, and the code opens nothing after.
fn proves_who_creates_and_removes_accounts(session: &mut Session, code: &str) -> Result {
    let says = |line: &str| format!("adkos: process 9 says {line}");
    for item in 0..MORE_THAN_A_PAGE {
        session.type_serial(&format!("set ~/plan{item} text=\"secret plans\"\r"))?;
    }
    session.type_serial("set ~/plans text=\"secret plans\"\r")?;
    session.type_serial(&format!(
        "new user bob\rmarlin58reef\rnew user bob\r{code}\r"
    ))?;
    for line in [
        "stored plans sealed=",
        "to create bob, the disk password or recovery code:",
        "error: wrong password",
        "created bob",
    ] {
        session.expect(&says(line))?;
    }
    let first = shown_code(session, &says("first unlock code "), 49)?;
    session.type_serial("ls user --json\r")?;
    for (name, state) in [("ana", "unlocked"), ("bob", "first-unlock")] {
        let record = format!("{{\"name\":\"{name}\",\"state\":\"{state}\"}}");
        session.expect(&says(&record))?;
    }
    let recovery = claims_a_new_account(session, &first)?;
    renews_the_recovery_key(session, &recovery)?;
    session.type_serial("get ~/plans\rrun shout with ~/plans\r")?;
    for line in ["> get ~/plans", "error: not found", "exited code=1"] {
        session.expect(&says(line))?;
    }
    session.sees("says shout was given no file")?;
    session.sees("adkos: process 18 says users create bob refused reason=wrong password")?;
    session.sees("adkos: process 18 says users create bob proof accepted")?;
    session.type_serial(&format!(
        "unlock user bob\r{first}\runlock user bob recovery\r{first}\rbobpass9\rbobpass9\r"
    ))?;
    session.expect(&says("error: wrong password"))?;
    session.expect(&says("error: wrong password"))?;
    session.type_serial("rm user bob --dry\r")?;
    session.expect(&says("--dry: nothing changed"))?;
    removes(session, "rm user bob", "bob", "nobody")?;
    session.expect(&says("nothing changed"))?;
    for (line, secret, outcome) in [
        ("rm user bob", "bobpass2", "error: wrong password"),
        ("rm user bob", DISK_PASSWORD, "removed bob"),
        ("rm user ana", "bobpass1", "error: wrong password"),
        ("rm user ana", "marlin58reef", "removed ana"),
    ] {
        let name = if line.contains("bob") { "bob" } else { "ana" };
        removes(session, line, name, name)?;
        session.expect(&says(&format!("to remove {name}, their password")))?;
        session.type_serial(&format!("{secret}\r"))?;
        session.expect(&says(outcome))?;
    }
    session.type_serial("unlock user ana\rmarlin58reef\r")?;
    session.expect(&says("error: not found"))?;
    session.sees("adkos: process 18 says users remove bob refused reason=wrong password")?;
    session.sees("adkos: process 18 says users remove ana proof accepted")?;
    Ok(())
}

/// Types `line`, which removes the account `name`, waits for the question
/// that asks for its name, and types `typed` back.
fn removes(session: &mut Session, line: &str, name: &str, typed: &str) -> Result {
    session.type_serial(&format!("{line}\r"))?;
    session.expect(&format!(
        "adkos: process 9 says removing {name} cannot be undone; type its name to go on:"
    ))?;
    session.type_serial(&format!("{typed}\r"))
}

/// Fails if any of `clear_text` is found on the installed disk at `disk`
/// outside its ESP and base slot, which hold the system in clear.
fn nothing_in_clear(disk: &Path, clear_text: &[&[u8]]) -> Result {
    let image = slots::outside_the_system(disk)?;
    for clear in clear_text {
        if image.windows(clear.len()).any(|window| window == *clear) {
            return Err(format!(
                "{:?} reached the disk in clear text",
                String::from_utf8_lossy(clear)
            )
            .into());
        }
    }
    Ok(())
}

/// What the kernel shows on every boot of a disk installed in `no-iommu` mode.
const NO_IOMMU_WARNING: &str =
    "adkos: no-iommu mode, not secure: any device or its driver can reach all memory";
/// What the kernel says at every boot of a disk installed in `unproven-tpm`
/// mode.
const UNPROVEN_TPM_WARNING: &str = "adkos: unproven-tpm mode, not fully secure: the TPM need not \
prove it is genuine, so a device on its bus could read the disk's secret or block its writes";
/// What the shell asks when the TPM changed and the disk can be sealed again.
pub const RESEAL_PROMPT: &str = "adkos: process 9 says tpm changed: type the disk recovery code; each user may then need their recovery key";

/// What the shell asks when the disk is locked.
pub const LOCKED_PROMPT: &str =
    "adkos: process 9 says disk locked: type its password or recovery code";
/// What the shell asks on a machine whose disk holds no volume yet.
pub const NEW_DISK_PROMPT: &str = "adkos: process 9 says new disk: type the first user's name";

/// What the shell writes before the recovery code of a new disk.
pub const RECOVERY_CODE: &str = "adkos: process 9 says disk recovery code: ";
/// What the shell writes once the disk is open or stays closed.
pub const SHELL_READY: &str = "adkos: process 9 says shell ready";

/// Types `secret` at the next boot prompt of a locked disk.
pub fn opens_the_disk(session: &mut Session, secret: &str) -> Result {
    session.expect(LOCKED_PROMPT)?;
    session.type_serial(&format!("{secret}\r"))?;
    Ok(())
}

/// Types [`DISK_PASSWORD`] at the boot prompt of the encrypted scratch disk
/// `cargo xtask` writes, which may already have shown.
pub fn opens_the_scratch_disk(session: &mut Session) -> Result {
    session.sees(LOCKED_PROMPT)?;
    session.type_serial(&format!("{DISK_PASSWORD}\r"))?;
    Ok(())
}

/// The disk opens again with its password and the same TPM, after a wrong
/// password is refused, and dan's account is made; a tab before the password
/// makes the keyboard Spanish, which the next boot starts with; another loader or boot
/// options on the same machine cannot release the machine secret; a copy of
/// the disk from
/// before that boot then opens only with the recovery code, and a disk
/// without encryption put in its place is refused. With a new TPM the password no
/// longer opens it: the recovery code opens it and seals it to the new TPM
/// with a new password, and dan's recovery key binds his account to it.
fn reboots_with_the_same_and_a_new_tpm(esp: &Path, code: &str, key: &str) -> Result {
    let first = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    let copy = first.disk().with_extension("copy");
    let disk = first.disk();
    let mut again = first.boot()?;
    opens_the_disk(&mut again, "hunter43")?;
    again.expect("adkos: process 9 says error: wrong password")?;
    opens_the_disk(&mut again, &format!("\t{DISK_PASSWORD}"))?;
    again.expect("adkos: process 9 says disk open")?;
    again.sees("adkos: process 14 says files ok disk=0 lost=0 blocks=1024 formatted=no")?;
    again.sees("adkos: process 18 says users ok tpm=yes")?;
    if signing_key(&mut again)? != key {
        return Err("the secure boot key changed on the same tpm".into());
    }
    again.sees("adkos: process 9 says shell ready")?;
    again.type_serial(&format!("new user dan\r{DISK_PASSWORD}\r"))?;
    again.expect("adkos: process 9 says created dan")?;
    let once = shown_code(&mut again, "adkos: process 9 says first unlock code ", 49)?;
    again.type_serial(&format!("unlock user dan\r{once}\rdanpass11\rdanpass11\r"))?;
    again.expect("adkos: process 9 says unlocked dan")?;
    let dan = shown_code(&mut again, "adkos: process 9 says recovery key ", 49)?;
    let anchored = "adkos: process 18 says users anchored the disk epoch=";
    let line = again.sees(anchored)?;
    let epoch: u64 = line.rsplit('=').next().unwrap_or_default().trim().parse()?;
    fs::copy(&disk, &copy)?;
    again.type_serial("set user dan password\rdanpass11\rdanpass12\rdanpass12\r")?;
    again.expect("adkos: process 9 says password changed for dan")?;
    again.sees(&format!("{anchored}{}", epoch.saturating_add(1)))?;
    for secret in ["hunter43", DISK_PASSWORD, "danpass11", "danpass12"] {
        again.reject(secret)?;
    }
    drop(again);
    fs::rename(&copy, &disk)?;
    let put_back = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    slots::change_volume_header(&disk, |_| Ok((1, vec![0; adkos_gpt::BLOCK])))?;
    let mut put_back = put_back.boot()?;
    opens_the_disk(&mut put_back, DISK_PASSWORD)?;
    put_back.expect("adkos: process 9 says this disk is not as this machine left it")?;
    put_back
        .sees("adkos: process 14 says files found a volume out of step with the boot counter")?;
    put_back.reject("files replaced the volume header")?;
    put_back.reject("files ok")?;
    put_back.type_serial(&format!("{code}\r"))?;
    put_back.expect("adkos: process 9 says disk open")?;
    put_back.sees("adkos: process 18 says users ok tpm=yes")?;
    put_back.sees(SHELL_READY)?;
    put_back.press_keys("get ñ\n")?;
    put_back.expect("adkos: process 9 says > get \\u{f1}")?;
    drop(put_back);
    keeps_the_seal_from_another_loader_and_options(esp)?;
    refuses_a_plain_disk_in_place_of_the_encrypted_one(esp)?;
    reseals_to_a_new_tpm(esp, code, &dan, key)
}

/// A disk that starts to refuse every write opens to be read, once the person
/// types its recovery code: the files are there, an account's too, nothing
/// changes them, nor a program that they are lent to, and the boot counter
/// stays, so the disk opens with its password alone once it takes writes again.
fn reads_a_disk_that_takes_no_writes_with_a_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let new = Machine::new(esp.to_path_buf()).tpm();
    let machine = new.clone().kept_disk();
    let mut first = new.boot()?;
    let (_, code) = sets_up_the_disk(&mut first)?;
    first.expect(SHELL_READY)?;
    first.type_serial("set /note text=kept\rget /note\r")?;
    first.expect(&format!("{SHELL_SAYS}kept"))?;
    unlocks_the_first_user(&mut first)?;
    first.type_serial("set ~/note text=hers\rget ~/note\r")?;
    first.expect(&format!("{SHELL_SAYS}hers"))?;
    drop(first);
    let error = qemu::DiskError {
        refused: qemu::Refused::Write(None),
        once: false,
    };
    let mut worn = machine.clone().disk_error(error).boot()?;
    opens_the_disk(&mut worn, DISK_PASSWORD)?;
    worn.expect("adkos: process 9 says this disk takes no writes")?;
    worn.sees("adkos: process 14 says files cannot write in the volume")?;
    worn.reject("files ok")?;
    worn.type_serial(&format!("{code}\r"))?;
    worn.expect("adkos: process 9 says disk open")?;
    worn.sees("adkos: process 14 says files serves the volume to be read only")?;
    worn.sees("adkos: process 18 says users ok tpm=yes")?;
    worn.expect(SHELL_READY)?;
    worn.type_serial("get /note\rset /new text=lost\r")?;
    worn.expect(&format!("{SHELL_SAYS}kept"))?;
    worn.expect("the volume takes no changes")?;
    unlocks_the_first_user(&mut worn)?;
    worn.type_serial("get ~/note\rset ~/new text=lost\r")?;
    worn.expect(&format!("{SHELL_SAYS}hers"))?;
    worn.expect("on this boot it can only be read")?;
    for (place, kept) in [("/note", "kept"), ("~/note", "hers")] {
        worn.type_serial(&format!("run shout with {place}\rget {place}\r"))?;
        worn.expect("shout could not write")?;
        worn.expect(&format!("{SHELL_SAYS}{kept}"))?;
    }
    drop(worn);
    let mut again = machine.boot()?;
    opens_the_disk(&mut again, DISK_PASSWORD)?;
    again.expect("adkos: process 9 says disk open")?;
    again.sees("adkos: process 18 says users ok tpm=yes")?;
    again.expect(SHELL_READY)?;
    again.type_serial("get /note\r")?;
    again.expect(&format!("{SHELL_SAYS}kept"))?;
    unlocks_the_first_user(&mut again)
}

/// Without a TPM no counter tells an older copy apart, so a disk that takes no
/// writes opens with its password, says that it is only read, and so does an
/// account of it.
fn reads_a_disk_that_takes_no_writes_without_a_tpm(esp: &Path) -> Result {
    let new = Machine::new(esp.to_path_buf());
    let machine = new.clone().kept_disk();
    let mut first = new.boot()?;
    opens_the_scratch_disk(&mut first)?;
    first.expect(SHELL_READY)?;
    first.type_serial(&format!(
        "set /note text=kept\rnew user dan\r{DISK_PASSWORD}\r"
    ))?;
    first.expect("adkos: process 9 says created dan")?;
    let once = shown_code(&mut first, "adkos: process 9 says first unlock code ", 49)?;
    first.type_serial(&format!("unlock user dan\r{once}\rdanpass11\rdanpass11\r"))?;
    first.expect("adkos: process 9 says unlocked dan")?;
    first.type_serial("set ~/note text=theirs\rget ~/note\r")?;
    first.expect(&format!("{SHELL_SAYS}theirs"))?;
    drop(first);
    let error = qemu::DiskError {
        refused: qemu::Refused::Write(None),
        once: false,
    };
    let mut worn = machine.disk_error(error).boot()?;
    opens_the_scratch_disk(&mut worn)?;
    worn.expect("adkos: process 9 says disk open, only to be read on this boot")?;
    worn.sees("adkos: process 14 says files cannot write in the volume")?;
    worn.sees("adkos: process 14 says files serves the volume to be read only")?;
    worn.sees("adkos: process 18 says users ok tpm=no")?;
    worn.expect(SHELL_READY)?;
    worn.type_serial("get /note\rset /new text=lost\r")?;
    worn.expect(&format!("{SHELL_SAYS}kept"))?;
    worn.expect("the volume takes no changes")?;
    worn.type_serial("unlock user dan\rdanpass11\rget ~/note\rset ~/new text=lost\r")?;
    worn.expect("adkos: process 9 says unlocked dan")?;
    worn.expect(&format!("{SHELL_SAYS}theirs"))?;
    worn.expect("on this boot it can only be read")?;
    Ok(())
}

/// A new TPM needs the disk sealed again, and the disk refuses the header with
/// the new seal, though it takes other writes: it opens to be read once the
/// person types its recovery code again, an account's files with its recovery
/// key, and takes the seal on a later boot.
fn reads_a_disk_that_refuses_its_new_seal_with_a_tpm(esp: &Path) -> Result {
    const NEW_PASSWORD: &str = "kestrel42x";
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let new = Machine::new(esp.to_path_buf()).tpm();
    let machine = new.clone().kept_disk();
    let mut first = new.boot()?;
    let (key, code) = sets_up_the_disk(&mut first)?;
    first.expect(SHELL_READY)?;
    first.type_serial("set /note text=kept\rget /note\r")?;
    first.expect(&format!("{SHELL_SAYS}kept"))?;
    unlocks_the_first_user(&mut first)?;
    first.type_serial("set ~/note text=hers\rget ~/note\r")?;
    first.expect(&format!("{SHELL_SAYS}hers"))?;
    drop(first);
    fs::remove_dir_all(machine.tpm_state())?;
    let reseal = format!("{code}\r{NEW_PASSWORD}\r{NEW_PASSWORD}\r");
    let error = qemu::DiskError {
        refused: qemu::Refused::Write(Some(slots::header_sector(&machine.disk(), 1)?)),
        once: false,
    };
    let mut worn = machine.clone().disk_error(error).boot()?;
    opens_the_disk(&mut worn, DISK_PASSWORD)?;
    worn.expect(RESEAL_PROMPT)?;
    worn.type_serial(&reseal)?;
    worn.expect("adkos: process 9 says this disk takes no writes")?;
    worn.sees(
        "adkos: process 14 says files cannot seal the disk again: the disk refused its header",
    )?;
    worn.reject("files ok")?;
    worn.type_serial(&format!("{code}\r"))?;
    worn.expect("adkos: process 9 says disk open")?;
    worn.expect(SHELL_READY)?;
    worn.type_serial("get /note\rset /new text=lost\r")?;
    worn.expect(&format!("{SHELL_SAYS}kept"))?;
    worn.expect("the volume takes no changes")?;
    worn.type_serial(&format!("unlock user ana recovery\r{key}\r"))?;
    worn.expect("unlocked ana to read, password unchanged")?;
    worn.type_serial("get ~/note\r")?;
    worn.expect(&format!("{SHELL_SAYS}hers"))?;
    drop(worn);
    let mut again = machine.boot()?;
    opens_the_disk(&mut again, DISK_PASSWORD)?;
    again.expect(RESEAL_PROMPT)?;
    again.type_serial(&reseal)?;
    again.expect("adkos: process 9 says disk open and sealed again")?;
    Ok(())
}

/// On OVMF's Secure Boot firmware in setup mode, the first boot stages the
/// machine's key and says how to turn Secure Boot on, the second enrols it,
/// the third runs the signed loader with Secure Boot on and gives no warning,
/// nor does any later boot until the owner's keys are replaced, and the
/// loader without its signature is refused.
fn enrols_its_own_secure_boot_key_with_a_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    if !qemu::has_secure_boot_firmware() {
        return skip("OVMF's Secure Boot build is not installed");
    }
    let machine = || Machine::new(esp.to_path_buf()).tpm().secure_boot();
    let mut first = machine().boot()?;
    first.sees("adkos-boot: secure boot key not enrolled (nothing staged)")?;
    let clock = first.sees("adkos: firmware clock ")?;
    first.sees("adkos: secure-boot off")?;
    let (_, code) = sets_up_the_disk(&mut first)?;
    let key = signing_key(&mut first)?;
    first.sees("adkos: process 18 says secure boot off, not safe from another loader")?;
    drop(first);
    let mut second = machine().kept_disk().boot()?;
    second.expect("adkos-boot: secure boot key enrolled")?;
    drop(second);
    let stamp = firmware_keys::owner_key_time(&machine().variables())?;
    if !clock.trim_end().ends_with(&stamp) {
        return Err(format!("PK is stamped {stamp}, not with the clock: {clock}").into());
    }
    let mut third = machine().kept_disk().boot()?;
    third.expect("adkos: secure-boot on")?;
    reseals_after_enrolment(&mut third, &code, &key)?;
    runs_under_own_key(&mut third)?;
    drop(third);
    let mut fourth = machine().kept_disk().boot()?;
    opens_the_disk(&mut fourth, DISK_PASSWORD)?;
    fourth.expect("adkos: process 9 says disk open")?;
    if certified_key(&mut fourth)? != key {
        return Err("the enrolled secure boot key changed".into());
    }
    runs_under_own_key(&mut fourth)?;
    drop(fourth);
    warns_of_other_secure_boot_keys(machine().kept_disk(), &code)?;
    let disk = machine().disk();
    slots::refresh_esp(&disk, esp)?;
    let mut unsigned = machine().kept_disk().boot()?;
    unsigned.expect("Access Denied")?;
    unsigned.reject("adkos-boot:")
}

/// With Secure Boot off, what enrols the machine's key is staged once and
/// kept on every boot of the same day and on one whose clock went back, and
/// staged again on the first boot of a later day.
fn stages_its_secure_boot_key_again_on_a_later_day_with_a_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let machine = |clock| Machine::new(esp.to_path_buf()).tpm().option("-rtc", clock);
    let mut first = machine("base=2027-03-04T01:00:00").boot()?;
    sets_up_the_disk(&mut first)?;
    let staged = staged_generation(&mut first)?;
    drop(first);
    for (clock, restaged) in [
        ("base=2027-03-04T20:00:00", 0),
        ("base=2027-03-05T01:00:00", 1),
        ("base=2026-05-06T01:00:00", 1),
    ] {
        let mut session = machine(clock).kept_disk().boot()?;
        opens_the_disk(&mut session, DISK_PASSWORD)?;
        let generation = staged_generation(&mut session)?;
        if generation != staged + restaged {
            return Err(format!("{clock}: generation {generation} after {staged}").into());
        }
    }
    Ok(())
}

/// The generation of the staging header `users` reports.
fn staged_generation(session: &mut Session) -> Result<u32> {
    const STAGED: &str = "adkos: process 18 says users secure boot staged generation=";
    let line = session.sees(STAGED)?;
    let generation = line.trim_end().rsplit('=').next().unwrap_or_default();
    Ok(generation.parse()?)
}

/// Checks that `users` found the machine's own Secure Boot key enrolled,
/// in place of a warning.
fn runs_under_own_key(session: &mut Session) -> Result {
    session.sees("adkos: process 18 says users secure boot on own key")?;
    session.reject("not safe from another loader")
}

/// With Secure Boot on under a `PK` and a `KEK` that are not the machine's,
/// the signed loader still runs, but the TPM keeps the machine secret, the
/// disk is not sealed to the new keys, and once the recovery `code` opens
/// it `users` says so.
fn warns_of_other_secure_boot_keys(machine: Machine, code: &str) -> Result {
    firmware_keys::replace_owner_keys(&machine.variables())?;
    let mut session = machine.boot()?;
    session.expect("adkos: secure-boot on")?;
    opens_the_disk(&mut session, DISK_PASSWORD)?;
    session.expect("adkos: process 9 says error: tpm changed, type the recovery code")?;
    session.reject(RESEAL_PROMPT)?;
    opens_the_disk(&mut session, code)?;
    session.expect("adkos: process 9 says disk open")?;
    session.sees(
        "adkos: process 18 says secure boot on with keys other than adkos staged, \
         not safe from another loader",
    )?;
    session.reject("users secure boot on own key")
}

/// On the first boot after enrolment, Secure Boot changed PCR 7, so the
/// disk password is answered by the recovery prompt, which refuses an
/// empty new password; the recovery code and the password seal the disk
/// to this boot, and the enrolled Secure
/// Boot key, the one with the fingerprint `key`, is kept.
fn reseals_after_enrolment(session: &mut Session, code: &str, key: &str) -> Result {
    opens_the_disk(session, DISK_PASSWORD)?;
    session.expect(RESEAL_PROMPT)?;
    session.type_serial(&format!("{code}\r\r\r"))?;
    session.expect("adkos: process 9 says error: type a password")?;
    opens_the_disk(session, DISK_PASSWORD)?;
    session.expect(RESEAL_PROMPT)?;
    session.type_serial(&format!("{code}\r{DISK_PASSWORD}\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says disk open and sealed again")?;
    session.sees("adkos: process 14 says files replaced the volume header")?;
    if certified_key(session)? != key {
        return Err("the reseal after enrolment made a new secure boot key".into());
    }
    Ok(())
}

/// The fingerprint of the Secure Boot key `users` reports once the disk is
/// open, after the TPM signed its certificate, and then that `users`
/// staged the key's enrolment: Secure Boot is off, and the loader passed
/// in the boot information is the one the firmware measured.
fn signing_key(session: &mut Session) -> Result<String> {
    let fingerprint = certified_key(session)?;
    staged_generation(session)?;
    Ok(fingerprint)
}

/// The fingerprint of the Secure Boot key `users` reports once the disk is
/// open, after the TPM signed its certificate.
fn certified_key(session: &mut Session) -> Result<String> {
    let line = session.sees("adkos: process 18 says users secure boot key ")?;
    let fingerprint = line
        .trim_end()
        .strip_suffix(" certified")
        .and_then(|rest| rest.rsplit(' ').next())
        .unwrap_or_default();
    if fingerprint.len() != 16 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("no secure boot key: {line}").into());
    }
    Ok(fingerprint.to_owned())
}

/// With a new TPM, the disk password is answered by the recovery prompt,
/// which refuses anything but the recovery code; the recovery code and a new
/// password seal the disk to the new TPM and adopt its boot counter, though
/// one was there already, as a seal cut short by a power loss leaves it, dan's
/// account answers that the TPM changed until its recovery key binds it,
/// the new TPM gets a new Secure Boot key, and the next boot opens with the
/// new password alone.
fn reseals_to_a_new_tpm(esp: &Path, code: &str, dan: &str, key: &str) -> Result {
    const NEW_PASSWORD: &str = "kestrel42x";
    let says = |line: &str| format!("adkos: process 9 says {line}");
    let other = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    fs::remove_dir_all(other.tpm_state())?;
    let mut cut = other.clone().boot()?;
    opens_the_disk(&mut cut, DISK_PASSWORD)?;
    cut.expect(RESEAL_PROMPT)?;
    drop(cut);
    for command in [adkos_tpm::define_counter(), adkos_tpm::increment_counter()] {
        let answer = qemu::tpm_command(esp, &command)?;
        adkos_tpm::done(&answer).map_err(|code| format!("counter refused: {code:#x}"))?;
    }
    let mut other = other.boot()?;
    opens_the_disk(&mut other, DISK_PASSWORD)?;
    other.expect(RESEAL_PROMPT)?;
    other.type_serial(&format!(
        "{DISK_PASSWORD}\r{NEW_PASSWORD}\r{NEW_PASSWORD}\r"
    ))?;
    other.expect(&says("error: wrong password"))?;
    opens_the_disk(&mut other, DISK_PASSWORD)?;
    other.expect(RESEAL_PROMPT)?;
    other.type_serial(&format!("{code}\r{NEW_PASSWORD}\r{NEW_PASSWORD}\r"))?;
    other.expect(&says("disk open and sealed again"))?;
    other.sees("adkos: process 14 says files replaced the volume header")?;
    other.sees("adkos: process 14 says files ok disk=0 lost=0 blocks=1024 formatted=no")?;
    other.sees("adkos: process 18 says users ok tpm=yes")?;
    if signing_key(&mut other)? == key {
        return Err("a new tpm kept the old secure boot key".into());
    }
    other.sees("adkos: process 9 says shell ready")?;
    other.type_serial(&format!(
        "unlock user dan\rdanpass11\runlock user dan recovery\r{dan}\rdanpass22\rdanpass22\r"
    ))?;
    for line in [
        "error: tpm changed, type the recovery code",
        "recovery key for dan:",
        "recovered dan",
    ] {
        other.expect(&says(line))?;
    }
    for secret in [NEW_PASSWORD, "danpass22"] {
        other.reject(secret)?;
    }
    drop(other);
    let mut next = Machine::new(esp.to_path_buf()).tpm().kept_disk().boot()?;
    opens_the_disk(&mut next, NEW_PASSWORD)?;
    next.expect(&says("disk open"))?;
    next.sees("adkos: process 18 says users ok tpm=yes")?;
    next.sees("adkos: process 9 says shell ready")?;
    next.type_serial("unlock user dan\rdanpass22\r")?;
    next.expect(&says("unlocked dan"))?;
    drop(next);
    replaces_a_forgotten_password(esp, code, dan)
}

/// `forgot` at the disk prompt, once confirmed, takes the recovery code and a
/// new password for the disk, on the TPM that still keeps what the forgotten
/// one releases; dan's account then opens with its recovery key alone. The
/// disk then gets a new recovery code, and the next boot takes no other.
fn replaces_a_forgotten_password(esp: &Path, code: &str, dan: &str) -> Result {
    const NEW_PASSWORD: &str = "heron73plum";
    let says = |line: &str| format!("adkos: process 9 says {line}");
    let mut boot = Machine::new(esp.to_path_buf()).tpm().kept_disk().boot()?;
    opens_the_disk(&mut boot, "forgot")?;
    boot.expect(&says("set a new disk password? type yes"))?;
    boot.type_serial("yes\r")?;
    boot.expect(&says("type the disk recovery code:"))?;
    boot.type_serial(&format!("{code}\r{NEW_PASSWORD}\r{NEW_PASSWORD}\r"))?;
    boot.expect(&says("disk open and sealed again"))?;
    boot.expect(SHELL_READY)?;
    boot.type_serial(&format!(
        "unlock user dan\rdanpass22\runlock user dan recovery\r{dan}\rdanpass33\rdanpass33\r"
    ))?;
    boot.expect(&says("error: tpm changed, type the recovery code"))?;
    boot.expect(&says("recovered dan"))?;
    boot.reject(NEW_PASSWORD)?;
    boot.type_serial(&format!("new disk recovery\r{NEW_PASSWORD}\r"))?;
    let new = shown_code(&mut boot, &says("new disk recovery code: "), 79)?;
    types_the_end_back(&mut boot, &new)?;
    boot.expect(&says("disk recovery code changed"))?;
    drop(boot);
    let mut boot = Machine::new(esp.to_path_buf()).tpm().kept_disk().boot()?;
    opens_the_disk(&mut boot, code)?;
    boot.expect(&says("error: wrong password"))?;
    opens_the_disk(&mut boot, &new)?;
    boot.expect(&says("disk open"))?;
    Ok(())
}

/// A loader that differs from the one that sealed the machine secret, as
/// another system booted from the ESP or a USB stick would, changes what the
/// firmware measures into PCR 4, so the TPM keeps the secret even though it
/// measures the same root key, and the shell does not offer to seal the disk
/// to it. Boot options, which the loader measures into PCR 13, keep it too;
/// options of whitespace alone are none. Both are put back afterwards.
fn keeps_the_seal_from_another_loader_and_options(esp: &Path) -> Result {
    let loader = esp.join("EFI/BOOT/BOOTX64.EFI");
    let original = fs::read(&loader)?;
    fs::write(&loader, with_another_timestamp(&original)?)?;
    let locked = boots_locked(esp, "tpm changed, type the recovery code");
    fs::write(&loader, original)?;
    locked?;
    let options = esp.join("adkos/cmdline");
    fs::write(&options, "unused")?;
    let locked = boots_locked(
        esp,
        "boot options keep the tpm secret: remove them or type the recovery code",
    );
    fs::write(&options, " \n")?;
    let opened = locked.and_then(|()| {
        let mut session = Machine::new(esp.to_path_buf()).tpm().kept_disk().boot()?;
        opens_the_disk(&mut session, DISK_PASSWORD)?;
        session.expect("adkos: process 9 says disk open").map(drop)
    });
    fs::remove_file(options)?;
    opened
}

/// Boots the kept disk with the same TPM and expects its password to be
/// refused with `error`.
fn boots_locked(esp: &Path, error: &str) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).tpm().kept_disk().boot()?;
    session.sees("adkos-boot: signing key measured into pcr 12")?;
    opens_the_disk(&mut session, DISK_PASSWORD)?;
    session
        .expect(&format!("adkos: process 9 says error: {error}"))
        .map(drop)
}

/// `image` with the time stamp of its PE header changed, which the firmware
/// hashes with the rest of the image when it measures it.
fn with_another_timestamp(image: &[u8]) -> Result<Vec<u8>> {
    let mut image = image.to_vec();
    let header = Fields::new(&image)
        .u32_le(0x3c)
        .ok_or("the loader has no PE header")?;
    let stamp = usize::try_from(header)? + 8;
    let byte = image.get_mut(stamp).ok_or("the loader has no PE header")?;
    *byte ^= 1;
    Ok(image)
}

/// A plain volume put in place of the encrypted disk, as a disk swapped in or
/// a block driver forging one would, is never mounted, and the disk stays
/// closed. The encrypted disk is put back afterwards.
fn refuses_a_plain_disk_in_place_of_the_encrypted_one(esp: &Path) -> Result {
    let plain = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    let encrypted = plain.disk().with_extension("encrypted");
    fs::rename(plain.disk(), &encrypted)?;
    qemu::plain_installed_disk(esp)?;
    let mut session = plain.boot()?;
    session.sees("adkos: process 14 says files found no file system")?;
    session.sees("adkos: process 18 says users unavailable reason=no storage")?;
    session.sees("adkos: process 9 says shell ready")?;
    drop(session);
    fs::rename(&encrypted, Machine::new(esp.to_path_buf()).disk())?;
    Ok(())
}

/// A volume whose blocks no longer decrypt is not opened: the
/// password is right, but `files` says the volume is damaged and ends, the
/// shell answers the password with the error that says why rather than
/// `disk open`, and every later file command with the same error, never a
/// bare channel error.
fn refuses_to_open_a_damaged_volume(esp: &Path) -> Result {
    let disk = qemu::scratch_disk(esp, false)?;
    let mut image = fs::read(&disk)?;
    let file_system = image
        .get_mut(HEADER_SECTORS * adkos_gpt::BLOCK..)
        .ok_or("the scratch disk holds no volume")?;
    for byte in file_system {
        *byte ^= 0x5a;
    }
    fs::write(&disk, image)?;
    let mut session = Machine::new(esp.to_path_buf()).kept_disk().boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.sees("adkos: process 14 says files cannot mount the volume: it is damaged")?;
    let ended = "error: no storage: the files service has ended; its last line says why";
    session.expect(&format!("{SHELL_SAYS}{ended}"))?;
    session.sees(&format!("{SHELL_SAYS}shell ready"))?;
    session.type_serial("get /notes\r")?;
    session.expect(&format!("{SHELL_SAYS}> get /notes"))?;
    session.expect(&format!("{SHELL_SAYS}{ended}"))?;
    session.reject("disk open")?;
    session.reject("PeerClosed")?;
    session.reject("panic")?;
    session.reject("exception")
}

/// How long filling the smallest volume may take.
const TIME_TO_FILL: Duration = Duration::from_secs(180);

/// Creating an account with a wrong disk secret is refused; filling the
/// volume must not stop failed passwords being counted.
fn throttles_passwords_on_a_full_volume(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.sees("adkos: process 18 says users ok tpm=no")?;
    session.sees("adkos: process 9 says shell ready")?;
    session.type_serial("new user eve\rhunter2\r")?;
    session.expect("adkos: process 9 says to create eve, the disk password or recovery code:")?;
    session.expect("adkos: process 9 says error: wrong password")?;
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    drop(session);
    let mut session = Machine::new(esp.to_path_buf()).tpm().boot()?;
    sets_up_the_disk(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    fills_the_volume(&mut session)?;
    session.type_serial("help dev\r")?;
    session.expect("fields: name kind base count")?;
    waits_after_three_wrong_passwords(&mut session)
}

/// How many files [`fills_the_volume`] makes before their copies.
const FILLING_FILES: usize = 13;

/// The smallest files that [`fills_the_volume`] made hold the first one over and
/// over, twice as many times as the one before.
fn holds_what_filled_it(session: &mut Session) -> Result {
    const READ: usize = 8;
    for file in 0..READ {
        session.type_serial(&format!("get /f{file}\r"))?;
    }
    let said = shell_said(session)?;
    let read = |file: usize| -> String {
        let echo = format!("> get /f{file}");
        let answer = said.iter().skip_while(|said| **said != echo).skip(1);
        answer
            .take_while(|said| !said.starts_with("> "))
            .copied()
            .collect()
    };
    let first = read(0);
    for file in 0..READ {
        let found = read(file);
        if !first.contains("handles") || found != first.repeat(1 << file) {
            return Err(format!("/f{file} came back as {found:?}").into());
        }
    }
    Ok(())
}

/// As [`is_done`], of a `command` that only changes a file that is there with
/// `--force`.
fn is_forced(session: &mut Session, command: &str) -> Result<bool> {
    session.type_serial(&format!("{command} --force\r"))?;
    session.expect(&format!("{SHELL_SAYS}audit: --force"))?;
    had_room(session, command)
}

/// Makes files, each of twice the size of the one before, and copies them
/// from the largest down until none fits, then directories until there is no
/// room for one.
fn fills_the_volume(session: &mut Session) -> Result {
    session.allow(TIME_TO_FILL);
    is_done(session, "ls proc > /f0")?;
    for file in 1..FILLING_FILES {
        let half = file - 1;
        for _ in 0..2 {
            is_done(session, &format!("get /f{half} --append > /f{file}"))?;
        }
    }
    for file in (0..FILLING_FILES).rev() {
        repeats_until_full(session, |copy| format!("cp /f{file} /c{file}-{copy}"))?;
    }
    repeats_until_full(session, |index| format!("new /d{index} kind=dir"))
}

/// Types what `command` gives for each number until the volume has no room.
fn repeats_until_full(session: &mut Session, command: impl Fn(usize) -> String) -> Result {
    let mut number = 0;
    while is_done(session, &command(number))? {
        number += 1;
    }
    Ok(())
}

/// Types `command`, and says whether it was done or found no room.
fn is_done(session: &mut Session, command: &str) -> Result<bool> {
    session.type_serial(&format!("{command}\r"))?;
    session.expect(&format!("{SHELL_SAYS}> {command}"))?;
    had_room(session, command)
}

/// Whether the answer to `command` is that it was done, and not that there is
/// no room.
fn had_room(session: &mut Session, command: &str) -> Result<bool> {
    let answer = session.expect(SHELL_SAYS)?;
    if answer.contains("error: no room is left on the volume or in that directory") {
        return Ok(false);
    }
    if !answer.contains("says ok") {
        return Err(format!("{command} was answered with {answer:?}").into());
    }
    Ok(true)
}

type Attempt<'a> = (u32, [u8; 64], &'a [[u8; 64]], &'a str);

fn rotates_and_revokes_signing_keys(esp: &Path) -> Result {
    let (old, new) = (build::signing_seed()?, [0x5a; 64]);
    let both = adkos_keys::BOOT | adkos_keys::PROGRAMS;
    let attempts: [Attempt<'_>; 3] = [
        (
            2,
            new,
            &[old],
            "adkos-boot: key list version=2 boot keys=1 program keys=1",
        ),
        (
            2,
            old,
            &[old],
            "adkos-boot: error: release signature is invalid",
        ),
        (
            1,
            old,
            &[],
            "adkos-boot: error: key list version 1 is older than version 2 seen before",
        ),
    ];
    for (version, signer, revoked, expected) in attempts {
        build::write_keys(esp, version, &[(both, new), (both, old)], revoked)?;
        build::sign_images_with(esp, &signer)?;
        let mut session = boot(esp, 256)?;
        session.expect(expected)?;
        if version == 2 && signer == new {
            session.expect("adkos-boot: kernel and initrd signatures verified")?;
            session.expect("adkos: drivers started")?;
            opens_the_scratch_disk(&mut session)?;
            session.sees("adkos: process 9 says shell ready")?;
            session.type_serial("run /bin/hello\r")?;
            session.expect("adkos: audit process 9 loaded an unsigned program")?;
        } else {
            session.reject("adkos: hello")?;
        }
    }
    let _ = fs::write(esp.join(build::KEYS_PATH), b"forged");
    build::sign_images(esp)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: key list is not signed by the root key")?;
    session.reject("adkos: hello")
}

fn enforces_the_base_security_floor(esp: &Path) -> Result {
    let seed = build::signing_seed()?;
    let attempts: [(u64, u64, &str); 4] = [
        (3, 2, "adkos-boot: base version=3 floor=2"),
        (2, 0, "adkos-boot: base version=2 floor=2"),
        (
            1,
            0,
            "adkos-boot: error: base version 1 is below the security floor 2",
        ),
        (4, 5, "adkos-boot: error: release record is invalid"),
    ];
    for (version, floor, expected) in attempts {
        build::sign_release(esp, &seed, (version, floor))?;
        let mut session = boot(esp, 128)?;
        session.expect(expected)?;
        if expected.contains("error") {
            session.reject("adkos: hello")?;
        } else {
            session.expect("adkos: drivers started")?;
        }
    }
    build::sign_release(esp, &seed, (3, 2))?;
    let mut release = fs::read(esp.join(build::RELEASE_PATH))?;
    release[0] = 9;
    fs::write(esp.join(build::RELEASE_PATH), release)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: release signature is invalid")?;
    session.reject("adkos: hello")
}

const fn slot(priority: u8, tries: u8, successful: bool) -> Slot {
    Slot {
        priority,
        tries,
        successful,
        trying: false,
    }
}

fn boots_the_base_from_ab_slots(esp: &Path) -> Result {
    let seed = build::signing_seed()?;
    let other = Machine::new(esp.to_path_buf())
        .disk()
        .with_extension("other");
    let machine = || Machine::new(esp.to_path_buf()).installed().kept_disk();
    let disk = machine().disk();
    qemu::encrypted_installed_disk(esp)?;
    fs::copy(&disk, &other)?;
    build::sign_release(esp, &seed, (1, 0))?;
    let old = slots::image(esp)?;
    build::sign_release(esp, &seed, (2, 2))?;
    let new = slots::image(esp)?;
    let mut broken = new.clone();
    *broken
        .get_mut(slots::loader_offset(&new)?)
        .ok_or("no loader in the slot image")? ^= 1;
    slots::write_slots(
        &disk,
        &[(&old, slot(1, 0, true)), (&broken, slot(2, 2, false))],
    )?;
    slots::write_slots(&other, &[(&new, slot(9, 0, true))])?;
    slots::clear_esp(&other)?;
    let mut session = machine().other_disk(other.clone()).boot()?;
    session.expect("adkos-boot: slot 2 refused: release signature is invalid")?;
    session.expect("adkos-boot: base version=1 floor=0")?;
    session.reject("adkos-boot: base version=2")?;
    session.expect("adkos-boot: slot 1 confirmed")?;
    session.expect("adkos: drivers started")?;
    drop(session);
    fs::remove_file(&other)?;
    let states = slots::states(&disk)?;
    if states[1].priority != 0 || states.iter().any(|slot| slot.trying) {
        return Err(format!("a refused slot stays bootable: {states:?}").into());
    }
    slots::write_slots(
        &disk,
        &[(&old, slot(1, 0, true)), (&new, slot(2, 1, false))],
    )?;
    let mut session = machine().boot()?;
    session.expect("adkos-boot: base version=2 floor=0")?;
    session.expect("adkos-boot: slot 2 on trial")?;
    session.expect("adkos-boot: tries left=0")?;
    session.expect("files confirmed base slot 2")?;
    drop(session);
    if slots::states(&disk)?[1] != slot(2, 0, true) {
        return Err("the new slot was not confirmed".into());
    }
    let mut session = machine().boot()?;
    session.expect("adkos-boot: base version=2 floor=2")?;
    session.expect("adkos-boot: slot 2 confirmed")?;
    opens_the_scratch_disk(&mut session)?;
    session.expect("files ok")?;
    session.reject("files confirmed")?;
    drop(session);
    slots::set(&disk, 1, slot(3, 1, false))?;
    let mut session = machine().boot()?;
    session.expect("adkos-boot: slot 1 refused: base version 1 is below the security floor 2")?;
    session.expect("adkos-boot: slot 2 confirmed")?;
    session.expect("adkos: drivers started").map(drop)
}

/// The error stays for its minute, with no restart meanwhile, and the loader
/// returns to the firmware.
fn reports_missing_kernel(esp: &Path) -> Result {
    fs::remove_file(esp.join(KERNEL_PATH))?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: cannot read \\adkos\\kernel")?;
    session.allow(Duration::from_secs(70));
    session.expect("BdsDxe: failed to start")?;
    session.reject("adkos: hello")
}

fn rejects_kernel_that_is_not_elf(esp: &Path) -> Result {
    fs::write(
        esp.join(KERNEL_PATH),
        b"MZ this is not an ELF executable".repeat(64),
    )?;
    build::sign_images(esp)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: invalid kernel image (NotElf)")?;
    session.reject("adkos: hello")
}

fn rejects_truncated_kernel(esp: &Path) -> Result {
    let kernel = esp.join(KERNEL_PATH);
    let bytes = fs::read(&kernel)?;
    fs::write(&kernel, &bytes[..bytes.len().min(4096)])?;
    build::sign_images(esp)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: invalid kernel image")?;
    session.reject("adkos: hello")
}

fn rejects_tampered_initrd(esp: &Path) -> Result {
    let initrd = esp.join(build::INITRD_PATH);
    let mut bytes = fs::read(&initrd)?;
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(&initrd, bytes)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: release signature is invalid")?;
    session.reject("adkos-boot: kernel at")?;
    session.reject("adkos: hello")
}

/// The status of a machine check bank: valid, uncorrected, enabled and with
/// the CPU's state lost.
const UNCORRECTED_ERROR: u64 = 0b1011_0010 << 56;
/// The interrupt flag of RFLAGS.
const INTERRUPTS_ON: u64 = 1 << 9;

fn faults(esp: &Path, fault: &str, details: &[&str]) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), format!("fault={fault}\n"))?;
    let mut session = boot(esp, 128)?;
    session.expect(&format!("adkos: injecting fault={fault}"))?;
    let report = session.expect("adkos: exception")?;
    match details.iter().find(|detail| !report.contains(*detail)) {
        Some(missing) => Err(format!("exception report {report:?} lacks {missing:?}").into()),
        None => Ok(()),
    }
}

/// A kernel that fails stops every CPU, leaves its report for a while and
/// restarts the machine, each time.
fn restarts_once_the_kernel_fails(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "fault=null-deref\n")?;
    let mut session = Machine::new(esp.to_path_buf()).cpus(4).restarts().boot()?;
    for _ in 0..2 {
        session.expect("adkos-boot: kernel at")?;
        session.expect("adkos: exception page-fault")?;
        session.expect("adkos: restarting the machine")?;
        every_cpu_stopped(&session)?;
    }
    if session.triple_faulted() {
        return Err("the reset register does not restart the machine".into());
    }
    Ok(())
}

/// A failure of the hardware restarts the machine whatever CPU it hits, the
/// boot CPU or one the kernel started, with a program running or not.
fn restarts_on_a_machine_check(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).cpus(2).restarts().boot()?;
    for cpu in [1, 0] {
        session.expect("adkos: drivers started")?;
        session.monitor(&format!("mce {cpu} 1 {UNCORRECTED_ERROR:#x} 5 0 0"))?;
        session.expect("adkos: exception machine-check")?;
        session.expect("adkos: restarting the machine")?;
    }
    if session.triple_faulted() {
        return Err("a CPU shut down on a machine check".into());
    }
    session.expect("adkos-boot: kernel at").map(drop)
}

fn stays_stopped_once_the_kernel_fails_in_test_mode(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest fault=null-deref\n")?;
    let mut session = Machine::new(esp.to_path_buf()).cpus(4).restarts().boot()?;
    session.expect("adkos: exception page-fault")?;
    let restarted = session.expect_within(Duration::from_secs(2), "adkos: restarting")?;
    if restarted.is_some() {
        return Err("the machine restarts in test mode".into());
    }
    every_cpu_stopped(&session)
}

/// When a loader that hangs restarts: after 60 seconds, which a busy host may stretch, and well
/// before the five minutes the firmware gives by itself.
const LOADER_RESTARTS: Range<Duration> = Duration::from_secs(50)..Duration::from_secs(150);

/// A loader whose disk stops answering has the firmware restart the machine
/// within a minute, and boots once the disk answers.
fn restarts_a_loader_that_hangs(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).restarts().boot()?;
    session.expect("BdsDxe: starting")?;
    session.monitor("block_set_io_throttle esp 1 0 0 0 0 0")?;
    if !session.monitor("info block esp")?.contains("bps=1 ") {
        return Err("the disk still answers".into());
    }
    let (hung, resets) = (Instant::now(), session.first_cpu_resets());
    while session.first_cpu_resets() == resets {
        if hung.elapsed() >= LOADER_RESTARTS.end {
            return Err("nothing restarted the machine".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    let waited = hung.elapsed();
    if waited < LOADER_RESTARTS.start {
        return Err(format!("the machine restarted after {waited:?}").into());
    }
    session.allow(waited);
    session.monitor("block_set_io_throttle esp 0 0 0 0 0 0")?;
    session.expect("adkos: drivers started").map(drop)
}

/// Every CPU has its interrupts masked at each look, which a CPU that runs
/// programs or idles has only for moments.
fn every_cpu_stopped(session: &Session) -> Result {
    for _ in 0..5 {
        thread::sleep(Duration::from_millis(100));
        let flags = session.registers()?.flags();
        if flags.len() != 4 || flags.iter().any(|flags| flags & INTERRUPTS_ON != 0) {
            return Err(format!("a CPU still runs: flags={flags:x?}").into());
        }
    }
    Ok(())
}

/// An NMI on the first instruction of an entry finds the root and the stack
/// of user mode, and is still reported.
fn reports_an_nmi_in_an_entry(esp: &Path) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), "fault=nmi-in-entry\n")?;
    let mut session = Machine::new(esp.to_path_buf())
        .option("-cpu", MELTDOWN_CPU)
        .boot()?;
    session.expect("adkos: injecting fault=nmi-in-entry")?;
    session.expect("adkos: exception non-maskable-interrupt")?;
    Ok(())
}

/// User ASLR: the first program started at boot gets new code and stack
/// addresses on each boot, and a program the kernel restarts gets a new
/// stack on each run.
///
/// Under KASAN the loader slides the physical window in 1 GiB steps through
/// almost 16 TiB (less the 4 GiB of the window), so two honest boots
/// share it once in about 16 000 runs. A repeat sends a third
/// boot, and the test fails only on an address all of them shared: once in
/// about 2^28 runs.
fn moves_programs_on_every_boot(esp: &Path) -> Result {
    let mut boots = vec![layouts(esp)?, layouts(esp)?];
    if shared_by_all(&boots).is_some() {
        boots.push(layouts(esp)?);
    }
    match shared_by_all(&boots) {
        Some(same) => Err(format!("{} boots placed process 1 at {same}", boots.len()).into()),
        None => Ok(()),
    }
}

/// An address that every boot in `boots` reported.
fn shared_by_all(boots: &[[String; 3]]) -> Option<&String> {
    let (first, rest) = boots.split_first()?;
    first
        .iter()
        .find(|address| rest.iter().all(|boot| boot.contains(address)))
}

/// The code and stack of process 1 as the kernel reports them, keeping
/// their `code=` and `stack=` prefixes, and the kernel's physical window as
/// the QEMU monitor shows it, after checking that each of the three runs of
/// process 4, which the kernel restarts twice, had its own stack.
fn layouts(esp: &Path) -> Result<[String; 3]> {
    let mut session = Machine::new(esp.to_path_buf())
        .memory(128)
        .option("-cpu", PROTECTED_CPU)
        .boot()?;
    session.expect("adkos: check user-mode ok processes=7 aslr=yes")?;
    let mut stacks = session
        .saw_all("adkos: process 4 ")
        .filter_map(|line| field(line, "stack=").ok())
        .collect::<Vec<_>>();
    stacks.sort_unstable();
    stacks.dedup();
    if stacks.len() != 3 {
        return Err(format!("the three runs of process 4 had the stacks {stacks:?}").into());
    }
    let line = session.sees("adkos: process 1 code=")?;
    let window = physical_window(&kernel_tables(&session)?)?;
    let window = format!("window={window:#x}");
    Ok([field(&line, "code=")?, field(&line, "stack=")?, window])
}

/// The kernel's own checks of its page tables: a process space adds and
/// removes tables and gives every frame back, a system call refuses to copy
/// through a device page, the image's code, constants and relocated data are
/// read only through every mapping, and a
/// lock another attempt failed to take is still held.
fn checks_kernel_page_tables(session: &mut Session) -> Result {
    session.expect("adkos: check page-tables ok")?;
    session.expect("adkos: check image read-only ok")?;
    session.expect("adkos: check locks ok")?;
    Ok(())
}

/// What `info tlb` lists while the CPU runs on the kernel's page tables. With
/// page table isolation, which an Intel host brings under KVM, a look while a
/// program runs shows only the program's.
fn kernel_tables(session: &Session) -> Result<String> {
    (0..SCREEN_ATTEMPTS)
        .find_map(|_| {
            let tlb = session.monitor("info tlb").ok()?;
            physical_window(&tlb).is_ok().then_some(tlb)
        })
        .ok_or_else(|| "info tlb never showed the kernel's page tables".into())
}

/// The kernel address that maps physical address 0, the start of the
/// physical window, in the page tables `info tlb` lists.
fn physical_window(tlb: &str) -> Result<u64> {
    kernel_mappings(tlb)
        .find_map(|(address, physical)| (physical == 0).then_some(address))
        .ok_or_else(|| "info tlb maps no kernel address to physical address 0".into())
}

/// Once `display` drew on the framebuffer, the kernel maps none of the
/// picture, which starts the first BAR of the display `info pci` lists: not
/// in the physical window, nor for its boot screen any more.
fn leaves_the_framebuffer_to_display(session: &Session) -> Result {
    let pci = session.monitor("info pci")?;
    let start = pci
        .split_once("VGA controller")
        .and_then(|(_, display)| display.split_once("BAR0: 32 bit prefetchable memory at 0x"))
        .and_then(|(_, bar)| u64::from_str_radix(bar.split_once(' ')?.0, 16).ok())
        .ok_or("info pci lists no framebuffer")?;
    let (width, height) = session.screen()?.size();
    let picture = start..start + (width * height * 4) as u64;
    let tlb = kernel_tables(session)?;
    match kernel_mappings(&tlb).find(|(_, physical)| picture.contains(physical)) {
        Some((address, _)) => {
            Err(format!("the kernel maps the framebuffer at {address:#x}").into())
        }
        None => Ok(()),
    }
}

/// The word `fault 6` fills its memory with before it ends.
const FILLED: u64 = 0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(6);

/// Once a program ended, nothing it held is left in the guest's memory.
fn wipes_the_memory_of_a_program_that_ended(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.type_serial("run fault 6\r")?;
    session.expect("process 9 says exited code=0")?;
    let left = session
        .memory()?
        .windows(8)
        .filter(|window| *window == FILLED.to_le_bytes())
        .count();
    if left == 0 {
        Ok(())
    } else {
        Err(format!("the program ended and {left} of its words are left").into())
    }
}

/// The kernel addresses `info tlb` lists, each with the physical address it
/// maps.
fn kernel_mappings(tlb: &str) -> impl Iterator<Item = (u64, u64)> {
    tlb.lines().filter_map(|line| {
        let (address, rest) = line.split_once(": ")?;
        let address = u64::from_str_radix(address.trim(), 16).ok()?;
        let physical = u64::from_str_radix(rest.split_whitespace().next()?, 16).ok()?;
        (address & (1 << 47) != 0).then_some((address, physical))
    })
}

/// A user's sealed text, a new password, a wrong password and the password
/// at an unlock, typed in the shell, never reach the serial port, and once
/// the users are locked no part of them is left in the guest's memory: not
/// in the shell's line editor and history, nor in a message buffer of the
/// shell, `users` or the kernel. Nor is the disk password typed at setup
/// and as the old password, which `users` derives the seal's auth from, nor
/// any recovery key, disk recovery code or first unlock code, shown or
/// typed ([`types_every_recovery_secret`]), as text or as the bytes `users`
/// takes it for.
fn forgets_what_was_typed_as_a_secret(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed");
    }
    let mut session = Machine::new(esp.to_path_buf()).tpm().boot()?;
    let (recovery, disk_code) = sets_up_the_disk(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    unlocks_the_first_user(&mut session)?;
    let secrets = [
        "CANARY-ITEM-7f3a1c",
        "CANARY-PASS-9b2e4d",
        "CANARY-MISS-5d8a0f",
    ];
    let [item, password, wrong] = secrets;
    session.type_serial(&format!(
        "set ~/notes text={item}\rset user ana password\r{DISK_PASSWORD}\r{password}\r{password}\r"
    ))?;
    session.type_serial(&format!(
        "lock user ana\runlock user ana\r{wrong}\runlock user ana\r{password}\rlock user ana\r"
    ))?;
    for line in [
        "stored notes sealed=",
        "password changed for ana",
        "locked ana",
        "error: wrong password",
        "unlocked ana",
        "locked ana",
    ] {
        session.expect(&format!("adkos: process 9 says {line}"))?;
    }
    let mut typed = vec![item, password, wrong, DISK_PASSWORD];
    let codes = types_every_recovery_secret(&mut session, &recovery, &disk_code)?;
    typed.extend(codes.iter().map(String::as_str));
    session.reject("CANARY-")?;
    screen_settles(&session)?;
    let left = parts_left(&session.memory()?, &typed, &keys_of(&codes));
    if left.is_empty() {
        Ok(())
    } else {
        Err(format!("after the lock the guest's memory still holds {left:?}").into())
    }
}

/// Recovers ana with her recovery key `recovery`, which unlocks her with a
/// new password, creates bob with the disk recovery code `disk_code`, and
/// claims bob with his first unlock code, which locks ana, then locks bob. Returns every
/// code shown or typed, and the new passwords.
fn types_every_recovery_secret(
    session: &mut Session,
    recovery: &str,
    disk_code: &str,
) -> Result<Vec<String>> {
    let says = |line: &str| format!("adkos: process 9 says {line}");
    let [ana_password, bob_password] = ["CANARY-ANA-2c6e91", "CANARY-BOB-8f04b7"];
    session.type_serial(&format!(
        "unlock user ana recovery\r{recovery}\r{ana_password}\r{ana_password}\r\
         new user bob\r{disk_code}\r"
    ))?;
    session.expect(&says("recovered ana"))?;
    session.expect(&says("created bob"))?;
    let first_code = shown_code(session, &says("first unlock code "), 49)?;
    session.type_serial(&format!(
        "unlock user bob\r{first_code}\r{bob_password}\r{bob_password}\r"
    ))?;
    session.expect(&says("unlocked bob"))?;
    let bob_recovery = shown_code(session, &says("recovery key "), 49)?;
    session.type_serial("lock user bob\r")?;
    session.expect(&says("locked bob"))?;
    Ok([
        recovery,
        disk_code,
        &first_code,
        &bob_recovery,
        ana_password,
        bob_password,
    ]
    .map(str::to_owned)
    .into())
}

/// Waits until two screens taken half a second apart are the same, as a
/// sign that `display` has drawn the lines queued for it. A line still
/// queued would only make [`parts_left`] fail, never pass.
fn screen_settles(session: &Session) -> Result {
    let mut last = session.screen()?;
    for _ in 0..SCREEN_ATTEMPTS {
        thread::sleep(Duration::from_millis(500));
        let now = session.screen()?;
        if now == last {
            return Ok(());
        }
        last = now;
    }
    Err("the screen kept changing".into())
}

/// The bytes that the codes among `codes` show in hexadecimal, which
/// `users` works with as keys.
fn keys_of(codes: &[String]) -> Vec<Vec<u8>> {
    let bytes = |code: &String| {
        if let Some(code) = adkos_vault::disk_secret::parse_code(code.as_bytes()) {
            return Some(code.expose().to_vec());
        }
        let digits: String = code.chars().filter(|&digit| digit != '-').collect();
        digits
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).ok()?, 16).ok())
            .collect()
    };
    codes.iter().filter_map(bytes).collect()
}

/// Every 8 bytes of each of `secrets` that are still in `memory`, as text
/// or as the display's glyphs, and of each of `keys`, so that a copy cut anywhere, or split across
/// two pages, is still found.
fn parts_left(memory: &[u8], secrets: &[&str], keys: &[Vec<u8>]) -> Vec<String> {
    let mut forms = Vec::new();
    for secret in secrets {
        let glyphs = secret.chars().map(adkos_console::glyph).collect();
        forms.push((secret.as_bytes().to_vec(), *secret, "text"));
        forms.push((glyphs, *secret, "glyphs"));
    }
    let mut parts = std::collections::HashMap::new();
    for (bytes, secret, kind) in &forms {
        for (at, part) in bytes.windows(8).enumerate() {
            let text = secret.get(at..at + 8).unwrap_or(secret);
            parts.insert(part, format!("{text} as {kind}"));
        }
    }
    for (index, key) in keys.iter().enumerate() {
        for part in key.windows(8) {
            parts.insert(part, format!("part of the bytes of code {index}"));
        }
    }
    let left: std::collections::BTreeSet<&String> = memory
        .windows(8)
        .filter_map(|window| parts.get(window))
        .collect();
    left.into_iter().cloned().collect()
}

/// What the person who keeps a server types on an ordinary day, each line
/// with the start of the lines the shell answers.
const A_DAY: &[(&str, &[&str])] = &[
    ("new /srv kind=dir", &["ok"]),
    ("new /srv/web kind=dir", &["ok"]),
    ("new /srv/web/site.conf text=\"port 80\"", &["ok"]),
    ("new /srv/web/index.html text=\"a page of text\"", &["ok"]),
    ("cd /srv/web", &[]),
    (
        "ls | sort name | pick name size",
        &["name", "index.html  14", "site.conf   7"],
    ),
    ("get site.conf", &["port 80"]),
    ("cp site.conf ../site.old", &["ok"]),
    (
        "ls /srv --deep | where name like *.conf | pick path",
        &["path", "/srv/web/site.conf"],
    ),
    (
        "ls /srv --deep | sort size desc | first 1 | pick path size",
        &["path", "/srv/web/index.html  14"],
    ),
    ("grep port /srv --deep | count", &["count=2"]),
    (
        "grep port | pick path line text",
        &["path", "/srv/web/site.conf  1     port 80"],
    ),
    ("mv ../site.old site.bak", &["ok"]),
    ("rm *.bak --force", &["audit: --force", "done for 1 of 1"]),
    ("ls /srv --deep | count", &["count=3"]),
    (
        "ls proc | sort handles desc | first 5 | count",
        &["count=5"],
    ),
    ("ls proc | where id = 9 | pick id", &["id", "9"]),
    ("get sys mem | pick free", &["free"]),
    ("proc", &["proc, sys and dev"]),
    ("get /sys/mem", &["error: "]),
    ("do /srv/web list", &["error: "]),
    ("cd", &[]),
    ("rm /srv/web/site.conf --dry", &["/srv/web/site.conf"]),
    ("get /srv/web/site.conf", &["port 80"]),
    ("new /srv/año.txt text=\"café, 5 €\"", &["ok"]),
    ("get /srv/año.txt", &["café, 5 €"]),
    ("ls /srv | where name like añ* | count", &["count=1"]),
    ("rm /srv/año.txt --force", &["audit: --force", "ok"]),
];

/// `text` as the shell logs it, with what is not ASCII as `\u{f1}`.
fn logged(text: &str) -> String {
    let mut line = String::new();
    for letter in text.chars() {
        if letter.is_ascii() {
            line.push(letter);
        } else {
            line.extend(letter.escape_unicode());
        }
    }
    line
}

/// The lines of [`A_DAY`], typed one by one, are answered as written there.
fn answers_what_a_day_asks(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    session.allow(READ_TIME * u32::try_from(A_DAY.len())?);
    for (line, answers) in A_DAY {
        session.type_serial(&format!("{line}\r"))?;
        session.expect(&format!("{SHELL_SAYS}> {}", logged(line)))?;
        for answer in *answers {
            session
                .expect(&format!("{SHELL_SAYS}{}", logged(answer)))
                .map_err(|error| format!("{line}: {error}"))?;
        }
    }
    for lost in [
        "unlock user ana日\rhunter2\r",
        "rm /srv/web/site.confe\u{301} --force\r",
    ] {
        session.type_serial(lost)?;
        session.expect(&format!(
            "{SHELL_SAYS}error: nothing was done: the line has"
        ))?;
    }
    session.reject("hunter2")?;
    session.type_serial("get /srv/web/site.conf\r")?;
    session.expect(&format!("{SHELL_SAYS}port 80"))?;
    session.reject("panic")
}

/// Two lifecycles repeated: a file written and mapped into `shout`, and a
/// directory made and removed. After [`LIFECYCLE_WARM_ROUNDS`] and then
/// [`LIFECYCLE_ROUNDS`] more, they must have given back what they took
/// ([`gave_back`]). The network's programs are counted the same way in
/// [`serves_program_after_program`], in test mode: QEMU's card reaches the
/// network only there, and test mode opens no disk (see Known debt on legacy
/// virtio).
fn gives_back_what_every_lifecycle_takes(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).boot()?;
    opens_the_scratch_disk(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    session.allow(LIFECYCLE_ROUND_TIME * (LIFECYCLE_WARM_ROUNDS + LIFECYCLE_ROUNDS));
    for round in 1..=LIFECYCLE_WARM_ROUNDS {
        lives_once(&mut session).map_err(|error| format!("warm round {round}: {error}"))?;
    }
    let before = held(&mut session)?;
    for round in 1..=LIFECYCLE_ROUNDS {
        lives_once(&mut session).map_err(|error| format!("round {round}: {error}"))?;
    }
    let after = held(&mut session)?;
    for bad in ["panic", "process 9 says error", "process 9 says killed"] {
        session.reject(bad)?;
    }
    gave_back(&before, &after, LIFECYCLE_ROUNDS)
}

/// One round of [`gives_back_what_every_lifecycle_takes`].
fn lives_once(session: &mut Session) -> Result {
    session.type_serial("set /lifecycle.txt text=hola --force\rrun shout with /lifecycle.txt\r")?;
    session.expect("process 9 says ok")?;
    session.expect("says shout mapped a copy of its file")?;
    session.expect("process 9 says exited code=0")?;
    session.type_serial("new /lifecycle kind=dir\rrm /lifecycle --force\r")?;
    session.expect("process 9 says ok")?;
    session.expect("process 9 says ok")?;
    session.reject("process 9 says error")
}

/// Checks that `rounds` of a lifecycle gave back what they took: `ls proc`
/// lists the same processes with the same handles as `before` them, and
/// free memory is within a quarter of a page a round of it, so a handle,
/// page or fixed table slot that each round keeps fails here. What a program
/// keeps in its heap shows only as whole arenas.
fn gave_back(before: &(Vec<String>, u64), after: &(Vec<String>, u64), rounds: u32) -> Result {
    if after.0 != before.0 {
        return Err(format!(
            "after {rounds} rounds ls proc lists {:?}, before them {:?}",
            after.0, before.0
        )
        .into());
    }
    if after.1 + u64::from(rounds) < before.1 {
        return Err(format!(
            "free memory after {rounds} rounds {} KiB, before them {} KiB",
            after.1, before.1
        )
        .into());
    }
    Ok(())
}

/// The record of each process `ls proc` lists, and the
/// kernel's free memory in KiB.
fn held(session: &mut Session) -> Result<(Vec<String>, u64)> {
    session.type_serial("ls proc --json\rget sys mem --json\r")?;
    session.expect("process 9 says > ls proc")?;
    let mut processes = Vec::new();
    loop {
        let line = session.expect("process 9 says ")?;
        if let Some(free) = line.split("\"name\":\"mem\",\"free\":\"").nth(1) {
            let free = free
                .split('"')
                .next()
                .and_then(|free| free.parse().ok())
                .ok_or_else(|| format!("unreadable memory line {line:?}"))?;
            if !processes
                .iter()
                .any(|line: &String| line.contains("\"id\":\"9\""))
            {
                return Err(format!("ls proc listed {processes:?}").into());
            }
            return Ok((processes, free));
        }
        if line.contains("\"handles\":") {
            processes.push(line);
        }
    }
}

/// The first word of `line` that starts with `name`.
fn field(line: &str, name: &str) -> Result<String> {
    line.split_whitespace()
        .find(|word| word.starts_with(name))
        .map(str::to_owned)
        .ok_or_else(|| format!("no {name} in {line:?}").into())
}

fn available_kib(report: &str) -> Option<u64> {
    let field = |name: &str| -> Option<u64> {
        let value = report.split(name).nth(1)?;
        value.split_whitespace().next()?.parse().ok()
    };
    Some(field("usable=")? + field("reclaimable=").unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_without_memory_says_nothing_of_a_disk() {
        const FILES: &str = include_str!("../../user/src/bin/files.rs");
        for line in [FILES_WITHOUT_TIME, FILES_FOUND_NOTHING] {
            assert!(FILES.contains(line));
        }
        for driver_ended in [false, true] {
            assert!(!goes_on(FILES_LACK_MEMORY, driver_ended));
            assert!(!goes_on(FILES_WITHOUT_TIME, driver_ended));
            assert!(goes_on(MOUNTED, driver_ended));
            assert_eq!(goes_on(FILES_FOUND_NOTHING, driver_ended), !driver_ended);
        }
    }

    #[test]
    fn only_qemu_from_10_2_until_11_1_repeats_large_amd_pages() {
        for (number, repeats) in [
            ("8.2.2", false),
            ("10.1.5", false),
            ("10.2.1", true),
            ("11.0.0", true),
            ("11.1.0", false),
            ("", false),
        ] {
            let version = format!("QEMU emulator version {number} (Debian)");
            assert_eq!(repeats_large_amd_pages(&version), repeats, "{number}");
        }
    }

    #[test]
    fn the_cpu_proof_must_count_ibpb_after_every_switch() {
        let counted = |counts: &str| {
            format!(
                "read: registers kept on 2 CPUs, IBPB after {counts} switches, leaks not tested"
            )
        };
        assert!(cleared_at_every_switch(&counted("900 of 900")));
        assert!(!cleared_at_every_switch(&counted("899 of 900")));
        assert!(!cleared_at_every_switch(&counted("0 of 0")));
        assert!(cleared_at_every_switch(
            "read: no registers to set, CPU without IBPB, leaks not tested"
        ));
        for wrong in [
            "read: protections as the kernel set them, leaks not tested",
            "failed: a CPU",
        ] {
            assert!(!cleared_at_every_switch(wrong), "{wrong}");
        }
    }

    #[test]
    fn each_build_falls_short_only_below_its_least_memory() {
        let builds = [Profile::Debug, Profile::Release, Profile::Kasan];
        for (profile, least) in builds.into_iter().zip(LEAST_MEMORY_MIB) {
            assert_eq!(least_memory_mib(profile), least);
            assert!(may_fall_short(profile, least - 1));
            assert!(!may_fall_short(profile, least));
            assert!(may_fall_short(profile, 0));
            assert!(!may_fall_short(profile, u32::MAX));
            assert!(
                below_the_least(profile)
                    .iter()
                    .all(|&mib| may_fall_short(profile, mib))
            );
        }
        assert_eq!(below_the_least(Profile::Kasan), [174, 89, 92]);
        assert_eq!(below_the_least(Profile::Release), [132]);
        assert_eq!(below_the_least(Profile::Debug), [141]);
    }

    #[test]
    fn only_the_merge_queue_may_use_all_of_the_memory_headroom() {
        for profile in [Profile::Debug, Profile::Release, Profile::Kasan] {
            let least = least_memory_mib(profile);
            assert_eq!(least_memory_booted(profile, true), least);
            let booted = least_memory_booted(profile, false);
            assert_eq!(booted, least - LEAST_MEMORY_SPARE_MIB);
            assert!(booted > least - LEAST_MEMORY_HEADROOM_MIB);
        }
    }

    #[test]
    fn the_timer_input_is_read_from_the_hardware_line_only() {
        let initrd = "adkos: initrd files=21 hello=25008 display=67000 input=19808 shell=351520";
        assert_eq!(timer_input_of(initrd), None);
        assert_eq!(
            timer_input_of("BdsDxe: loadadkos: cpus=1 online=1 timer=100 Hz input=62500000 Hz"),
            Some(62_500_000)
        );
        for hz in [
            0,
            1,
            999_999,
            1_000_000,
            62_499_900,
            62_500_000,
            u64::from(u32::MAX),
        ] {
            let line = format!(
                "adkos: cpus=4 online=2 io-apics=1 apic=xapic clock=acpi-pm timer=100 Hz input={hz} Hz"
            );
            assert_eq!(timer_input_of(&line), Some(hz), "{line}");
        }
        assert_eq!(
            timer_input_of("adkos: cpus=1 online=1 clock=tsc timer=100 Hz input= Hz"),
            None
        );
    }

    #[test]
    fn cpu_usage_is_read_and_settles_by_share_or_by_busy_cpus() {
        let usage = |line| CpuUsage::parse(line).unwrap();
        let before = usage(
            "adkos: process 9 says {\"name\":\"cpu\",\"busy\":\"10\",\"idle\":\"10\",\"cpus\":\"2\"}",
        );
        assert_eq!(before.cpus, 2);
        let loaded = usage("{\"name\":\"cpu\",\"busy\":\"60\",\"idle\":\"300\",\"cpus\":\"2\"}")
            .since(&before);
        assert_eq!(
            loaded,
            CpuUsage {
                busy: 50,
                idle: 290,
                cpus: 2
            }
        );
        assert!(loaded.settled(true));
        assert!(!loaded.settled(false));
        let quiet = usage("{\"name\":\"cpu\",\"busy\":\"20\",\"idle\":\"200\",\"cpus\":\"2\"}")
            .since(&before);
        assert!(quiet.settled(false));
        assert_eq!(
            CpuUsage::parse("{\"name\":\"cpu\",\"busy\":\"1\",\"idle\":\"2\"}"),
            None
        );
        assert_eq!(
            CpuUsage::parse("{\"name\":\"cpu\",\"busy\":\"1\",\"idle\":\"2\",\"cpus\":\"\"}"),
            None
        );
        assert!(
            !usage("{\"name\":\"cpu\",\"busy\":\"0\",\"idle\":\"9\",\"cpus\":\"0\"}").settled(true)
        );
    }

    #[test]
    fn a_busy_loop_that_moves_between_cpus_does_not_settle() {
        let spinning = |line| CpuUsage::parse(line).unwrap().settled(true);
        assert!(!spinning(
            "{\"name\":\"cpu\",\"busy\":\"200\",\"idle\":\"200\",\"cpus\":\"2\"}"
        ));
        assert!(!spinning(
            "{\"name\":\"cpu\",\"busy\":\"210\",\"idle\":\"590\",\"cpus\":\"4\"}"
        ));
        assert!(!spinning(
            "{\"name\":\"cpu\",\"busy\":\"200\",\"idle\":\"0\",\"cpus\":\"1\"}"
        ));
    }

    #[test]
    fn a_stream_rate_is_in_kilobits_per_second() {
        let second = Duration::from_secs(1);
        assert_eq!(kilobits_per_second(200_000, second), 1600);
        assert_eq!(
            kilobits_per_second(100_000, Duration::from_millis(250)),
            3200
        );
        assert_eq!(kilobits_per_second(0, second), 0);
        assert_eq!(kilobits_per_second(1, Duration::ZERO), 8000);
        assert_eq!(kilobits_per_second(usize::MAX, Duration::ZERO), u64::MAX);
    }

    #[test]
    fn the_quiet_check_finds_numbers_a_program_chose() {
        for quiet in [
            "adkos: process 9 exited",
            "adkos: process 9 killed x87-floating-point",
            "adkos: process 9 restarted 1 of 3",
            "adkos: check user-mode ok processes=6 aslr=yes",
        ] {
            assert!(reject_chosen_number(quiet).is_ok(), "{quiet}");
        }
        for loud in [
            "adkos: process 9 exited code=1094795585",
            "adkos: process 9 killed page-fault address=0x41414141 stack=0x7000",
            "adkos: process 1 large-pages=2",
        ] {
            assert!(reject_chosen_number(loud).is_err(), "{loud}");
        }
        assert!(!audit_detail("adkos: audit process 17 used a bad handle"));
        assert!(audit_detail(
            "adkos: audit process 17 used bad handle 65 to send"
        ));
    }

    #[test]
    fn a_cut_file_is_whole_or_missing() {
        assert_eq!(kept(Some(5), Some("whole"), "whole"), Some(Kept::Whole));
        assert_eq!(kept(Some(3), Some("who"), "whole"), None);
        assert_eq!(kept(Some(0), None, "whole"), None);
        assert_eq!(kept(None, None, "whole"), Some(Kept::Missing));
        assert_eq!(kept(Some(4), Some("hole"), "whole"), None);
        assert_eq!(kept(Some(5), None, "whole"), None);
        assert_eq!(kept(Some(5), Some("who"), "whole"), None);
    }

    #[test]
    fn fails_a_held_sector_or_one_the_new_files_take() {
        const BLOCK: usize = adkos_gpt::BLOCK;
        let area = HEADER_SECTORS;
        let mut image = vec![0; (area + 100) * BLOCK];
        for sector in [0, area, area + 2, area + 40] {
            image[sector * BLOCK + 7] = 1;
        }
        assert_eq!(held_sectors(&image), [area, area + 2, area + 40]);
        let sector = |pick| failing_sector(&image, pick).unwrap();
        assert_eq!(sector(0), u64::try_from(area).unwrap());
        assert_eq!(sector(2 << 1), u64::try_from(area + 40).unwrap());
        assert_eq!(sector(1), u64::try_from(area + 41).unwrap());
        assert_eq!(
            sector((u64::try_from(CUT_FILES).unwrap() << 1) | 1),
            u64::try_from(area + 41).unwrap()
        );
        assert_eq!(sector(3), u64::try_from(area + 41 + BLOCK_SECTORS).unwrap());
        assert!(failing_sector(&vec![0; area * BLOCK], 0).is_err());
    }

    #[test]
    fn cut_files_keep_their_order() {
        use Kept::{Missing, Whole};
        assert_eq!(first_misplaced(&[Whole, Whole, Missing, Missing], 2), None);
        assert_eq!(first_misplaced(&[Missing, Missing], 0), None);
        assert_eq!(first_misplaced(&[Missing, Whole], 0), Some(1));
        assert_eq!(first_misplaced(&[Whole, Missing], 2), Some(1));
    }

    #[test]
    fn reads_what_the_shell_said_of_each_file() {
        let said = [
            "> ls / --json",
            "{\"name\":\"cut-10\",\"kind\":\"file\",\"size\":\"4\"},",
            "{\"name\":\"cut-1\",\"kind\":\"file\",\"size\":\"0\"}",
            "> get /cut-1",
            "> get /cut-10",
            "text",
            "> get /cut-2",
            "error: no such file or directory; ls shows what is there",
        ];
        assert_eq!(listed_size(&said, "cut-1"), Some(0));
        assert_eq!(listed_size(&said, "cut-10"), Some(4));
        assert_eq!(listed_size(&said, "cut-2"), None);
        assert_eq!(printed(&said, "cut-1"), None);
        assert_eq!(printed(&said, "cut-10"), Some("text"));
        assert_eq!(printed(&said, "cut-2"), None);
    }

    #[test]
    fn interrupts_a_variable_write_only_in_an_empty_store() {
        let mut store = vec![0xff; 0x1000];
        store[0x28..0x2c].copy_from_slice(b"_FVH");
        store[0x30] = 0x48;
        store[0x31] = 0;
        store[0x48..0x58].copy_from_slice(&AUTHENTICATED_STORE);
        let variable = interrupt_a_variable_write(&mut store).unwrap();
        assert_eq!(store[0x64..0x64 + variable.len()], variable);
        assert_eq!(variable[..4], [0xaa, 0x55, 0xff, 0x00]);
        assert_eq!(variable[36..40], 12_u32.to_le_bytes());
        assert_eq!(variable.len(), 60 + 12 + 512);
        assert!(
            store[0x64 + variable.len()..]
                .iter()
                .all(|&byte| byte == 0xff)
        );
        assert_eq!(interrupt_a_variable_write(&mut store), None);
        let mut plain = vec![0xff; 0x1000];
        plain[0x28..0x2c].copy_from_slice(b"_FVH");
        plain[0x30] = 0x48;
        assert_eq!(interrupt_a_variable_write(&mut plain), None);
        assert_eq!(interrupt_a_variable_write(&mut [0xff; 0x20]), None);
    }

    #[test]
    fn a_timer_measured_high_stretches_the_sleep_by_the_same_factor() {
        let host = Duration::from_secs(4);
        assert_eq!(
            on_machine_clock(host, QEMU_TIMER_HZ * 4),
            Duration::from_secs(1)
        );
        assert_eq!(on_machine_clock(host, QEMU_TIMER_HZ), host);
    }

    #[test]
    fn a_busy_host_raises_the_limit_of_the_sleep_only_so_far() {
        let seconds = Duration::from_secs;
        let on_time = |slept, waited| sleep_limits(seconds(waited)).contains(&seconds(slept));
        assert!(on_time(2, 0));
        assert!(!on_time(4, 0));
        assert!(on_time(4, 2));
        assert!(!on_time(10, 10));
        assert!(!sleep_limits(seconds(10)).contains(&Duration::from_millis(400)));
    }

    #[test]
    fn a_sleep_may_end_after_its_second_but_not_before() {
        for woke in ["adkos: woke after 1000 ms", "adkos: woke after 1013 ms"] {
            assert!(woke_after_the_sleep(woke), "{woke}");
        }
        for woke in [
            "adkos: woke after 999 ms",
            "adkos: woke after 100 ticks",
            "adkos: woke after ms",
            "adkos: woke after -1 ms",
        ] {
            assert!(!woke_after_the_sleep(woke), "{woke}");
        }
    }

    #[test]
    fn reads_how_long_the_host_waited_for_a_cpu() {
        let pressure = "some avg10=22.86 avg60=74.42 avg300=53.38 total=1500000\n\
                        full avg10=0.00 avg60=0.00 avg300=0.00 total=7\n";
        assert_eq!(cpu_wait(pressure), Some(Duration::from_millis(1500)));
        assert_eq!(cpu_wait(""), None);
        assert_eq!(cpu_wait("some avg10=0.00 total=soon\n"), None);
    }

    #[test]
    fn a_passed_scenario_leaves_only_other_scenarios_files() {
        let directory = std::env::temp_dir().join(format!("forget-{}", std::process::id()));
        let copy = directory.join("boots");
        fs::create_dir_all(copy.join("EFI")).unwrap();
        fs::create_dir_all(directory.join("boots.tpm")).unwrap();
        for file in [
            "EFI/kernel",
            "../boots.scratch.img",
            "../boots_twice.esp.img",
            "../booting",
        ] {
            fs::write(copy.join(file), b"x").unwrap();
        }
        forget(&copy, "boots").unwrap();
        let mut left: Vec<String> = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        fs::remove_dir_all(&directory).unwrap();
        assert_eq!(left, ["booting", "boots_twice.esp.img"]);
    }

    #[test]
    fn scenarios_are_listed_once_each_in_name_order() {
        for list in [SCENARIOS, SHIPPED_SCENARIOS] {
            let names: Vec<&str> = list.iter().map(|(name, _)| *name).collect();
            assert!(
                names.is_sorted_by(|before, after| before < after),
                "{names:?} is not in name order without repeats"
            );
        }
    }

    #[test]
    fn emulated_guests_run_half_as_many_at_once() {
        assert_eq!(scenarios_at_once(8, true), 8);
        assert_eq!(scenarios_at_once(8, false), 4);
        assert_eq!(scenarios_at_once(1, false), 1);
    }

    #[test]
    fn no_two_scenarios_share_a_name() {
        let mut names: Vec<&str> = names().collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
    }

    #[test]
    fn a_name_no_scenario_has_is_refused() {
        let error = run_one(Profile::from_flag(false), "boots_on_the_moon").unwrap_err();
        assert_eq!(error.to_string(), "no scenario is called boots_on_the_moon");
    }

    #[test]
    fn available_kib_adds_usable_and_reclaimable_memory() {
        let line = "adkos: memory usable=118272 KiB reclaimable=1024 KiB regions=9";
        assert_eq!(available_kib(line), Some(119_296));
        assert_eq!(available_kib("adkos: idle"), None);
    }

    #[test]
    fn the_physical_window_is_the_kernel_address_of_physical_zero() {
        let tlb = "info tlb\r\n\
            0000000000400000: 0000000000000000 ----A--U-\r\n\
            ffffb63440000000: 0000000000000000 X-PDA---W\r\n\
            ffffb63440200000: 0000000000200000 X-PDA---W\r\n\
            (qemu) ";
        assert_eq!(physical_window(tlb).unwrap(), 0xffff_b634_4000_0000);
        assert!(physical_window("0000000000400000: 0000000000000000 ----A--U-\r\n").is_err());
    }

    #[test]
    fn only_an_address_every_boot_shared_fails_a_layout() {
        let boot =
            |code: &str, window: &str| [code.to_owned(), "stack=0x1".to_owned(), window.to_owned()];
        let (one, two) = (
            boot("code=0x1", "window=0xa"),
            boot("code=0x2", "window=0xa"),
        );
        assert_eq!(shared_by_all(&[one.clone(), two.clone()]), Some(&one[1]));
        let three = [
            one[0].clone(),
            "stack=0x3".to_owned(),
            "window=0xb".to_owned(),
        ];
        assert_eq!(shared_by_all(&[one.clone(), two.clone(), three]), None);
        assert_eq!(
            shared_by_all(&[one.clone(), two, one.clone()]),
            Some(&one[1])
        );
        assert_eq!(shared_by_all(&[]), None);
    }
}
