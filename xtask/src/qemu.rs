use std::cell::Cell;
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, BufRead, BufReader, PipeWriter, Read, Write as _};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use std::{env, fs, mem, thread};

use adkos_bytes::be;

use adkos_fs::v7::BLOCK;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::inode::Kind;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::{New, Volume};

use crate::ek::Issuer;
use crate::registers::{self, Registers};
use crate::{Result, run};

const SHIFT_HOLD_MS: u64 = 20;
/// How long, in seconds, a busy loop of [`Session::crowd`] runs at most.
const CROWD_LONGEST: &str = "300";
const KEY_GAP_MS: u64 = 20;
/// The 2 MiB of the header and a file system of 8 MiB.
pub const SCRATCH_SECTORS: usize = 20480;
/// The data partition of an installed disk: the 2 MiB of the header and the
/// smallest file system, 4 MiB, which a scenario can fill.
const INSTALLED_SECTORS: usize = 12288;
const SCRATCH_PROGRAM: &str = "hello";
const SCRATCH_MARK: &[u8] = b"adkos-scratch";
pub const ROOT_PORT: &str = "pcie-root-port,id=rp1,chassis=1,addr=0x1c";
/// A second PCI root bus, which the firmware sees by the port on it.
pub const SECOND_ROOT: &str = "pxb-pcie,id=root2,bus=pcie.0,bus_nr=64";
/// The password that opens the scratch disk's encrypted volume, and that
/// the scenarios which set up a disk give its first user.
pub const DISK_PASSWORD: &str = "basalt42fennel";
/// The label `files` derives a volume's seal key under.
const SCREEN_TIMEOUT: Duration = Duration::from_secs(5);
const SCREEN_POLL: Duration = Duration::from_millis(100);
/// How long the QEMU monitor may pause in a reply.
const MONITOR_TIMEOUT: Duration = Duration::from_secs(30);
/// How long to wait before trying again a socket that does not listen yet.
const SOCKET_POLL: Duration = Duration::from_millis(10);
const TPM_TIMEOUT: Duration = Duration::from_secs(5);
const BOOT_TIMEOUT: Duration = Duration::from_secs(90);

/// How long the lines a stopped machine wrote last may take to arrive.
const LAST_LINES: Duration = Duration::from_millis(100);
/// What the kernel writes before how long the boot took to start the drivers
/// and services, by the machine's own clock.
const DRIVERS_STARTED: &str = "adkos: loader to drivers ms=";
/// Those times, in milliseconds, of the boots since [`take_boot_times`].
static BOOT_TIMES: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// How long each boot since the last call took from its loader to its drivers,
/// in milliseconds, where the console said so.
pub fn take_boot_times() -> Vec<u64> {
    mem::take(&mut *BOOT_TIMES.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Keeps the boot times that the console `lines` of a machine tell. The last
/// line may be cut short, so it is not read.
fn note_boot_times(lines: &[String]) {
    let whole = lines.split_last().map_or(lines, |(_, whole)| whole);
    let times = whole
        .iter()
        .filter_map(|line| line.split_once(DRIVERS_STARTED)?.1.parse::<u64>().ok());
    BOOT_TIMES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend(times);
}

/// What each line of a machine's console begins with in a failure.
pub const CONSOLE_LINE: &str = "    | ";

thread_local! {
    /// All that the last machine of this thread wrote to its console.
    static LAST_CONSOLE: Cell<String> = const { Cell::new(String::new()) };
    /// The least time an [`Session::expect`] on this thread had left, since
    /// [`take_least_left`].
    static LEAST_LEFT: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// The least time an [`Session::expect`] on this thread had left when its
/// line came, zero if it ran out, since the last call: how near its scenario
/// was to its time limit. The time [`Session::hold_for_firmware`] adds counts
/// as part of the limit.
pub fn take_least_left() -> Option<Duration> {
    LEAST_LEFT.take()
}

/// What the last machine that ended on this thread wrote to its console, since
/// the last call.
pub fn take_last_console() -> String {
    LAST_CONSOLE.take()
}

fn note_left(left: Duration) {
    LEAST_LEFT.set(Some(LEAST_LEFT.get().map_or(left, |least| least.min(left))));
}

/// How often QEMU resets the first CPU as it starts.
const RESETS_AT_START: usize = 2;
/// How often a reset is looked for in QEMU's log of CPU resets.
const RESET_POLL: Duration = Duration::from_millis(10);
/// How long a running machine must write nothing before [`Session::settle`] stops it.
const QUIET: Duration = Duration::from_millis(300);
/// The most QEMU may write from a machine's start until the firmware starts
/// adkos's loader. Rewriting OVMF's 528 KiB store costs QEMU 460 MB, however
/// busy the host, since it writes a block of the file for each byte: a
/// firmware that writes four times that is in a loop. One that keeps making
/// small changes and never ends takes long to reach it, and is left to the
/// time limit of the job.
const FIRMWARE_MOST_WRITTEN: u64 = 4 * 460_000_000;
/// Between the two readings of where a machine that stopped printing is.
const STATE_GAP: Duration = Duration::from_secs(1);
/// How long a monitor read may take while describing that machine, so a hung
/// QEMU delays the failure by seconds, not minutes.
const STATE_PATIENCE: Duration = Duration::from_secs(2);

const FIRMWARE_CANDIDATES: &[(&str, &str)] = &[
    (
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
    ),
    (
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
    ),
    (
        "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
        "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
    ),
    (
        "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        "/usr/share/edk2/ovmf/OVMF_VARS.fd",
    ),
    (
        "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
        "/opt/homebrew/share/qemu/edk2-i386-vars.fd",
    ),
    (
        "/usr/local/share/qemu/edk2-x86_64-code.fd",
        "/usr/local/share/qemu/edk2-i386-vars.fd",
    ),
];

pub struct Firmware {
    code: PathBuf,
    pub variables: PathBuf,
}

impl Firmware {
    /// The build of `self.code` that enforces Secure Boot and keeps its
    /// variables behind SMM, named as distributions name it beside the
    /// plain one (`ADKOS_OVMF_SECURE_CODE` points elsewhere).
    fn secure_code(&self) -> Option<PathBuf> {
        if let Some(code) = env::var_os("ADKOS_OVMF_SECURE_CODE") {
            return Some(PathBuf::from(code)).filter(|path| path.is_file());
        }
        let name = self.code.file_name()?.to_str()?;
        let secure = match name.split_once('.') {
            Some((stem, rest)) => format!("{stem}.secboot.{rest}"),
            None => return None,
        };
        Some(self.code.with_file_name(secure)).filter(|path| path.is_file())
    }

    pub fn locate() -> Result<Self> {
        if let (Some(code), Some(variables)) = (
            env::var_os("ADKOS_OVMF_CODE"),
            env::var_os("ADKOS_OVMF_VARS"),
        ) {
            return Ok(Self {
                code: code.into(),
                variables: variables.into(),
            });
        }
        FIRMWARE_CANDIDATES
            .iter()
            .map(|(code, variables)| Self { code: code.into(), variables: variables.into() })
            .find(|firmware| firmware.code.is_file() && firmware.variables.is_file())
            .ok_or_else(|| {
                "OVMF not found: install it (apt install ovmf) or set ADKOS_OVMF_CODE and ADKOS_OVMF_VARS".into()
            })
    }
}

const VIRTIO_SCRATCH: &str = "virtio-blk-pci,drive=scratch,serial=adkos";

/// The IOMMU every machine has unless a scenario picks another or none, since
/// the kernel gives drivers DMA only behind one.
pub const INTEL_IOMMU: &str = "intel-iommu,intremap=on";

/// The transport of a machine's virtio ESP, network card and other disk,
/// and of a virtio scratch disk. The kernel drives only modern virtio
/// devices, and gives DMA outside test mode only to those that offer
/// `VIRTIO_F_ACCESS_PLATFORM` (QEMU's `iommu_platform`), whose DMA goes
/// through the IOMMU.
#[derive(Debug, Clone, Copy)]
enum Virtio {
    /// Legacy only, which no driver takes, as every machine has unless it
    /// picks another transport.
    Legacy,
    /// Modern, with its DMA through the IOMMU.
    Modern,
    /// Modern, with its DMA around the IOMMU, which the kernel gives DMA
    /// only where a device the IOMMU cannot isolate would get it: in test
    /// mode, or in an install or `no-iommu` boot of a machine without an
    /// IOMMU.
    Bypassing,
}

impl Virtio {
    /// QEMU's properties for this transport.
    const fn properties(self) -> &'static str {
        match self {
            Self::Legacy => "disable-legacy=off,disable-modern=on",
            Self::Modern => "disable-legacy=on,iommu_platform=on",
            Self::Bypassing => "disable-legacy=on",
        }
    }
}

/// The PC's first UART, where the firmware writes, and its second.
const FIRST_UART: (u16, u8) = (0x3f8, 4);
const SECOND_UART: (u16, u8) = (0x2f8, 3);

/// How a machine has its other disk.
#[derive(Debug, Clone, Copy)]
enum Attached {
    Virtio,
    Usb,
}

#[derive(Debug, Clone)]
pub struct Machine {
    esp: PathBuf,
    iommu: Option<&'static str>,
    memory_mib: u32,
    cpus: u32,
    options: Vec<&'static str>,
    scratch: &'static str,
    /// The transport of the ESP, the network card and the other disk.
    virtio: Virtio,
    tpm: Option<Tpm>,
    /// Who certifies a new TPM's endorsement key ([`crate::ek`]), if
    /// anyone.
    tpm_issuer: Option<Issuer>,
    installed: bool,
    kept: bool,
    /// Boots OVMF's Secure Boot build, which starts in setup mode with a
    /// new variable store.
    secure_boot: bool,
    /// The firmware's code, when it is not the build that is installed.
    firmware: Option<PathBuf>,
    /// Where swtpm writes every command of a boot.
    tpm_log: Option<PathBuf>,
    /// A second disk the machine has besides the one it boots.
    other_disk: Option<(PathBuf, Attached)>,
    /// An error the scratch disk returns, as QEMU's `blkdebug` serves it.
    disk_error: Option<DiskError>,
    /// The UNIX socket of the NBD server that holds the scratch disk.
    served_disk: Option<PathBuf>,
    /// The options that send its packets through a [`crate::bad_network`].
    network_through: Vec<String>,
    /// The I/O port and PC-AT line of the UART the session reads, which the
    /// SPCR table names; with the second UART, the first goes nowhere.
    console: (u16, u8),
}

/// QEMU's option that ties the clock to the instructions run, which needs emulation.
const COUNT: &str = "-icount";

/// A machine's TPM.
#[derive(Debug, Clone, Copy)]
struct Tpm {
    /// QEMU's device.
    device: &'static str,
    /// The PCR banks swtpm allocates in a new TPM.
    banks: &'static str,
}

impl Tpm {
    const fn new(device: &'static str, banks: &'static str) -> Self {
        Self { device, banks }
    }
}

/// The extension of a TPM's state while [`Machine::take_the_tpm_storage`] has it.
pub const TAKEN_TPM: &str = "tpm-taken";

impl Machine {
    pub fn new(esp: PathBuf) -> Self {
        Self {
            esp,
            iommu: Some(INTEL_IOMMU),
            memory_mib: 256,
            cpus: 1,
            options: Vec::new(),
            scratch: "nvme,drive=scratch,serial=adkos",
            virtio: Virtio::Legacy,
            tpm: None,
            tpm_issuer: Some(Issuer::TestCa),
            installed: false,
            kept: false,
            secure_boot: false,
            firmware: None,
            tpm_log: None,
            other_disk: None,
            disk_error: None,
            served_disk: None,
            network_through: Vec::new(),
            console: FIRST_UART,
        }
    }

    /// Reads the session from the PC's second UART, at port `0x2f8` and
    /// line 3, which the SPCR table names as the console; the firmware's own
    /// output on the first UART is dropped.
    pub const fn second_uart(mut self) -> Self {
        self.console = SECOND_UART;
        self
    }

    /// Boots one installed disk, attached where other machines have the
    /// scratch disk, instead of an ESP drive and a scratch disk; every
    /// machine with a TPM does.
    pub fn installed(self) -> Self {
        Self {
            installed: true,
            ..self
        }
    }

    /// Passes the host CPU through (or QEMU's richest model without KVM), so
    /// `RDRAND`, and with it KASLR, and the CPU's own mitigations are seen.
    pub fn host_cpu(self) -> Self {
        let model = if accelerator() == "kvm" {
            "host"
        } else {
            "max"
        };
        self.option("-cpu", model)
    }

    /// Runs one instruction each nanosecond of its clock, emulated wherever
    /// it runs, so that a time it gives counts instructions and is the same
    /// on every host.
    pub fn counted(self) -> Self {
        self.option(COUNT, "shift=0,sleep=off")
    }

    fn accelerator(&self) -> &'static str {
        if self.options.contains(&COUNT) {
            "tcg"
        } else {
            accelerator()
        }
    }

    pub fn cpus(self, cpus: u32) -> Self {
        Self { cpus, ..self }
    }

    pub fn memory(self, memory_mib: u32) -> Self {
        Self { memory_mib, ..self }
    }

    pub fn esp(&self) -> &Path {
        &self.esp
    }

    pub const fn memory_mib(&self) -> u32 {
        self.memory_mib
    }

    pub fn uses(&self, value: &str) -> bool {
        self.options.contains(&value) || self.scratch.starts_with(value)
    }

    /// Replaces the default Intel IOMMU with `device`, or leaves the machine
    /// without one.
    pub fn iommu(self, device: Option<&'static str>) -> Self {
        Self {
            iommu: device,
            ..self
        }
    }

    pub fn sata(self) -> Self {
        Self {
            scratch: "ide-hd,drive=scratch,bus=sata.0,serial=adkos",
            ..self
        }
        .option("-device", "ahci,id=sata")
    }

    /// A modern virtio ESP, network card and other disk, whose DMA goes
    /// through the IOMMU.
    pub fn modern_virtio(self) -> Self {
        Self {
            virtio: Virtio::Modern,
            ..self
        }
    }

    /// A modern virtio ESP, network card and other disk whose DMA goes
    /// around the IOMMU: see [`Virtio::Bypassing`].
    pub fn bypassing_virtio(self) -> Self {
        Self {
            virtio: Virtio::Bypassing,
            ..self
        }
    }

    /// A virtio scratch disk, with the machine's virtio transport.
    pub fn virtio_disk(self) -> Self {
        Self {
            scratch: VIRTIO_SCRATCH,
            ..self
        }
    }

    /// An `NVMe` disk behind a PCI Express root port, which offers ACS.
    pub fn nvme_behind_a_root_port(self) -> Self {
        Self {
            scratch: "nvme,drive=scratch,serial=adkos,bus=rp1",
            ..self
        }
        .option("-device", ROOT_PORT)
    }

    /// A second PCI root bus with an empty root port.
    pub fn second_root(self) -> Self {
        self.option("-device", SECOND_ROOT)
            .option("-device", "pcie-root-port,id=rp2,chassis=2,bus=root2")
    }

    pub fn usb_storage(self) -> Self {
        Self {
            scratch: "usb-storage,drive=scratch,bus=usb.0,port=1.2",
            ..self
        }
        .option("-device", "qemu-xhci,id=usb")
        .option("-device", "usb-hub,bus=usb.0,port=1")
        .option("-device", "usb-kbd,bus=usb.0,port=1.1")
    }

    pub fn disk(&self) -> PathBuf {
        sibling(&self.esp, "scratch.img")
    }

    /// Where OVMF keeps its variables between boots.
    pub fn variables(&self) -> PathBuf {
        sibling(&self.esp, "ovmf-vars.fd")
    }

    /// Where swtpm keeps the TPM's state between boots.
    pub fn tpm_state(&self) -> PathBuf {
        sibling(&self.esp, "tpm")
    }

    /// Takes the TPM's storage away while the machine runs: from the next
    /// command that stores something on, the TPM answers each with an error,
    /// as a chip whose memory wore out.
    pub fn take_the_tpm_storage(&self) -> Result {
        Ok(fs::rename(self.tpm_state(), sibling(&self.esp, TAKEN_TPM))?)
    }

    /// Gives the storage of [`Self::take_the_tpm_storage`] back to the next boot.
    pub fn return_the_tpm_storage(&self) -> Result {
        Ok(fs::rename(sibling(&self.esp, TAKEN_TPM), self.tpm_state())?)
    }

    /// Attaches the disk image at `path`, with the serial number `target01`,
    /// as well as the disk the machine boots.
    pub fn other_disk(self, path: PathBuf) -> Self {
        Self {
            other_disk: Some((path, Attached::Virtio)),
            ..self
        }
    }

    /// Attaches the disk image at `path` as a USB stick, as well as the disk
    /// the machine boots.
    pub fn stick(self, path: PathBuf) -> Self {
        Self {
            other_disk: Some((path, Attached::Usb)),
            ..self
        }
    }

    /// Makes the scratch disk fail as `error` says.
    pub fn disk_error(self, error: DiskError) -> Self {
        Self {
            disk_error: Some(error),
            ..self
        }
    }

    /// Makes the scratch disk the one served on the UNIX socket `socket`.
    pub fn served_disk(self, socket: &Path) -> Self {
        Self {
            served_disk: Some(socket.to_owned()),
            ..self
        }
    }

    /// Sends the packets of its network through the one QEMU's `options` name.
    pub fn network_through(self, options: Vec<String>) -> Self {
        Self {
            network_through: options,
            ..self
        }
    }

    /// The scratch disk's `-drive` option: through `blkdebug` when it fails
    /// on purpose, with the rules in a file beside the disk.
    fn scratch_drive_option(&self) -> Result<String> {
        if let Some(socket) = &self.served_disk {
            return Ok(format!(
                "if=none,id=scratch,driver=raw,file.driver=nbd,file.server.type=unix,file.server.path={}",
                escape(socket)
            ));
        }
        let disk = escape(&self.scratch_drive()?);
        let Some(error) = self.disk_error else {
            return Ok(format!("if=none,id=scratch,format=raw,file={disk}"));
        };
        let rules = sibling(&self.esp, "disk-error.conf");
        fs::write(&rules, error.rules())?;
        Ok(format!(
            "if=none,id=scratch,driver=raw,file.driver=blkdebug,file.config={},file.image.filename={disk}",
            escape(&rules)
        ))
    }

    /// Boots from the scratch disk a previous boot left, instead of a new one;
    /// an installed disk first gets the ESP image of the ESP directory.
    pub fn kept_disk(self) -> Self {
        Self { kept: true, ..self }
    }

    /// Lets a reset restart the machine, for [`Session::reset`]. Any other
    /// machine ends on a reset, which is how a triple fault shows.
    pub fn restarts(self) -> Self {
        self.option("-action", "reboot=reset")
    }

    /// A FIFO TPM with SHA-256 and SHA-384 PCR banks.
    pub fn tpm(self) -> Self {
        Self {
            tpm: Some(Tpm::new("tpm-tis", "sha256,sha384")),
            ..self
        }
        .installed()
    }

    /// Boots OVMF's Secure Boot build with SMM (q35's, x86-64 only), and
    /// keeps the installed disk's ESP as the last boot left it, since the
    /// loader changes it. The machine gets 320 MiB, since some builds of that
    /// firmware keep over 100 MiB, and a KASAN kernel 25 MiB more.
    pub fn secure_boot(self) -> Self {
        Self {
            secure_boot: true,
            memory_mib: 320,
            ..self
        }
    }

    /// Boots the firmware whose code is at `code`.
    pub fn firmware(self, code: PathBuf) -> Self {
        Self {
            firmware: Some(code),
            ..self
        }
    }

    /// Has the TPM write every command of the boot to `log`, a new one each
    /// time.
    pub fn tpm_log(self, log: PathBuf) -> Self {
        Self {
            tpm_log: Some(log),
            ..self
        }
    }

    /// A CRB TPM with only the SHA-256 PCR bank, as many PC TPMs have.
    pub fn crb_tpm(self) -> Self {
        Self {
            tpm: Some(Tpm::new("tpm-crb", "sha256")),
            ..self
        }
        .installed()
    }

    /// A new TPM whose endorsement key `issuer` certifies, or nobody; by
    /// default the test CA does.
    pub fn certified_by(self, issuer: Option<Issuer>) -> Self {
        Self {
            tpm_issuer: issuer,
            ..self
        }
    }

    pub fn option(mut self, flag: &'static str, value: &'static str) -> Self {
        self.options.extend([flag, value]);
        self
    }

    pub fn interactive(self) -> Result {
        run(&mut self.command("mon:stdio", window())?)
    }

    pub fn boot(self) -> Result<Session> {
        let tpm = match self.tpm {
            Some(tpm) => Some(start_tpm(
                &self.esp,
                tpm.banks,
                self.tpm_issuer,
                self.tpm_log.as_deref(),
            )?),
            None => None,
        };
        let mut command = self.command("stdio", "none")?;
        let variables = self.variables();
        let start = FirmwareProgress {
            stored: fs::metadata(&variables)?.modified()?,
            written: Some(0),
            resets: RESETS_AT_START,
        };
        let (console, console_writer) = io::pipe()?;
        let monitor = socket(&self.esp, "monitor")?;
        let resets = reset_log(&monitor);
        let _ = fs::remove_file(&resets);
        let _ = fs::remove_file(&monitor);
        let mut child = command
            .args(["-d", "cpu_reset", "-D"])
            .arg(resets)
            .stdin(Stdio::piped())
            .stdout(console_writer.try_clone()?)
            .stderr(Stdio::piped())
            .spawn()?;
        let marks = Arc::new(Mutex::new(Some(console_writer)));
        wait_for_monitor(&mut child, &monitor)?;
        let (sender, lines) = mpsc::channel();
        forward(console, "", sender.clone(), None);
        if let Some(stderr) = child.stderr.take() {
            forward(stderr, "qemu: ", sender, Some(Arc::clone(&marks)));
        }
        Ok(Session {
            input: child.stdin.take(),
            marks,
            marked: 0,
            monitor,
            child,
            lines,
            transcript: Vec::new(),
            deadline: Instant::now() + BOOT_TIMEOUT,
            tpm,
            variables,
            firmware: Some(FirmwareWork::new(start)),
        })
    }

    /// The session's UART, and an SPCR table that names it as the console, as server
    /// firmware lists it: QEMU makes none on a PC, and the kernel finds its
    /// console only through one. A machine without ACPI gets none.
    fn console_args(&self, serial: &str) -> Result<Vec<String>> {
        let mut args = Vec::new();
        if self.console == SECOND_UART {
            args.extend(["-serial".to_owned(), "null".to_owned()]);
        }
        args.extend(["-serial".to_owned(), serial.to_owned()]);
        if !self.options.contains(&"acpi=off") {
            let path = sibling(&self.esp, "spcr.bin");
            fs::write(&path, spcr_body(self.console))?;
            args.extend([
                "-acpitable".to_owned(),
                format!("sig=SPCR,rev=2,data={}", escape(&path)),
            ]);
        }
        Ok(args)
    }

    /// The options, with QEMU's default CPU named when none is, and the CPU
    /// model adjusted under KVM, where the guest runs on the host's CPU,
    /// which speculates: see `cpu_for_kvm`.
    fn options_for_accelerator(&self) -> Vec<String> {
        let mut options: Vec<String> = self.options.iter().map(|&o| o.to_owned()).collect();
        if !self.options.contains(&"-cpu") {
            options.extend(["-cpu".to_owned(), "qemu64".to_owned()]);
        }
        if self.accelerator() == "kvm" {
            let controls = host_has_branch_controls();
            for pair in options.as_chunks_mut::<2>().0 {
                if pair[0] == "-cpu" {
                    pair[1] = cpu_for_kvm(&pair[1], controls);
                }
            }
        }
        options
    }

    /// The scratch disk to attach: the one a previous boot left, an
    /// installed one first refreshed from the ESP directory, or a new one.
    fn scratch_drive(&self) -> Result<PathBuf> {
        if !self.kept {
            return scratch_disk(&self.esp, self.installed);
        }
        if self.installed && !self.secure_boot {
            crate::slots::refresh_esp(&self.disk(), &self.esp)?;
        }
        Ok(self.disk())
    }

    /// The scratch disk's device, which an installed machine boots first.
    /// The boot order is given to the firmware, since its own boot entries
    /// name PCI slots, which move when another disk comes or goes.
    fn scratch_device(&self) -> String {
        let mut device = self.scratch.to_owned();
        if self.scratch == VIRTIO_SCRATCH {
            device = format!("{device},{}", self.virtio.properties());
        }
        if self.installed {
            device.push_str(",bootindex=1");
        }
        device
    }

    fn other_drive(&self) -> Vec<String> {
        let Some((path, attached)) = &self.other_disk else {
            return Vec::new();
        };
        let mut options = vec![
            "-drive".to_owned(),
            format!("if=none,id=other,format=raw,file={}", escape(path)),
        ];
        let devices = match attached {
            Attached::Usb => vec![
                "qemu-xhci,id=stick".to_owned(),
                "usb-storage,drive=other,bus=stick.0".to_owned(),
            ],
            Attached::Virtio => vec![format!(
                "virtio-blk-pci,drive=other,serial=target01,{}",
                self.virtio.properties()
            )],
        };
        options.extend(
            devices
                .into_iter()
                .flat_map(|device| ["-device".to_owned(), device]),
        );
        options
    }

    /// The ESP drive the firmware boots from first, unless the installed
    /// disk holds the ESP.
    fn esp_drive(&self) -> Result<Vec<String>> {
        if self.installed {
            return Ok(Vec::new());
        }
        let esp = escape(&esp_image(&self.esp)?);
        let transport = self.virtio.properties();
        Ok(vec![
            "-drive".to_owned(),
            format!("if=none,id=esp,format=raw,readonly=on,file={esp}"),
            "-device".to_owned(),
            format!("virtio-blk-pci,drive=esp,{transport},bootindex=0"),
        ])
    }

    /// The QEMU command line of this machine. QEMU picks the host ports it
    /// forwards to the guest's port 7 (`:0`), so that no two machines, and
    /// nothing else on the host, can take the same one;
    /// [`Session::echo_port`] and [`Session::stream_port`] ask it which.
    fn command(&self, serial: &str, display: &str) -> Result<Command> {
        let firmware = Firmware::locate()?;
        let code = if let Some(code) = &self.firmware {
            code.clone()
        } else if self.secure_boot {
            firmware
                .secure_code()
                .ok_or("OVMF's Secure Boot build not found: set ADKOS_OVMF_SECURE_CODE")?
        } else {
            firmware.code.clone()
        };
        let variables = self.variables();
        if !variables.exists() {
            fs::write(&variables, fs::read(&firmware.variables)?)?;
        }
        let mut command = Command::new("qemu-system-x86_64");
        command
            .args([
                "-machine",
                "q35",
                "-accel",
                self.accelerator(),
                "-smp",
                &self.cpus.to_string(),
            ])
            .args(["-m", &format!("{}M", self.memory_mib)])
            .args([
                "-nodefaults",
                "-no-reboot",
                "-display",
                display,
                "-vga",
                "std",
            ])
            .args([
                "-monitor",
                &format!(
                    "unix:{},server=on,wait=off",
                    escape(&socket(&self.esp, "monitor")?)
                ),
            ])
            .args([
                "-drive",
                &format!("if=pflash,format=raw,readonly=on,file={}", escape(&code)),
            ])
            .args([
                "-drive",
                &format!("if=pflash,format=raw,file={}", escape(&variables)),
            ])
            .args(if self.secure_boot {
                vec![
                    "-machine",
                    "smm=on",
                    "-global",
                    "driver=cfi.pflash01,property=secure,value=on",
                ]
            } else {
                Vec::new()
            })
            .args(self.esp_drive()?)
            .args(self.other_drive())
            .args([
                "-netdev",
                "user,id=net,hostfwd=udp:127.0.0.1:0-:7,hostfwd=tcp:127.0.0.1:0-:7",
                "-device",
                &format!(
                    "virtio-net-pci,netdev=net,{},romfile=",
                    self.virtio.properties()
                ),
            ])
            .args(&self.network_through)
            .args(self.iommu.map_or(Vec::new(), |device| {
                vec!["-machine", "kernel-irqchip=split", "-device", device]
            }))
            .args(self.options_for_accelerator())
            .args(self.console_args(serial)?)
            .args(if let Some(Tpm { device, .. }) = self.tpm {
                vec![
                    "-chardev".to_owned(),
                    format!(
                        "socket,id=tpm,path={}",
                        escape(&socket(&self.esp, "tpm.sock")?)
                    ),
                    "-tpmdev".to_owned(),
                    "emulator,id=tpm0,chardev=tpm".to_owned(),
                    "-device".to_owned(),
                    format!("{device},tpmdev=tpm0"),
                ]
            } else {
                Vec::new()
            })
            .args([
                "-drive".to_owned(),
                self.scratch_drive_option()?,
                "-device".to_owned(),
                self.scratch_device(),
            ]);
        Ok(command)
    }
}

/// What a disk refuses with an input/output error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The reads that touch this sector, or all of them.
    Read(Option<u64>),
    /// The writes that touch this sector, or all of them.
    Write(Option<u64>),
    /// The flush of this number, from 1, and those after it.
    Flush(u32),
}

/// An error a disk returns: once, as a disk that recovers on a retry, or every
/// time, as a bad sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskError {
    pub refused: Refused,
    pub once: bool,
}

impl DiskError {
    /// The `blkdebug` rules that make the error. Those of a flush count the
    /// flushes before it in its states, which start at 1.
    fn rules(self) -> String {
        let once = if self.once { "on" } else { "off" };
        let (operation, sector) = match self.refused {
            Refused::Read(sector) => ("read", sector),
            Refused::Write(sector) => ("write", sector),
            Refused::Flush(number) => {
                let counts = (1..number).map(|state| {
                    let after = state + 1;
                    format!(
                        "[set-state]\nevent = \"flush_to_disk\"\nstate = \"{state}\"\nnew_state = \"{after}\"\n"
                    )
                });
                let fails = format!(
                    "[inject-error]\nevent = \"flush_to_disk\"\niotype = \"flush\"\nstate = \"{number}\"\nerrno = \"5\"\nonce = \"{once}\"\n"
                );
                return counts.chain([fails]).collect();
            }
        };
        let sector = sector.map_or_else(String::new, |sector| format!("sector = \"{sector}\"\n"));
        format!(
            "[inject-error]\nevent = \"none\"\niotype = \"{operation}\"\n{sector}errno = \"5\"\nonce = \"{once}\"\n"
        )
    }
}

/// Starts swtpm on the TPM state the machine kept, or on a new TPM with
/// `banks` allocated. It writes its commands to `log`, if there is one.
fn start_tpm(esp: &Path, banks: &str, issuer: Option<Issuer>, log: Option<&Path>) -> Result<Child> {
    let state = sibling(esp, "tpm");
    let socket = socket(esp, "tpm.sock")?;
    if !state.exists() {
        fs::create_dir_all(&state)?;
        run(Command::new("swtpm_setup")
            .args(["--tpm2", "--pcr-banks", banks, "--tpmstate"])
            .arg(&state)
            .stdout(Stdio::null()))?;
        if let Some(issuer) = issuer {
            crate::ek::certify_tpm(esp, issuer)?;
        }
    }
    let _ = fs::remove_file(&socket);
    let child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--terminate", "--tpmstate"])
        .arg(format!("dir={}", state.display()))
        .arg("--ctrl")
        .arg(format!("type=unixio,path={}", socket.display()))
        .args(log.map(|log| format!("--log=file={},level=20,truncate", log.display())))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + TPM_TIMEOUT;
    while !socket.exists() {
        if Instant::now() >= deadline {
            return Err("swtpm did not open its socket".into());
        }
        thread::sleep(SCREEN_POLL);
    }
    Ok(child)
}

/// Sends `command` to the TPM a machine booting `esp` kept, as another
/// system on that machine could: through a swtpm of its own that starts the
/// TPM, then shuts it down in order. Answers the TPM's response.
pub fn tpm_command(esp: &Path, command: &[u8]) -> Result<Vec<u8>> {
    const SHUTDOWN: [u8; 12] = [0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x45, 0, 0];
    let socket = socket(esp, "tpm-host.sock")?;
    let _ = fs::remove_file(&socket);
    let mut child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
        .arg("--tpmstate")
        .arg(format!("dir={}", sibling(esp, "tpm").display()))
        .arg("--server")
        .arg(format!("type=unixio,path={}", socket.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let answered = connect(&socket).and_then(|mut stream| {
        let answer = exchange(&mut stream, command)?;
        exchange(&mut stream, &SHUTDOWN)?;
        Ok(answer)
    });
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(&socket);
    answered
}

/// A connection to the UNIX socket at `path` once it opens.
fn connect(path: &Path) -> Result<UnixStream> {
    let deadline = Instant::now() + TPM_TIMEOUT;
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => return Ok(stream),
            Err(_) if Instant::now() < deadline => thread::sleep(SCREEN_POLL),
            Err(error) => return Err(error.into()),
        }
    }
}

/// Sends one TPM command on `stream` and reads the whole response its
/// header sizes.
fn exchange(stream: &mut UnixStream, command: &[u8]) -> Result<Vec<u8>> {
    stream.write_all(command)?;
    let mut answer = vec![0; 10];
    stream.read_exact(&mut answer)?;
    let len = be::u32([answer[2], answer[3], answer[4], answer[5]]);
    answer.resize(usize::try_from(len)?.max(10), 0);
    stream.read_exact(&mut answer[10..])?;
    Ok(answer)
}

/// The host port QEMU forwards to the guest over `protocol` (`UDP` or
/// `TCP`), from the monitor's answer to `info usernet`: the fourth word of
/// the line of the forward to the guest's port 7.
fn forwarded_port(usernet: &str, protocol: &str) -> Option<u16> {
    let forward = format!("{protocol}[HOST_FORWARD]");
    usernet
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|words| words.first() == Some(&forward.as_str()) && words.get(5) == Some(&"7"))
        .and_then(|words| words.get(3)?.parse().ok())
}

/// A `qemu64` model gets IBRS and IBPB (`spec-ctrl`) and VERW that clears
/// buffers (`md-clear`), without which the kernel runs no programs. On a
/// host whose own hypervisor gives it none, the guest cannot be protected,
/// so it reports QEMU's emulator signature instead (a Hyper-V vendor id),
/// and the kernel, which trusts its hypervisor, runs it as it runs TCG. A
/// model that removes the controls or the hypervisor bit is left as it is.
fn cpu_for_kvm(model: &str, host_has_controls: bool) -> String {
    let model = &without_svm(model);
    if model.contains("-spec-ctrl") || model.contains("-hypervisor") {
        model.to_owned()
    } else if !host_has_controls {
        format!("{model},hv-relaxed,hv-vendor-id=TCGTCGTCGTCG")
    } else if model.starts_with("qemu64") {
        format!("{model},+spec-ctrl,+md-clear")
    } else {
        model.to_owned()
    }
}

/// `qemu64` asks for AMD's SVM, which KVM gives only on an AMD host with
/// nested virtualization; elsewhere QEMU warns and the scenarios that look
/// for warnings cannot run. The kernel does not use SVM.
fn without_svm(model: &str) -> String {
    if model.starts_with("qemu64") {
        format!("{model},-svm")
    } else {
        model.to_owned()
    }
}

fn host_has_branch_controls() -> bool {
    fs::read_to_string("/proc/cpuinfo").is_ok_and(|info| {
        info.lines()
            .find(|line| line.starts_with("flags"))
            .is_some_and(|flags| flags.split_whitespace().any(|flag| flag == "ibpb"))
    })
}

/// Whether QEMU runs the guest's CPUs on the host's, with KVM, instead of
/// emulating them.
pub fn has_kvm() -> bool {
    accelerator() == "kvm"
}

fn accelerator() -> &'static str {
    if Path::new("/dev/kvm").exists() {
        "kvm"
    } else {
        "tcg"
    }
}

/// The display of an interactive run: a window with the screen when there
/// is a desktop to open it on, nothing otherwise.
fn window() -> &'static str {
    let desktop = cfg!(target_os = "macos")
        || env::var_os("DISPLAY").is_some()
        || env::var_os("WAYLAND_DISPLAY").is_some();
    if desktop { "default" } else { "none" }
}

/// Writes the FAT32 image of the directory `esp`, which the firmware boots
/// from, and returns its path. Only blocks holding data are written, so the
/// image takes little room on the host.
pub fn esp_image(esp: &Path) -> Result<PathBuf> {
    let path = sibling(esp, "esp.img");
    crate::slots::write_sparse(&path, &crate::fat::image(esp, 0)?)?;
    Ok(path)
}

pub fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    name.into()
}

/// A UNIX socket path for the machine booting `esp`. Socket paths must fit
/// in `sun_path` (108 bytes), which a deep or spaced checkout overruns, so
/// they live in a private directory under the temporary one, named after
/// the user that owns `esp`, under a name derived from `esp`.
pub fn socket(esp: &Path, suffix: &str) -> Result<PathBuf> {
    let owner = fs::metadata(esp)?.uid();
    let directory = env::temp_dir().join(format!("adkos-{owner}"));
    match fs::DirBuilder::new().mode(0o700).create(&directory) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(error.into());
        }
        _ => {}
    }
    let found = fs::symlink_metadata(&directory)?;
    if !found.is_dir() || found.uid() != owner || found.mode() & 0o077 != 0 {
        return Err(format!("{} is not a private directory", directory.display()).into());
    }
    let mut hasher = DefaultHasher::new();
    esp.hash(&mut hasher);
    Ok(directory.join(format!("{:016x}.{suffix}", hasher.finish())))
}

/// What the QEMU monitor writes up to its next prompt, failing if it stops
/// for longer than `MONITOR_TIMEOUT` or closes first.
fn read_to_prompt(monitor: &mut UnixStream) -> Result<String> {
    const PROMPT: &[u8] = b"(qemu) ";
    let mut reply = Vec::new();
    let mut chunk = [0; 1 << 14];
    while !reply.ends_with(PROMPT) {
        let read = monitor.read(&mut chunk)?;
        if read == 0 {
            return Err("the QEMU monitor closed before its prompt".into());
        }
        reply.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
    Ok(String::from_utf8_lossy(&reply).into_owned())
}

/// Waits until the QEMU `child` listens on its monitor's socket, so that a
/// command sent the moment after it starts finds it. Fails with what QEMU
/// wrote if it ends first.
fn wait_for_monitor(child: &mut Child, monitor: &Path) -> Result {
    let end = Instant::now() + MONITOR_TIMEOUT;
    while UnixStream::connect(monitor).is_err() {
        if let Some(status) = child.try_wait()? {
            let mut said = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut said);
            }
            return Err(format!("QEMU ended before its monitor listened: {status}\n{said}").into());
        }
        if Instant::now() >= end {
            return Err("QEMU did not listen on its monitor in time".into());
        }
        thread::sleep(SOCKET_POLL);
    }
    Ok(())
}

/// Quotes a path as one HMP monitor argument, spaces included.
fn monitor_argument(path: &Path) -> String {
    let text = path.display().to_string();
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn escape(path: &Path) -> String {
    path.display().to_string().replace(',', ",,")
}

/// Moves the lines from `lines` into `transcript` until the line `mark`, which it drops with the
/// empty line a mark ends when nothing was cut short before it.
fn read_to_mark(
    lines: &Receiver<String>,
    mark: &str,
    deadline: Instant,
    transcript: &mut Vec<String>,
) -> std::result::Result<(), RecvTimeoutError> {
    loop {
        let line = lines.recv_timeout(deadline.saturating_duration_since(Instant::now()))?;
        if line == mark {
            return Ok(());
        }
        if !line.is_empty() {
            transcript.push(line);
        }
    }
}

/// The writing end of the pipe that carries a machine's console, which xtask holds beside
/// QEMU: what is written through it lands behind everything QEMU wrote before. It is dropped
/// once QEMU's standard error closes, as QEMU ends, so that the console's reader still sees
/// the pipe end.
type ConsoleMarks = Arc<Mutex<Option<PipeWriter>>>;

/// Sends each line of `stream` to `lines`, after `prefix`; once the stream ends, drops the
/// writer `closes` holds, if any.
fn forward(
    stream: impl Read + Send + 'static,
    prefix: &'static str,
    lines: Sender<String>,
    closes: Option<ConsoleMarks>,
) {
    thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let mut buffer = Vec::new();
        while reader
            .read_until(b'\n', &mut buffer)
            .is_ok_and(|read| read > 0)
        {
            let line = printable(&String::from_utf8_lossy(&buffer));
            if lines.send(format!("{prefix}{line}")).is_err() {
                break;
            }
            buffer.clear();
        }
        if let Some(marks) = closes {
            marks.lock().unwrap_or_else(PoisonError::into_inner).take();
        }
    });
}

#[must_use]
pub fn version() -> Option<(u32, u32)> {
    let output = Command::new("qemu-system-x86_64")
        .arg("--version")
        .output()
        .ok()?;
    parse_version(&String::from_utf8_lossy(&output.stdout))
}

fn parse_version(text: &str) -> Option<(u32, u32)> {
    let mut numbers = text
        .split_whitespace()
        .nth(3)?
        .split('.')
        .map(|part| part.parse().ok());
    Some((numbers.next()??, numbers.next()??))
}

/// Where the installed firmware's code is.
pub fn firmware_code() -> Result<PathBuf> {
    Firmware::locate().map(|firmware| firmware.code)
}

/// Whether OVMF's Secure Boot build is installed.
#[must_use]
pub fn has_secure_boot_firmware() -> bool {
    Firmware::locate().is_ok_and(|firmware| firmware.secure_code().is_some())
}

/// Sends the signal `name`, as `kill` spells it, to process `id`.
fn signal(name: &str, id: u32) -> Result {
    if Command::new("kill")
        .args([name, &id.to_string()])
        .status()?
        .success()
    {
        Ok(())
    } else {
        Err(format!("kill {name} {id} failed").into())
    }
}

/// Whether swtpm and `swtpm_setup`, which allocates its PCR banks, can be
/// run. Their exit code says nothing: `swtpm_setup --version` exits with 1
/// in its 0.7 releases.
#[must_use]
pub fn has_tpm() -> bool {
    ["swtpm", "swtpm_setup"].iter().all(|program| {
        Command::new(program)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    })
}

pub fn printable(raw: &str) -> String {
    let mut text = String::with_capacity(raw.len());
    let mut characters = raw.chars();
    while let Some(character) = characters.next() {
        match character {
            '\u{1b}' => {
                if characters.next() == Some('[') {
                    characters.by_ref().find(char::is_ascii_alphabetic);
                }
            }
            character if character.is_control() => {}
            character => text.push(character),
        }
    }
    text
}

#[derive(Debug, PartialEq, Eq)]
pub struct Screen {
    width: usize,
    pixels: Vec<u8>,
}

impl Screen {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut fields = bytes.splitn(5, u8::is_ascii_whitespace);
        let mut number = || {
            std::str::from_utf8(fields.next()?)
                .ok()?
                .parse::<usize>()
                .ok()
        };
        if bytes.get(..2)? != b"P6" {
            return None;
        }
        let _ = number();
        let (width, height, depth) = (number()?, number()?, number()?);
        let pixels = fields.next()?.to_vec();
        (depth == 255 && pixels.len() == width * height * 3).then_some(Self { width, pixels })
    }

    /// The width and height in pixels.
    pub fn size(&self) -> (usize, usize) {
        let row = (self.width * 3).max(1);
        (self.width, self.pixels.len() / row)
    }

    /// The color of pixel `x`, `y` as `0xRRGGBB`, if the screen has it.
    pub fn rgb(&self, x: usize, y: usize) -> Option<u32> {
        let start = (y * self.width + x) * 3;
        let pixel = self.pixels.get(start..start + 3)?;
        Some(
            pixel
                .iter()
                .fold(0, |rgb, &channel| rgb << 8 | u32::from(channel)),
        )
    }
}

#[derive(Debug)]
pub struct Session {
    child: Child,
    input: Option<ChildStdin>,
    /// The console's pipe, held beside QEMU so that [`Session::drain`] can mark a place in it.
    marks: ConsoleMarks,
    /// How many marks [`Session::drain`] has written.
    marked: u32,
    monitor: PathBuf,
    lines: Receiver<String>,
    transcript: Vec<String>,
    deadline: Instant,
    tpm: Option<Child>,
    variables: PathBuf,
    /// `None` once the firmware started adkos's loader.
    firmware: Option<FirmwareWork>,
}

/// What a machine has done so far while its firmware runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FirmwareProgress {
    /// When the variable store last changed.
    stored: SystemTime,
    /// How many bytes QEMU has written, to that store and everywhere else;
    /// `None` on a host that does not count them (only Linux does).
    written: Option<u64>,
    /// How often the first CPU was reset.
    resets: usize,
}

/// The firmware's part of a boot, apart from the time adkos's loader and
/// kernel get. It is measured by what the machine does, not by the clock: a
/// busy host makes the same work take minutes more.
#[derive(Debug)]
struct FirmwareWork {
    start: FirmwareProgress,
    last_look: FirmwareProgress,
}

impl FirmwareWork {
    fn new(start: FirmwareProgress) -> Self {
        Self {
            start,
            last_look: start,
        }
    }

    /// Whether a wait that ran out goes on: the store changed since the last
    /// look, the machine was not reset since the start, and QEMU wrote no
    /// more than a firmware that ends makes it write.
    fn goes_on(&mut self, now: FirmwareProgress) -> bool {
        let advanced = now.stored != self.last_look.stored;
        self.last_look = now;
        advanced
            && now.resets <= self.start.resets
            && self
                .written()
                .is_some_and(|bytes| bytes <= FIRMWARE_MOST_WRITTEN)
    }

    /// How much QEMU wrote from the start to the last look.
    fn written(&self) -> Option<u64> {
        Some(self.last_look.written?.saturating_sub(self.start.written?))
    }
}

impl Session {
    pub fn expect(&mut self, pattern: &str) -> Result<String> {
        loop {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(remaining) {
                Ok(line) => {
                    if self.firmware.is_some() && starts_adkos(&line) {
                        self.firmware = None;
                        self.deadline = self.deadline.max(Instant::now() + BOOT_TIMEOUT);
                    }
                    self.transcript.push(line.clone());
                    if line.contains(pattern) {
                        note_left(self.deadline.saturating_duration_since(Instant::now()));
                        return Ok(line);
                    }
                }
                Err(RecvTimeoutError::Timeout) if self.hold_for_firmware() => {}
                Err(RecvTimeoutError::Timeout) => {
                    note_left(Duration::ZERO);
                    let state = self.state();
                    return Err(self.failure(pattern, &format!("timed out ({state})")));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let reason = self.exit_reason();
                    return Err(self.failure(pattern, &reason));
                }
            }
        }
    }

    /// The next line that holds `pattern`, if it comes within `limit`.
    pub fn expect_within(&mut self, limit: Duration, pattern: &str) -> Result<Option<String>> {
        let end = Instant::now() + limit;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.transcript.push(line.clone());
                    if line.contains(pattern) {
                        return Ok(Some(line));
                    }
                }
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => {
                    let reason = self.exit_reason();
                    return Err(self.failure(pattern, &reason));
                }
            }
        }
    }

    /// Resets the machine as its reset button does and forgets what it wrote
    /// until then, so that every later check reads the new boot only. Fails if
    /// the boot it interrupts had already gone wrong. The machine must be one
    /// that [`Machine::restarts`].
    ///
    /// The machine is stopped and reset before its console is drained, so the
    /// old boot writes nothing after the mark: QEMU drops a character it still
    /// held when it resets the UART.
    pub fn reset(&mut self) -> Result {
        self.monitor("stop")
            .map_err(|error| self.failure("the stop", &error.to_string()))?;
        let resets = self.first_cpu_resets();
        self.monitor("system_reset")
            .map_err(|error| self.failure("the reset", &error.to_string()))?;
        self.wait_for_reset(resets)?;
        self.drain()?;
        self.reject("panic")?;
        self.reject("exception")?;
        note_boot_times(&self.transcript);
        self.transcript.clear();
        self.firmware = Some(FirmwareWork::new(self.firmware_progress()?));
        self.monitor("cont")
            .map_err(|error| self.failure("the restart", &error.to_string()))?;
        self.deadline = Instant::now() + BOOT_TIMEOUT;
        Ok(())
    }

    fn firmware_progress(&self) -> Result<FirmwareProgress> {
        let counters = fs::read_to_string(format!("/proc/{}/io", self.child.id()));
        Ok(FirmwareProgress {
            stored: fs::metadata(&self.variables)?.modified()?,
            written: counters.ok().as_deref().and_then(written_bytes),
            resets: self.first_cpu_resets(),
        })
    }

    /// Waits until the firmware changes its variable store and then lets the
    /// boot's time run out, as a busy host does: the next wait fails unless
    /// it goes on for the firmware or the loader already printed. Does
    /// nothing on a host that does not count what QEMU writes, where no wait
    /// goes on.
    pub fn run_out_of_time_in_the_firmware(&mut self) -> Result {
        let Some(start) = self.firmware.as_ref().map(|work| work.start.stored) else {
            return Ok(());
        };
        loop {
            let now = self.firmware_progress()?;
            if now.written.is_none() {
                return Ok(());
            }
            if now.stored != start || Instant::now() >= self.deadline {
                break;
            }
            thread::sleep(RESET_POLL);
        }
        self.deadline = Instant::now();
        Ok(())
    }

    /// Starts the boot's time again when a wait runs out while the firmware
    /// rewrites its variable store, and says whether it did. After a reset in
    /// the middle of a variable write, OVMF rewrites its whole store one byte
    /// at a time, and each byte costs QEMU's emulated flash a switch of its
    /// memory map: on a busy host that takes minutes, which is not adkos's
    /// time. A firmware that left its store as it was since the last look,
    /// reset the machine or made QEMU write more than
    /// [`FIRMWARE_MOST_WRITTEN`] fails the wait, and so does anything once
    /// adkos's loader started.
    fn hold_for_firmware(&mut self) -> bool {
        let now = self.firmware_progress();
        let goes_on = self
            .firmware
            .as_mut()
            .zip(now.ok())
            .is_some_and(|(work, now)| work.goes_on(now));
        if goes_on {
            self.deadline = Instant::now() + BOOT_TIMEOUT;
        }
        goes_on
    }

    /// Lets the running machine write until it stays quiet for [`QUIET`], then stops it and
    /// reads every line it wrote ([`Session::drain`]), so none still on its way is missed.
    pub fn settle(&mut self) -> Result {
        while Instant::now() < self.deadline
            && let Ok(line) = self.lines.recv_timeout(QUIET)
        {
            self.transcript.push(line);
        }
        self.monitor("stop")
            .map_err(|error| self.failure("the stop", &error.to_string()))?;
        self.drain()
    }

    /// Reads the lines a stopped machine wrote into the transcript, however
    /// late the host delivers them: writes a mark into the console's pipe,
    /// behind all QEMU wrote, and reads up to it. A line the stop cut short
    /// ends at the mark, and empty lines are left out. Only a character the
    /// UART still held, when the host's pipe was full, may come after the
    /// mark; a reset drops it.
    pub fn drain(&mut self) -> Result {
        self.marked += 1;
        let mark = format!("xtask: console mark {}", self.marked);
        let end = Instant::now() + MONITOR_TIMEOUT;
        self.write_mark(&mark, end)
            .map_err(|error| self.failure(&mark, &error.to_string()))?;
        read_to_mark(&self.lines, &mark, end, &mut self.transcript)
            .map_err(|error| self.failure(&mark, &error.to_string()))
    }

    /// Writes `mark` on a line of its own into the console's pipe, in one write so that nothing
    /// QEMU writes lands inside it. QEMU makes the pipe non-blocking, so a full pipe is waited
    /// for until `end`.
    fn write_mark(&self, mark: &str, end: Instant) -> io::Result<()> {
        let line = format!("\n{mark}\n");
        loop {
            let written = match self
                .marks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_mut()
            {
                Some(pipe) => pipe.write(line.as_bytes()),
                None => return Err(io::Error::other("QEMU has ended")),
            };
            match written {
                Ok(count) if count == line.len() => return Ok(()),
                Ok(_) => return Err(io::Error::other("the mark was cut short")),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                    thread::sleep(RESET_POLL);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Waits until QEMU's log shows the first CPU reset more than `before` times; fails with
    /// why QEMU ended if it ends first.
    fn wait_for_reset(&mut self, before: usize) -> Result {
        let end = Instant::now() + MONITOR_TIMEOUT;
        while self.first_cpu_resets() <= before {
            if self.child.try_wait()?.is_some() {
                let reason = self.exit_reason();
                return Err(self.failure("the reset", &reason));
            }
            if Instant::now() >= end {
                return Err(self.failure("the reset", "no CPU reset in QEMU's log"));
            }
            thread::sleep(RESET_POLL);
        }
        Ok(())
    }

    /// Gives the session `more` time, for a long run of steps.
    pub fn allow(&mut self, more: Duration) {
        self.deadline += more;
    }

    pub fn sees(&mut self, pattern: &str) -> Result<String> {
        match self.saw(pattern) {
            Some(line) => Ok(line.clone()),
            None => self.expect(pattern),
        }
    }

    pub fn type_serial(&mut self, text: &str) -> Result {
        let input = self.input.as_mut().ok_or("QEMU has no serial input")?;
        input.write_all(text.as_bytes())?;
        input.flush()?;
        Ok(())
    }

    /// Presses the keys that print `text` on a US keyboard, or on a Spanish one
    /// for the signs that only it has.
    pub fn press_keys(&self, text: &str) -> Result {
        let mut monitor = UnixStream::connect(&self.monitor)?;
        monitor.set_read_timeout(Some(Duration::from_secs(1)))?;
        for key in text.chars() {
            let name = match key {
                '\n' => "ret",
                ' ' => "spc",
                '/' => "slash",
                '|' => "shift-backslash",
                '>' => "shift-dot",
                '=' => "equal",
                '\t' => "tab",
                '*' => "kp_multiply",
                '+' => "kp_add",
                '<' => "less",
                '\x03' => "ctrl-c",
                'ñ' => "semicolon",
                '´' => "apostrophe",
                '@' => "alt_r-2",
                key => &key.to_string(),
            };
            if name.starts_with("shift-") || name.starts_with("alt_r-") {
                writeln!(monitor, "sendkey {name} {SHIFT_HOLD_MS}")?;
                thread::sleep(Duration::from_millis(SHIFT_HOLD_MS * 4));
            } else {
                writeln!(monitor, "sendkey {name}")?;
                thread::sleep(Duration::from_millis(KEY_GAP_MS));
            }
        }
        let mut reply = Vec::new();
        let _ = monitor.read_to_end(&mut reply);
        Ok(())
    }

    /// The reply of the QEMU monitor to `command`, which never reaches the
    /// guest's console. The registers are read only through
    /// [`Self::registers`], since what it prints of them depends on the host.
    pub fn monitor(&self, command: &str) -> Result<String> {
        if registers::asks(command) {
            return Err("read the registers through `registers`".into());
        }
        self.monitor_within(command, MONITOR_TIMEOUT)
    }

    /// The registers of every CPU.
    pub fn registers(&self) -> Result<Registers> {
        self.monitor_within(registers::ASK_EVERY_CPU, MONITOR_TIMEOUT)
            .map(Registers::new)
    }

    pub fn registers_of_first_cpu(&self) -> Result<Registers> {
        self.monitor_within(registers::ASK_FIRST_CPU, MONITOR_TIMEOUT)
            .map(Registers::new)
    }

    /// As [`Self::monitor`], waiting at most `patience` for each read.
    fn monitor_within(&self, command: &str, patience: Duration) -> Result<String> {
        let mut monitor = UnixStream::connect(&self.monitor)?;
        monitor.set_read_timeout(Some(patience))?;
        read_to_prompt(&mut monitor)?;
        writeln!(monitor, "{command}")?;
        read_to_prompt(&mut monitor)
    }

    /// Takes the disk of [`Machine::nvme_behind_a_root_port`] out with no
    /// warning to the system: turns the power of its slot off, in the Slot
    /// Control register of its root port, through the I/O ports, which the
    /// system leaves alone. QEMU still lists the disk, but it answers nothing.
    pub fn pull_the_disk(&self) -> Result {
        const SLOT_CONTROL: u32 = 0x8000_0000 | 0x1c << 11 | 0x6c;
        const POWER_AND_ITS_LIGHT_OFF: u32 = 0x700;
        self.monitor(&format!("o /w 0xcf8 {SLOT_CONTROL:#x}"))?;
        self.monitor(&format!("o /h 0xcfc {POWER_AND_ITS_LIGHT_OFF:#x}"))?;
        if !self.monitor("i /h 0xcfc")?.contains("= 0x0700") {
            return Err("the slot of the disk kept its power".into());
        }
        Ok(())
    }

    /// Stops QEMU for `pause`, as a busy host does when it runs other work
    /// instead; the machine's counters keep counting the host's time.
    pub fn freeze(&self, pause: Duration) -> Result {
        let stopped = signal("-STOP", self.child.id());
        if stopped.is_ok() {
            thread::sleep(pause);
        }
        let continued = signal("-CONT", self.child.id());
        stopped.and(continued)
    }

    /// Moves every thread of QEMU to one host core and starts `loops` busy
    /// loops beside it there, as a host busy with other work does: the
    /// machine waits for the core, while its clocks count the host's time.
    /// The loops end when the returned guard is dropped, or after
    /// `CROWD_LONGEST` if `xtask` is killed first.
    pub fn crowd(&self, loops: usize) -> Result<Crowd> {
        let core = first_allowed_core()?;
        let pinned = Command::new("taskset")
            .args(["-a", "-p", "-c", &core, &self.child.id().to_string()])
            .stdout(Stdio::null())
            .status()?;
        if !pinned.success() {
            return Err(format!("taskset could not move QEMU to core {core}").into());
        }
        let mut crowd = Crowd(Vec::new());
        for _ in 0..loops {
            let spinner = Command::new("taskset")
                .args([
                    "-c",
                    &core,
                    "timeout",
                    CROWD_LONGEST,
                    "sh",
                    "-c",
                    "while :; do :; done",
                ])
                .spawn()?;
            crowd.0.push(spinner);
        }
        Ok(crowd)
    }

    /// Breaks the machine's TPM: swtpm is killed, the machine runs on, and
    /// QEMU fails every later TPM command.
    pub fn pull_the_tpm(&mut self) -> Result {
        let tpm = self.tpm.as_mut().ok_or("the machine has no TPM")?;
        tpm.kill()?;
        tpm.wait()?;
        Ok(())
    }

    /// Stops the machine's TPM from answering: swtpm is suspended, so QEMU
    /// takes the next TPM command and never completes it. A command sent
    /// after that one would hang QEMU, which asks swtpm to cancel it.
    pub fn silence_the_tpm(&self) -> Result {
        let tpm = self.tpm.as_ref().ok_or("the machine has no TPM")?;
        signal("-STOP", tpm.id())
    }

    /// The host port whose datagrams reach the guest's UDP port 7.
    pub fn echo_port(&self) -> Result<u16> {
        self.forwarded_port("UDP")
    }

    /// The host port whose connections reach the guest's TCP port 7.
    pub fn stream_port(&self) -> Result<u16> {
        self.forwarded_port("TCP")
    }

    fn forwarded_port(&self, protocol: &str) -> Result<u16> {
        let usernet = self.monitor("info usernet")?;
        forwarded_port(&usernet, protocol)
            .ok_or_else(|| format!("QEMU forwards no {protocol} port: {usernet}").into())
    }

    /// The guest's physical memory, as an ELF core that QEMU's
    /// `dump-guest-memory` writes and returns from once complete.
    pub fn memory(&self) -> Result<Vec<u8>> {
        let path = self.monitor.with_extension("memory");
        let _ = fs::remove_file(&path);
        let reply = self.monitor(&format!("dump-guest-memory {}", monitor_argument(&path)))?;
        let memory = fs::read(&path);
        let _ = fs::remove_file(&path);
        memory.map_err(|error| format!("no memory dump ({error}): {reply}").into())
    }

    /// The 64-bit words of the guest's physical memory at `address`.
    pub fn words(&self, address: u64, count: usize) -> Result<Vec<u64>> {
        let reply = self.monitor(&format!("xp /{count}gx {address:#x}"))?;
        let words: Vec<u64> = reply
            .split_whitespace()
            .filter_map(|word| word.strip_prefix("0x"))
            .filter_map(|word| u64::from_str_radix(word, 16).ok())
            .collect();
        if words.len() == count {
            Ok(words)
        } else {
            Err(format!("the monitor did not show {count} words: {reply}").into())
        }
    }

    pub fn screen(&self) -> Result<Screen> {
        let path = self.monitor.with_extension("ppm");
        let _ = fs::remove_file(&path);
        let mut monitor = UnixStream::connect(&self.monitor)?;
        writeln!(monitor, "screendump {}", monitor_argument(&path))?;
        let deadline = Instant::now() + SCREEN_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(screen) = fs::read(&path).ok().and_then(|bytes| Screen::parse(&bytes)) {
                return Ok(screen);
            }
            thread::sleep(SCREEN_POLL);
        }
        Err(format!("no screen dump at {}", path.display()).into())
    }

    /// Every line seen so far after the first that contains `pattern`.
    pub fn after(&self, pattern: &str) -> &[String] {
        let first = self
            .transcript
            .iter()
            .position(|line| line.contains(pattern));
        first.map_or(&[], |first| &self.transcript[first + 1..])
    }

    pub fn saw(&self, pattern: &str) -> Option<&String> {
        self.transcript.iter().find(|line| line.contains(pattern))
    }

    /// Every line seen so far that contains `pattern`, in order.
    pub fn saw_all<'a>(&'a self, pattern: &'a str) -> impl Iterator<Item = &'a String> {
        self.transcript
            .iter()
            .filter(move |line| line.contains(pattern))
    }

    pub fn reject(&self, pattern: &str) -> Result {
        match self.saw(pattern) {
            Some(line) => Err(format!("unexpected output {line:?}\n{}", self.log()).into()),
            None => Ok(()),
        }
    }

    /// What the machine was doing when a wait for its output ran out: whether
    /// QEMU runs it, where its first CPU was, twice one second apart (one
    /// place twice is a hang, two a loop or slow progress), and how often that
    /// CPU was reset, which QEMU does twice as it starts; a machine silent
    /// after a reset that keeps resetting crashes before it prints. While the
    /// loader's first line has not come, also how much QEMU wrote until then:
    /// hundreds of MiB mean that the firmware rewrote its variable store.
    fn state(&self) -> String {
        let resets = self.first_cpu_resets();
        let written = self.firmware.as_ref().and_then(FirmwareWork::written);
        let firmware = written.map_or_else(String::new, |bytes| {
            format!(", QEMU wrote {} KiB before the loader", bytes / 1024)
        });
        let described = self.status().and_then(|status| {
            let before = self.instruction_pointer()?;
            thread::sleep(STATE_GAP);
            let after = self.instruction_pointer()?;
            Ok(format!("machine {status}, cpu 0 at {before} then {after}"))
        });
        match described {
            Ok(described) => format!("{described}, cpu 0 resets={resets}{firmware}"),
            Err(error) => format!("monitor unreachable: {error}; cpu 0 resets={resets}{firmware}"),
        }
    }

    fn status(&self) -> Result<String> {
        let reply = self.monitor_within("info status", STATE_PATIENCE)?;
        vm_status(&reply).ok_or_else(|| format!("no status in {reply:?}").into())
    }

    fn instruction_pointer(&self) -> Result<String> {
        Registers::new(self.monitor_within(registers::ASK_FIRST_CPU, STATE_PATIENCE)?)
            .instruction_pointer()
            .ok_or_else(|| "no instruction pointer".into())
    }

    /// Whether QEMU's log says the guest triple faulted, which it does only
    /// under TCG.
    pub fn triple_faulted(&self) -> bool {
        fs::read_to_string(reset_log(&self.monitor))
            .is_ok_and(|resets| resets.contains("Triple fault"))
    }

    pub fn first_cpu_resets(&self) -> usize {
        first_cpu_resets(&fs::read_to_string(reset_log(&self.monitor)).unwrap_or_default())
    }

    /// Why QEMU ended: its exit code or the signal that killed it, and
    /// whether the guest triple faulted first.
    fn exit_reason(&mut self) -> String {
        let status = match self.child.wait() {
            Ok(status) => status.to_string(),
            Err(error) => error.to_string(),
        };
        let resets = fs::read_to_string(reset_log(&self.monitor)).unwrap_or_default();
        describe_exit(&status, &resets)
    }

    fn failure(&self, pattern: &str, reason: &str) -> Box<dyn std::error::Error + Send + Sync> {
        format!("{reason} waiting for {pattern:?}\n{}", self.log()).into()
    }

    fn log(&self) -> String {
        self.transcript.iter().fold(String::new(), |mut log, line| {
            let _ = writeln!(log, "{CONSOLE_LINE}{line}");
            log
        })
    }
}

/// Whether `line` says the firmware started adkos's loader: OVMF's boot
/// manager names the boot option it starts, and the loader's own lines start
/// with `adkos-boot:`. Before it, the loader may write UEFI variables itself
/// (Secure Boot enrolment), and those writes must not count as the
/// firmware's.
fn starts_adkos(line: &str) -> bool {
    line.contains("BdsDxe: starting") || line.contains("adkos-boot:")
}

/// The state the monitor's `info status` names, such as `running`.
fn vm_status(reply: &str) -> Option<String> {
    reply
        .lines()
        .find_map(|line| line.trim().strip_prefix("VM status: "))
        .map(str::to_owned)
}

/// The bytes a process has written, from its `/proc/<pid>/io`.
fn written_bytes(counters: &str) -> Option<u64> {
    counters
        .lines()
        .find_map(|line| line.strip_prefix("wchar: "))
        .and_then(|bytes| bytes.parse().ok())
}

/// How many times QEMU's reset log shows the first CPU reset.
fn first_cpu_resets(log: &str) -> usize {
    log.lines()
        .filter(|line| line.trim() == "CPU Reset (CPU 0)")
        .count()
}

/// Where a session's QEMU logs its CPU resets, beside its monitor socket.
fn reset_log(monitor: &Path) -> PathBuf {
    monitor.with_extension("log")
}

/// With `-no-reboot` a triple fault ends QEMU with code 0 and no message.
/// Under TCG the log of CPU resets names it; under KVM nothing does, so a
/// clean exit there says that it may be one.
fn describe_exit(status: &str, resets: &str) -> String {
    let cause = if resets.contains("Triple fault") {
        ", after a triple fault of the guest"
    } else if status == "exit status: 0" && accelerator() == "kvm" {
        ", as after a triple fault of the guest, which KVM does not log"
    } else {
        ""
    };
    format!("QEMU exited ({status}{cause})")
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        while let Ok(line) = self.lines.recv_timeout(LAST_LINES) {
            self.transcript.push(line);
        }
        note_boot_times(&self.transcript);
        LAST_CONSOLE.set(self.log());
        if let Some(tpm) = &mut self.tpm {
            let _ = tpm.kill();
            let _ = tpm.wait();
        }
        for path in [
            self.monitor.with_extension("ppm"),
            reset_log(&self.monitor),
            self.monitor.with_extension("tpm.sock"),
            self.monitor.clone(),
        ] {
            let _ = fs::remove_file(path);
        }
    }
}

/// Writes the scratch disk: on an installed machine, an installed disk
/// whose data partition is marked for `files` to format encrypted;
/// otherwise a whole disk holding an encrypted volume with the signed
/// programs.
pub fn scratch_disk(esp: &Path, installed: bool) -> Result<PathBuf> {
    let path = sibling(esp, "scratch.img");
    if installed {
        let mut volume = vec![0; INSTALLED_SECTORS * adkos_gpt::BLOCK];
        volume[..SCRATCH_MARK.len()].copy_from_slice(SCRATCH_MARK);
        crate::slots::write_installed_disk(&path, esp, &volume)?;
    } else {
        fs::write(&path, encrypted_volume(esp)?)?;
    }
    Ok(path)
}

/// Writes an installed disk whose data partition holds a plain volume, in
/// place of the scratch disk.
pub fn plain_installed_disk(esp: &Path) -> Result {
    let path = sibling(esp, "scratch.img");
    crate::slots::write_installed_disk(&path, esp, &plain_volume())
}

/// Writes an installed disk whose data partition holds the encrypted volume
/// of [`encrypted_volume`], in place of the scratch disk.
pub fn encrypted_installed_disk(esp: &Path) -> Result {
    let path = sibling(esp, "scratch.img");
    crate::slots::write_installed_disk(&path, esp, &encrypted_volume(esp)?)
}

/// A volume whose superblock is in the clear and without the header of an
/// encrypted one, which `files` never mounts.
fn plain_volume() -> Vec<u8> {
    let mut volume = vec![0; SCRATCH_SECTORS * adkos_gpt::BLOCK];
    volume[..8].copy_from_slice(b"adkfs\0\0\x07");
    volume
}

/// An encrypted volume holding the signed programs of [`add_programs`], as
/// `users` and `files` set one up on a machine without a TPM: two copies
/// of a header whose slots open the volume key with [`DISK_PASSWORD`] or a random
/// recovery code, then the volume, sealed and encrypted under that key, with
/// boot epoch 0.
fn encrypted_volume(esp: &Path) -> Result<Vec<u8>> {
    use adkos_vault::header::{COPY, read};
    let key = crate::build::random::<{ adkos_vault::KEY }>()?;
    let size = SCRATCH_SECTORS * adkos_gpt::BLOCK;
    let len = size - 2 * COPY;
    let mut copy = volume_header(&key, u64::try_from(len)?)?;
    copy.resize(COPY, 0);
    let copies = read([&copy, &copy], u64::try_from(size)?);
    let copies = copies.map_err(|_| "the volume header is not read")?;
    let proved = copies
        .prove(&key)
        .ok_or("the volume header is not proved")?;
    let mut disk = Memory::new(u64::try_from(len / BLOCK)?);
    let (keys, identity) = proved.header().file_system(&key);
    let new = New {
        name_key: crate::build::random()?,
        epoch: 0,
        header_generation: proved.header().generation(),
        created: 0,
    };
    let mut files = Volume::create(&mut disk, keys, identity, &new)
        .and_then(Files::mount)
        .map_err(fs_error)?;
    add_programs(&mut files, esp)?;
    drop(files);
    let mut volume = [&copy[..], &copy].concat();
    volume.resize(size, 0);
    for (number, block) in disk.blocks {
        let at = 2 * COPY + usize::try_from(number)? * BLOCK;
        volume[at..at + BLOCK].copy_from_slice(&block[..]);
    }
    Ok(volume)
}

/// The header of [`encrypted_volume`], whose file system takes `len` bytes:
/// a slot without the TPM for [`DISK_PASSWORD`] and one for a recovery code
/// nobody keeps.
fn volume_header(key: &adkos_vault::Key, len: u64) -> Result<Vec<u8>> {
    use adkos_vault::header::{
        COST_FLOOR, Factor, Header, NO_ACCOUNT, NewSlot, Password, SECRET, SLOT_RANDOM, State,
        Suite,
    };
    let mut header = Header::new(Suite::AesXts, crate::build::random()?, len);
    header.state = State::Ready;
    let password = Password {
        hint: NO_ACCOUNT,
        policy: 2,
        cost: COST_FLOOR,
    };
    let random = crate::build::random::<SLOT_RANDOM>()?;
    let salt = random.first_chunk().ok_or("no salt")?;
    let typed = Factor::password(DISK_PASSWORD.as_bytes(), salt, COST_FLOOR)
        .map_err(|_| "cannot stretch the disk password")?;
    let code = Factor::random(&crate::build::random::<SECRET>()?, salt);
    for (slot, factor) in [
        (NewSlot::Password { password }, &typed),
        (NewSlot::Recovery, &code),
    ] {
        header
            .wrap_slot(&slot, factor, key, &random)
            .ok_or("cannot make a volume slot")?;
    }
    Ok(header.encode_first(key).ok_or("volume header too large")?)
}

/// Adds `/bin/hello` signed, and `/bin/bad` whose signature does not match,
/// to `files`.
fn add_programs(files: &mut Files<&mut Memory>, esp: &Path) -> Result {
    let initrd = fs::read(esp.join(crate::build::INITRD_PATH))?;
    let program = adkos_initrd::files(&initrd)
        .find_map(|file| file.ok().filter(|file| file.name == SCRATCH_PROGRAM))
        .ok_or("initrd lacks the scratch program")?
        .data;
    let signature = crate::build::sign_program(program)?;
    let mut tampered = program.to_vec();
    if let Some(byte) = tampered.last_mut() {
        *byte ^= 1;
    }
    files.create("/bin", Kind::Directory, 0).map_err(fs_error)?;
    for (name, bytes) in [
        ("/bin/hello", program),
        ("/bin/hello.sig", &signature),
        ("/bin/bad", &tampered),
        ("/bin/bad.sig", &signature),
    ] {
        files.create_with(name, bytes, 0).map_err(fs_error)?;
    }
    Ok(())
}

fn fs_error(error: adkos_fs::v7::volume::Error) -> String {
    format!("scratch file system: {error:?}")
}

/// The body of an SPCR table, after its header: a full 16550 at I/O `port`,
/// PC-AT `line` and the same global interrupt, 115200 baud, 8 bits, no
/// parity, one stop bit.
fn spcr_body((port, line): (u16, u8)) -> Vec<u8> {
    const INTERFACE_16550: u8 = 0;
    const SYSTEM_IO: u8 = 1;
    const BYTE_ACCESS: u8 = 1;
    const PC_AT_INTERRUPT: u8 = 1;
    const BAUD_115200: u8 = 7;
    const NO_PCI_DEVICE: u16 = 0xffff;
    let mut body = vec![INTERFACE_16550, 0, 0, 0, SYSTEM_IO, 8, 0, BYTE_ACCESS];
    body.extend_from_slice(&u64::from(port).to_le_bytes());
    body.extend_from_slice(&[PC_AT_INTERRUPT, line]);
    body.extend_from_slice(&u32::from(line).to_le_bytes());
    body.extend_from_slice(&[BAUD_115200, 0, 1, 0, 0, 0]);
    body.extend_from_slice(&NO_PCI_DEVICE.to_le_bytes());
    body.extend_from_slice(&NO_PCI_DEVICE.to_le_bytes());
    body.resize(80 - 36, 0);
    body
}

/// The first host core this process may run on, from `Cpus_allowed_list`.
fn first_allowed_core() -> Result<String> {
    let status = fs::read_to_string("/proc/self/status")?;
    first_core(&status)
        .map(str::to_owned)
        .ok_or_else(|| "no Cpus_allowed_list in /proc/self/status".into())
}

/// The first core of the `Cpus_allowed_list` line of a `/proc/<pid>/status` file.
fn first_core(status: &str) -> Option<&str> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .and_then(|list| list.trim().split([',', '-']).next())
        .filter(|core| !core.is_empty())
}

/// The busy loops [`Session::crowd`] started; they end when this is dropped.
#[derive(Debug)]
pub struct Crowd(Vec<Child>);

impl Drop for Crowd {
    /// Ends each loop with SIGTERM, which `timeout` passes on to its loop
    /// before it exits; SIGKILL would leave the loop running.
    fn drop(&mut self) {
        for spinner in &mut self.0 {
            let id = spinner.id().to_string();
            let ended = Command::new("kill").args(["-TERM", &id]).status();
            if !ended.is_ok_and(|status| status.success()) {
                let _ = spinner.kill();
            }
            let _ = spinner.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    #[test]
    fn the_rules_of_a_failing_flush_count_those_before_it() {
        let rules = |number| {
            let refused = Refused::Flush(number);
            DiskError {
                refused,
                once: false,
            }
            .rules()
        };
        assert_eq!(rules(1).matches("[set-state]").count(), 0);
        let third = rules(3);
        assert!(third.contains("state = \"1\"\nnew_state = \"2\""));
        assert!(third.contains("state = \"2\"\nnew_state = \"3\""));
        assert!(third.contains("iotype = \"flush\"\nstate = \"3\""));
        assert_eq!(third.matches("state = ").count(), 5);
    }

    /// Of two waits whose line comes, the nearer to its limit counts, and one
    /// that runs out had no time left, however much an earlier one had.
    #[test]
    fn a_wait_that_runs_out_had_no_time_left() -> Result {
        let (sender, lines) = mpsc::channel();
        let mut session = Session {
            child: Command::new("true").spawn()?,
            input: None,
            marks: Arc::new(Mutex::new(None)),
            marked: 0,
            monitor: env::temp_dir().join("adkos-no-such.monitor"),
            lines,
            transcript: Vec::new(),
            deadline: Instant::now() + BOOT_TIMEOUT,
            tpm: None,
            variables: PathBuf::new(),
            firmware: None,
        };
        for limit in [BOOT_TIMEOUT / 2, BOOT_TIMEOUT] {
            session.deadline = Instant::now() + limit;
            sender.send("ready".to_owned())?;
            session.expect("ready")?;
        }
        let left = take_least_left().ok_or("no wait was noted")?;
        assert!(left > Duration::ZERO && left <= BOOT_TIMEOUT / 2);

        sender.send("ready".to_owned())?;
        session.expect("ready")?;
        session.deadline = Instant::now();
        assert!(session.expect("never").is_err());
        assert_eq!(take_least_left(), Some(Duration::ZERO));
        assert_eq!(take_least_left(), None);
        Ok(())
    }

    #[test]
    fn keeps_the_boot_times_the_console_tells() {
        let lines = [
            "adkos: loader to hardware ms=120",
            "adkos: loader to drivers ms=340",
            "adkos: drivers started display=yes",
            "adkos: loader to drivers ms=",
            "adkos: loader to drivers ms=12",
        ];
        note_boot_times(&lines.map(str::to_owned));
        assert_eq!(take_boot_times(), [340]);
        assert!(take_boot_times().is_empty());
    }

    #[test]
    fn reads_the_first_allowed_core() {
        assert_eq!(
            first_core("Name:\tx\nCpus_allowed_list:\t2-3,8\n"),
            Some("2")
        );
        assert_eq!(first_core("Cpus_allowed_list:\t5\n"), Some("5"));
        assert_eq!(first_core("Cpus_allowed_list:\t\n"), None);
        assert_eq!(first_core("Name:\tx\n"), None);
    }

    #[test]
    fn reads_the_ports_qemu_picked() {
        let usernet = "info usernet\r\nHub -1 (net):\r\n  Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ\r\n  TCP[HOST_FORWARD]   8       127.0.0.1 41321       10.0.2.15     7     0     0\r\n  UDP[HOST_FORWARD]   9       127.0.0.1 40085       10.0.2.15     7     0     0\r\n  TCP[ESTABLISHED]   12       10.0.2.15 49152       10.0.2.2     80     0     0\r\n(qemu) ";
        assert_eq!(forwarded_port(usernet, "TCP"), Some(41321));
        assert_eq!(forwarded_port(usernet, "UDP"), Some(40085));
        assert_eq!(forwarded_port("(qemu) ", "UDP"), None);
    }

    #[test]
    fn reads_the_qemu_version() {
        assert_eq!(
            parse_version("QEMU emulator version 6.2.0 (Debian 1:6.2+dfsg-2ubuntu6)\n"),
            Some((6, 2))
        );
        assert_eq!(
            parse_version("QEMU emulator version 10.1.0\n"),
            Some((10, 1))
        );
        assert_eq!(parse_version("qemu: not found"), None);
    }

    #[test]
    fn under_kvm_every_qemu64_model_drops_svm() {
        for controls in [true, false] {
            for model in ["qemu64", "qemu64,-hypervisor", "qemu64,vendor=GenuineIntel"] {
                assert!(cpu_for_kvm(model, controls).starts_with(&format!("{model},-svm")));
            }
            assert!(!cpu_for_kvm("max", controls).contains("svm"));
        }
    }

    #[test]
    fn printable_strips_terminal_escapes_and_control_characters() {
        assert_eq!(
            printable("\u{1b}[2J\u{1b}[01;01Hadkos: hello\r\n"),
            "adkos: hello"
        );
        assert_eq!(
            printable("\u{1b}[0m\u{1b}[37m\u{1b}[40mBdsDxe: loading"),
            "BdsDxe: loading"
        );
    }

    #[test]
    fn a_mark_splits_the_console_where_it_was_written_however_late_lines_arrive() {
        let (console, mut writer) = io::pipe().unwrap();
        let (sender, lines) = mpsc::channel();
        writer
            .write_all(b"old boot\r\nold input=19808 cut sh")
            .unwrap();
        writeln!(writer, "\nxtask: console mark 1").unwrap();
        writer.write_all(b"new boot\r\n").unwrap();
        forward(console, "", sender, None);
        let mut transcript = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        read_to_mark(&lines, "xtask: console mark 1", deadline, &mut transcript).unwrap();
        assert_eq!(transcript, ["old boot", "old input=19808 cut sh"]);
        assert_eq!(lines.recv().unwrap(), "new boot");
    }

    #[test]
    fn a_mark_after_whole_lines_adds_no_line() {
        let (console, mut writer) = io::pipe().unwrap();
        let (sender, lines) = mpsc::channel();
        writer
            .write_all(b"old boot\n\nxtask: console mark 2\n")
            .unwrap();
        forward(console, "", sender, None);
        let mut transcript = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        read_to_mark(&lines, "xtask: console mark 2", deadline, &mut transcript).unwrap();
        assert_eq!(transcript, ["old boot"]);
    }

    #[test]
    fn the_console_still_ends_when_qemu_s_standard_error_closes() {
        let (console, qemu_console) = io::pipe().unwrap();
        let (errors, qemu_errors) = io::pipe().unwrap();
        let marks = Arc::new(Mutex::new(Some(qemu_console.try_clone().unwrap())));
        let (sender, lines) = mpsc::channel();
        forward(console, "", sender.clone(), None);
        forward(errors, "qemu: ", sender, Some(Arc::clone(&marks)));
        drop((qemu_console, qemu_errors));
        assert_eq!(
            lines.recv_timeout(Duration::from_secs(5)),
            Err(RecvTimeoutError::Disconnected)
        );
        assert!(marks.lock().unwrap().is_none());
    }

    #[test]
    fn escape_doubles_commas_in_paths() {
        assert_eq!(escape(Path::new("/a,b/vars.fd")), "/a,,b/vars.fd");
    }

    #[test]
    fn sockets_stay_short_for_deep_paths_with_spaces() {
        let root = env::temp_dir().join("adkos-socket-test a very long directory name");
        let deep = root.join("with spaces and more nesting to overrun sun_path/esp");
        fs::create_dir_all(&deep).unwrap();
        let path = socket(&deep, "monitor").unwrap();
        let other = socket(&root, "monitor").unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert!(path.as_os_str().len() < 108, "{}", path.display());
        assert_ne!(path, other);
    }

    #[test]
    fn an_exit_names_its_status_and_a_triple_fault() {
        assert_eq!(
            describe_exit("signal: 9 (SIGKILL)", ""),
            "QEMU exited (signal: 9 (SIGKILL))"
        );
        assert_eq!(
            describe_exit("exit status: 0", "CPU Reset (CPU 0)\nTriple fault\n"),
            "QEMU exited (exit status: 0, after a triple fault of the guest)"
        );
    }

    #[test]
    fn holds_a_wait_while_the_firmware_advances_however_long_it_takes() {
        let progress = |seconds, written| FirmwareProgress {
            stored: SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
            written: Some(written),
            resets: 3,
        };
        let mut work = FirmwareWork::new(progress(0, 1000));
        for look in 1..=100 {
            assert!(work.goes_on(progress(90 * look, 1000 + 4_600_000 * look)));
        }
        let mut stalled = progress(9000, 460_001_000);
        assert!(!work.goes_on(stalled), "the store did not change");
        stalled.written = Some(461_001_000);
        assert!(!work.goes_on(stalled), "QEMU wrote, but not to the store");
        assert!(work.goes_on(progress(9500, 1000 + FIRMWARE_MOST_WRITTEN)));
        assert!(!work.goes_on(progress(9600, 1001 + FIRMWARE_MOST_WRITTEN)));
        let mut reset = FirmwareWork::new(progress(0, 0));
        let looping = FirmwareProgress {
            resets: 4,
            ..progress(90, 1000)
        };
        assert!(!reset.goes_on(looping), "the machine was reset");
        let uncounted = FirmwareProgress {
            written: None,
            ..progress(180, 0)
        };
        let mut work = FirmwareWork::new(progress(0, 0));
        assert!(!work.goes_on(uncounted), "nothing bounds the wait");
    }

    #[test]
    fn knows_when_the_firmware_starts_adkos() {
        assert!(starts_adkos(
            "BdsDxe: starting Boot0001 \"UEFI Non-Block Boot Device\""
        ));
        assert!(starts_adkos("adkos-boot: secure boot key enrolled"));
        assert!(!starts_adkos("BdsDxe: loading Boot0001"));
    }

    #[test]
    fn reads_how_much_a_process_wrote() {
        let counters = "rchar: 4290461\nwchar: 2894\nsyscr: 89\nwrite_bytes: 4096\n";
        assert_eq!(written_bytes(counters), Some(2894));
        assert_eq!(written_bytes("rchar: 1\n"), None);
    }

    #[test]
    fn reads_the_state_of_a_silent_machine() {
        let status = "info status\r\nVM status: paused (internal-error)\r\n(qemu) ";
        assert_eq!(
            vm_status(status).as_deref(),
            Some("paused (internal-error)")
        );
        assert_eq!(vm_status(""), None);
        let log = "CPU Reset (CPU 0)\nEAX=0\nCPU Reset (CPU 1)\nCPU Reset (CPU 0)\n";
        assert_eq!(first_cpu_resets(log), 2);
    }

    fn test_socket(name: &str) -> PathBuf {
        let path = env::temp_dir().join(format!("adkos-{name}-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn waits_for_a_monitor_that_listens_a_moment_later() {
        let path = test_socket("late-monitor");
        let late = path.clone();
        let listener = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            UnixListener::bind(late)
        });
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let waited = wait_for_monitor(&mut child, &path).map_err(|error| error.to_string());
        let _ = child.kill();
        let _ = child.wait();
        let bound = listener.join().is_ok_and(|bound| bound.is_ok());
        let _ = fs::remove_file(&path);
        assert_eq!(waited, Ok(()));
        assert!(bound);
    }

    #[test]
    fn a_qemu_that_ends_before_its_monitor_listens_says_why() {
        let path = test_socket("no-monitor");
        let mut child = Command::new("sh")
            .args(["-c", "echo no such machine >&2; exit 3"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let error = wait_for_monitor(&mut child, &path).map_err(|error| error.to_string());
        let said = error.err().unwrap_or_default();
        assert!(
            said.starts_with("QEMU ended before its monitor listened: "),
            "{said}"
        );
        assert!(said.ends_with("no such machine\n"), "{said}");
    }

    #[test]
    fn monitor_arguments_quote_spaces_and_quotes() {
        assert_eq!(monitor_argument(Path::new("/a b/c.ppm")), r#""/a b/c.ppm""#);
        assert_eq!(monitor_argument(Path::new(r#"/a"b\c"#)), r#""/a\"b\\c""#);
    }
}
