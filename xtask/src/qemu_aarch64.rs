//! An `AArch64` machine: QEMU's `virt` board with edk2's `AArch64` firmware
//! (AAVMF), booting an ESP from a virtio disk with the serial port as its
//! console, and a virtio random number generator for the firmware. It
//! boots with QEMU's `max` CPU, which has `RNDR`. It only boots and reads the
//! console; the scenarios of the
//! `x86_64` machine in `qemu.rs` grow here as the `AArch64` layer does.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use crate::Result;
use crate::qemu::{esp_image, sibling};

/// How long the machine may take to print what a scenario waits for: QEMU
/// emulates every `AArch64` instruction on an `x86_64` host.
const BOOT_TIMEOUT: Duration = Duration::from_secs(240);

/// Where distributions install AAVMF's code and its variable store.
const FIRMWARE_CANDIDATES: &[(&str, &str)] = &[
    (
        "/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd",
        "/usr/share/AAVMF/AAVMF_VARS.fd",
    ),
    (
        "/usr/share/AAVMF/AAVMF_CODE.fd",
        "/usr/share/AAVMF/AAVMF_VARS.fd",
    ),
    (
        "/usr/share/edk2/aarch64/QEMU_EFI-pflash.raw",
        "/usr/share/edk2/aarch64/vars-template-pflash.raw",
    ),
];

/// The firmware's code and variable store: `ADKOS_AAVMF_CODE` and
/// `ADKOS_AAVMF_VARS`, or the first pair installed, or `None`.
pub fn firmware() -> Option<(PathBuf, PathBuf)> {
    if let (Some(code), Some(variables)) = (
        env::var_os("ADKOS_AAVMF_CODE"),
        env::var_os("ADKOS_AAVMF_VARS"),
    ) {
        return Some((code.into(), variables.into()));
    }
    FIRMWARE_CANDIDATES
        .iter()
        .map(|&(code, variables)| (PathBuf::from(code), PathBuf::from(variables)))
        .find(|(code, variables)| code.is_file() && variables.is_file())
}

/// What a boot printed, and the code QEMU exited with when the guest ended
/// it, through semihosting or a reset, rather than the loader stopping.
pub struct Run {
    pub console: Vec<String>,
    pub exit_code: Option<i32>,
}

/// What the loader and the kernel print when they stop, after which the
/// machine only waits.
const STOPPED: &[&str] = &["adkos-boot: stopped", "adkos: stopped"];

/// How the firmware describes the machine to the loader.
#[derive(Clone, Copy)]
pub enum Description {
    /// ACPI tables, as on Arm servers.
    Acpi,
    /// A Devicetree only, as on boards: QEMU's `virt` with `acpi=off`.
    Devicetree,
}

/// Boots `esp` until the guest ends QEMU, the loader or the kernel stops, or
/// the time runs out, which fails. Semihosting lets the guest end QEMU with a
/// code of its choosing.
pub fn boot(esp: &Path, description: Description) -> Result<Run> {
    if Command::new("qemu-system-aarch64")
        .arg("--version")
        .output()
        .is_err()
    {
        return Err("qemu-system-aarch64 not found".into());
    }
    let (code, template) = firmware().ok_or("AAVMF not found")?;
    let variables = sibling(esp, "aavmf-vars.fd");
    fs::copy(&template, &variables)?;
    let image = esp_image(esp)?;
    let mut machine = Machine(
        Command::new("qemu-system-aarch64")
            // A named core, not `max`: `max` changes with each QEMU release,
            // and edk2 2025.11 hangs on it before its first boot option.
            .args([
                "-machine",
                machine(description),
                "-cpu",
                "neoverse-n2",
                "-m",
                "1G",
            ])
            .args(["-nodefaults", "-no-reboot", "-display", "none"])
            .args(["-monitor", "none", "-serial", "stdio"])
            .args(["-semihosting-config", "enable=on,target=native"])
            .arg("-drive")
            .arg(format!(
                "if=pflash,format=raw,readonly=on,file={}",
                code.display()
            ))
            .arg("-drive")
            .arg(format!("if=pflash,format=raw,file={}", variables.display()))
            .arg("-drive")
            .arg(format!(
                "if=none,id=esp,format=raw,readonly=on,file={}",
                image.display()
            ))
            .args(["-device", "virtio-blk-pci,drive=esp,bootindex=0"])
            .args(["-device", "virtio-rng-pci"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?,
    );
    let output = machine.0.stdout.take().ok_or("QEMU gave no console")?;
    let (sender, lines) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(output)
            .lines()
            .map_while(std::io::Result::ok)
        {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + BOOT_TIMEOUT;
    let mut console = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match lines.recv_timeout(left) {
            Ok(line) => {
                let stopped = STOPPED.iter().any(|stopped| line.contains(stopped));
                console.push(line);
                if stopped {
                    return Ok(Run {
                        console,
                        exit_code: None,
                    });
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let exit_code = machine.0.wait()?.code();
                return Ok(Run { console, exit_code });
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(format!("the machine ran out of time:\n{}", console.join("\n")).into());
            }
        }
    }
}

fn machine(description: Description) -> &'static str {
    match description {
        Description::Acpi => "virt",
        Description::Devicetree => "virt,acpi=off",
    }
}

/// A running QEMU, stopped when dropped, so that no failure leaves one behind.
struct Machine(Child);

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
