//! An `AArch64` machine: QEMU's `virt` board with edk2's `AArch64` firmware
//! (AAVMF), booting an ESP from a virtio disk with the serial port as its
//! console. It only boots and reads the console; the scenarios of the
//! `x86_64` machine in `qemu.rs` grow here as the `AArch64` layer does.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

/// Boots `esp` and returns the console's lines up to and with the first that
/// holds `last`, or fails with what it printed when the machine stops or
/// the time runs out first.
pub fn boot_until(esp: &Path, last: &str) -> Result<Vec<String>> {
    let (code, template) = firmware().ok_or("AAVMF not found")?;
    let variables = sibling(esp, "aavmf-vars.fd");
    fs::copy(&template, &variables)?;
    let image = esp_image(esp)?;
    let mut child = Command::new("qemu-system-aarch64")
        .args(["-machine", "virt", "-cpu", "cortex-a72", "-m", "1G"])
        .args(["-nodefaults", "-no-reboot", "-display", "none"])
        .args(["-monitor", "none", "-serial", "stdio"])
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
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let output = child.stdout.take().ok_or("QEMU gave no console")?;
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
    let transcript = read_until(&lines, last);
    let _ = child.kill();
    let _ = child.wait();
    transcript
}

fn read_until(lines: &mpsc::Receiver<String>, last: &str) -> Result<Vec<String>> {
    let deadline = Instant::now() + BOOT_TIMEOUT;
    let mut transcript = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = match lines.recv_timeout(left) {
            Ok(line) => line,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(format!("no `{last}` in time:\n{}", transcript.join("\n")).into());
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!("stopped before `{last}`:\n{}", transcript.join("\n")).into());
            }
        };
        let found = line.contains(last);
        transcript.push(line);
        if found {
            return Ok(transcript);
        }
    }
}
