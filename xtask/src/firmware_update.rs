//! A firmware update under an encrypted disk. The disk's key is sealed to the
//! loader and the Secure Boot state (PCRs 4 and 7) and not to the firmware's
//! own code (PCR 0), so after an update that changes only that, the password
//! opens the disk. After one that brings Secure Boot, the first boot enrols the
//! machine's key, the next asks for the recovery code, and from then on the
//! password is enough again.
//!
//! The updated firmware is OVMF with a letter of its boot manager changed,
//! which it measures with the rest of its drivers. What reaches each PCR is
//! read from swtpm's log.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use adkos_bytes::Fields;

use crate::Result;
use crate::qemu::{self, DISK_PASSWORD, Machine, Session};
use crate::scenarios::{self, RESEAL_PROMPT, SHELL_READY};

/// The GUID of a firmware section compressed with LZMA, as it is stored.
const LZMA_SECTION: [u8; 16] = [
    0x98, 0x58, 0x4e, 0xee, 0x14, 0x39, 0x59, 0x42, 0x9d, 0x6e, 0xdc, 0x7b, 0xd7, 0x94, 0x03, 0xcf,
];
/// The size of a section, before its type and its GUID.
const SIZE_BEFORE_GUID: usize = 4;
/// The compressed data starts after the section's header, the GUID, where the
/// data starts and the attributes.
const DATA_AFTER_GUID: usize = 20;
/// Where an LZMA stream says how long its data is.
const LZMA_LENGTH: std::ops::Range<usize> = 5..13;
/// The parameters that pack the drivers smallest, to fit in the section again.
/// The stream says which they are.
const SMALLEST: &str = "--lzma1=preset=9e,lc=4,pb=0";
/// What OVMF's boot manager writes when nothing boots.
const TEXT: &[u8] = b"No bootable option or device was found.";

/// The PCRs of the firmware's code, of the loader and of the Secure Boot state.
const CODE: u32 = 0;
const LOADER: u32 = 4;
const SECURE_BOOT: u32 = 7;

/// `TPM2_PCR_Event`, `TPM2_PCR_Extend` and `TPM2_EventSequenceComplete`, which
/// name the PCR they change right after their header.
const EXTENDS: [u32; 3] = [0x13c, 0x182, 0x185];

pub fn opens_the_disk_after_a_firmware_update(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return scenarios::skip("swtpm or swtpm_setup is not installed");
    }
    if Command::new("xz").arg("--version").output().is_err() {
        return scenarios::skip("xz is not installed");
    }
    let log = esp.with_extension("tpm.log");
    let machine = || Machine::new(esp.to_path_buf()).tpm().tpm_log(log.clone());
    let mut session = machine().boot()?;
    let (_, code) = scenarios::sets_up_the_disk(&mut session)?;
    session.sees(SHELL_READY)?;
    drop(session);
    let before = extended(&log)?;

    let updated = esp.with_extension("updated.fd");
    fs::write(&updated, update(&fs::read(qemu::firmware_code()?)?, esp)?)?;
    let mut session = machine().firmware(updated).kept_disk().boot()?;
    opens_with_the_password(&mut session)?;
    drop(session);
    let after = extended(&log)?;
    changed(
        &before,
        &after,
        &[(CODE, true), (LOADER, false), (SECURE_BOOT, false)],
    )?;

    if !qemu::has_secure_boot_firmware() {
        return scenarios::skip(
            "after the first update: OVMF's Secure Boot build is not installed",
        );
    }
    let secure = || machine().secure_boot().kept_disk();
    let mut session = secure().boot()?;
    session.expect("adkos-boot: secure boot key enrolled")?;
    drop(session);
    let mut session = secure().boot()?;
    scenarios::opens_the_disk(&mut session, DISK_PASSWORD)?;
    session.expect(RESEAL_PROMPT)?;
    session.type_serial(&format!("{code}\r{DISK_PASSWORD}\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says disk open and sealed again")?;
    session.sees("adkos: process 14 says files replaced the volume header")?;
    drop(session);
    changed(
        &before,
        &extended(&log)?,
        &[(CODE, true), (LOADER, false), (SECURE_BOOT, true)],
    )?;
    let mut session = secure().boot()?;
    opens_with_the_password(&mut session)
}

/// The password alone opens the disk, as it was left.
fn opens_with_the_password(session: &mut Session) -> Result {
    scenarios::opens_the_disk(session, DISK_PASSWORD)?;
    session.expect("adkos: process 9 says disk open")?;
    let mounted = session.sees("adkos: process 14 says files ok disk=0 lost=0 ")?;
    if !mounted.ends_with(" formatted=no") {
        return Err(format!("unexpected mount {mounted:?}").into());
    }
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    session.reject(RESEAL_PROMPT)
}

/// The firmware `code` with a letter of a text of its drivers changed.
fn update(code: &[u8], esp: &Path) -> Result<Vec<u8>> {
    let (start, end) = compressed(code).ok_or("the firmware has no LZMA section")?;
    let section = code.get(start..end).ok_or("the LZMA section is cut")?;
    let mut drivers = xz(&["--decompress"], section, esp)?;
    let at = drivers
        .windows(TEXT.len())
        .position(|text| text == TEXT)
        .ok_or("the firmware's boot manager is another")?;
    let letter = drivers.get_mut(at).ok_or("the text is cut")?;
    letter.make_ascii_lowercase();
    let mut packed = xz(&[SMALLEST], &drivers, esp)?;
    packed
        .get_mut(LZMA_LENGTH)
        .ok_or("the LZMA stream is cut")?
        .copy_from_slice(&u64::try_from(drivers.len())?.to_le_bytes());
    if packed.len() > section.len() {
        return Err("the changed firmware does not fit in its section".into());
    }
    packed.resize(section.len(), 0);
    let mut updated = code.to_vec();
    updated
        .get_mut(start..end)
        .ok_or("the LZMA section is cut")?
        .copy_from_slice(&packed);
    Ok(updated)
}

/// Where the data of the first LZMA section of `code` starts and ends.
fn compressed(code: &[u8]) -> Option<(usize, usize)> {
    let guid = code
        .windows(LZMA_SECTION.len())
        .position(|bytes| bytes == LZMA_SECTION)?;
    let section = guid.checked_sub(SIZE_BEFORE_GUID)?;
    let &[low, middle, high] = code.get(section..)?.first_chunk()?;
    let size = [high, middle, low]
        .into_iter()
        .fold(0, |size: usize, byte| (size << 8) | usize::from(byte));
    Some((
        guid.checked_add(DATA_AFTER_GUID)?,
        section.checked_add(size)?,
    ))
}

/// What `xz` gives for `data`, in the format of a bare LZMA stream.
fn xz(options: &[&str], data: &[u8], esp: &Path) -> Result<Vec<u8>> {
    let input = esp.with_extension("lzma");
    fs::write(&input, data)?;
    let output = Command::new("xz")
        .args(["--format=lzma", "--stdout"])
        .args(options)
        .stdin(fs::File::open(&input)?)
        .output()?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(format!("xz failed: {}", String::from_utf8_lossy(&output.stderr)).into())
    }
}

/// Fails unless each of `pcrs` was extended in both boots, and with other
/// values only where it says so.
fn changed(before: &Extended, after: &Extended, pcrs: &[(u32, bool)]) -> Result {
    for (pcr, is_changed) in pcrs {
        let (Some(before), Some(after)) = (before.get(pcr), after.get(pcr)) else {
            return Err(format!("the firmware measured nothing into pcr {pcr}").into());
        };
        if (before != after) != *is_changed {
            return Err(format!("pcr {pcr} changed: {}, not {is_changed}", !is_changed).into());
        }
    }
    Ok(())
}

/// The commands that extended each PCR, in order.
type Extended = BTreeMap<u32, Vec<Vec<u8>>>;

/// What the commands that `log`, written by swtpm, shows extended.
fn extended(log: &Path) -> Result<Extended> {
    let mut extended = Extended::new();
    for command in commands(&fs::read_to_string(log)?) {
        let fields = Fields::new(&command);
        if let (Some(code), Some(pcr)) = (fields.u32_be(6), fields.u32_be(10))
            && EXTENDS.contains(&code)
        {
            extended.entry(pcr).or_default().push(command);
        }
    }
    Ok(extended)
}

/// The commands the TPM read, each shown as a line that says so and then the
/// bytes in lines of their own.
pub(crate) fn commands(log: &str) -> Vec<Vec<u8>> {
    let mut commands = Vec::new();
    let mut lines = log.lines().peekable();
    while let Some(line) = lines.next() {
        if !line.contains("SWTPM_IO_Read:") {
            continue;
        }
        let mut command = Vec::new();
        while let Some(bytes) = lines.peek().and_then(|line| bytes(line)) {
            command.extend(bytes);
            lines.next();
        }
        commands.push(command);
    }
    commands
}

/// The bytes `line` shows in hexadecimal, when it shows nothing else.
fn bytes(line: &str) -> Option<Vec<u8>> {
    line.split_whitespace()
        .map(|byte| {
            u8::from_str_radix(byte, 16)
                .ok()
                .filter(|_| byte.len() == 2)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_gives_what_each_pcr_was_extended_with() {
        let log = " SWTPM_IO_Read: length 14\n 80 02 00 00 00 0E 00 00 01 82 00 00 \n 00 07 \n \
                   SWTPM_IO_Write: length 10\n 80 01 00 00 00 0A 00 00 00 00 \n \
                   SWTPM_IO_Read: length 12\n 80 01 00 00 00 0C 00 00 01 44 00 00 \n";
        let read = commands(log);
        assert_eq!(read.iter().map(Vec::len).collect::<Vec<_>>(), [14, 12]);
        assert_eq!(read[0][6..], [0, 0, 1, 0x82, 0, 0, 0, 7]);
    }

    #[test]
    fn the_compressed_section_is_found() {
        let mut code = vec![0xee; 9];
        code.extend([40, 0, 0, 2]);
        code.extend(LZMA_SECTION);
        code.extend([24, 0, 1, 0]);
        code.extend([7; 16]);
        assert_eq!(compressed(&code), Some((33, 49)));
        assert_eq!(compressed(&code[..20]), None);
    }
}
