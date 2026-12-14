//! The USB controllers, and the devices on their ports, that the `xhci`
//! drivers describe in a boot log.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::devices::is_address;

/// The words of a controller's `xhci ok` line a report keeps.
const CONTROLLER_WORDS: [&str; 4] = ["ports=", "version=", "scratchpad=", "interrupts="];
/// The words of an `xhci device` line a report keeps.
const DEVICE_WORDS: [&str; 4] = ["speed=", "id=", "class=", "interfaces="];

/// Each controller, keyed by its PCI address, and each device, keyed by the
/// controller's address, `/` and its port, as `03:00.3/2.1`, with what the
/// driver said of it. Only lines of the processes the kernel names as
/// `xhci` drivers are read, and only known words are kept from them, so
/// nothing a device wrote into its descriptors, such as its serial number,
/// is taken.
#[must_use]
pub fn usb(log: &str) -> Vec<(String, String)> {
    let drivers = xhci_drivers(log);
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in log.lines() {
        let Some((address, said)) = drivers
            .iter()
            .find_map(|(process, address)| Some((*address, line.strip_prefix(process.as_str())?)))
        else {
            continue;
        };
        if let Some((port, value)) = described(said) {
            let key = match port {
                Some(port) => format!("{address}/{port}"),
                None => String::from(address),
            };
            add(&mut fields, key, &value);
        }
    }
    fields
}

/// Each `xhci` driver's line prefix, `adkos: process <id> says xhci `, with
/// its controller's address, from the kernel's `adkos: driver xhci` lines.
fn xhci_drivers(log: &str) -> Vec<(String, &str)> {
    log.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("adkos: driver xhci for ")?;
            let (address, rest) = rest.split_once(' ')?;
            let process = rest
                .split(' ')
                .find_map(|word| word.strip_prefix("process="))?;
            is_address(address).then_some((crate::said_by(process, "xhci")?, address))
        })
        .collect()
}

/// The port an `xhci` line is about, `None` for the controller itself, and
/// what the report keeps of it.
fn described(said: &str) -> Option<(Option<&str>, String)> {
    if let Some(rest) = said.strip_prefix("ok ") {
        return Some((None, kept(rest, &CONTROLLER_WORDS)));
    }
    if let Some(rest) = said.strip_prefix("iommu ") {
        return Some((None, kept(rest, &["blocked-dma="])));
    }
    if said.starts_with("reports zone ") {
        return Some((None, String::from("reports-zone=yes")));
    }
    if said == "found no reports zone" {
        return Some((None, String::from("reports-zone=no")));
    }
    if let Some((port, rest)) = port(said) {
        return is_failure(rest).then(|| (Some(port), String::from(rest)));
    }
    let (kind, rest) = said.split_once(' ')?;
    let (port, rest) = port(rest)?;
    let value = match kind {
        "device" => kept(rest, &DEVICE_WORDS),
        "keyboard" => String::from("use=keyboard"),
        "storage" => String::from("use=storage"),
        "hub" => format!("use=hub {}", kept(rest, &["ports="])),
        "unused" => String::from("use=none"),
        _ => return None,
    };
    Some((Some(port), value))
}

/// The port of `port=<n>[.<n>...]` at the start of `text`, and what
/// follows it.
fn port(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix("port=")?;
    let (port, after) = rest.split_once(' ').unwrap_or((rest, ""));
    let valid = !port.is_empty()
        && port
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.');
    valid.then_some((port, after))
}

/// The words of `text` that start with one of `words`, in order.
fn kept(text: &str, words: &[&str]) -> String {
    let found: Vec<&str> = text
        .split(' ')
        .filter(|word| words.iter().any(|start| word.starts_with(start)))
        .collect();
    found.join(" ")
}

/// Whether `said` tells why the driver gave up on a port.
fn is_failure(said: &str) -> bool {
    said.starts_with("skipped at ") || said.starts_with("reset failed")
}

/// Adds `value` to the field `key`, after what it already holds, or before
/// it when `value` is a failure, so that cutting a long value at 96 bytes
/// drops the device's last interfaces rather than why it was skipped.
fn add(fields: &mut Vec<(String, String)>, key: String, value: &str) {
    if value.is_empty() {
        return;
    }
    match fields.iter_mut().find(|(known, _)| *known == key) {
        Some((_, held)) if is_failure(value) => *held = format!("{value} {held}"),
        Some((_, held)) => {
            held.push(' ');
            held.push_str(value);
        }
        None => fields.push((key, String::from(value))),
    }
}

/// The longest port a key holds: a root port up to 255 and six hub ports up
/// to 15, the last one that of a hub at the driver's deepest tier.
const MAX_PORT: usize = "255.15.15.15.15.15.15".len();

/// Whether `key` names a controller, by its PCI address, or a device on one
/// of its ports, as `03:00.3/2.1`.
#[must_use]
pub fn is_usb_key(key: &str) -> bool {
    match key.split_once('/') {
        None => is_address(key),
        Some((address, port)) => {
            is_address(address)
                && !port.is_empty()
                && port.len() <= MAX_PORT
                && port
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'.')
        }
    }
}
