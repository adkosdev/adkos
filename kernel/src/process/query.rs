//! What a process can ask about the system: entropy, handle descriptions,
//! port access, system records and boot records.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use crate::{logged, say};
use alloc::string::String;
use core::fmt::Write;

use adkos_abi::endorsed;
use zeroize::Zeroize;

use crate::lock::Locks;

use super::{
    Call, Error, MAX_MESSAGE, Object, Record, Rights, Stats, System, UserAccess, read_message,
};

/// An access to one I/O port that a process's ports handle allows. Only the
/// check of a process's call makes one, so [`UserAccess`] and the chipset's
/// port calls behind it reach no other port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantedPort {
    port: u16,
    width: u8,
}

impl GrantedPort {
    #[must_use]
    pub const fn port(self) -> u16 {
        self.port
    }

    /// The bytes the access moves: 1, 2 or 4.
    #[must_use]
    pub const fn width(self) -> u8 {
        self.width
    }
}

impl<L: Locks> System<L> {
    pub(super) fn entropy(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        address: u64,
        len: u64,
    ) -> Result<u64, Error> {
        let len = usize::try_from(len)
            .ok()
            .filter(|&len| (1..=crate::random::MAX_REQUEST).contains(&len))
            .ok_or(Error::BadAddress)?;
        let mut bytes = [0; crate::random::MAX_REQUEST];
        call.user.entropy(&mut self.random);
        let drawn = bytes.split_at_mut(len).0;
        let filled = self.random.fill(drawn);
        let written = filled && call.user.write(address, drawn);
        bytes.zeroize();
        match (filled, written) {
            (false, _) => Err(Error::WouldBlock),
            (true, false) => Err(Error::BadAddress),
            (true, true) => Ok(len as u64),
        }
    }

    pub(super) fn describe(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        room: u64,
    ) -> Result<u64, Error> {
        let mut display = [0; adkos_abi::display::FIELDS * 8];
        let mut endorsed = [0; endorsed::BYTES];
        let told = match self.check(call, handle, Rights::READ, "describe")?.0 {
            Object::Display(shown) => {
                let fields = [shown.width, shown.height, shown.stride, shown.format];
                for (chunk, field) in display.as_chunks_mut::<8>().0.iter_mut().zip(fields) {
                    chunk.copy_from_slice(&u64::from(field).to_le_bytes());
                }
                display.as_slice()
            }
            Object::Process { id } => {
                self.tell_endorsement(id, &mut endorsed)?;
                endorsed.as_slice()
            }
            _ => return Err(Error::WrongObject),
        };
        if room < told.len() as u64 {
            return Err(Error::NoMemory);
        }
        if call.user.write(address, told) {
            Ok(told.len() as u64)
        } else {
            Err(Error::BadAddress)
        }
    }

    /// Who vouched for the program behind the process handle `exit`, in
    /// `told`, which starts as zeros and stays so for the project's own.
    fn tell_endorsement(&self, exit: usize, told: &mut [u8]) -> Result<(), Error> {
        let record = self.exits.get(exit).and_then(Option::as_ref);
        let child = record.ok_or(Error::BadHandle)?.child;
        let process = child.and_then(|id| self.processes.get(id));
        if let Some(endorsement) = &process.ok_or(Error::PeerClosed)?.endorsed
            && let Some((by, image)) = told.split_first_chunk_mut::<8>()
        {
            *by = u64::from(endorsement.by).to_le_bytes();
            image.copy_from_slice(&endorsement.image);
        }
        Ok(())
    }

    pub(super) fn port(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        offset: u64,
        width: u64,
        value: Option<u64>,
    ) -> Result<u64, Error> {
        let (needed, operation) = match value {
            Some(_) => (Rights::WRITE, "write port"),
            None => (Rights::READ, "read port"),
        };
        let (Object::Ports { base, count }, _) = self.check(call, handle, needed, operation)?
        else {
            return Err(Error::WrongObject);
        };
        let width = u8::try_from(width)
            .ok()
            .filter(|width| [1, 2, 4].contains(width))
            .ok_or(Error::BadAddress)?;
        let port = u16::try_from(offset)
            .ok()
            .filter(|&offset| offset.is_multiple_of(width.into()))
            .filter(|&offset| u32::from(offset).saturating_add(width.into()) <= u32::from(count))
            .and_then(|offset| base.checked_add(offset))
            .filter(|&port| u32::from(port).saturating_add(width.into()) <= 0x1_0000)
            .map(|port| GrantedPort { port, width })
            .ok_or(Error::BadAddress)?;
        match value {
            Some(value) => {
                let value = u32::try_from(value)
                    .ok()
                    .filter(|&value| u64::from(value) >> (8 * u64::from(width)) == 0)
                    .ok_or(Error::BadAddress)?;
                call.user.port_out(port, value);
                Ok(0)
            }
            None => Ok(u64::from(call.user.port_in(port))),
        }
    }

    pub(super) fn query(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
        reply: u64,
    ) -> Result<u64, Error> {
        let (Object::Namespace, _) = self.check(call, handle, Rights::READ, "query")? else {
            return Err(Error::WrongObject);
        };
        let path = read_message(call, address, len)?;
        let path = core::str::from_utf8(&path).map_err(|_| Error::BadAddress)?;
        let mut segments = path.split('/').filter(|segment| !segment.is_empty());
        let (branch, child) = (segments.next(), segments.next());
        if segments.next().is_some() {
            return Err(Error::NotFound);
        }
        let records = self
            .records(branch, call.user.stats())
            .ok_or(Error::NotFound)?;
        let records = match child {
            None => records.as_str(),
            Some(child) => records
                .lines()
                .find(|line| key(line) == Some(child))
                .ok_or(Error::NotFound)?,
        };
        if records.len() > MAX_MESSAGE {
            return Err(Error::NoMemory);
        }
        if call.user.write(reply, records.as_bytes()) {
            Ok(records.len() as u64)
        } else {
            Err(Error::BadAddress)
        }
    }

    /// Copies up to `len` bytes of a boot record, or of the configuration
    /// space of the caller's own device, from `offset` to `address` and
    /// returns how many; 0 past its end. Through a DMA handle, copies
    /// instead the address of the next DMA of the caller's device that its
    /// IOMMU blocked, as 8 little-endian bytes, or nothing when there is
    /// none (see `UserAccess::blocked_dma`); `offset` must be 0 and `len` at
    /// least 8, and no IOMMU unit serving the device is `NotFound`.
    pub(super) fn read_record(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        offset: u64,
        (address, len): (u64, u64),
    ) -> Result<u64, Error> {
        let (object, _) = self.check(call, handle, Rights::READ, "read")?;
        let len = usize::try_from(len)
            .ok()
            .filter(|&len| len <= MAX_MESSAGE)
            .ok_or(Error::BadAddress)?;
        let (owned, config);
        let bytes = match object {
            Object::Record(Record::BootLog) => {
                owned = call.user.log(offset, len);
                &owned
            }
            Object::Record(Record::EventLog) => part(self.event_log, offset, len),
            Object::Record(Record::Loader) => part(self.loader, offset, len),
            Object::Record(Record::Config) => {
                let device = self.device(call.id).ok_or(Error::WrongObject)?;
                config = call.user.device_config(device);
                part(&config, offset, len)
            }
            Object::Dma => {
                if offset != 0 {
                    return Err(Error::BadCall);
                }
                let device = self.device(call.id).ok_or(Error::WrongObject)?;
                if len < size_of::<u64>() {
                    return Err(Error::BadAddress);
                }
                let blocked = call.user.blocked_dma(device)?;
                owned = blocked.map_or_default(|at| at.to_le_bytes().to_vec());
                &owned
            }
            _ => return Err(Error::WrongObject),
        };
        if call.user.write(address, bytes) {
            Ok(bytes.len() as u64)
        } else {
            Err(Error::BadAddress)
        }
    }

    fn records(&self, branch: Option<&str>, stats: Stats) -> Option<String> {
        let mut out = String::new();
        match branch {
            None => out.push_str("name=file\nname=proc\nname=sys\nname=dev\n"),
            Some("proc") => {
                for (id, process) in self.processes.iter() {
                    let handles = process.handles.with(|handles| handles.held());
                    say!(out, "id={id} handles={handles}");
                }
            }
            Some("sys") => {
                let Stats {
                    free_kib,
                    available: _,
                    ticks,
                    usage: (busy, idle),
                    cpus,
                    wakes,
                } = stats;
                logged(write!(
                    out,
                    "name=mem free={free_kib}\nname=time ticks={ticks}"
                ));
                if let Some(clock) = self.boot_time {
                    logged(write!(out, " boot={}", clock.digits()));
                }
                say!(
                    out,
                    "\nname=cpu busy={busy} idle={idle} cpus={cpus} wakes={wakes}"
                );
                if let Some(release) = self.release {
                    let (keys, floor) = (release.keys, release.floor);
                    say!(out, "name=release keys={keys} floor={floor}");
                }
                if let Some(machine) = self.machine {
                    let answer = |found: bool| if found { "yes" } else { "no" };
                    logged(write!(
                        out,
                        "name=machine tpm={} iommu={} remapping={}",
                        answer(machine.tpm),
                        answer(machine.iommu),
                        answer(machine.remapping)
                    ));
                    if let Some(mode) = machine.mode {
                        logged(write!(out, " mode={mode}"));
                    }
                    say!(out);
                }
                if let Some(state) = self.secure_boot {
                    let (enabled, setup) = (state.enabled, state.setup_mode);
                    let log = self.event_log.len();
                    say!(
                        out,
                        "name=secureboot enabled={enabled} setup={setup} log={log}"
                    );
                }
                if let Some(tpm) = &self.tpm {
                    say!(out, "name=tpm {}", crate::tpm::Status(tpm));
                }
            }
            Some("dev") => {
                for (name, object) in &self.devices {
                    logged(match object {
                        Object::Display(display) => writeln!(
                            out,
                            "name={name} kind=display width={} height={}",
                            display.width, display.height
                        ),
                        Object::Ports { base, count } => {
                            writeln!(out, "name={name} kind=ports base={base:#x} count={count}")
                        }
                        Object::Registers { base, size } => {
                            writeln!(
                                out,
                                "name={name} kind=registers base={base:#x} count={size}"
                            )
                        }
                        Object::Pci(pci) => writeln!(
                            out,
                            "name={name}-{:02x}:{:02x}.{} kind=pci vendor={:#06x} id={:#06x} class={:#06x}",
                            pci.bus, pci.device, pci.function, pci.vendor, pci.id, pci.class
                        ),
                        _ => writeln!(out, "name={name}"),
                    });
                }
            }
            Some(_) => return None,
        }
        Some(out)
    }
}

fn key(record: &str) -> Option<&str> {
    Some(record.split(' ').next()?.split_once('=')?.1)
}

/// Up to `len` bytes of `bytes` from `offset`; empty past its end.
fn part(bytes: &[u8], offset: u64, len: usize) -> &[u8] {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    let end = start.saturating_add(len).min(bytes.len());
    bytes.get(start..end).unwrap_or_default()
}
