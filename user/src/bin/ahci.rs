//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![allow(clippy::disallowed_methods, reason = "moving to adkos-bytes")]
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{
    Dma, Error, Registers, barrier,
    block::{self, Bus, Identity, MODEL, SECTOR, SERIAL},
    clock, deadline,
    driver::{self, Failure, Step},
    pause, write,
};

adkos_user::entry!(main);

const REGISTERS: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const INTERRUPT: u64 = 4;
const PENDING: usize = 0x08;
const INTERRUPTS_ON: u32 = 1 << 1;
const PORT_ENABLE: usize = 0x14;
const COMPLETIONS: u32 = 1 | 1 << 1 | 1 << 30;
const PAUSE: u64 = 10;
const CAPABILITIES: usize = 0x00;
const CONTROL: usize = 0x04;
const IMPLEMENTED: usize = 0x0c;
const CAPABILITIES_2: usize = 0x24;
const HANDOFF: usize = 0x28;
const AHCI_ENABLE: u32 = 1 << 31;
const WIDE_ADDRESSES: u32 = 1 << 31;
const HANDOFF_SUPPORTED: u32 = 1;
const FIRMWARE_OWNED: u32 = 1;
const SYSTEM_OWNED: u32 = 1 << 1;
const PORTS: usize = 0x100;
const PORT_SIZE: usize = 0x80;
const LIST: usize = 0x00;
const RECEIVED: usize = 0x08;
const PORT_INTERRUPTS: usize = 0x10;
const COMMAND: usize = 0x18;
const TASK_FILE: usize = 0x20;
const SIGNATURE: usize = 0x24;
const STATUS: usize = 0x28;
const ERRORS: usize = 0x30;
const ISSUED: usize = 0x38;
const START: u32 = 1;
const RECEIVE: u32 = 1 << 4;
const RECEIVING: u32 = 1 << 14;
const RUNNING: u32 = 1 << 15;
const BUSY: u32 = 1 << 7;
const REQUEST: u32 = 1 << 3;
const FAILED: u32 = 1;
const TASK_FILE_ERROR: u32 = 1 << 30;
const LINK_UP: u32 = 3;
const ATA_DISK: u32 = 0x0000_0101;
/// The signature of a port whose device has sent no register FIS since a
/// reset: some controllers, QEMU's among them, take it only once FIS
/// receive is on, which firmware that never touched the disk left off.
const NO_SIGNATURE: u32 = u32::MAX;
const LIST_AT: usize = 0;
const RECEIVED_AT: usize = 1024;
const TABLE_AT: usize = 2048;
const REGION_AT: usize = TABLE_AT + 0x80;
const DATA: usize = 4096;
const PAGES: u64 = 2;
const PAGE: usize = 4096;
const SECTOR_BYTES: u32 = 512;
const HOST_TO_DEVICE: u8 = 0x27;
const COMMAND_FIS: u8 = 0x80;
const LBA_MODE: u8 = 0x40;
const FIS_WORDS: u32 = 5;
const WRITES: u32 = 1 << 6;
const ONE_REGION: u32 = 1 << 16;
const IDENTIFY: u8 = 0xec;
/// Where the serial number (words 10 to 19) and the model number (words 27
/// to 46) start in the `IDENTIFY` data.
const SERIAL_AT: usize = DATA + 2 * 10;
const MODEL_AT: usize = DATA + 2 * 27;
const READ_EXT: u8 = 0x25;
const WRITE_EXT: u8 = 0x35;
const FLUSH_CACHE_EXT: u8 = 0xea;
/// Emptying a write cache can take far longer than one transfer, past 30 s on
/// some ATA disks.
const FLUSH_LIMIT: u64 = 60_000;
const SETTLE: u64 = 1000;
const LIMIT: u64 = 5000;

struct Port {
    registers: Registers,
    memory: Dma,
    index: u32,
    sectors: u64,
    identity: Identity,
    line: Option<u64>,
    /// A request timed out and the device may still own its buffers, so no
    /// other request is sent.
    stuck: bool,
}

impl Port {
    fn open(interrupts: bool) -> Result<Option<Self>, Failure> {
        let mut registers = Registers::map(REGISTERS).step("registers")?;
        if registers.read(CAPABILITIES_2) & HANDOFF_SUPPORTED != 0 {
            let owned = registers.read(HANDOFF);
            registers.write(HANDOFF, owned | SYSTEM_OWNED);
            wait(None, SETTLE, || {
                registers.read(HANDOFF) & FIRMWARE_OWNED == 0
            })
            .step("firmware handoff")?;
        }
        let control = registers.read(CONTROL) | AHCI_ENABLE;
        registers.write(CONTROL, control);
        let implemented = registers.read(IMPLEMENTED);
        let linked = (0..32)
            .filter(|port| implemented & 1 << port != 0)
            .filter(|&port| registers.read(port_register(port, STATUS)) & 0xf == LINK_UP)
            .fold(0_u32, |linked, port| linked | 1 << port);
        if linked == 0 {
            return Ok(None);
        }
        let memory = Dma::allocate(MEMORY, PAGES).step("memory")?;
        if memory.physical >> 32 != 0 && registers.read(CAPABILITIES) & WIDE_ADDRESSES == 0 {
            return Err(Error::NoMemory).step("memory");
        }
        let mut port = Self {
            registers,
            memory,
            index: 0,
            sectors: 0,
            identity: Identity::new(Bus::Sata, &[], &[]),
            line: None,
            stuck: false,
        };
        let mut started = Err(Error::NotFound);
        for index in (0..32).filter(|port| linked & 1 << port != 0) {
            port.index = index;
            started = port.start();
            if !matches!(started, Err(Error::NotFound)) {
                break;
            }
            port.stop();
        }
        match started {
            Err(Error::NotFound) => return Ok(None),
            started => started.step("port start")?,
        }
        if interrupts {
            port.write(PORT_ENABLE, COMPLETIONS);
            port.registers.write(CONTROL, control | INTERRUPTS_ON);
            port.line = Some(INTERRUPT);
        }
        Ok(Some(port))
    }

    fn read(&self, offset: usize) -> u32 {
        self.registers.read(port_register(self.index, offset))
    }

    fn write(&mut self, offset: usize, value: u32) {
        self.registers
            .write(port_register(self.index, offset), value);
    }

    fn start(&mut self) -> Result<(), Error> {
        let command = self.read(COMMAND);
        self.write(COMMAND, command & !START);
        wait(None, SETTLE, || self.read(COMMAND) & RUNNING == 0)?;
        self.write(COMMAND, command & !(START | RECEIVE));
        wait(None, SETTLE, || self.read(COMMAND) & RECEIVING == 0)?;
        for (offset, at) in [(LIST, LIST_AT), (RECEIVED, RECEIVED_AT)] {
            let [low, high] = halves(self.address(at)?);
            self.write(offset, low);
            self.write(offset.saturating_add(4), high);
        }
        self.write(ERRORS, u32::MAX);
        self.write(PORT_INTERRUPTS, u32::MAX);
        let command = self.read(COMMAND);
        self.write(COMMAND, command | RECEIVE);
        wait(None, SETTLE, || {
            self.read(TASK_FILE) & (BUSY | REQUEST) == 0
        })?;
        let signed = wait(None, SETTLE, || self.read(SIGNATURE) != NO_SIGNATURE);
        if signed.is_err() || self.read(SIGNATURE) != ATA_DISK {
            return Err(Error::NotFound);
        }
        self.write(COMMAND, command | RECEIVE | START);
        self.issue(IDENTIFY, 0, 1, false)?;
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "identify words are numbered below 256"
        )]
        let word = |index: usize| {
            self.memory
                .read::<2>(DATA + 2 * index)
                .map_or(0, u16::from_le_bytes)
        };
        let wide = word(83) & 1 << 10 != 0;
        let sectors = if wide {
            (100..104)
                .rev()
                .fold(0, |total, index| total << 16 | u64::from(word(index)))
        } else {
            u64::from(word(61)) << 16 | u64::from(word(60))
        };
        let layout = word(106);
        let custom = layout & 0xc000 == 0x4000 && layout & 1 << 12 != 0;
        let bytes = u32::from(word(118)) << 17 | u32::from(word(117)) << 1;
        if sectors == 0 || custom && bytes != 512 {
            return Err(Error::WrongObject);
        }
        self.sectors = sectors;
        self.identity = self.read_identity();
        Ok(())
    }

    /// The model and serial numbers in the `IDENTIFY` data just read.
    fn read_identity(&self) -> Identity {
        let model = self.memory.read::<MODEL>(MODEL_AT).map(ata_string);
        let serial = self.memory.read::<SERIAL>(SERIAL_AT).map(ata_string);
        Identity::new(
            Bus::Sata,
            &model.unwrap_or([0; MODEL]),
            &serial.unwrap_or([0; SERIAL]),
        )
    }

    fn address(&self, offset: usize) -> Result<u64, Error> {
        self.memory.bus(offset)
    }

    /// Issues `opcode` on `count` sectors; with none, it moves no data.
    fn issue(&mut self, opcode: u8, sector: u64, count: u16, writes: bool) -> Result<(), Error> {
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        let regions = if count == 0 { 0 } else { ONE_REGION };
        let flags = FIS_WORDS | if writes { WRITES } else { 0 } | regions;
        let mut header = [0; 32];
        header[..4].copy_from_slice(&flags.to_le_bytes());
        header[8..16].copy_from_slice(&self.address(TABLE_AT)?.to_le_bytes());
        let lba = sector.to_le_bytes();
        let mut fis = [0; 20];
        fis[..4].copy_from_slice(&[HOST_TO_DEVICE, COMMAND_FIS, opcode, 0]);
        fis[4..8].copy_from_slice(&[lba[0], lba[1], lba[2], LBA_MODE]);
        fis[8..11].copy_from_slice(&lba[3..6]);
        fis[12..14].copy_from_slice(&count.to_le_bytes());
        let mut region = [0; 16];
        region[..8].copy_from_slice(&self.address(DATA)?.to_le_bytes());
        if let Some(last) = (SECTOR_BYTES * u32::from(count)).checked_sub(1) {
            region[12..].copy_from_slice(&last.to_le_bytes());
        }
        let ready = self.memory.write(LIST_AT, &header)
            && self.memory.write(TABLE_AT, &fis)
            && (count == 0 || self.memory.write(REGION_AT, &region));
        if !ready {
            return Err(Error::BadAddress);
        }
        barrier();
        self.write(PORT_INTERRUPTS, u32::MAX);
        self.registers.write(PENDING, 1 << self.index);
        self.write(ISSUED, 1);
        let mut failed = false;
        let line = self.line;
        let limit = if opcode == FLUSH_CACHE_EXT {
            FLUSH_LIMIT
        } else {
            LIMIT
        };
        wait(line, limit, || {
            failed = self.read(PORT_INTERRUPTS) & TASK_FILE_ERROR != 0
                || self.read(TASK_FILE) & FAILED != 0;
            failed || self.read(ISSUED) & 1 == 0
        })
        .inspect_err(|_| self.stuck = true)?;
        barrier();
        if failed {
            Err(Error::BadAddress)
        } else {
            Ok(())
        }
    }

    fn stop(&mut self) {
        let command = self.read(COMMAND);
        self.write(COMMAND, command & !(START | RECEIVE));
    }
}

impl block::Disk for Port {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let count = u16::try_from(data.len() / SECTOR).map_err(|_| Error::BadAddress)?;
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        if count == 0 || data.len() > PAGE || write && !self.memory.write(DATA, data) {
            return Err(Error::BadAddress);
        }
        let opcode = if write { WRITE_EXT } else { READ_EXT };
        self.issue(opcode, sector, count, write)?;
        if write || self.memory.read_into(DATA, data) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.issue(FLUSH_CACHE_EXT, 0, 0, false)
    }

    fn identity(&self) -> Option<Identity> {
        Some(self.identity)
    }
}

/// An ATA string in reading order: ATA stores two characters in each
/// little-endian word, the first in the high byte.
fn ata_string<const N: usize>(mut bytes: [u8; N]) -> [u8; N] {
    for pair in bytes.chunks_exact_mut(2) {
        pair.swap(0, 1);
    }
    bytes
}

fn halves(value: u64) -> [u32; 2] {
    let low = value & u64::from(u32::MAX);
    [low, value >> 32].map(|half| u32::try_from(half).unwrap_or_default())
}

/// The register at `offset` among those of port `index`.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "a port index is below 32 and offsets lie inside a port's registers"
)]
const fn port_register(index: u32, offset: usize) -> usize {
    PORTS + index as usize * PORT_SIZE + offset
}

fn wait(line: Option<u64>, milliseconds: u64, mut done: impl FnMut() -> bool) -> Result<(), Error> {
    let limit = deadline(milliseconds);
    while !done() {
        if clock() >= limit {
            return Err(Error::WouldBlock);
        }
        pause(line, PAUSE);
    }
    Ok(())
}

fn main(argument: u64) -> u64 {
    match Port::open(argument == 1) {
        Ok(Some(mut port)) => {
            let code = block::serve(&mut port, "ahci", CONSOLE, CLIENT);
            port.stop();
            code
        }
        Ok(None) => u64::from(write(CONSOLE, b"ahci found no disk").is_err()),
        Err(failure) => {
            driver::report(CONSOLE, "ahci", failure);
            1
        }
    }
}
