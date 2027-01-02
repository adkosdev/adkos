//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_disk::ahci::{self, ata_string};
use adkos_user::protocol::patience;
use adkos_user::{
    Dma, Error, Interrupts, Patience, Registers,
    block::{self, Bus, Identity, MAX_TRANSFER, MODEL, SECTOR, SERIAL},
    blocked_dma,
    driver::{self, Failure, Step},
    pause, sleep, write,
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
const CONTROLLER_RESET: u32 = 1;
const WIDE_ADDRESSES: u32 = 1 << 31;
/// `CAP.FBSS`: the controller supports FIS-based switching.
const FIS_SWITCHING: u32 = 1 << 16;
/// `PxFBS`, and its enable bit.
const SWITCHING: usize = 0x40;
const SWITCHING_ON: u32 = 1;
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
const SPIN_UP: u32 = 1 << 1;
const POWER_ON: u32 = 1 << 2;
const RECEIVE: u32 = 1 << 4;
const RECEIVING: u32 = 1 << 14;
const RUNNING: u32 = 1 << 15;
const BUSY: u32 = 1 << 7;
const REQUEST: u32 = 1 << 3;
const FAILED: u32 = 1;
const TASK_FILE_ERROR: u32 = 1 << 30;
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
const PAGE: usize = 4096;
const BYTES: u64 = (DATA + MAX_TRANSFER) as u64;
const SECTOR_BYTES: u32 = 512;
const HOST_TO_DEVICE: u8 = 0x27;
const COMMAND_FIS: u8 = 0x80;
const LBA_MODE: u8 = 0x40;
const FIS_WORDS: u32 = 5;
const WRITES: u32 = 1 << 6;
const ONE_REGION: u32 = 1 << 16;
const IDENTIFY: u8 = 0xec;
const CHECK_POWER_MODE: u8 = 0xe5;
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
const _: () = assert!(patience::DISK > 2 * FLUSH_LIMIT);
const SETTLE: u64 = 1000;
const LIMIT: u64 = 5000;

struct Port {
    registers: Registers,
    memory: Dma,
    index: u32,
    sectors: u64,
    identity: Identity,
    /// Whether it writes to a volatile cache first, if it tells.
    cached: Option<bool>,
    interrupts: Option<Interrupts>,
    /// A request timed out and the device may still own its buffers, so no
    /// other request is sent.
    stuck: bool,
}

impl Port {
    fn open(interrupts: bool) -> Result<Option<Self>, Failure> {
        let interrupts = driver::interrupts(interrupts, &[INTERRUPT]).step("interrupt")?;
        let (registers, control) = take_controller()?;
        let linked = linked_ports(&registers);
        if linked == 0 {
            return Ok(None);
        }
        let memory = allocate(&registers, BYTES).step("memory")?;
        let mut port = Self {
            registers,
            memory,
            index: 0,
            sectors: 0,
            identity: Identity::new(Bus::Sata, &[], &[]),
            cached: None,
            interrupts: None,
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
        if interrupts.is_some() {
            port.write(PORT_ENABLE, COMPLETIONS);
            port.registers.write(CONTROL, control | INTERRUPTS_ON);
            port.interrupts = interrupts;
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
        let (list, received) = (self.address(LIST_AT)?, self.address(RECEIVED_AT)?);
        point(&mut self.registers, self.index, list, received);
        self.write(ERRORS, u32::MAX);
        self.write(PORT_INTERRUPTS, u32::MAX);
        let command = self.read(COMMAND);
        self.write(COMMAND, command | RECEIVE);
        wait(None, LIMIT, || self.read(TASK_FILE) & (BUSY | REQUEST) == 0)?;
        let signed = wait(None, SETTLE, || self.read(SIGNATURE) != NO_SIGNATURE);
        if signed.is_err() || self.read(SIGNATURE) != ATA_DISK {
            return Err(Error::NotFound);
        }
        self.write(COMMAND, command | RECEIVE | START);
        self.issue(IDENTIFY, 0, 1, false)?;
        let identify = self
            .memory
            .read::<{ ahci::IDENTIFY }>(DATA)
            .ok_or(Error::BadAddress)?;
        self.sectors = ahci::sectors(&identify).ok_or(Error::WrongObject)?;
        self.cached = ahci::cached(&identify);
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
        let mut region = [0; 16];
        region[..8].copy_from_slice(&self.address(DATA)?.to_le_bytes());
        if let Some(last) = (SECTOR_BYTES * u32::from(count)).checked_sub(1) {
            region[12..].copy_from_slice(&last.to_le_bytes());
        }
        let ready = put_command(&mut self.memory, opcode, sector, count, writes).is_ok()
            && (count == 0 || self.memory.write(REGION_AT, &region));
        if !ready {
            return Err(Error::BadAddress);
        }
        let whole = 0..self.memory.len();
        self.memory.hand_over(whole.clone())?;
        self.write(PORT_INTERRUPTS, u32::MAX);
        self.registers.write(PENDING, 1 << self.index);
        self.write(ISSUED, 1);
        let mut failed = false;
        let limit = if opcode == FLUSH_CACHE_EXT {
            FLUSH_LIMIT
        } else {
            LIMIT
        };
        wait(self.interrupts.as_ref(), limit, || {
            failed = self.read(PORT_INTERRUPTS) & TASK_FILE_ERROR != 0
                || self.read(TASK_FILE) & FAILED != 0;
            failed || self.read(ISSUED) & 1 == 0
        })
        .inspect_err(|_| self.stuck = true)?;
        self.memory.take_back(whole)?;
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

    fn most(&self) -> usize {
        MAX_TRANSFER
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let count = u16::try_from(data.len() / SECTOR).map_err(|_| Error::BadAddress)?;
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        if count == 0 || data.len() > MAX_TRANSFER || write && !self.memory.write(DATA, data) {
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

    fn cached(&self) -> Option<bool> {
        self.cached
    }
}

/// Takes the controller from the firmware, turns AHCI on and stops every
/// port, so that none writes where the firmware pointed it once the driver
/// takes DMA memory; returns its registers and the global control it set. A
/// port that does not stop has the whole controller reset (AHCI 1.3.1,
/// 10.4.3).
fn take_controller() -> Result<(Registers, u32), Failure> {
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
    if implemented_ports(&registers).all(|port| halt(&mut registers, port).is_ok()) {
        return Ok((registers, control));
    }
    reset(&mut registers).step("controller reset")?;
    Ok((registers, AHCI_ENABLE))
}

/// Resets the controller, which stops every port, turns the ports on again
/// and gives the disks a while to come back.
fn reset(registers: &mut Registers) -> Result<(), Error> {
    registers.write(CONTROL, AHCI_ENABLE | CONTROLLER_RESET);
    wait(None, SETTLE, || {
        registers.read(CONTROL) & CONTROLLER_RESET == 0
    })?;
    registers.write(CONTROL, AHCI_ENABLE);
    for port in implemented_ports(registers) {
        let at = port_register(port, COMMAND);
        let command = registers.read(at);
        registers.write(at, command | SPIN_UP | POWER_ON);
    }
    sleep(SETTLE);
    Ok(())
}

fn implemented_ports(registers: &Registers) -> impl Iterator<Item = u32> + use<> {
    let implemented = registers.read(IMPLEMENTED);
    (0..32).filter(move |port| implemented & 1 << port != 0)
}

/// The implemented ports on a live link, one bit each. Which holds an ATA
/// disk shows only once a port's FIS receive is on ([`NO_SIGNATURE`]).
fn linked_ports(registers: &Registers) -> u32 {
    implemented_ports(registers)
        .filter(|&port| ahci::link_up(registers.read(port_register(port, STATUS))))
        .fold(0, |linked, port| linked | 1 << port)
}

/// Stops port `index`'s command list and then its FIS receive engine.
fn halt(registers: &mut Registers, index: u32) -> Result<(), Error> {
    let at = port_register(index, COMMAND);
    let command = registers.read(at);
    registers.write(at, command & !START);
    wait(None, SETTLE, || registers.read(at) & RUNNING == 0)?;
    registers.write(at, command & !(START | RECEIVE));
    wait(None, SETTLE, || registers.read(at) & RECEIVING == 0)
}

/// Test mode's port: its command list on a page of its own, holding one
/// `CHECK POWER MODE`, which moves no data, and its received FIS area at
/// [`driver::STRAY`]. The stray DMA is the FIS the controller writes there,
/// when its receive engine starts or when the disk answers, so even an
/// IOMMU that let it through would get at most 256 bytes written in the
/// first MiB (FIS-based switching, which would make it 4 KiB, is turned
/// off), and the disk only ever gets that command.
struct Stray {
    registers: Registers,
    memory: Dma,
    index: u32,
}

impl Stray {
    /// The first port on a live link, `None` when there is none; touches
    /// the controller only when an IOMMU serves it.
    fn open() -> Result<Option<Self>, Failure> {
        if blocked_dma(MEMORY).is_err() {
            return Ok(None);
        }
        let (registers, _) = take_controller()?;
        let linked = linked_ports(&registers);
        if linked == 0 {
            return Ok(None);
        }
        let index = linked.trailing_zeros();
        let memory = allocate(&registers, PAGE as u64).step("memory")?;
        Ok(Some(Self {
            registers,
            memory,
            index,
        }))
    }

    fn read(&self, offset: usize) -> u32 {
        self.registers.read(port_register(self.index, offset))
    }

    fn write(&mut self, offset: usize, value: u32) {
        self.registers
            .write(port_register(self.index, offset), value);
    }
}

impl driver::StrayDma for Stray {
    fn reset(&mut self) -> Result<(), Error> {
        halt(&mut self.registers, self.index)?;
        if self.registers.read(CAPABILITIES) & FIS_SWITCHING != 0 {
            let switching = self.read(SWITCHING);
            self.write(SWITCHING, switching & !SWITCHING_ON);
        }
        put_command(&mut self.memory, CHECK_POWER_MODE, 0, 0, false)?;
        self.memory.hand_over(0..self.memory.len())?;
        let list = self.memory.bus(LIST_AT)?;
        point(&mut self.registers, self.index, list, driver::STRAY);
        self.write(ERRORS, u32::MAX);
        self.write(PORT_INTERRUPTS, u32::MAX);
        Ok(())
    }

    /// Starts the receive engine, which may write at once, then, once the
    /// disk is idle, the port and the command, as the normal start does.
    fn stray(&mut self) {
        let command = self.read(COMMAND);
        self.write(COMMAND, command | RECEIVE);
        let idle = wait(None, SETTLE, || {
            self.read(TASK_FILE) & (BUSY | REQUEST) == 0
        });
        if idle.is_ok() {
            self.write(COMMAND, command | RECEIVE | START);
            self.write(ISSUED, 1);
        }
    }

    fn stop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the port is given up whether or not it halts in time"
        )]
        let _ = halt(&mut self.registers, self.index);
    }

    fn blocked(&mut self) -> Result<Option<u64>, Error> {
        blocked_dma(MEMORY)
    }
}

/// Test mode: says whether the IOMMU blocked the controller's stray DMA,
/// `untested` without an IOMMU or a disk, and leaves the port stopped; the
/// disk gets no command that moves data.
fn prove_blocked_dma() -> u64 {
    let blocked = match Stray::open() {
        Ok(Some(mut stray)) => driver::prove_blocked_dma(&mut stray),
        Ok(None) => driver::Blocked::Untested,
        Err(failure) => {
            driver::report(CONSOLE, "ahci", failure);
            return 1;
        }
    };
    driver::say_disk_proof(CONSOLE, "ahci", blocked, || {
        Dma::allocate(MEMORY, PAGE as u64).is_ok()
    });
    0
}

/// `bytes` of DMA memory the controller can reach: below 4 GiB when it only
/// takes 32-bit addresses, whose upper halves it would drop.
fn allocate(registers: &Registers, bytes: u64) -> Result<Dma, Error> {
    let wide = registers.read(CAPABILITIES) & WIDE_ADDRESSES != 0;
    Dma::allocate_within(MEMORY, bytes, if wide { 64 } else { 32 })
}

/// Points port `index`'s command list and received FIS area at `list` and
/// `received`; the port must be stopped.
fn point(registers: &mut Registers, index: u32, list: u64, received: u64) {
    for (offset, address) in [(LIST, list), (RECEIVED, received)] {
        let [low, high] = halves(address);
        registers.write(port_register(index, offset), low);
        registers.write(port_register(index, offset.saturating_add(4)), high);
    }
}

/// Writes the command list's one header and its table's command FIS for
/// `opcode` on `count` sectors from `sector`, with one data region when
/// `count` is not 0.
fn put_command(
    memory: &mut Dma,
    opcode: u8,
    sector: u64,
    count: u16,
    writes: bool,
) -> Result<(), Error> {
    let regions = if count == 0 { 0 } else { ONE_REGION };
    let flags = FIS_WORDS | if writes { WRITES } else { 0 } | regions;
    let mut header = [0; 32];
    header[..4].copy_from_slice(&flags.to_le_bytes());
    header[8..16].copy_from_slice(&memory.bus(TABLE_AT)?.to_le_bytes());
    let lba = sector.to_le_bytes();
    let mut fis = [0; 20];
    fis[..4].copy_from_slice(&[HOST_TO_DEVICE, COMMAND_FIS, opcode, 0]);
    fis[4..8].copy_from_slice(&[lba[0], lba[1], lba[2], LBA_MODE]);
    fis[8..11].copy_from_slice(&lba[3..6]);
    fis[12..14].copy_from_slice(&count.to_le_bytes());
    if memory.write(LIST_AT, &header) && memory.write(TABLE_AT, &fis) {
        Ok(())
    } else {
        Err(Error::BadAddress)
    }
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

fn wait(
    interrupts: Option<&Interrupts>,
    milliseconds: u64,
    mut done: impl FnMut() -> bool,
) -> Result<(), Error> {
    let mut patience = Patience::new(milliseconds);
    while !done() {
        if patience.ran_out() {
            return Err(Error::WouldBlock);
        }
        pause(interrupts, PAUSE);
    }
    Ok(())
}

fn main(argument: u64) -> u64 {
    if argument & driver::TEST_MODE != 0 {
        return prove_blocked_dma();
    }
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
