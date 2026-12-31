//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "xHCI fields are 32 bits wide and every value cast here is bounded by the ring, slot and port limits"
)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_bytes::le;
use adkos_hid::{
    BLOCK, HUB, Keyboard, Outcome, READ_CAPACITY, REPORT, REQUEST_SENSE, SENSE,
    STATUS as BULK_STATUS, SYNCHRONIZE_CACHE, Storage, Typed, capacity, command_block,
    command_status, control_packet, find_keyboard, find_storage, hub_ports, interface_class,
    pressed, read_command, refuses, speed_name, write_command,
    xhci::{
        CYCLE, FULL_SPEED, HIGH_SPEED, MAX_DEPTH, Place, Ring, SUPER_SPEED, Sorted, TRB, TRBS, Trb,
        Wanted, capabilities,
        identify::{Attempt, Failed, identify},
        legacy_support, speed_id,
    },
};
use adkos_serve::block::{Disk, Window};
use adkos_user::block::{Server, find_partition, flush_name};
use adkos_user::{
    Dma, Error, FOREVER, MAX_MESSAGE, Patience, Registers, Text, blocked_dma, clock,
    driver::{self, Failure, Step},
    input, keys, log, receive, release, sleep, wait_any,
};

adkos_user::entry!(main);

const REGISTERS: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const KEYS: u64 = 3;
const INTERRUPT: u64 = 4;
const STRUCTURE: usize = 0x04;
const SCRATCHPADS: usize = 0x08;
const FEATURES: usize = 0x10;
const DOORBELLS: usize = 0x14;
const RUNTIME: usize = 0x18;
const COMMAND: usize = 0x00;
const STATUS: usize = 0x04;
/// The page sizes the controller supports, bit 0 for 4 KiB.
const PAGE_SIZES: usize = 0x08;
const COMMAND_RING: usize = 0x18;
const CONTEXTS: usize = 0x30;
const CONFIGURE: usize = 0x38;
const PORTS: usize = 0x400;
const INTERRUPTER: usize = 0x20;
const RUN: u32 = 1;
const RESET: u32 = 1 << 1;
const INTERRUPTS_ON: u32 = 1 << 2;
const HALTED: u32 = 1;
const NOT_READY: u32 = 1 << 11;
const EVENT: u32 = 1 << 3;
const PENDING: u32 = 1;
const ENABLED: u32 = 1 << 1;
const BUSY_EVENTS: u64 = 1 << 3;
const CONNECTED: u32 = 1;
const PORT_ENABLED: u32 = 1 << 1;
const PORT_RESET: u32 = 1 << 4;
const RESET_DONE: u32 = 1 << 21;
const PORT_POWERED: u32 = 1 << 9;
/// How long a root port takes to see a device once it has power.
const SETTLE_MS: u64 = 200;
/// How long a device may take to answer at the address it was given (USB 2.0, 9.2.6.3).
const ADDRESSED_MS: u64 = 2;
/// How long after the ports have power a device that failed is still tried
/// again, so that many silent ones do not hold up the driver's start.
const RETRIES_MS: u64 = 10_000;
const CHANGES: u32 = 0x7f << 17;
const FIRMWARE_OWNED: u32 = 1 << 16;
const SYSTEM_OWNED: u32 = 1 << 24;
const PAGE: usize = 4096;
const SLOTS_AT: usize = 0;
const COMMANDS_AT: usize = PAGE;
const EVENTS_AT: usize = 2 * PAGE;
const SEGMENTS_AT: usize = 2 * PAGE + 2048;
const INPUT_AT: usize = 3 * PAGE;
const SCRATCH_AT: usize = 4 * PAGE;
const BASE_BYTES: u64 = 5 * PAGE as u64;
/// The most scratchpad pages taken, the entries of the one-page array that
/// lists them; the specification allows up to 1023.
const MAX_SCRATCH: usize = PAGE / 8;
/// The pages of one scratchpad allocation, the most one DMA mapping holds.
const SCRATCH_CHUNK: usize = adkos_abi::MAX_DMA as usize / PAGE;
const MAX_DEVICES: u32 = 8;
const DEVICE_BYTES: u64 = 3 * PAGE as u64;
const CONTROL_RING: usize = PAGE;
const FIRST_RING: usize = PAGE + 1024;
const SECOND_RING: usize = PAGE + 2048;
const REPORT_AT: usize = PAGE + 3072;
const BLOCK_AT: usize = PAGE + 3136;
const BULK_STATUS_AT: usize = PAGE + 3200;
const DATA_AT: usize = PAGE + 3328;
const BULK_AT: usize = 2 * PAGE;
/// The offset of the link TRB within a ring: its last slot.
const LINK_AT: usize = (TRBS - 1) * TRB;
/// The offset of a TRB's status word.
const STATUS_WORD: usize = 8;
/// The offset of a TRB's control word.
const CONTROL_WORD: usize = 12;
const NORMAL: u32 = 1;
const SETUP: u32 = 2;
const DATA: u32 = 3;
const STATUS_STAGE: u32 = 4;
const LINK: u32 = 6;
const ENABLE_SLOT: u32 = 9;
const DISABLE_SLOT: u32 = 10;
const ADDRESS_DEVICE: u32 = 11;
const CONFIGURE_ENDPOINT: u32 = 12;
const EVALUATE_CONTEXT: u32 = 13;
const TOGGLE: u32 = 1 << 1;
const SHORT_OK: u32 = 1 << 2;
const COMPLETE: u32 = 1 << 5;
const IMMEDIATE: u32 = 1 << 6;
const INWARD: u32 = 1 << 16;
const IN_DATA: u32 = 3 << 16;
const CONTROL_ENDPOINT: u32 = 4;
const BULK_OUT: u32 = 2;
const BULK_IN: u32 = 6;
const INTERRUPT_IN: u32 = 7;
const ERRORS: u32 = 3 << 1;
const HUB_SLOT: u32 = 1 << 26;
const GET_DESCRIPTOR: u64 = 0x0680;
const DEVICE: u64 = 0x0100;
const CONFIGURATION: u64 = 0x0200;
const HUB_DESCRIPTOR: u64 = 0x06a0 | 0x2900 << 16;
const SUPERSPEED_HUB_DESCRIPTOR: u64 = 0x06a0 | 0x2a00 << 16;
const SET_HUB_DEPTH: u64 = 0x0c20;
const SET_CONFIGURATION: u64 = 0x0900;
const SET_PROTOCOL: u64 = 0x0b21;
const SET_IDLE: u64 = 0x0a21;
const PORT_STATUS: u64 = 0x00a3;
const SET_PORT_FEATURE: u64 = 0x0323;
const CLEAR_PORT_FEATURE: u64 = 0x0123;
const PORT_POWER: u64 = 8;
const RESET_PORT: u64 = 4;
const CONNECTION_CHANGE: u64 = 16;
const RESET_CHANGE: u64 = 20;
const LINK_STATE_CHANGE: u64 = 25;
const WARM_RESET: u64 = 28;
const WARM_RESET_CHANGE: u64 = 29;
/// The changes a hub port reports after a reset, which are cleared.
const USB2_PORT_CHANGES: [u64; 2] = [RESET_CHANGE, CONNECTION_CHANGE];
/// The same for a USB 3 hub's port, after a warm reset.
const USB3_PORT_CHANGES: [u64; 4] = [
    RESET_CHANGE,
    CONNECTION_CHANGE,
    WARM_RESET_CHANGE,
    LINK_STATE_CHANGE,
];
const HUB_CONNECTED: u16 = 1;
const HUB_ENABLED: u16 = 1 << 1;
const HUB_RESETTING: u16 = 1 << 4;
const DESCRIPTORS: u16 = 256;
/// The conditions a stick may report once each before its first command
/// runs: the unit attentions of a reset and of a new medium, and one more.
const ATTENTIONS: usize = 3;
const SECTOR: usize = 512;
const LIMIT: u64 = 1000;
const PAUSE: u64 = 10;
const MAX_STASHED: usize = 16;

/// The control word of the link TRB that closes every ring, toggling the
/// cycle bit.
const LINK_CONTROL: u32 = LINK << 10 | TOGGLE;

/// Word 1 of an endpoint context (xHCI specification, "Endpoint Context"):
/// bits 2:1 the error count (`CErr`, 3 retries), bits 5:3 the endpoint type
/// and bits 31:16 the maximum packet size.
const fn endpoint_info(kind: u32, packet: u32) -> u32 {
    ERRORS | kind << 3 | packet << 16
}

struct Device {
    slot: u32,
    place: Place,
    memory: Dma,
    control: Ring,
    first: Ring,
    second: Ring,
    /// The control or bulk transfers ran out of time once: the controller may
    /// still use their buffers and answer them late, so they start no more.
    control_stuck: bool,
    bulk_stuck: bool,
}

struct Controller {
    registers: Registers,
    memory: Dma,
    scratch: Vec<Dma>,
    operational: usize,
    runtime: usize,
    doorbells: usize,
    stride: usize,
    /// How many bits of address the controller takes.
    address_bits: u64,
    ports: usize,
    commands: Ring,
    /// The command that ran out of time, until its completion comes.
    late: Option<Wanted>,
    events: Ring,
    line: Option<u64>,
    devices: Vec<Device>,
    /// The cleared memory of a device given up, for the next one.
    spare: Option<Dma>,
    /// The clock reading from which no device is tried again.
    retries_end: u64,
    stashed: Vec<Trb>,
    tag: u32,
    /// The interface version, in binary-coded decimal (0x0110 for 1.10).
    version: u32,
    /// The scratchpad pages the controller asked for.
    scratchpads: usize,
    /// The completion code of the last transfer or command that failed for
    /// the device being set up.
    failed_code: u32,
}

/// Where a device plugs in: a root hub port, from 1, or a port of the hub
/// `device` at `place`.
#[derive(Clone, Copy)]
enum Socket {
    Root(u32),
    Hub {
        device: usize,
        place: Place,
        port: u8,
    },
}

impl fmt::Display for Socket {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root(port) => write!(out, "{port}"),
            Self::Hub { place, port, .. } => write!(out, "{place}.{port}"),
        }
    }
}

/// A device that answered: its index, its place, and its device and
/// configuration descriptors.
struct Identified {
    device: usize,
    place: Place,
    identity: [u8; 18],
    configuration: [u8; DESCRIPTORS as usize],
}

/// Why a device was not attached: the stage that failed, its error and the
/// controller's completion code, 0 when it gave none.
struct Skipped {
    stage: &'static str,
    error: Error,
    code: u32,
}

/// Names the stage of a result that failed, for a `Skipped`.
trait At<T> {
    fn at(self, stage: &'static str) -> Result<T, (&'static str, Error)>;
}

impl<T> At<T> for Result<T, Error> {
    fn at(self, stage: &'static str) -> Result<T, (&'static str, Error)> {
        self.map_err(|error| (stage, error))
    }
}

/// Writes `bytes` at `at` in `memory` and hands them over, so the controller
/// sees them before anything written later: only what tells it to look, a
/// cycle bit or a doorbell, has to come after.
fn put(memory: &mut Dma, at: usize, bytes: &[u8]) -> Result<(), Error> {
    if memory.write(at, bytes) {
        memory.hand_over(at..at.saturating_add(bytes.len()))
    } else {
        Err(Error::BadAddress)
    }
}

/// The same for a word, in one write that the controller cannot see half of.
fn put_word(memory: &mut Dma, at: usize, word: u32) -> Result<(), Error> {
    if memory.store_u32(at, word) {
        memory.hand_over(at..at.saturating_add(4))
    } else {
        Err(Error::BadAddress)
    }
}

/// The `N` bytes at `at` in `memory`, as the controller left them once it
/// said, in an event or its cycle bit, that they are there.
fn taken<const N: usize>(memory: &mut Dma, at: usize) -> Result<[u8; N], Error> {
    memory.take_back(at..at.saturating_add(N))?;
    memory.read(at).ok_or(Error::BadAddress)
}

/// The same for the word at `at`, in one read that the controller cannot
/// tear.
fn taken_word(memory: &mut Dma, at: usize) -> Result<u32, Error> {
    memory.take_back(at..at.saturating_add(4))?;
    memory.word(at).ok_or(Error::BadAddress)
}

/// The bus address of offset `at` in `memory`.
const fn bus_address(memory: &Dma, at: usize) -> u64 {
    memory.address().saturating_add(at as u64)
}

/// The `pages` scratchpad pages the controller asks for, in allocations of
/// at most [`SCRATCH_CHUNK`] pages. Scratchpad pages have the controller's
/// page size, so a controller that asks for more than [`MAX_SCRATCH`] pages,
/// or for any without taking 4 KiB pages, is refused.
fn scratchpad(pages: usize, sizes: u32, address_bits: u64) -> Result<Vec<Dma>, Error> {
    if pages > MAX_SCRATCH || (pages > 0 && sizes & 1 == 0) {
        return Err(Error::NoMemory);
    }
    let mut buffers = Vec::new();
    let mut left = pages;
    while left > 0 {
        let chunk = left.min(SCRATCH_CHUNK);
        buffers.push(Dma::allocate_within(
            MEMORY,
            chunk.saturating_mul(PAGE) as u64,
            address_bits,
        )?);
        left = left.saturating_sub(chunk);
    }
    Ok(buffers)
}

fn link(memory: &mut Dma, at: usize) -> Result<(), Error> {
    let trb = Trb {
        parameter: bus_address(memory, at),
        status: 0,
        control: LINK_CONTROL,
    };
    put(memory, at.saturating_add(LINK_AT), &trb.bytes(0))
}

/// Adds `trb` to `ring`: the word with its cycle bit goes last, since a
/// controller already running the ring may look at any time.
fn push(memory: &mut Dma, ring: &mut Ring, trb: Trb) -> Result<(), Error> {
    let (at, cycle) = (ring.current(), ring.cycle());
    put(memory, at, trb.bytes(cycle).split_at(CONTROL_WORD).0)?;
    put_word(memory, at.saturating_add(CONTROL_WORD), trb.control | cycle)?;
    if let Some(cycle) = ring.produced() {
        let control = LINK_CONTROL | cycle;
        let at = ring.start().saturating_add(LINK_AT + CONTROL_WORD);
        put_word(memory, at, control)?;
    }
    Ok(())
}

const fn ring_pointer(memory: &Dma, at: usize) -> [u32; 2] {
    halves(bus_address(memory, at) | CYCLE as u64)
}

/// The device context index of endpoint `number` (xHCI specification,
/// "Device Context Index"): twice the number, plus one for an IN endpoint.
fn endpoint_target(number: u8, inward: bool) -> u32 {
    u32::from(number).saturating_mul(2) | u32::from(inward)
}

/// The clock reading `milliseconds` from now.
fn deadline(milliseconds: u64) -> u64 {
    clock().saturating_add(milliseconds)
}

/// Halts and resets the controller whose operational registers lie at
/// `operational`.
fn halt_and_reset(registers: &mut Registers, operational: usize) -> Result<(), Error> {
    let command = operational.saturating_add(COMMAND);
    let status = operational.saturating_add(STATUS);
    registers.write(command, 0);
    wait(None, LIMIT, || registers.read(status) & HALTED != 0)?;
    registers.write(command, RESET);
    wait(None, LIMIT, || {
        registers.read(command) & RESET == 0 && registers.read(status) & NOT_READY == 0
    })
}

impl Controller {
    fn open(interrupts: bool, test_mode: bool) -> Result<Self, Failure> {
        let mut registers = Registers::map(REGISTERS).step("registers")?;
        let first = registers.read(0);
        let operational = capabilities::operational_offset(first);
        let structure = registers.read(STRUCTURE);
        let features = registers.read(FEATURES);
        let scratch = capabilities::scratchpad_pages(registers.read(SCRATCHPADS));
        let version = capabilities::interface_version(first);
        let extended = capabilities::extended_capabilities_offset(features);
        if extended != 0 {
            take_ownership(&mut registers, extended).step("firmware handoff")?;
        }
        halt_and_reset(&mut registers, operational).step("reset")?;
        let address_bits = capabilities::address_bits(features);
        let memory = Dma::allocate_within(MEMORY, BASE_BYTES, address_bits).step("memory")?;
        let sizes = registers.read(operational.saturating_add(PAGE_SIZES));
        let buffers = scratchpad(scratch, sizes, address_bits).step("scratchpad")?;
        let mut controller = Self {
            operational,
            runtime: capabilities::runtime_offset(registers.read(RUNTIME)),
            doorbells: capabilities::doorbell_offset(registers.read(DOORBELLS)),
            stride: capabilities::context_size(features),
            address_bits,
            ports: capabilities::root_ports(structure),
            registers,
            memory,
            scratch: Vec::new(),
            commands: Ring::new(COMMANDS_AT),
            late: None,
            events: Ring::new(EVENTS_AT),
            line: interrupts.then_some(INTERRUPT),
            devices: Vec::new(),
            spare: None,
            retries_end: 0,
            stashed: Vec::new(),
            tag: 0,
            version,
            scratchpads: scratch,
            failed_code: 0,
        };
        if test_mode {
            let blocked = driver::prove_blocked_dma(&mut controller);
            driver::say_blocked(CONSOLE, "xhci", blocked);
            halt_and_reset(&mut controller.registers, operational).step("reset")?;
        }
        controller
            .start(
                capabilities::device_slots(structure).min(MAX_DEVICES),
                &buffers,
            )
            .step("controller start")?;
        controller.scratch = buffers;
        Ok(controller)
    }

    /// The bus address of offset `at` in the controller's own memory.
    const fn address_of(&self, at: usize) -> u64 {
        bus_address(&self.memory, at)
    }

    fn device(&self, index: usize) -> Result<&Device, Error> {
        self.devices.get(index).ok_or(Error::NotFound)
    }

    fn device_mut(&mut self, index: usize) -> Result<&mut Device, Error> {
        self.devices.get_mut(index).ok_or(Error::NotFound)
    }

    /// The offset of the operational register at `offset`.
    const fn operational_at(&self, offset: usize) -> usize {
        self.operational.saturating_add(offset)
    }

    /// The offset of the interrupter register at `offset`.
    const fn interrupter_at(&self, offset: usize) -> usize {
        self.runtime
            .saturating_add(INTERRUPTER)
            .saturating_add(offset)
    }

    /// The offset of the status and control register of root hub port
    /// `port`, counted from 0.
    const fn port_at(&self, port: usize) -> usize {
        self.operational_at(PORTS.saturating_add(port.saturating_mul(0x10)))
    }

    fn operational(&mut self, offset: usize, value: u32) {
        self.registers.write(self.operational_at(offset), value);
    }

    fn status(&self) -> u32 {
        self.registers.read(self.operational_at(STATUS))
    }

    fn wide(&mut self, offset: usize, value: u64) {
        let [low, high] = halves(value);
        self.registers.write(offset, low);
        self.registers.write(offset.saturating_add(4), high);
    }

    fn start(&mut self, slots: u32, scratch: &[Dma]) -> Result<(), Error> {
        if !scratch.is_empty() {
            let pages = scratch.iter().flat_map(|buffer| {
                (0..buffer.len())
                    .step_by(PAGE)
                    .map(|page| bus_address(buffer, page))
            });
            for (index, page) in pages.enumerate() {
                let entry = SCRATCH_AT.saturating_add(index.saturating_mul(8));
                put(&mut self.memory, entry, &page.to_le_bytes())?;
            }
            let array = self.address_of(SCRATCH_AT);
            put(&mut self.memory, SLOTS_AT, &array.to_le_bytes())?;
        }
        self.operational(CONFIGURE, slots);
        self.wide(self.operational_at(CONTEXTS), self.address_of(SLOTS_AT));
        link(&mut self.memory, COMMANDS_AT)?;
        self.wide(
            self.operational_at(COMMAND_RING),
            self.address_of(COMMANDS_AT) | u64::from(CYCLE),
        );
        let mut segment = [0; 16];
        segment[..8].copy_from_slice(&self.address_of(EVENTS_AT).to_le_bytes());
        segment[8..12].copy_from_slice(&(TRBS as u32).to_le_bytes());
        put(&mut self.memory, SEGMENTS_AT, &segment)?;
        self.registers.write(self.interrupter_at(8), 1);
        self.wide(self.interrupter_at(0x18), self.address_of(EVENTS_AT));
        self.wide(self.interrupter_at(0x10), self.address_of(SEGMENTS_AT));
        self.registers
            .write(self.interrupter_at(0), PENDING | ENABLED);
        self.operational(COMMAND, RUN | INTERRUPTS_ON);
        wait(None, LIMIT, || self.status() & HALTED == 0)
    }

    fn doorbell(&mut self, slot: u32, target: u32) {
        self.registers.write(
            self.doorbells
                .saturating_add((slot as usize).saturating_mul(4)),
            target,
        );
    }

    fn event(&mut self) -> Result<Option<Trb>, Error> {
        let at = self.events.current();
        let control = taken_word(&mut self.memory, at.saturating_add(CONTROL_WORD))?;
        if !self.events.holds(control) {
            return Ok(None);
        }
        let parameter = taken(&mut self.memory, at)?;
        let status = taken_word(&mut self.memory, at.saturating_add(STATUS_WORD))?;
        self.events.consumed();
        let dequeue = self.address_of(self.events.current()) | BUSY_EVENTS;
        self.wide(self.interrupter_at(0x18), dequeue);
        Ok(Some(Trb {
            parameter: le::u64(parameter),
            status,
            control,
        }))
    }

    fn next_event(&mut self) -> Result<Option<Trb>, Error> {
        if self.stashed.is_empty() {
            self.event()
        } else {
            Ok(Some(self.stashed.remove(0)))
        }
    }

    fn acknowledge(&mut self) {
        self.registers
            .write(self.interrupter_at(0), PENDING | ENABLED);
        self.operational(STATUS, EVENT);
    }

    fn idle(&mut self, until: u64) {
        self.acknowledge();
        let lines = self.line.as_slice();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a wait that ends early or fails only makes the loop look again sooner"
        )]
        let _ = wait_any(lines, until);
    }

    fn expect(&mut self, wanted: Wanted) -> Result<Trb, Error> {
        let mut patience = Patience::new(LIMIT);
        loop {
            let next = self.event()?;
            if next.is_some_and(|event| self.late.is_some_and(|late| late.matches(event))) {
                self.late = None;
            }
            match next.map(|event| wanted.sort(event)) {
                Some(Sorted::Done(event)) => return Ok(event),
                Some(Sorted::Failed(code)) => {
                    self.failed_code = code;
                    return Err(Error::BadAddress);
                }
                Some(Sorted::Other(event)) if self.stashed.len() < MAX_STASHED => {
                    self.stashed.push(event);
                }
                _ => {}
            }
            if patience.ran_out() {
                return Err(Error::TimedOut);
            }
            if next.is_none() {
                self.idle(deadline(PAUSE));
            }
        }
    }

    /// Runs `command` and returns the slot ID its completion event carries.
    fn command(&mut self, command: Trb) -> Result<u32, Error> {
        self.settle()?;
        let wanted = Wanted::Command(self.address_of(self.commands.current()));
        push(&mut self.memory, &mut self.commands, command)?;
        self.doorbell(0, 0);
        let answer = self.expect(wanted);
        if answer == Err(Error::TimedOut) {
            self.late = Some(wanted);
        }
        answer.map(Trb::slot)
    }

    /// Waits for the completion of the command that ran out of time, if any:
    /// until it comes the controller may still read the input context.
    fn settle(&mut self) -> Result<(), Error> {
        let Some(late) = self.late else {
            return Ok(());
        };
        let code = self.failed_code;
        let answer = self.expect(late);
        self.failed_code = code;
        match answer {
            Err(Error::TimedOut) => Err(Error::TimedOut),
            _ => Ok(()),
        }
    }

    /// Clears the input context for the next command, once the controller
    /// no longer reads it for an earlier one.
    fn clear_input(&mut self) -> Result<(), Error> {
        self.settle()?;
        put(&mut self.memory, INPUT_AT, &[0; PAGE])
    }

    /// Powers every root port the reset left off, as a controller with port
    /// power control does, and gives devices time to show up.
    fn power_ports(&mut self) {
        for port in 0..self.ports {
            let at = self.port_at(port);
            if self.registers.read(at) & PORT_POWERED == 0 {
                self.set_port(at, PORT_POWERED);
            }
        }
        sleep(SETTLE_MS);
        self.retries_end = deadline(RETRIES_MS);
    }

    /// Sets `bits` in the port status and control register at `at`, keeping
    /// its other bits but writing the enable and change bits as 0, since a 1
    /// there would disable the port or clear a change not named in `bits`.
    fn set_port(&mut self, at: usize, bits: u32) {
        let state = self.registers.read(at);
        self.registers
            .write(at, state & !(PORT_ENABLED | CHANGES) | bits);
    }

    /// Resets root hub port `port`, from 1, gives its device the pause of
    /// this `attempt`, and returns the speed, or `None` when nothing is
    /// connected. A USB 2 device is reset even on an enabled port, since it
    /// may still hold the address an earlier driver gave it.
    fn reset(&mut self, port: u32, attempt: Attempt) -> Result<Option<u32>, Error> {
        let at = self.port_at((port as usize).saturating_sub(1));
        let state = self.registers.read(at);
        if state & CONNECTED == 0 {
            return Ok(None);
        }
        if state & PORT_ENABLED == 0 || speed_id(state) < SUPER_SPEED || attempt.again {
            self.set_port(at, PORT_RESET | RESET_DONE);
            wait(None, LIMIT, || self.registers.read(at) & RESET_DONE != 0)?;
            sleep(attempt.recovery_ms);
        }
        let state = self.registers.read(at);
        self.set_port(at, RESET_DONE);
        if state & PORT_ENABLED != 0 {
            Ok(Some(speed_id(state)))
        } else if state & CONNECTED == 0 {
            Ok(None)
        } else {
            Err(Error::NotFound)
        }
    }

    fn context(&mut self, index: usize, words: &[(usize, u32)]) -> Result<(), Error> {
        for &(word, value) in words {
            let at = INPUT_AT
                .saturating_add(index.saturating_mul(self.stride))
                .saturating_add(word.saturating_mul(4));
            put(&mut self.memory, at, &value.to_le_bytes())?;
        }
        Ok(())
    }

    /// The first three words of a slot context (xHCI specification, "Slot
    /// Context"): the route string in bits 19:0, the speed in 23:20, the hub
    /// flag in bit 26 (`hub`, already shifted) and the last valid context
    /// (`entries`) in 31:27; then the root hub port in bits 23:16 of word 1;
    /// then the transaction translator's hub slot, port and think time.
    fn slot_words(place: Place, entries: u32, hub: u32) -> [(usize, u32); 3] {
        [
            (0, place.route | place.speed << 20 | hub | entries << 27),
            (1, place.root << 16),
            (2, place.translator),
        ]
    }

    /// Gives a slot and an address to the device at `place`. A device that
    /// takes no address stays in `devices` for [`Self::give_up`].
    fn address(&mut self, place: Place) -> Result<(), Error> {
        if self.devices.len() >= MAX_DEVICES as usize {
            return Err(Error::NoMemory);
        }
        let spare = self.spare.take();
        let allocate = || Dma::allocate_within(MEMORY, DEVICE_BYTES, self.address_bits);
        let mut memory = spare.map_or_else(allocate, Ok)?;
        let slot = match self.command(Trb::command(0, ENABLE_SLOT, 0)) {
            Ok(slot @ 1..=MAX_DEVICES) => slot,
            other => {
                self.spare = Some(memory);
                return Err(other.err().unwrap_or(Error::NoMemory));
            }
        };
        for ring in [CONTROL_RING, FIRST_RING, SECOND_RING] {
            link(&mut memory, ring)?;
        }
        put(
            &mut self.memory,
            SLOTS_AT.saturating_add((slot as usize).saturating_mul(8)),
            &memory.address().to_le_bytes(),
        )?;
        let packet = match place.speed {
            HIGH_SPEED => 64,
            SUPER_SPEED.. => 512,
            _ => 8,
        };
        let [low, high] = ring_pointer(&memory, CONTROL_RING);
        self.devices.push(Device {
            slot,
            place,
            memory,
            control: Ring::new(CONTROL_RING),
            first: Ring::new(FIRST_RING),
            second: Ring::new(SECOND_RING),
            control_stuck: false,
            bulk_stuck: false,
        });
        self.clear_input()?;
        self.context(0, &[(1, 0b11)])?;
        self.context(1, &Self::slot_words(place, 1, 0))?;
        self.context(
            2,
            &[
                (1, endpoint_info(CONTROL_ENDPOINT, packet)),
                (2, low),
                (3, high),
                (4, 8),
            ],
        )?;
        self.command(Trb::command(
            self.address_of(INPUT_AT),
            ADDRESS_DEVICE,
            slot,
        ))?;
        sleep(ADDRESSED_MS);
        Ok(())
    }

    /// Gives up the device at `index`, the last one, if it got that far:
    /// frees its slot and keeps its memory for the next device. On an error
    /// the controller may still use both, so they stay taken.
    fn give_up(&mut self, index: usize) -> Result<(), Error> {
        let Some(slot) = self.devices.get(index).map(|device| device.slot) else {
            return Ok(());
        };
        self.command(Trb::command(0, DISABLE_SLOT, slot))?;
        put(
            &mut self.memory,
            SLOTS_AT.saturating_add((slot as usize).saturating_mul(8)),
            &[0; 8],
        )?;
        self.stashed.retain(|event| event.slot() != slot);
        let mut memory = self.devices.remove(index).memory;
        for page in (0..memory.len()).step_by(PAGE) {
            put(&mut memory, page, &[0; PAGE])?;
        }
        self.spare = Some(memory);
        Ok(())
    }

    /// Runs a control request on `device`, reading up to `length` bytes into
    /// its data buffer, cleared first so a short reply leaves no bytes of an
    /// earlier one there.
    fn request(&mut self, device: usize, setup: u64, length: u16) -> Result<(), Error> {
        let entry = self.device_mut(device)?;
        if entry.control_stuck {
            return Err(Error::TimedOut);
        }
        let memory = &mut entry.memory;
        if length > 0 {
            put(memory, DATA_AT, &[0; DESCRIPTORS as usize])?;
        }
        let buffer = bus_address(memory, DATA_AT);
        self.request_to(buffer, device, setup, length)
    }

    /// The first `N` bytes the last request to `device` read.
    fn reply<const N: usize>(&mut self, device: usize) -> Result<[u8; N], Error> {
        taken(&mut self.device_mut(device)?.memory, DATA_AT)
    }

    /// Runs a control request on `device`, which writes up to `length` bytes
    /// at the bus address `buffer`.
    fn request_to(
        &mut self,
        buffer: u64,
        device: usize,
        setup: u64,
        length: u16,
    ) -> Result<(), Error> {
        let stage = if length > 0 { IN_DATA } else { 0 };
        let entry = self.device_mut(device)?;
        if entry.control_stuck {
            return Err(Error::TimedOut);
        }
        let (memory, ring) = (&mut entry.memory, &mut entry.control);
        push(
            memory,
            ring,
            Trb::new(setup | u64::from(length) << 48, 8, SETUP, IMMEDIATE | stage),
        )?;
        if length > 0 {
            push(
                memory,
                ring,
                Trb::new(buffer, u32::from(length), DATA, INWARD),
            )?;
        }
        let direction = if length > 0 { 0 } else { INWARD };
        push(
            memory,
            ring,
            Trb::new(0, 0, STATUS_STAGE, COMPLETE | direction),
        )?;
        let slot = entry.slot;
        self.doorbell(slot, 1);
        let answer = self.expect(Wanted::Transfer { slot, endpoint: 1 });
        self.device_mut(device)?.control_stuck = answer == Err(Error::TimedOut);
        answer.map(drop)
    }

    /// Reads the largest packet a full-speed `device`'s control endpoint
    /// takes, which can be 8 to 64 bytes, from the first 8 bytes of its
    /// device descriptor, and tells the controller when it is not the 8
    /// assumed so far: a longer reply would be taken as babble.
    fn learn_packet_size(&mut self, device: usize) -> Result<(), Error> {
        self.request(device, GET_DESCRIPTOR | DEVICE << 16, 8)?;
        let head = self.reply::<8>(device)?;
        let packet = control_packet(&head).ok_or(Error::NotFound)?;
        if packet == 8 {
            return Ok(());
        }
        let slot = self.device(device)?.slot;
        self.clear_input()?;
        self.context(0, &[(1, 0b10)])?;
        self.context(
            2,
            &[(1, endpoint_info(CONTROL_ENDPOINT, u32::from(packet)))],
        )?;
        self.command(Trb::command(
            self.address_of(INPUT_AT),
            EVALUATE_CONTEXT,
            slot,
        ))
        .map(drop)
    }

    fn descriptors(
        &mut self,
        device: usize,
    ) -> Result<([u8; 18], [u8; DESCRIPTORS as usize]), Error> {
        self.request(device, GET_DESCRIPTOR | DEVICE << 16, 18)?;
        let identity = self.reply::<18>(device)?;
        self.request(device, GET_DESCRIPTOR | CONFIGURATION << 16, DESCRIPTORS)?;
        let mut configuration = self.reply::<{ DESCRIPTORS as usize }>(device)?;
        let total = usize::from(le::u16([configuration[2], configuration[3]]));
        let end = total.min(configuration.len());
        if let Some(unused) = configuration.get_mut(end..) {
            unused.fill(0);
        }
        Ok((identity, configuration))
    }

    fn endpoints(
        &mut self,
        device: usize,
        slot_extra: (u32, u32),
        endpoints: &[(u32, [(usize, u32); 5])],
    ) -> Result<(), Error> {
        let entry = self.device(device)?;
        let (slot, place) = (entry.slot, entry.place);
        let last = endpoints
            .iter()
            .map(|&(target, _)| target)
            .max()
            .unwrap_or(1);
        let added = endpoints
            .iter()
            .fold(1, |flags, &(target, _)| flags | 1 << target);
        self.clear_input()?;
        self.context(0, &[(1, added)])?;
        let mut words = Self::slot_words(place, last, slot_extra.0);
        words[1].1 |= slot_extra.1 << 24;
        self.context(1, &words)?;
        for (target, words) in endpoints {
            self.context((*target as usize).saturating_add(1), words)?;
        }
        let input = self.address_of(INPUT_AT);
        self.command(Trb::command(input, CONFIGURE_ENDPOINT, slot))
            .map(drop)
    }

    /// Sets up the device in `socket`, if any, or logs why it was skipped.
    fn connect(&mut self, socket: Socket, found: &mut Found) {
        let attached = match identify(|attempt| self.try_identify(socket, attempt)) {
            Ok(None) => return,
            Ok(Some(identified)) => {
                self.set_up(&identified, found)
                    .map_err(|(stage, error)| Skipped {
                        stage,
                        error,
                        code: self.failed_code,
                    })
            }
            Err(skipped) => Err(skipped),
        };
        if let Err(skipped) = attached {
            say_failed(socket, "skipped", &skipped);
        }
    }

    /// Resets the port at `socket` and reads what its device is. A device
    /// that fails is given up, so that it can be tried again from the start,
    /// unless the controller still owes an answer to a command or
    /// [`RETRIES_MS`] are over.
    fn try_identify(
        &mut self,
        socket: Socket,
        attempt: Attempt,
    ) -> Result<Option<Identified>, Failed<Skipped>> {
        self.failed_code = 0;
        let index = self.devices.len();
        self.identify_stages(socket, attempt)
            .map_err(|(stage, error)| {
                let skipped = Skipped {
                    stage,
                    error,
                    code: self.failed_code,
                };
                let over = error == Error::NoMemory || clock() >= self.retries_end;
                if over || self.give_up(index).is_err() || self.late.is_some() {
                    return Failed::Final(skipped);
                }
                say_failed(socket, "attempt failed", &skipped);
                Failed::Again(skipped)
            })
    }

    fn identify_stages(
        &mut self,
        socket: Socket,
        attempt: Attempt,
    ) -> Result<Option<Identified>, (&'static str, Error)> {
        let (stage, place) = match socket {
            Socket::Root(port) => {
                let speed = self.reset(port, attempt);
                let place = speed.map(|speed| speed.map(|speed| Place::root(port, speed)));
                ("reset", place)
            }
            Socket::Hub { device, port, .. } => {
                ("hub port", self.hub_port_place(device, port, attempt))
            }
        };
        let place = match place.at(stage)? {
            Some(place) => place,
            None if attempt.again => return Err((stage, Error::NotFound)),
            None => return Ok(None),
        };
        let device = self.devices.len();
        self.address(place).at("address")?;
        if place.speed == FULL_SPEED {
            self.learn_packet_size(device).at("packet size")?;
        }
        let (identity, configuration) = self.descriptors(device).at("descriptors")?;
        Ok(Some(Identified {
            device,
            place,
            identity,
            configuration,
        }))
    }

    /// Logs what the device is, and sets it up as a hub, a keyboard or a
    /// stick, or logs it as unused. One that is both a keyboard and a stick
    /// is a stick once another keyboard was found.
    fn set_up(
        &mut self,
        identified: &Identified,
        found: &mut Found,
    ) -> Result<(), (&'static str, Error)> {
        let Identified {
            device,
            place,
            ref identity,
            ref configuration,
        } = *identified;
        say_device(place, identity, configuration);
        let mut line = Text::<96>::new();
        line.add(format_args!("xhci "));
        if identity[4] == HUB {
            let ports = self.hub(device, configuration[5]).at("hub")?;
            line.add(format_args!("hub port={place}"));
            line.add(format_args!(" ports={ports}"));
            say_text(&line);
            for port in 1..=ports {
                self.connect(
                    Socket::Hub {
                        device,
                        place,
                        port,
                    },
                    found,
                );
            }
            return Ok(());
        }
        let storage = find_storage(configuration);
        if (found.keyboards.is_empty() || storage.is_none())
            && let Some(keyboard) = find_keyboard(configuration)
        {
            let target = self.keyboard(device, keyboard).at("keyboard")?;
            let slot = self.device(device).at("keyboard")?.slot;
            line.add(format_args!("keyboard port={place} slot={slot}"));
            say_text(&line);
            found.keyboards.push(Typing {
                device,
                target,
                slot,
                previous: [0; REPORT],
                typed: false,
            });
            return Ok(());
        }
        if let Some(storage) = storage {
            let (stick, head) = self.storage(device, storage).at("storage")?;
            found.stick.get_or_insert(stick);
            let flush = flush_name(self.empty_cache(stick));
            line.add(format_args!("storage port={place}"));
            let blocks = stick.blocks;
            line.add(format_args!(" blocks={blocks} flush={flush} first="));
            for byte in head {
                let shown = if byte.is_ascii_alphanumeric() {
                    char::from(byte)
                } else {
                    '.'
                };
                line.add(format_args!("{shown}"));
            }
            say_text(&line);
            return Ok(());
        }
        line.add(format_args!("unused port={place}"));
        say_text(&line);
        Ok(())
    }

    /// Sets up the hub `device` and powers its ports. A USB 3 hub
    /// reads its own descriptor and is told its depth, its place in the
    /// route string of the devices below it.
    fn hub(&mut self, device: usize, configuration: u8) -> Result<u8, Error> {
        let place = self.device(device)?.place;
        let superspeed = place.speed >= SUPER_SPEED;
        let (ports, power, think) = self.hub_descriptor(device, superspeed)?;
        self.request(
            device,
            SET_CONFIGURATION | u64::from(configuration) << 16,
            0,
        )?;
        if superspeed {
            let depth = u64::from(place.depth) << 16;
            self.request(device, SET_HUB_DEPTH | depth, 0)?;
        }
        let entry = self.device_mut(device)?;
        if entry.place.speed == HIGH_SPEED {
            entry.place.translator |= u32::from(think) << 16;
        }
        self.endpoints(device, (HUB_SLOT, u32::from(ports)), &[])?;
        for port in 1..=ports {
            self.request(
                device,
                SET_PORT_FEATURE | PORT_POWER << 16 | u64::from(port) << 32,
                0,
            )?;
        }
        sleep(u64::from(power).saturating_mul(2).saturating_add(20));
        Ok(ports)
    }

    /// The ports, power-on time and think time from the hub `device`'s
    /// USB 2 or, for a `superspeed` hub, USB 3 hub descriptor.
    fn hub_descriptor(&mut self, device: usize, superspeed: bool) -> Result<(u8, u8, u8), Error> {
        let (request, length) = if superspeed {
            (SUPERSPEED_HUB_DESCRIPTOR, 12)
        } else {
            (HUB_DESCRIPTOR, 9)
        };
        self.request(device, request, length)?;
        let descriptor = self.reply::<12>(device)?;
        hub_ports(&descriptor, superspeed).ok_or(Error::NotFound)
    }

    fn port_status(&mut self, device: usize, port: u8) -> Result<u16, Error> {
        self.request(device, PORT_STATUS | u64::from(port) << 32, 4)?;
        let status = self.reply::<2>(device)?;
        Ok(le::u16(status))
    }

    /// Resets `port` of the hub `device`, gives its device the pause of this
    /// `attempt` and returns where it is, or `None` when nothing is
    /// connected to it.
    fn hub_port_place(
        &mut self,
        device: usize,
        port: u8,
        attempt: Attempt,
    ) -> Result<Option<Place>, Error> {
        let parent = self.device(device)?.place;
        if self.port_status(device, port)? & HUB_CONNECTED == 0 {
            return Ok(None);
        }
        if parent.depth >= MAX_DEPTH {
            return Err(Error::NoMemory);
        }
        let status = self.reset_hub_port(device, port, parent.speed >= SUPER_SPEED)?;
        sleep(attempt.recovery_ms);
        let slot = self.device(device)?.slot;
        let place = parent.below(port, status, slot).ok_or(Error::NotFound)?;
        Ok(Some(place))
    }

    /// Resets `port` of the hub `device`, waits until it is enabled and
    /// returns its status. A `superspeed` hub's port gets a warm reset,
    /// which also brings back a link left inactive, and its link changes
    /// are cleared with the others.
    fn reset_hub_port(&mut self, device: usize, port: u8, superspeed: bool) -> Result<u16, Error> {
        let feature = |feature: u64| feature << 16 | u64::from(port) << 32;
        let (reset, changes) = if superspeed {
            (WARM_RESET, &USB3_PORT_CHANGES[..])
        } else {
            (RESET_PORT, &USB2_PORT_CHANGES[..])
        };
        self.request(device, SET_PORT_FEATURE | feature(reset), 0)?;
        let mut patience = Patience::new(LIMIT);
        let status = loop {
            let status = self.port_status(device, port)?;
            if status & HUB_RESETTING == 0 && status & HUB_ENABLED != 0 {
                break status;
            }
            if patience.ran_out() {
                return Err(Error::TimedOut);
            }
            sleep(PAUSE);
        };
        for &change in changes {
            self.request(device, CLEAR_PORT_FEATURE | feature(change), 0)?;
        }
        Ok(status)
    }

    fn keyboard(&mut self, device: usize, found: Keyboard) -> Result<u32, Error> {
        self.request(
            device,
            SET_CONFIGURATION | u64::from(found.configuration) << 16,
            0,
        )?;
        let interface = u64::from(found.interface) << 32;
        self.request(device, SET_PROTOCOL | interface, 0)?;
        self.request(device, SET_IDLE | interface, 0)?;
        let speed = self.device(device)?.place.speed;
        let target = endpoint_target(found.endpoint, true);
        let interval = if speed >= HIGH_SPEED {
            u32::from(found.interval.clamp(1, 16)).saturating_sub(1)
        } else {
            (u32::from(found.interval.max(1)) * 8).ilog2()
        };
        let [low, high] = ring_pointer(&self.device(device)?.memory, FIRST_RING);
        let packet = u32::from(found.max_packet);
        self.endpoints(
            device,
            (0, 0),
            &[(
                target,
                [
                    (0, interval << 16),
                    (1, endpoint_info(INTERRUPT_IN, packet)),
                    (2, low),
                    (3, high),
                    (4, packet | packet << 16),
                ],
            )],
        )?;
        Ok(target)
    }

    fn storage(&mut self, device: usize, found: Storage) -> Result<(Stick, [u8; 8]), Error> {
        self.request(
            device,
            SET_CONFIGURATION | u64::from(found.configuration) << 16,
            0,
        )?;
        let memory = &self.device(device)?.memory;
        let (output, input) = (
            ring_pointer(memory, FIRST_RING),
            ring_pointer(memory, SECOND_RING),
        );
        let endpoint = |kind: u32, packet: u16, [low, high]: [u32; 2]| {
            let packet = u32::from(packet);
            [
                (0, 0),
                (1, endpoint_info(kind, packet)),
                (2, low),
                (3, high),
                (4, SECTOR as u32),
            ]
        };
        let targets = (
            endpoint_target(found.output, false),
            endpoint_target(found.input, true),
        );
        self.endpoints(
            device,
            (0, 0),
            &[
                (targets.0, endpoint(BULK_OUT, found.packet_out, output)),
                (targets.1, endpoint(BULK_IN, found.packet_in, input)),
            ],
        )?;
        let mut answer = [0; 8];
        self.first_scsi(device, targets, &READ_CAPACITY, &mut answer)?;
        let (blocks, size) = capacity(&answer).ok_or(Error::NotFound)?;
        if size as usize != SECTOR {
            return Err(Error::NotFound);
        }
        let mut first = [0; SECTOR];
        self.scsi(device, targets, &read_command(0, 1), (&mut first, true))?;
        let mut head = [0; 8];
        head.copy_from_slice(&first[..8]);
        let stick = Stick {
            device,
            targets,
            blocks,
        };
        Ok((stick, head))
    }

    /// Moves up to `length` bytes at `at` to or from the bulk endpoint
    /// `target` and returns how many of them the device did not move, as
    /// the transfer event reports.
    fn bulk(&mut self, device: usize, target: u32, at: usize, length: usize) -> Result<u32, Error> {
        let entry = self.device_mut(device)?;
        let buffer = bus_address(&entry.memory, at);
        let ring = if target.is_multiple_of(2) {
            &mut entry.first
        } else {
            &mut entry.second
        };
        let short = if target.is_multiple_of(2) {
            0
        } else {
            SHORT_OK
        };
        push(
            &mut entry.memory,
            ring,
            Trb::new(buffer, length as u32, NORMAL, COMPLETE | short),
        )?;
        let slot = entry.slot;
        self.doorbell(slot, target);
        let answer = self.expect(Wanted::Transfer {
            slot,
            endpoint: target,
        });
        self.device_mut(device)?.bulk_stuck = answer == Err(Error::TimedOut);
        answer.map(Trb::residual)
    }

    /// Runs the first SCSI `command` after the stick is configured, which
    /// reads `data`: a stick refuses it while it holds a condition, such as
    /// the unit attention every reset leaves, until REQUEST SENSE clears it.
    fn first_scsi(
        &mut self,
        device: usize,
        targets: (u32, u32),
        command: &[u8],
        data: &mut [u8],
    ) -> Result<(), Error> {
        for _ in 0..ATTENTIONS {
            match self.scsi(device, targets, command, (data, true)) {
                Err(Error::AccessDenied) => {
                    let mut sense = [0; SENSE];
                    self.scsi(device, targets, &REQUEST_SENSE, (&mut sense, true))?;
                }
                done => return done,
            }
        }
        self.scsi(device, targets, command, (data, true))
    }

    /// Asks `stick` to write out its cache; `AccessDenied` if it refuses.
    fn empty_cache(&mut self, stick: Stick) -> Result<(), Error> {
        let (device, targets) = (stick.device, stick.targets);
        let emptied = self.scsi(device, targets, &SYNCHRONIZE_CACHE, (&mut [], false));
        if emptied != Err(Error::AccessDenied) {
            return emptied;
        }
        let mut sense = [0; SENSE];
        self.scsi(device, targets, &REQUEST_SENSE, (&mut sense, true))?;
        let refused = refuses(&sense).then_some(Error::AccessDenied);
        Err(refused.unwrap_or(Error::BadAddress))
    }

    /// Runs the SCSI `command`; its `data` comes from the device when
    /// `inward`, and goes to it otherwise. `AccessDenied` means the device
    /// refused the command. A data stage the device left short fails the
    /// command, so that a short reply never leaves the bytes of an earlier
    /// transfer to be taken as its own, but only after the status wrapper
    /// is read, so that the next command finds the endpoint in step.
    fn scsi(
        &mut self,
        device: usize,
        (output, input): (u32, u32),
        command: &[u8],
        (data, inward): (&mut [u8], bool),
    ) -> Result<(), Error> {
        if data.len() > PAGE {
            return Err(Error::NoMemory);
        }
        if self.device(device)?.bulk_stuck {
            return Err(Error::TimedOut);
        }
        self.tag = self.tag.wrapping_add(1);
        let tag = self.tag;
        let block =
            command_block(tag, data.len() as u32, inward, command).ok_or(Error::BadAddress)?;
        put(&mut self.device_mut(device)?.memory, BLOCK_AT, &block)?;
        moved_all(self.bulk(device, output, BLOCK_AT, BLOCK)?)?;
        let missing = if data.is_empty() {
            0
        } else if inward {
            self.bulk(device, input, BULK_AT, data.len())?
        } else {
            put(&mut self.device_mut(device)?.memory, BULK_AT, data)?;
            self.bulk(device, output, BULK_AT, data.len())?
        };
        moved_all(self.bulk(device, input, BULK_STATUS_AT, BULK_STATUS)?)?;
        let memory = &mut self.device_mut(device)?.memory;
        let status = taken::<BULK_STATUS>(memory, BULK_STATUS_AT)?;
        match command_status(tag, &status) {
            Some(Outcome::Passed { residue: 0 }) if missing == 0 => {}
            Some(Outcome::Failed) => return Err(Error::AccessDenied),
            _ => return Err(Error::BadAddress),
        }
        if !inward {
            return Ok(());
        }
        memory.take_back(BULK_AT..BULK_AT.saturating_add(data.len()))?;
        if memory.read_into(BULK_AT, data) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    fn listen(&mut self, device: usize, target: u32) -> Result<(), Error> {
        let entry = self.device_mut(device)?;
        let buffer = bus_address(&entry.memory, REPORT_AT);
        push(
            &mut entry.memory,
            &mut entry.first,
            Trb::new(buffer, REPORT as u32, NORMAL, COMPLETE | SHORT_OK),
        )?;
        let slot = entry.slot;
        self.doorbell(slot, target);
        Ok(())
    }

    /// Passes the keys of every keyboard on and serves the reports zone,
    /// until neither is left.
    fn run(&mut self, mut keyboards: Vec<Typing>, mut zone: Option<Zone>) -> Result<(), Error> {
        for typing in &keyboards {
            self.listen(typing.device, typing.target)?;
        }
        let mut received = [0; MAX_MESSAGE];
        loop {
            if let Some(event) = self.next_event()? {
                if let Some(typing) = keyboards.iter_mut().find(|typing| typing.owns(event)) {
                    self.key(typing, event, zone.is_some())?;
                }
                continue;
            }
            if let Some(served) = &mut zone {
                match receive(served.client, &mut received) {
                    Ok((len, moved)) => {
                        self.answer(served, received.get(..len), moved);
                        continue;
                    }
                    Err(Error::WouldBlock) => {}
                    Err(_) => {
                        release(served.client);
                        zone = None;
                    }
                }
            }
            if keyboards.is_empty() && zone.is_none() {
                return Ok(());
            }
            self.acknowledge();
            let lines = [self.line, zone.as_ref().map(|served| served.client)];
            let lines: Vec<u64> = lines.into_iter().flatten().collect();
            let until = if self.line.is_some() {
                FOREVER
            } else {
                deadline(PAUSE)
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a wait that ends early or fails only makes the loop look again sooner"
            )]
            let _ = wait_any(&lines, until);
        }
    }

    /// Passes on the keys a report from the keyboard presses, and asks for
    /// the next report. While it `serves` the reports zone, a key that finds
    /// no room is dropped, as its reader may be waiting for the zone.
    fn key(&mut self, typing: &mut Typing, event: Trb, serves: bool) -> Result<(), Error> {
        if event.succeeded() {
            let memory = &mut self.device_mut(typing.device)?.memory;
            let report = taken::<REPORT>(memory, REPORT_AT)?;
            let send = if serves {
                input::send_or_drop
            } else {
                input::send
            };
            let mut failed = false;
            pressed(&typing.previous, &report, |press| {
                if !typing.typed {
                    typing.typed = true;
                    say(format_args!("xhci first key slot={}", typing.slot));
                }
                failed = failed || send(KEYS, keys::event(Typed::Press(press))).is_err();
            });
            if failed {
                return Err(Error::PeerClosed);
            }
            typing.previous = report;
        }
        self.listen(typing.device, typing.target)
    }

    /// Has the stick's `device` write the first 4 bytes of its descriptor
    /// where they are an interrupt request, and says whether the IOMMU
    /// blocked it. The request may fail or not, depending on the controller.
    fn forge_interrupt(&mut self, device: usize) {
        let blocked = driver::prove_blocked_interrupt(self, |controller| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "only the IOMMU's log tells whether the write was blocked"
            )]
            let _ = controller.request_to(
                driver::FORGED_INTERRUPT,
                device,
                GET_DESCRIPTOR | DEVICE << 16,
                4,
            );
        });
        driver::say_blocked_interrupt(CONSOLE, "xhci", blocked);
    }

    /// Answers a block request over the reports zone, or forges an interrupt
    /// or crashes when `selftest` asks for it.
    fn answer(&mut self, served: &mut Zone, message: Option<&[u8]>, moved: Option<u64>) {
        if message == Some(driver::CRASH) {
            adkos_user::fault(adkos_user::Fault::ReadKernel);
        }
        let stick = served.stick;
        if message == Some(driver::FORGE) {
            return self.forge_interrupt(stick.device);
        }
        let mut window = Window {
            disk: StickDisk {
                controller: self,
                stick,
            },
            first: served.first,
            sectors: served.sectors,
        };
        served.server.answer(&mut window, message, moved);
    }

    /// The reports zone of `stick`, served to `client`; without one the
    /// client is let go.
    fn zone(&mut self, stick: Option<Stick>, client: u64) -> Option<Zone> {
        let found = stick.and_then(|stick| {
            let mut disk = StickDisk {
                controller: self,
                stick,
            };
            find_partition(&mut disk, adkos_gpt::REPORTS)
                .map(|(first, sectors)| (stick, first, sectors))
        });
        let Some((stick, first, sectors)) = found else {
            say(format_args!("xhci found no reports zone"));
            release(client);
            return None;
        };
        say(format_args!("xhci reports zone sectors={sectors}"));
        Some(Zone {
            stick,
            first,
            sectors,
            client,
            server: Server::new(client),
        })
    }
}

/// A USB mass storage device: its bulk endpoints and its size in sectors.
#[derive(Clone, Copy)]
struct Stick {
    device: usize,
    targets: (u32, u32),
    blocks: u64,
}

/// A stick's sectors, read and written through the controller.
struct StickDisk<'c> {
    controller: &'c mut Controller,
    stick: Stick,
}

impl Disk for StickDisk<'_> {
    fn sectors(&self) -> u64 {
        self.stick.blocks
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let block = u32::try_from(sector).map_err(|_| Error::BadAddress)?;
        let count = u16::try_from(data.len() / SECTOR).map_err(|_| Error::BadAddress)?;
        let command = if write {
            write_command(block, count)
        } else {
            read_command(block, count)
        };
        let Stick {
            device, targets, ..
        } = self.stick;
        self.controller
            .scsi(device, targets, &command, (data, !write))
    }

    /// Many sticks refuse to write out their cache, some because they have
    /// none, so writing goes on: the line of the stick in the log says it.
    fn flush(&mut self) -> Result<(), Error> {
        match self.controller.empty_cache(self.stick) {
            Err(Error::AccessDenied) => Ok(()),
            done => done,
        }
    }
}

/// The reports zone of a stick and the one client it is served to.
struct Zone {
    stick: Stick,
    first: u64,
    sectors: u64,
    client: u64,
    server: Server,
}

/// A keyboard: its transfer endpoint and the keys its last report held.
struct Typing {
    device: usize,
    target: u32,
    slot: u32,
    previous: [u8; REPORT],
    typed: bool,
}

impl Typing {
    const fn owns(&self, event: Trb) -> bool {
        Wanted::Transfer {
            slot: self.slot,
            endpoint: self.target,
        }
        .matches(event)
    }
}

#[derive(Default)]
struct Found {
    keyboards: Vec<Typing>,
    stick: Option<Stick>,
}

fn take_ownership(registers: &mut Registers, start: usize) -> Result<(), Error> {
    let Some(at) = legacy_support(start, |at| registers.read(at)) else {
        return Ok(());
    };
    let header = registers.read(at);
    registers.write(at, header | SYSTEM_OWNED);
    wait(None, LIMIT, || registers.read(at) & FIRMWARE_OWNED == 0)
}

/// Whether a bulk transfer moved every byte, given the bytes it left
/// `missing`.
const fn moved_all(missing: u32) -> Result<(), Error> {
    if missing == 0 {
        Ok(())
    } else {
        Err(Error::BadAddress)
    }
}

const fn halves(value: u64) -> [u32; 2] {
    [value as u32, (value >> 32) as u32]
}

fn wait(line: Option<u64>, milliseconds: u64, mut done: impl FnMut() -> bool) -> Result<(), Error> {
    let mut patience = Patience::new(milliseconds);
    while !done() {
        if patience.ran_out() {
            return Err(Error::TimedOut);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a wait that ends early or fails only makes the loop look again sooner"
        )]
        let _ = wait_any(line.as_slice(), deadline(1));
    }
    Ok(())
}

/// Test mode's stray DMA: a command ring at [`driver::STRAY`], run and rung.
/// [`Controller::open`] resets the controller again after it.
impl driver::StrayDma for Controller {
    fn reset(&mut self) -> Result<(), Error> {
        halt_and_reset(&mut self.registers, self.operational)
    }

    fn stray(&mut self) {
        let ring = driver::STRAY | u64::from(CYCLE);
        self.wide(self.operational_at(COMMAND_RING), ring);
        self.operational(COMMAND, RUN);
        self.doorbell(0, 0);
    }

    fn stop(&mut self) {
        self.operational(COMMAND, 0);
    }

    fn blocked(&mut self) -> Result<Option<u64>, Error> {
        blocked_dma(MEMORY)
    }
}

fn say_text(text: &Text<96>) {
    log(CONSOLE, text.as_bytes());
}

/// Logs the device at `place`: its speed, vendor and product ids, class
/// and the class, subclass and protocol of up to three interfaces, as many
/// as fit the line whole.
fn say_device(place: Place, identity: &[u8; 18], configuration: &[u8]) {
    let mut line = Text::<96>::new();
    line.add(format_args!("xhci device port={place}"));
    line.add(format_args!(
        " speed={} id={:02x}{:02x}:{:02x}{:02x} class={:02x} interfaces=",
        speed_name(place.speed),
        identity[9],
        identity[8],
        identity[11],
        identity[10],
        identity[4]
    ));
    for index in 0..3 {
        let Some([class, subclass, protocol]) = interface_class(configuration, index) else {
            break;
        };
        if line.len.saturating_add(",cc.ss.pp".len()) > line.bytes.len() {
            break;
        }
        let comma = if index == 0 { "" } else { "," };
        line.add(format_args!(
            "{comma}{class:02x}.{subclass:02x}.{protocol:02x}"
        ));
    }
    say_text(&line);
}

/// Logs that the device in `socket` was `skipped` or that one attempt at
/// it failed, and why.
fn say_failed(socket: Socket, how: &str, skipped: &Skipped) {
    let Skipped { stage, error, code } = skipped;
    say(format_args!(
        "xhci port={socket} {how} at {stage}: {error:?} code={code}"
    ));
}

fn say(line: core::fmt::Arguments<'_>) {
    let mut text = Text::<96>::new();
    if text.write_fmt(line).is_ok() {
        say_text(&text);
    }
}

fn main(argument: u64) -> u64 {
    let interrupts = argument & !driver::TEST_MODE;
    let mut controller = match Controller::open(interrupts == 1, argument & driver::TEST_MODE != 0)
    {
        Ok(controller) => controller,
        Err(failure) => {
            driver::report(CONSOLE, "xhci", failure);
            return 1;
        }
    };
    say(format_args!(
        "xhci ok ports={} version={:x}.{:02x} scratchpad={} interrupts={}",
        controller.ports,
        controller.version >> 8,
        controller.version & 0xff,
        controller.scratchpads,
        if controller.line.is_some() {
            "yes"
        } else {
            "no"
        }
    ));
    controller.power_ports();
    let mut found = Found::default();
    for port in (1..).take(controller.ports) {
        controller.connect(Socket::Root(port), &mut found);
    }
    if found.keyboards.is_empty() {
        say(format_args!("xhci found no keyboard"));
    }
    let zone = (argument & driver::TEST_MODE != 0)
        .then(|| controller.zone(found.stick, INTERRUPT.saturating_add(interrupts)))
        .flatten();
    let code = u64::from(controller.run(found.keyboards, zone).is_err());
    controller.operational(COMMAND, 0);
    code
}
