//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_disk::nvme::{
    self, COMPLETION, Capabilities, Completion, NAMESPACE_FIELDS, Position, namespace_sectors,
    ready_timeout,
};
use adkos_user::protocol::patience;
use adkos_user::{
    Dma, Error, Interrupts, Patience, Registers,
    block::{self, Bus, Identity, MAX_TRANSFER, MODEL, SECTOR, SERIAL},
    blocked_dma,
    driver::{self, Failure, Step},
    pause,
};

adkos_user::entry!(main);

const REGISTERS: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const INTERRUPT: u64 = 4;
const CAPABILITIES: usize = 0x00;
const CONFIGURATION: usize = 0x14;
const STATUS: usize = 0x1c;
const ADMIN_DEPTHS: usize = 0x24;
const ADMIN_SUBMISSIONS: usize = 0x28;
const ADMIN_COMPLETIONS: usize = 0x30;
const DOORBELLS: usize = 0x1000;
const ENABLE: u32 = 1;
const READY: u32 = 1;
const FATAL: u32 = 1 << 1;
/// `CC.SHN`: a normal shutdown notification.
const SHUTDOWN_NORMAL: u32 = 1 << 14;
/// `CSTS.SHST`, and its value once shutdown processing is complete.
const SHUTDOWN_STATUS: u32 = 3 << 2;
const SHUTDOWN_DONE: u32 = 2 << 2;
const ENTRY_SIZES: u32 = 6 << 16 | 4 << 20;
const DEPTH: u16 = 16;
const COMMAND: usize = 64;
const PAGE: usize = 4096;
const ADMIN_SUBMISSION_AT: usize = 0;
const ADMIN_COMPLETION_AT: usize = PAGE;
const SUBMISSION_AT: usize = 2 * PAGE;
const COMPLETION_AT: usize = 3 * PAGE;
/// The addresses of the pages of `DATA` after the first, for a command that
/// moves more than two.
const PAGES_AT: usize = 4 * PAGE;
const DATA: usize = 5 * PAGE;
const BYTES: u64 = (DATA + MAX_TRANSFER) as u64;
const IDENTIFY: u8 = 0x06;
const GET_FEATURES: u8 = 0x0a;
/// The feature `GET_FEATURES` reads in test mode: arbitration, which every
/// controller has.
const ARBITRATION: u32 = 0x01;
/// The `IDENTIFY` data structure that describes the controller.
const IDENTIFY_CONTROLLER: u32 = 1;
/// Where the controller's serial number and model number start in it.
const SERIAL_AT: usize = DATA + 4;
const MODEL_AT: usize = DATA + 24;
const CREATE_COMPLETIONS: u8 = 0x05;
const CREATE_SUBMISSIONS: u8 = 0x01;
const WRITE: u8 = 0x01;
const READ: u8 = 0x02;
const NAMESPACE: u32 = 1;
const CONTIGUOUS: u32 = 1;
const INTERRUPTS_ON: u32 = 1 << 1;
const LIMIT: u64 = 2000;
/// Emptying a write cache can take far longer than one transfer.
const FLUSH_LIMIT: u64 = 60_000;
const _: () = assert!(patience::DISK > 2 * FLUSH_LIMIT);
const FLUSH: u8 = 0x00;
const PAUSE: u64 = 10;

struct Queue {
    id: u16,
    submissions: usize,
    completions: usize,
    tail: u16,
    head: Position,
}

impl Queue {
    const fn new(id: u16, submissions: usize, completions: usize) -> Self {
        Self {
            id,
            submissions,
            completions,
            tail: 0,
            head: Position::new(),
        }
    }
}

struct Controller {
    registers: Registers,
    memory: Dma,
    stride: usize,
    depth: u16,
    admin: Queue,
    io: Queue,
    interrupts: Option<Interrupts>,
    next: u16,
    sectors: u64,
    /// The most bytes of one command.
    most: usize,
    identity: Identity,
    /// Whether it has a volatile write cache, if it told.
    cached: Option<bool>,
    /// A request timed out and the device may still own its buffers, so no
    /// other request is sent.
    stuck: bool,
}

impl Controller {
    fn open(interrupts: bool) -> Result<Self, Failure> {
        let interrupts = driver::interrupts(interrupts, &[INTERRUPT]).step("interrupt")?;
        let mut registers = Registers::map(REGISTERS).step("registers")?;
        let capabilities = u64::from(registers.read(CAPABILITIES))
            | u64::from(registers.read(CAPABILITIES + 4)) << 32;
        let Capabilities {
            depth,
            timeout,
            stride,
        } = Capabilities::read(capabilities, DEPTH)
            .ok_or(Error::WrongObject)
            .step("capabilities")?;
        stop(&mut registers, timeout).step("reset")?;
        let memory = Dma::allocate(MEMORY, BYTES).step("memory")?;
        let (submissions, completions) = (
            memory.bus(ADMIN_SUBMISSION_AT).step("memory")?,
            memory.bus(ADMIN_COMPLETION_AT).step("memory")?,
        );
        let depths = u32::from(depth.saturating_sub(1));
        registers.write(ADMIN_DEPTHS, depths << 16 | depths);
        for (offset, address) in [
            (ADMIN_SUBMISSIONS, submissions),
            (ADMIN_COMPLETIONS, completions),
        ] {
            let [low, high] = halves(address);
            registers.write(offset, low);
            registers.write(offset.saturating_add(4), high);
        }
        registers.write(CONFIGURATION, ENTRY_SIZES | ENABLE);
        settle(&registers, READY, timeout).step("enable")?;
        let mut controller = Self {
            registers,
            memory,
            stride,
            depth,
            admin: Queue::new(0, ADMIN_SUBMISSION_AT, ADMIN_COMPLETION_AT),
            io: Queue::new(1, SUBMISSION_AT, COMPLETION_AT),
            interrupts,
            next: 0,
            sectors: 0,
            most: PAGE,
            identity: Identity::new(Bus::Nvme, &[], &[]),
            cached: None,
            stuck: false,
        };
        controller.start().step("admin commands")?;
        Ok(controller)
    }

    fn start(&mut self) -> Result<(), Error> {
        if let Ok(identity) = self.identify_controller() {
            self.identity = identity;
        }
        for page in 1..MAX_TRANSFER / PAGE {
            let address = self.address(DATA.saturating_add(page.saturating_mul(PAGE)))?;
            let at = PAGES_AT.saturating_add(page.saturating_sub(1).saturating_mul(8));
            if !self.memory.write(at, &address.to_le_bytes()) {
                return Err(Error::BadAddress);
            }
        }
        let data = self.address(DATA)?;
        self.admin(IDENTIFY, NAMESPACE, data, [0, 0])?;
        let identify = self
            .memory
            .read::<NAMESPACE_FIELDS>(DATA)
            .ok_or(Error::BadAddress)?;
        self.sectors = namespace_sectors(&identify).ok_or(Error::WrongObject)?;
        let depths = u32::from(self.depth.saturating_sub(1)) << 16 | 1;
        let interrupts = if self.interrupts.is_some() {
            INTERRUPTS_ON
        } else {
            0
        };
        let completions = self.address(COMPLETION_AT)?;
        self.admin(
            CREATE_COMPLETIONS,
            0,
            completions,
            [depths, CONTIGUOUS | interrupts],
        )?;
        let submissions = self.address(SUBMISSION_AT)?;
        self.admin(
            CREATE_SUBMISSIONS,
            0,
            submissions,
            [depths, 1 << 16 | CONTIGUOUS],
        )
    }

    /// The controller's model and serial numbers, from its `IDENTIFY` data,
    /// which also tells of its write cache and the most a command moves.
    fn identify_controller(&mut self) -> Result<Identity, Error> {
        let data = self.address(DATA)?;
        self.admin(IDENTIFY, 0, data, [IDENTIFY_CONTROLLER, 0])?;
        let model = self.memory.read::<MODEL>(MODEL_AT);
        let serial = self.memory.read::<SERIAL>(SERIAL_AT);
        let (Some(model), Some(serial)) = (model, serial) else {
            return Err(Error::BadAddress);
        };
        let fields = self.memory.read(DATA);
        self.cached = fields.as_ref().map(nvme::cached);
        self.most = fields.map_or(PAGE, |fields| nvme::longest(&fields, MAX_TRANSFER));
        Ok(Identity::new(Bus::Nvme, &model, &serial))
    }

    fn address(&self, offset: usize) -> Result<u64, Error> {
        self.memory.bus(offset)
    }

    /// Where the first `bytes` of `DATA` are, as a command tells it: its first
    /// page, and its second or the list of the rest.
    fn pages(&self, bytes: usize) -> Result<[u64; 2], Error> {
        let rest = match bytes.div_ceil(PAGE) {
            0 | 1 => 0,
            2 => self.address(DATA + PAGE)?,
            _ => self.address(PAGES_AT)?,
        };
        Ok([self.address(DATA)?, rest])
    }

    fn admin(
        &mut self,
        opcode: u8,
        namespace: u32,
        data: u64,
        words: [u32; 2],
    ) -> Result<(), Error> {
        let command = self.command(opcode, namespace, [data, 0], [words[0], words[1], 0]);
        self.submit(false, &command, LIMIT)
    }

    fn command(
        &mut self,
        opcode: u8,
        namespace: u32,
        data: [u64; 2],
        words: [u32; 3],
    ) -> [u8; COMMAND] {
        self.next = self.next.wrapping_add(1);
        let mut command = [0; COMMAND];
        command[0] = opcode;
        command[2..4].copy_from_slice(&self.next.to_le_bytes());
        command[4..8].copy_from_slice(&namespace.to_le_bytes());
        command[24..32].copy_from_slice(&data[0].to_le_bytes());
        command[32..40].copy_from_slice(&data[1].to_le_bytes());
        for (field, word) in command[40..52].as_chunks_mut::<4>().0.iter_mut().zip(words) {
            field.copy_from_slice(&word.to_le_bytes());
        }
        command
    }

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "head and tail stay below the depth, the queue id is 0 or 1 and the stride \
                  is at most 2^17 bytes"
    )]
    fn submit(&mut self, io: bool, command: &[u8; COMMAND], wait: u64) -> Result<(), Error> {
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        let depth = self.depth;
        let stride = self.stride;
        let queue = if io { &mut self.io } else { &mut self.admin };
        let slot = queue.submissions + usize::from(queue.tail) * COMMAND;
        if !self.memory.write(slot, command) {
            return Err(Error::BadAddress);
        }
        self.memory.hand_over(slot..slot + COMMAND)?;
        self.memory.hand_over(PAGES_AT..self.memory.len())?;
        queue.tail = (queue.tail + 1) % depth;
        let doorbell = DOORBELLS + 2 * usize::from(queue.id) * stride;
        self.registers.write(doorbell, u32::from(queue.tail));
        let mut patience = Patience::new(wait);
        loop {
            let entry = queue.completions + usize::from(queue.head.index) * COMPLETION;
            self.memory.take_back(entry..entry + COMPLETION)?;
            let word = self.memory.word(entry + 12).ok_or(Error::BadAddress)?;
            let completion = Completion::read(word, queue.head.phase, self.next);
            if completion == Completion::Pending {
                if patience.ran_out() {
                    break;
                }
                pause(self.interrupts.as_ref(), PAUSE);
                continue;
            }
            self.memory.take_back(DATA..self.memory.len())?;
            queue.head.advance(depth);
            self.registers
                .write(doorbell + stride, u32::from(queue.head.index));
            return if completion == Completion::Done {
                Ok(())
            } else {
                Err(Error::BadAddress)
            };
        }
        self.stuck = true;
        Err(Error::WouldBlock)
    }

    fn reset(&mut self) {
        self.registers.write(CONFIGURATION, 0);
    }
}

impl block::Disk for Controller {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn most(&self) -> usize {
        self.most
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let count = u32::try_from(data.len() / SECTOR).map_err(|_| Error::BadAddress)?;
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        if count == 0 || data.len() > self.most || write && !self.memory.write(DATA, data) {
            return Err(Error::BadAddress);
        }
        let opcode = if write { WRITE } else { READ };
        let [low, high] = halves(sector);
        let words = [low, high, count.saturating_sub(1)];
        let command = self.command(opcode, NAMESPACE, self.pages(data.len())?, words);
        self.submit(true, &command, LIMIT)?;
        if write || self.memory.read_into(DATA, data) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    /// Without a volatile write cache the controller completes it at once.
    fn flush(&mut self) -> Result<(), Error> {
        let command = self.command(FLUSH, NAMESPACE, [0; 2], [0; 3]);
        self.submit(true, &command, FLUSH_LIMIT)
    }

    fn identity(&self) -> Option<Identity> {
        Some(self.identity)
    }

    fn cached(&self) -> Option<bool> {
        self.cached
    }
}

fn halves(value: u64) -> [u32; 2] {
    let low = value & u64::from(u32::MAX);
    [low, value >> 32].map(|half| u32::try_from(half).unwrap_or_default())
}

/// Disables the controller, which then sends no DMA.
fn stop(registers: &mut Registers, timeout: u64) -> Result<(), Error> {
    registers.write(CONFIGURATION, 0);
    settle(registers, 0, timeout)
}

fn settle(registers: &Registers, ready: u32, timeout: u64) -> Result<(), Error> {
    let mut patience = Patience::new(timeout);
    loop {
        let status = registers.read(STATUS);
        if status & FATAL != 0 && ready == READY {
            return Err(Error::BadAddress);
        }
        if status & READY == ready {
            return Ok(());
        }
        if patience.ran_out() {
            return Err(Error::WouldBlock);
        }
        pause(None, PAUSE);
    }
}

/// Test mode's controller: its admin completion queue at
/// [`driver::STRAY`], and its submission queue on a page of its own that
/// holds one command, `GET FEATURES` for the arbitration feature, which
/// moves no data. The stray DMA is the completion the controller writes, so
/// even an IOMMU that let it through would get 16 bytes written in the
/// first MiB, and the controller never runs a command it did not get from
/// the driver.
struct Stray {
    registers: Registers,
    memory: Dma,
    submissions: u64,
    timeout: u64,
}

impl Stray {
    fn open() -> Result<Self, Failure> {
        let mut registers = Registers::map(REGISTERS).step("registers")?;
        let timeout = ready_timeout(u64::from(registers.read(CAPABILITIES)));
        stop(&mut registers, timeout).step("reset")?;
        let memory = Dma::allocate(MEMORY, PAGE as u64).step("memory")?;
        let submissions = memory.bus(0).step("memory")?;
        Ok(Self {
            registers,
            memory,
            submissions,
            timeout,
        })
    }
}

impl driver::StrayDma for Stray {
    fn reset(&mut self) -> Result<(), Error> {
        stop(&mut self.registers, self.timeout)?;
        let mut command = [0; COMMAND];
        command[0] = GET_FEATURES;
        command[40..44].copy_from_slice(&ARBITRATION.to_le_bytes());
        if !self.memory.write(0, &command) {
            return Err(Error::BadAddress);
        }
        self.memory.hand_over(0..COMMAND)?;
        self.registers.write(ADMIN_DEPTHS, 1 << 16 | 1);
        for (offset, address) in [
            (ADMIN_SUBMISSIONS, self.submissions),
            (ADMIN_COMPLETIONS, driver::STRAY),
        ] {
            let [low, high] = halves(address);
            self.registers.write(offset, low);
            self.registers.write(offset.saturating_add(4), high);
        }
        self.registers.write(CONFIGURATION, ENTRY_SIZES | ENABLE);
        settle(&self.registers, READY, self.timeout)
    }

    fn stray(&mut self) {
        self.registers.write(DOORBELLS, 1);
    }

    /// Tells a ready controller it is shutting down, as before power-off,
    /// and waits for it to finish, then disables it.
    fn stop(&mut self) {
        if self.registers.read(STATUS) & READY == READY {
            let shut_down = ENTRY_SIZES | ENABLE | SHUTDOWN_NORMAL;
            self.registers.write(CONFIGURATION, shut_down);
            let mut patience = Patience::new(self.timeout);
            while self.registers.read(STATUS) & SHUTDOWN_STATUS != SHUTDOWN_DONE {
                if patience.ran_out() {
                    break;
                }
                pause(None, PAUSE);
            }
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the controller is given up whether or not it settles in time"
        )]
        let _ = stop(&mut self.registers, self.timeout);
    }

    fn blocked(&mut self) -> Result<Option<u64>, Error> {
        blocked_dma(MEMORY)
    }
}

/// Test mode: says whether the IOMMU blocked the controller's stray DMA,
/// `untested` without an IOMMU, and leaves a controller it touched shut down
/// and off; it sends no command that moves data.
fn prove_blocked_dma() -> u64 {
    if blocked_dma(MEMORY).is_err() {
        driver::say_blocked(CONSOLE, "nvme", driver::Blocked::Untested);
        return 0;
    }
    let mut stray = match Stray::open() {
        Ok(opened) => opened,
        Err(failure) => {
            driver::report(CONSOLE, "nvme", failure);
            return 1;
        }
    };
    let blocked = driver::prove_blocked_dma(&mut stray);
    driver::say_disk_proof(CONSOLE, "nvme", blocked, || {
        Dma::allocate(MEMORY, PAGE as u64).is_ok()
    });
    0
}

fn main(argument: u64) -> u64 {
    if argument & driver::TEST_MODE != 0 {
        return prove_blocked_dma();
    }
    let mut controller = match Controller::open(argument == 1) {
        Ok(controller) => controller,
        Err(failure) => {
            driver::report(CONSOLE, "nvme", failure);
            return 1;
        }
    };
    let code = block::serve(&mut controller, "nvme", CONSOLE, CLIENT);
    controller.reset();
    code
}
