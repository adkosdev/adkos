//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![allow(clippy::disallowed_methods, reason = "moving to adkos-bytes")]
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{
    Dma, Error, Registers, barrier,
    block::{self, Bus, Identity, MODEL, SECTOR, SERIAL},
    blocked_dma, clock, deadline,
    driver::{self, Failure, Step},
    nvme, pause,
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
const NVM_COMMANDS: u64 = 1 << 37;
const DEPTH: u16 = 16;
const COMMAND: usize = 64;
const COMPLETION: usize = 16;
const PAGE: usize = 4096;
const ADMIN_SUBMISSION_AT: usize = 0;
const ADMIN_COMPLETION_AT: usize = PAGE;
const SUBMISSION_AT: usize = 2 * PAGE;
const COMPLETION_AT: usize = 3 * PAGE;
const DATA: usize = 4 * PAGE;
const PAGES: u64 = 5;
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
const SECTOR_SHIFT: u32 = 9;
const MIN_TIMEOUT: u64 = 500;
const LIMIT: u64 = 2000;
/// Emptying a write cache can take far longer than one transfer.
const FLUSH_LIMIT: u64 = 60_000;
const FLUSH: u8 = 0x00;
const PAUSE: u64 = 10;

struct Queue {
    id: u16,
    submissions: usize,
    completions: usize,
    tail: u16,
    head: u16,
    phase: bool,
}

impl Queue {
    const fn new(id: u16, submissions: usize, completions: usize) -> Self {
        Self {
            id,
            submissions,
            completions,
            tail: 0,
            head: 0,
            phase: true,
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
    line: Option<u64>,
    next: u16,
    sectors: u64,
    identity: Identity,
    /// A request timed out and the device may still own its buffers, so no
    /// other request is sent.
    stuck: bool,
}

impl Controller {
    fn open(interrupts: bool) -> Result<Self, Failure> {
        let mut registers = Registers::map(REGISTERS).step("registers")?;
        let capabilities = u64::from(registers.read(CAPABILITIES))
            | u64::from(registers.read(CAPABILITIES + 4)) << 32;
        if capabilities & NVM_COMMANDS == 0 || (capabilities >> 48) & 0xf != 0 {
            return Err(Error::WrongObject).step("capabilities");
        }
        let depth = nvme::queue_depth(capabilities, DEPTH)
            .ok_or(Error::WrongObject)
            .step("capabilities")?;
        let timeout = ready_timeout(capabilities);
        let stride = 4 << (capabilities >> 32 & 0xf);
        let memory = Dma::allocate(MEMORY, PAGES).step("memory")?;
        let (submissions, completions) = (
            memory.bus(ADMIN_SUBMISSION_AT).step("memory")?,
            memory.bus(ADMIN_COMPLETION_AT).step("memory")?,
        );
        registers.write(CONFIGURATION, 0);
        settle(&registers, 0, timeout).step("reset")?;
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
            line: interrupts.then_some(INTERRUPT),
            next: 0,
            sectors: 0,
            identity: Identity::new(Bus::Nvme, &[], &[]),
            stuck: false,
        };
        controller.start().step("admin commands")?;
        Ok(controller)
    }

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the format is four bits, and the depth is at least 2"
    )]
    fn start(&mut self) -> Result<(), Error> {
        if let Ok(identity) = self.identify_controller() {
            self.identity = identity;
        }
        let data = self.address(DATA)?;
        self.admin(IDENTIFY, NAMESPACE, data, [0, 0])?;
        let sectors = self.memory.read::<8>(DATA).map(u64::from_le_bytes);
        let format = self
            .memory
            .read::<1>(DATA + 26)
            .map(|[format]| format & 0xf);
        let layout = format
            .and_then(|format| self.memory.read::<4>(DATA + 128 + 4 * usize::from(format)))
            .map(u32::from_le_bytes);
        match (sectors, layout) {
            (Some(sectors), Some(layout)) if sectors > 0 && layout >> 16 & 0xff == SECTOR_SHIFT => {
                self.sectors = sectors;
            }
            _ => return Err(Error::WrongObject),
        }
        let depths = u32::from(self.depth.saturating_sub(1)) << 16 | 1;
        let interrupts = if self.line.is_some() {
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

    /// The controller's model and serial numbers, from its `IDENTIFY` data.
    fn identify_controller(&mut self) -> Result<Identity, Error> {
        let data = self.address(DATA)?;
        self.admin(IDENTIFY, 0, data, [IDENTIFY_CONTROLLER, 0])?;
        let model = self.memory.read::<MODEL>(MODEL_AT);
        let serial = self.memory.read::<SERIAL>(SERIAL_AT);
        let (Some(model), Some(serial)) = (model, serial) else {
            return Err(Error::BadAddress);
        };
        Ok(Identity::new(Bus::Nvme, &model, &serial))
    }

    fn address(&self, offset: usize) -> Result<u64, Error> {
        self.memory.bus(offset)
    }

    fn admin(
        &mut self,
        opcode: u8,
        namespace: u32,
        data: u64,
        words: [u32; 2],
    ) -> Result<(), Error> {
        let command = self.command(opcode, namespace, data, [words[0], words[1], 0]);
        self.submit(false, &command, LIMIT)
    }

    fn command(&mut self, opcode: u8, namespace: u32, data: u64, words: [u32; 3]) -> [u8; COMMAND] {
        self.next = self.next.wrapping_add(1);
        let mut command = [0; COMMAND];
        command[0] = opcode;
        command[2..4].copy_from_slice(&self.next.to_le_bytes());
        command[4..8].copy_from_slice(&namespace.to_le_bytes());
        command[24..32].copy_from_slice(&data.to_le_bytes());
        for (field, word) in command[40..52].chunks_exact_mut(4).zip(words) {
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
        queue.tail = (queue.tail + 1) % depth;
        barrier();
        let doorbell = DOORBELLS + 2 * usize::from(queue.id) * stride;
        self.registers.write(doorbell, u32::from(queue.tail));
        let limit = deadline(wait);
        while clock() < limit {
            let entry = queue.completions + usize::from(queue.head) * COMPLETION;
            let status = self.memory.word(entry + 12).ok_or(Error::BadAddress)?;
            if (status >> 16 & 1 == 1) != queue.phase {
                pause(self.line, PAUSE);
                continue;
            }
            barrier();
            queue.head = (queue.head + 1) % depth;
            if queue.head == 0 {
                queue.phase = !queue.phase;
            }
            self.registers
                .write(doorbell + stride, u32::from(queue.head));
            let same = status & 0xffff == u32::from(self.next);
            return if same && status >> 17 == 0 {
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

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let count = u32::try_from(data.len() / SECTOR).map_err(|_| Error::BadAddress)?;
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        if count == 0 || data.len() > PAGE || write && !self.memory.write(DATA, data) {
            return Err(Error::BadAddress);
        }
        let opcode = if write { WRITE } else { READ };
        let [low, high] = halves(sector);
        let words = [low, high, count.saturating_sub(1)];
        let command = self.command(opcode, NAMESPACE, self.address(DATA)?, words);
        self.submit(true, &command, LIMIT)?;
        if write || self.memory.read_into(DATA, data) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    /// Without a volatile write cache the controller completes it at once.
    fn flush(&mut self) -> Result<(), Error> {
        let command = self.command(FLUSH, NAMESPACE, 0, [0; 3]);
        self.submit(true, &command, FLUSH_LIMIT)
    }

    fn identity(&self) -> Option<Identity> {
        Some(self.identity)
    }
}

/// How long the controller may take to become ready or not, from its
/// capabilities, at least [`MIN_TIMEOUT`].
fn ready_timeout(capabilities: u64) -> u64 {
    (capabilities >> 24 & 0xff)
        .saturating_mul(500)
        .max(MIN_TIMEOUT)
}

fn halves(value: u64) -> [u32; 2] {
    let low = value & u64::from(u32::MAX);
    [low, value >> 32].map(|half| u32::try_from(half).unwrap_or_default())
}

fn settle(registers: &Registers, ready: u32, timeout: u64) -> Result<(), Error> {
    let limit = deadline(timeout);
    loop {
        let status = registers.read(STATUS);
        if status & FATAL != 0 && ready == READY {
            return Err(Error::BadAddress);
        }
        if status & READY == ready {
            return Ok(());
        }
        if clock() >= limit {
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
        let registers = Registers::map(REGISTERS).step("registers")?;
        let timeout = ready_timeout(u64::from(registers.read(CAPABILITIES)));
        let memory = Dma::allocate(MEMORY, 1).step("memory")?;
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
        self.registers.write(CONFIGURATION, 0);
        settle(&self.registers, 0, self.timeout)?;
        let mut command = [0; COMMAND];
        command[0] = GET_FEATURES;
        command[40..44].copy_from_slice(&ARBITRATION.to_le_bytes());
        if !self.memory.write(0, &command) {
            return Err(Error::BadAddress);
        }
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
        barrier();
        self.registers.write(DOORBELLS, 1);
    }

    /// Tells a ready controller it is shutting down, as before power-off,
    /// and waits for it to finish, then disables it.
    fn stop(&mut self) {
        if self.registers.read(STATUS) & READY == READY {
            let shut_down = ENTRY_SIZES | ENABLE | SHUTDOWN_NORMAL;
            self.registers.write(CONFIGURATION, shut_down);
            let limit = deadline(self.timeout);
            while self.registers.read(STATUS) & SHUTDOWN_STATUS != SHUTDOWN_DONE && clock() < limit
            {
                pause(None, PAUSE);
            }
        }
        self.registers.write(CONFIGURATION, 0);
        let _ = settle(&self.registers, 0, self.timeout);
    }

    fn blocked(&mut self) -> Result<Option<u64>, Error> {
        blocked_dma(MEMORY)
    }
}

/// Test mode: says whether the IOMMU blocked the controller's stray DMA,
/// and leaves the controller shut down and off; it sends no command that
/// moves data.
fn prove_blocked_dma() -> u64 {
    let mut stray = match Stray::open() {
        Ok(opened) => opened,
        Err(failure) => {
            driver::report(CONSOLE, "nvme", failure);
            return 1;
        }
    };
    let blocked = driver::prove_blocked_dma(&mut stray);
    driver::say_blocked(CONSOLE, "nvme", blocked);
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
