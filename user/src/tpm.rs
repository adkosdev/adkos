//! The transport to a TPM through the registers the kernel grants: the TIS
//! FIFO interface, or a CRB with or without locality registers. It sends a
//! command and returns the answer; what the commands are is up to its user.
//!
//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

use alloc::string::String;
use alloc::vec::Vec;

use adkos_bytes::le;
use adkos_gpt::installed::Mode;
use adkos_tpm::genuine::{self, Cas, Checks, Proof, Refusal};
use adkos_tpm::{Hash, certificate, manufacturers};

use crate::{MAX_MESSAGE, Patience, Registers, sleep, yield_now};

/// Milliseconds a TPM may take to answer an ordinary command.
pub const PATIENCE: u64 = 10_000;
/// Milliseconds a wait for the TPM looks again as soon as the CPU is free, as
/// most commands end within them, before it sleeps between looks: a sleep ends
/// only at the timer's tick, long after a quick answer.
const KEEN: u64 = 50;
/// How many times a command the TPM asks to retry is sent, [`RETRY_PAUSE`]
/// milliseconds apart: a second in all, while it records a failure.
const RETRIES: usize = 100;
const RETRY_PAUSE: u64 = 10;
const ACCESS: usize = 0x00;
const STATUS: usize = 0x18;
const BURST: usize = 0x19;
const FIFO: usize = 0x24;
const REGISTERS_VALID: u8 = 0x80;
const ACTIVE: u8 = 0x20;
const REQUEST: u8 = 0x02;
const STATUS_VALID: u8 = 0x80;
const READY: u8 = 0x40;
const GO: u8 = 0x20;
const AVAILABLE: u8 = 0x10;
const EXPECT: u8 = 0x08;
const HEADER: usize = 10;
const CRB_LOCALITY_STATE: usize = 0x00;
const CRB_LOCALITY: usize = 0x08;
const CRB_LOCALITY_STATUS: usize = 0x0c;
/// The CRB control area's registers, from its start.
const CRB_REQUEST: usize = 0x00;
const CRB_STATUS: usize = 0x04;
const CRB_CANCEL: usize = 0x08;
const CRB_START: usize = 0x0c;
const CRB_COMMAND_SIZE: usize = 0x18;
const CRB_COMMAND: usize = 0x1c;
const CRB_RESPONSE_SIZE: usize = 0x24;
const CRB_RESPONSE: usize = 0x28;
/// Where buffers may start in the page of a CRB with locality registers,
/// past its control area.
const CRB_BUFFERS: usize = 0x80;
const CRB_PAGE_BYTES: u64 = 0x1000;
/// The kernel's argument: the interface in the low bits, numbered as
/// `adkos_kernel::tpm::Tpm::argument` numbers them (not the ACPI start
/// methods), the control area's offset in its page from bit 16.
const FIFO_TPM: u64 = 1;
const CRB_TPM: u64 = 2;
const ACPI_STARTED_TPM: u64 = 3;
const INTERFACE_BITS: u64 = 0xffff;
const CONTROL_SHIFT: u32 = 16;
const GRANTED: u32 = 1;
const LOCALITY_ASSIGNED: u32 = 1 << 1;
const CRB_REGISTERS_VALID: u32 = 1 << 7;
const COMMAND_READY: u32 = 1;
const GO_IDLE: u32 = 1 << 1;
const CRB_ERROR: u32 = 1;

/// Why the TPM could not be reached or did not answer.
pub type Failure = &'static str;

/// The handles of the TPM's register page and, for a CRB, of the pages of
/// its command and response buffers.
#[derive(Debug, Clone, Copy)]
pub struct Handles {
    /// The TPM's register page, FIFO or CRB.
    pub registers: u64,
    /// The pages of a CRB's command buffer; a FIFO TPM leaves it unmapped.
    pub command: u64,
    /// The pages of a CRB's response buffer; a FIFO TPM leaves it unmapped.
    pub response: u64,
}

/// A TPM reached through its registers.
#[derive(Debug)]
pub struct Tpm(Registers, Option<Crb>);

/// A CRB TPM: its control area's offset in the register page, its buffers,
/// and whether it has locality registers and the ready and idle requests.
/// One the firmware starts through ACPI, as AMD's firmware TPMs are, has
/// neither, and its start register alone runs a command.
#[derive(Debug)]
struct Crb {
    control: usize,
    command: Buffer,
    response: Buffer,
    localities: bool,
}

/// A command or response buffer: the pages the kernel granted for it, and
/// where in them the buffer starts and how long it is.
#[derive(Debug)]
struct Buffer {
    pages: Registers,
    offset: usize,
    size: usize,
}

impl Tpm {
    /// Opens the TPM the kernel describes in `argument` (its interface in the
    /// low bits, its control area's offset in its page from bit 16), through
    /// the register page granted as `handles.registers` and, for a CRB, the
    /// pages of its buffers.
    pub fn open(argument: u64, handles: Handles) -> Result<Self, Failure> {
        let registers = Registers::map(handles.registers).map_err(|_| "map")?;
        let control = usize::try_from(argument >> CONTROL_SHIFT).map_err(|_| "argument")?;
        match argument & INTERFACE_BITS {
            FIFO_TPM => Self::open_fifo(registers),
            CRB_TPM => Self::open_crb(registers, control, true, handles),
            ACPI_STARTED_TPM => Self::open_crb(registers, control, false, handles),
            _ => Err("argument"),
        }
    }

    fn open_fifo(mut registers: Registers) -> Result<Self, Failure> {
        registers.write_byte(ACCESS, REQUEST);
        let tpm = Self(registers, None);
        let wanted = REGISTERS_VALID | ACTIVE;
        tpm.until(|tpm| tpm.0.read_byte(ACCESS) & wanted == wanted)
            .ok_or("locality")?;
        Ok(tpm)
    }

    fn until(&self, ready: impl Fn(&Self) -> bool) -> Option<()> {
        self.within(PATIENCE, ready)
    }

    fn within(&self, limit: u64, ready: impl Fn(&Self) -> bool) -> Option<()> {
        let mut patience = Patience::new(limit);
        let mut keen = Patience::new(KEEN);
        loop {
            if ready(self) {
                return Some(());
            }
            if patience.ran_out() {
                return None;
            }
            if keen.ran_out() {
                sleep(1);
            } else {
                yield_now();
            }
        }
    }

    fn status(&self) -> u8 {
        self.0.read_byte(STATUS)
    }

    fn burst(&self) -> usize {
        usize::from(le::u16([
            self.0.read_byte(BURST),
            self.0.read_byte(BURST + 1),
        ]))
    }

    fn open_crb(
        mut registers: Registers,
        control: usize,
        localities: bool,
        handles: Handles,
    ) -> Result<Self, Failure> {
        if localities {
            registers.write(CRB_LOCALITY, GRANTED);
            let tpm = Self(registers, None);
            let owned = |tpm: &Self| {
                crb_locality(
                    tpm.0.read(CRB_LOCALITY_STATE),
                    tpm.0.read(CRB_LOCALITY_STATUS),
                )
            };
            if tpm.until(|tpm| owned(tpm).is_ok()).is_none() {
                owned(&tpm)?;
            }
            registers = tpm.0;
        }
        let first = if localities { CRB_BUFFERS } else { 0 };
        let buffer = |handle: u64, size: usize, address: usize| {
            let pages = Registers::map(handle).map_err(|_| "map")?;
            let register = |at: usize| u64::from(registers.read(control.saturating_add(at)));
            let address = register(address) | register(address.saturating_add(4)) << 32;
            let offset = usize::try_from(address % CRB_PAGE_BYTES).map_err(|_| "buffer")?;
            let size = usize::try_from(register(size)).map_err(|_| "buffer")?;
            let fits = offset >= first
                && size >= HEADER
                && offset
                    .checked_add(size)
                    .is_some_and(|end| end <= pages.bytes());
            fits.then_some(Buffer {
                pages,
                offset,
                size,
            })
            .ok_or("buffer")
        };
        let command = buffer(handles.command, CRB_COMMAND_SIZE, CRB_COMMAND)?;
        let response = buffer(handles.response, CRB_RESPONSE_SIZE, CRB_RESPONSE)?;
        let crb = Crb {
            control,
            command,
            response,
            localities,
        };
        Ok(Self(registers, Some(crb)))
    }

    /// Sends `command` and waits up to [`PATIENCE`] for the TPM's answer.
    pub fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, Failure> {
        self.call_within(command, PATIENCE)
    }

    /// Unloads `handle`, which nothing uses any more.
    pub fn flush(&mut self, handle: u32) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a handle left loaded only takes room, and a load refused for want of it is handled as any refusal"
        )]
        let _ = self.call(&adkos_tpm::flush(handle));
    }

    /// Sends `command` and waits up to `patience` for the TPM to finish it.
    /// A TPM that answers `TPM_RC_RETRY`, as it may while it records a
    /// lockout failure, did not run the command, so it is sent again.
    pub fn call_within(&mut self, command: &[u8], patience: u64) -> Result<Vec<u8>, Failure> {
        for _ in 0..RETRIES {
            let answer = if self.1.is_some() {
                self.call_crb(command, patience)
            } else {
                self.call_fifo(command, patience)
            }?;
            if adkos_tpm::done(&answer) != Err(adkos_tpm::RETRY) {
                return Ok(answer);
            }
            sleep(RETRY_PAUSE);
        }
        Err("tpm busy")
    }

    fn crb(&self, register: usize) -> u32 {
        let control = self.1.as_ref().map_or(usize::MAX, |crb| crb.control);
        self.0.read(control.saturating_add(register))
    }

    fn set_crb(&mut self, register: usize, value: u32) {
        let control = self.1.as_ref().map_or(usize::MAX, |crb| crb.control);
        self.0.write(control.saturating_add(register), value);
    }

    fn call_crb(&mut self, command: &[u8], patience: u64) -> Result<Vec<u8>, Failure> {
        let Some(crb) = self.1.as_ref() else {
            return Err("no crb");
        };
        if command.len() > crb.command.size {
            return Err("long command");
        }
        let localities = crb.localities;
        if localities {
            self.set_crb(CRB_REQUEST, COMMAND_READY);
            self.until(|tpm| tpm.crb(CRB_REQUEST) & COMMAND_READY == 0)
                .ok_or("not ready")?;
        }
        if self.crb(CRB_START) & 1 != 0 {
            return Err("tpm still on the last command");
        }
        if let Some(crb) = self.1.as_mut() {
            let offset = crb.command.offset;
            for (at, &byte) in command.iter().enumerate() {
                crb.command
                    .pages
                    .write_byte(offset.saturating_add(at), byte);
            }
        }
        self.set_crb(CRB_START, 1);
        let answered = self.within(patience, |tpm| tpm.crb(CRB_START) & 1 == 0);
        if answered.is_none() {
            self.set_crb(CRB_CANCEL, 1);
            let _ = self.until(|tpm| tpm.crb(CRB_START) & 1 == 0);
            self.set_crb(CRB_CANCEL, 0);
        }
        let failed = self.crb(CRB_STATUS) & CRB_ERROR != 0;
        let response = self.1.as_ref().and_then(|crb| {
            let buffer = &crb.response;
            let read = |at: usize| buffer.pages.read_byte(buffer.offset.saturating_add(at));
            let header: Vec<u8> = (0..HEADER).map(read).collect();
            answered
                .filter(|()| !failed)
                .and_then(|()| adkos_tpm::expected_len(&header))
                .filter(|&len| len <= buffer.size.min(MAX_MESSAGE))
                .map(|len| (0..len).map(read).collect())
        });
        if localities {
            self.set_crb(CRB_REQUEST, GO_IDLE);
        }
        response.ok_or("no answer")
    }

    fn call_fifo(&mut self, command: &[u8], patience: u64) -> Result<Vec<u8>, Failure> {
        self.0.write_byte(STATUS, READY);
        self.until(|tpm| tpm.status() & READY != 0)
            .ok_or("not ready")?;
        let mut rest = command;
        while !rest.is_empty() {
            self.until(|tpm| tpm.burst() > 0).ok_or("stalled")?;
            let (burst, unsent) = rest.split_at(self.burst().min(rest.len()));
            for &byte in burst {
                self.0.write_byte(FIFO, byte);
            }
            rest = unsent;
        }
        self.until(|tpm| tpm.status() & STATUS_VALID != 0)
            .ok_or("stalled")?;
        if self.status() & EXPECT != 0 {
            return Err("short command");
        }
        self.0.write_byte(STATUS, GO);
        let done = STATUS_VALID | AVAILABLE;
        self.within(patience, |tpm| tpm.status() & done == done)
            .ok_or("no answer")?;
        let mut response = Vec::new();
        let mut wanted = HEADER;
        while response.len() < wanted {
            self.until(|tpm| tpm.burst() > 0).ok_or("stalled")?;
            let burst = self.burst().min(wanted.saturating_sub(response.len()));
            response.extend((0..burst).map(|_| self.0.read_byte(FIFO)));
            if response.len() >= HEADER {
                wanted = adkos_tpm::expected_len(&response)
                    .filter(|&len| len <= MAX_MESSAGE)
                    .ok_or("bad answer")?;
            }
        }
        self.0.write_byte(STATUS, READY);
        Ok(response)
    }
}

/// What carries commands to a TPM and brings back its answers.
pub trait Device {
    /// Sends `command` and waits up to `patience` milliseconds for the TPM
    /// to finish it.
    fn call_within(&mut self, command: &[u8], patience: u64) -> Result<Vec<u8>, Failure>;
    /// Unloads `handle`, which nothing uses any more.
    fn flush(&mut self, handle: u32);
}

impl Device for Tpm {
    fn call_within(&mut self, command: &[u8], patience: u64) -> Result<Vec<u8>, Failure> {
        Self::call_within(self, command, patience)
    }

    fn flush(&mut self, handle: u32) {
        Self::flush(self, handle);
    }
}

/// A TPM that may not have opened: each command then answers why.
impl<D: Device> Device for Result<D, Failure> {
    fn call_within(&mut self, command: &[u8], patience: u64) -> Result<Vec<u8>, Failure> {
        self.as_mut()
            .map_err(|failure| *failure)?
            .call_within(command, patience)
    }

    fn flush(&mut self, handle: u32) {
        if let Ok(device) = self {
            device.flush(handle);
        }
    }
}

/// A TPM that only reads: it sends only the commands
/// `adkos_tpm::probe::reads_only` allows and, last, the one that announces a
/// restart, so its holder cannot change the TPM, as test mode requires.
#[derive(Debug)]
pub struct ReadOnly(Tpm);

impl ReadOnly {
    /// Opens the TPM as [`Tpm::open`] does.
    pub fn open(argument: u64, handles: Handles) -> Result<Self, Failure> {
        Tpm::open(argument, handles).map(Self)
    }

    /// Sends `command` if it only reads, and returns the TPM's answer.
    pub fn read(&mut self, command: &[u8]) -> Result<Vec<u8>, Failure> {
        if !adkos_tpm::probe::reads_only(command) {
            return Err("not read-only");
        }
        self.0.call(command)
    }

    /// Tells the TPM that the machine restarts, so that it does not count a
    /// wrong guess towards its lockout.
    pub fn shut_down(mut self) -> Result<(), Failure> {
        let answer = self.0.call(&adkos_tpm::shutdown())?;
        adkos_tpm::done(&answer).map_err(|_| "refused")
    }
}

/// How many handles the kernel grants for the TPM its `argument` describes:
/// the register page alone for a FIFO, with the pages of the command and
/// response buffers for a CRB, none without a TPM.
#[must_use]
pub const fn handle_count(argument: u64) -> u64 {
    match argument & INTERFACE_BITS {
        FIFO_TPM => 1,
        CRB_TPM | ACPI_STARTED_TPM => 3,
        _ => 0,
    }
}

/// Whether the TPM `argument` describes may be a chip of its own, on a bus
/// a device can be clipped onto, so that only its manufacturer's
/// certificate shows it is a real TPM. The kernel takes the interface from
/// the firmware's ACPI table, which such a device cannot change as long as
/// the firmware itself is intact. A FIFO is always a chip. A CRB with a
/// start register may be one: Intel's firmware TPM uses it, and so may a
/// chip on SPI. A CRB the firmware starts through ACPI is taken as inside
/// the processor, as AMD's firmware TPMs are, though no specification ties
/// that start to them. An unknown argument counts as a chip.
#[must_use]
pub const fn may_be_a_chip(argument: u64) -> bool {
    argument & INTERFACE_BITS != ACPI_STARTED_TPM
}

/// The TPM holds no certificate for its endorsement key.
pub const NO_CERTIFICATE: Failure = "no certificate";
/// The TPM did not give its endorsement key's certificate as asked.
pub const UNREADABLE_CERTIFICATE: Failure = "certificate unreadable";
/// The EK certificate is a manufacturer's, but not that of a TPM built into
/// the processor, so the TPM is a chip of its own.
pub const SEPARATE_CHIP: Failure = "separate chip";

/// The certificate of the ECC P-256 endorsement key, read through `call`
/// in pieces as large as the TPM gives, without any padding after it
/// ([`certificate::without_padding`]), or why the TPM shows none. A
/// failure of `call` itself, to talk to the TPM, is the outer error, so it
/// never reads as a missing certificate.
pub fn read_certificate(
    mut call: impl FnMut(&[u8]) -> Result<Vec<u8>, Failure>,
) -> Result<Result<Vec<u8>, Failure>, Failure> {
    let Ok(buffer) = certificate::buffer_max(&call(&certificate::buffer_question())?) else {
        return Ok(Err(UNREADABLE_CERTIFICATE));
    };
    let size = match certificate::stored_size(&call(&certificate::size_question())?) {
        Ok(Some(size)) => size,
        Ok(None) => return Ok(Err(NO_CERTIFICATE)),
        Err(_) => return Ok(Err(UNREADABLE_CERTIFICATE)),
    };
    let mut der = Vec::with_capacity(usize::from(size));
    for (offset, len) in certificate::pieces(size, buffer) {
        let answer = call(&certificate::read_piece(offset, len))?;
        let Ok(piece) = certificate::piece(&answer, len) else {
            return Ok(Err(UNREADABLE_CERTIFICATE));
        };
        der.extend_from_slice(piece);
    }
    let kept = certificate::without_padding(&der).len();
    der.truncate(kept);
    Ok(Ok(der))
}

/// What the test mode's report says of the EK certificate `der`: whether
/// it chains to the manufacturers' CAs (`proven` when `strict` takes it,
/// `unproven` when only `no-iommu` and `unproven-tpm` do, or why none does), checked
/// against the key it names, since test mode makes no EK, so it shows the
/// chain and not that the TPM holds the key; and when it is not proven,
/// the name of the CA that issued it ([`issuer_text`]), which says which
/// CA the store may lack.
#[must_use]
pub fn chain_report(der: &[u8]) -> (Failure, Option<String>) {
    chain_report_against(der, (manufacturers::CAS, manufacturers::PROCESSOR_CAS))
}

/// [`chain_report`] against the CAs `all`, and `processor`, those of TPMs
/// built into the processor, as [`endorsement_proof`] takes them.
fn chain_report_against(
    der: &[u8],
    (all, processor): (Cas<'_>, Cas<'_>),
) -> (Failure, Option<String>) {
    let point = match genuine::certified_point(der) {
        Ok(point) => point,
        Err(refused) => return chain_report_of(der, Err(refused)),
    };
    let shown = genuine::check(der, &point, all, &[], Checks::AlsoUnproven);
    let in_processor = || genuine::check(der, &point, processor, &[], Checks::Proven).is_ok();
    if shown == Ok(Proof::Proven) && !in_processor() {
        return (SEPARATE_CHIP, genuine::issuer_name(der).map(issuer_text));
    }
    chain_report_of(der, shown)
}

/// [`chain_report`] once the chain of `der` was `shown`.
fn chain_report_of(der: &[u8], shown: Result<Proof, Refusal>) -> (Failure, Option<String>) {
    let chain = match shown {
        Ok(Proof::Proven) => return ("proven", None),
        Ok(Proof::Unproven) => "unproven",
        Err(refused) => refusal_reason(refused),
    };
    (chain, genuine::issuer_name(der).map(issuer_text))
}

/// A CA's `name`, as unverified text for the report: printable ASCII, at
/// most 64 characters, and every digit as `#`. The name comes from a
/// certificate whose chain failed, so anyone who can write the TPM's index
/// chooses it, and a number in it could name one machine; a CA's family
/// is enough to find it.
#[must_use]
pub fn issuer_text(name: &str) -> String {
    name.chars()
        .filter(|character| character.is_ascii_graphic() || *character == ' ')
        .map(|character| {
            if character.is_ascii_digit() {
                '#'
            } else {
                character
            }
        })
        .take(64)
        .collect()
}

/// The code that may check the chain of a TPM's EK certificate in `mode`:
/// only proved code in `strict`, and also code not proved yet in
/// `no-iommu` and `unproven-tpm`, which give what security they can.
#[must_use]
pub const fn certificate_checks(mode: Mode) -> Checks {
    match mode {
        Mode::Strict => Checks::Proven,
        Mode::NoIommu | Mode::UnprovenTpm => Checks::AlsoUnproven,
    }
}

/// Why an EK certificate the check `refused` does not show a real TPM, as
/// [`verdict`] reports it.
#[must_use]
pub const fn refusal_reason(refused: Refusal) -> Failure {
    match refused {
        Refusal::Malformed => "certificate malformed",
        Refusal::OtherKey => "certificate of another key",
        Refusal::NotForAnEk => "certificate not for a tpm",
        Refusal::Unsupported => "certificate algorithm unsupported",
        Refusal::Untrusted => "certificate untrusted",
    }
}

/// The mode whose PCR 13 value in the `hash` bank is `options`: the reset
/// value for `strict`, one extend with its mark for any other; a boot with
/// options matches none.
pub fn measured_mode(hash: Hash, options: &[u8]) -> Result<Mode, Failure> {
    Mode::ALL
        .into_iter()
        .find(|mode| adkos_tpm::options_pcr(hash, mode.mark()) == options)
        .ok_or("boot options")
}

/// The mode the TPM says the loader `measured` into PCR 13, once it is the
/// mode the kernel says the loader `named`: the TPM's word alone is not
/// enough, as a device answering for it on its bus could name a mode that
/// takes an unproven TPM on a `strict` disk.
pub fn installed_mode(measured: Mode, named: Option<Mode>) -> Result<Mode, Failure> {
    match named {
        Some(named) if named == measured => Ok(measured),
        Some(_) => Err("mode not measured"),
        None => Err("mode unknown"),
    }
}

/// What the EK certificate `der` shows of the P-256 EK `point`, checked
/// against the CAs `all` with the code `mode` allows. In `strict` the chain
/// must also reach `processor`, the CAs of TPMs built into the processor:
/// any other TPM that may be a chip is one of its own, whose bus a device
/// can block, and `strict` takes none ([`SEPARATE_CHIP`]). The other modes
/// take any manufacturer's TPM, and warn on every boot.
pub fn endorsement_proof(
    der: &[u8],
    point: &[u8; 64],
    (all, processor): (Cas<'_>, Cas<'_>),
    mode: Mode,
) -> Result<Proof, Failure> {
    let checks = certificate_checks(mode);
    let proof = genuine::check(der, point, all, &[], checks).map_err(refusal_reason)?;
    match mode {
        Mode::Strict => {
            genuine::check(der, point, processor, &[], checks).map_err(|_| SEPARATE_CHIP)
        }
        Mode::NoIommu | Mode::UnprovenTpm => Ok(proof),
    }
}

/// Whether a first seal may go to a TPM, in `mode`, once its EK
/// certificate `shown` the [`Proof`] that it is a manufacturer's, or why it
/// did not. Proved code's proof seals as is (`Ok(None)`). For a TPM that
/// may be a chip of its own ([`may_be_a_chip`]), anything less refuses in
/// `strict` with its reason (`Err`), since a device on the TPM's bus could
/// be answering for it, and seals with that reason as a warning in
/// `no-iommu` and `unproven-tpm` (`Ok(Some)`). A firmware TPM, with no bus
/// to answer for it on, only warns.
pub const fn verdict(
    may_be_a_chip: bool,
    mode: Mode,
    shown: Result<Proof, Failure>,
) -> Result<Option<Failure>, Failure> {
    let reason = match shown {
        Ok(Proof::Proven) => return Ok(None),
        Ok(Proof::Unproven) => "unproven signature",
        Err(reason) => reason,
    };
    match (may_be_a_chip, mode) {
        (true, Mode::Strict) => Err(reason),
        (true, Mode::NoIommu | Mode::UnprovenTpm) | (false, _) => Ok(Some(reason)),
    }
}

/// The locality in use, from a CRB's locality state register: `activeLocality`,
/// bits 4:2.
const fn active_locality(state: u32) -> u32 {
    state >> 2 & 0b111
}

/// Whether a CRB gave us locality 0, from its locality state and status
/// registers: the status register's granted bit, or the state register
/// valid with locality 0 assigned and active, which is all some firmware
/// TPMs show. Otherwise which part of the state is missing.
fn crb_locality(state: u32, status: u32) -> Result<(), Failure> {
    if status & GRANTED != 0 {
        Ok(())
    } else if state & CRB_REGISTERS_VALID == 0 {
        Err("locality-invalid")
    } else if state & LOCALITY_ASSIGNED == 0 {
        Err("locality-unassigned")
    } else if active_locality(state) != 0 {
        Err("locality-other")
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::string::String;
    use alloc::vec::Vec;

    use adkos_gpt::installed::Mode;
    use adkos_tpm::Hash;
    use adkos_tpm::certificate;
    use adkos_tpm::genuine::{Cas, Checks, Proof, Refusal};

    use super::{
        ACPI_STARTED_TPM, CONTROL_SHIFT, CRB_TPM, FIFO_TPM, certificate_checks, crb_locality,
        handle_count, installed_mode, may_be_a_chip, measured_mode, refusal_reason, verdict,
    };
    use super::{
        Failure, NO_CERTIFICATE, UNREADABLE_CERTIFICATE, chain_report, issuer_text,
        read_certificate,
    };
    use super::{SEPARATE_CHIP, chain_report_against, endorsement_proof};

    #[test]
    fn a_program_expects_the_handles_that_its_tpm_has() {
        let control = 0x40 << CONTROL_SHIFT;
        for (interface, handles) in [(FIFO_TPM, 1), (CRB_TPM, 3), (ACPI_STARTED_TPM, 3), (0, 0)] {
            assert_eq!(handle_count(interface), handles);
            assert_eq!(handle_count(interface | control), handles);
        }
    }

    #[test]
    fn each_mode_is_known_by_what_it_extends_and_boot_options_match_none() {
        for hash in [Hash::Sha256, Hash::Sha384] {
            for mode in Mode::ALL {
                let options = adkos_tpm::options_pcr(hash, mode.mark());
                assert_eq!(measured_mode(hash, &options), Ok(mode));
            }
            let options = adkos_tpm::options_pcr(hash, Some(b"debug"));
            assert_eq!(measured_mode(hash, &options), Err("boot options"));
            assert_eq!(measured_mode(hash, &[]), Err("boot options"));
        }
    }

    #[test]
    fn only_a_crb_started_through_acpi_is_inside_the_processor() {
        let control = 0x40 << CONTROL_SHIFT;
        assert!(may_be_a_chip(FIFO_TPM));
        assert!(may_be_a_chip(CRB_TPM | control));
        assert!(!may_be_a_chip(ACPI_STARTED_TPM | control));
        assert!(may_be_a_chip(0));
        assert!(may_be_a_chip(9));
    }

    #[test]
    fn takes_locality_from_either_register() {
        assert_eq!(crb_locality(0, 1), Ok(()));
        assert_eq!(crb_locality(0x82, 0), Ok(()));
    }

    #[test]
    fn says_what_the_locality_state_lacks() {
        assert_eq!(crb_locality(0x02, 0), Err("locality-invalid"));
        assert_eq!(crb_locality(0x80, 0), Err("locality-unassigned"));
        for locality in 1..8 {
            let state = 0x82 | locality << 2;
            assert_eq!(crb_locality(state, 0), Err("locality-other"), "{locality}");
        }
        assert_eq!(crb_locality(!0x1c, 0), Ok(()), "every other bit");
    }

    #[test]
    fn strict_seals_only_with_a_proven_certificate() {
        assert_eq!(verdict(true, Mode::Strict, Ok(Proof::Proven)), Ok(None));
        assert_eq!(
            verdict(true, Mode::Strict, Ok(Proof::Unproven)),
            Err("unproven signature")
        );
        assert_eq!(
            verdict(true, Mode::Strict, Err("no certificate")),
            Err("no certificate")
        );
        assert_eq!(certificate_checks(Mode::Strict), Checks::Proven);
    }

    #[test]
    fn a_tpm_cannot_name_another_mode_than_the_loader() {
        for named in Mode::ALL {
            assert_eq!(installed_mode(named, Some(named)), Ok(named));
            assert_eq!(installed_mode(named, None), Err("mode unknown"));
            for measured in Mode::ALL.into_iter().filter(|&mode| mode != named) {
                assert_eq!(
                    installed_mode(measured, Some(named)),
                    Err("mode not measured")
                );
            }
        }
    }

    #[test]
    fn the_modes_besides_strict_seal_with_a_warning_without_a_proven_certificate() {
        for mode in [Mode::NoIommu, Mode::UnprovenTpm] {
            assert_eq!(verdict(true, mode, Ok(Proof::Proven)), Ok(None));
            assert_eq!(
                verdict(true, mode, Ok(Proof::Unproven)),
                Ok(Some("unproven signature"))
            );
            assert_eq!(
                verdict(true, mode, Err("no endorsement key")),
                Ok(Some("no endorsement key"))
            );
            assert_eq!(certificate_checks(mode), Checks::AlsoUnproven);
        }
    }

    #[test]
    fn a_firmware_tpm_only_warns_in_either_mode() {
        for mode in Mode::ALL {
            assert_eq!(verdict(false, mode, Ok(Proof::Proven)), Ok(None));
            assert_eq!(
                verdict(false, mode, Err("no endorsement key")),
                Ok(Some("no endorsement key"))
            );
            assert_eq!(
                verdict(false, mode, Ok(Proof::Unproven)),
                Ok(Some("unproven signature"))
            );
        }
    }

    #[test]
    fn every_refusal_has_a_reason_of_its_own() {
        let reasons = [
            Refusal::Malformed,
            Refusal::OtherKey,
            Refusal::NotForAnEk,
            Refusal::Unsupported,
            Refusal::Untrusted,
        ]
        .map(refusal_reason);
        for (index, reason) in reasons.iter().enumerate() {
            assert!(reasons[..index].iter().all(|other| other != reason));
        }
    }

    /// The test manufacturer's CAs, or none.
    fn store(trusted: bool) -> Cas<'static> {
        const ROOT: &[&[u8]] = &[include_bytes!(
            "../../libs/tpm/src/genuine/vectors/root.bin"
        )];
        const CA: &[&[u8]] = &[include_bytes!(
            "../../libs/tpm/src/genuine/vectors/intermediate.bin"
        )];
        if trusted {
            Cas {
                anchors: ROOT,
                intermediates: CA,
            }
        } else {
            Cas {
                anchors: &[],
                intermediates: &[],
            }
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "checks the chain a dozen times, minutes each under Miri, where adkos-tpm's tests check it"
    )]
    fn strict_takes_only_a_tpm_built_into_the_processor() {
        let ek = include_bytes!("../../libs/tpm/src/genuine/vectors/ek.bin");
        let point = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-point.bin");
        let proof =
            |processor, mode| endorsement_proof(ek, point, (store(true), store(processor)), mode);
        assert_eq!(proof(true, Mode::Strict), Ok(Proof::Proven));
        assert_eq!(proof(false, Mode::Strict), Err(SEPARATE_CHIP));
        assert_eq!(
            verdict(true, Mode::Strict, proof(false, Mode::Strict)),
            Err(SEPARATE_CHIP)
        );
        for mode in [Mode::NoIommu, Mode::UnprovenTpm] {
            assert_eq!(proof(false, mode), Ok(Proof::Proven));
        }
        let untrusted = endorsement_proof(ek, point, (store(false), store(true)), Mode::Strict);
        assert_eq!(untrusted, Err("certificate untrusted"));
        let report = |processor| chain_report_against(ek, (store(true), store(processor))).0;
        assert_eq!(report(true), "proven");
        assert_eq!(report(false), SEPARATE_CHIP);
    }

    #[test]
    fn the_report_names_the_chain_and_a_masked_issuer() {
        let ek = include_bytes!("../../libs/tpm/src/genuine/vectors/ek.bin");
        assert_eq!(
            chain_report(ek),
            (
                "certificate untrusted",
                Some(String::from("Test Maker TPM ECC CA ##"))
            )
        );
        assert_eq!(chain_report(&ek[1..]), ("certificate malformed", None));
        let root = include_bytes!("../../libs/tpm/src/genuine/vectors/root.bin");
        assert_eq!(chain_report(root).0, "certificate of another key");
        let long = "SN 0123456789\n=\u{7f}".repeat(9);
        let text = issuer_text(&long);
        assert!(text.len() <= 64 && !text.chars().any(|c| c.is_ascii_digit() || c == '\n'));
    }

    /// A TPM that answers `answers` in turn, counting the commands it gets.
    fn fake(answers: Vec<Vec<u8>>) -> impl FnMut(&[u8]) -> Result<Vec<u8>, Failure> {
        let mut answers = answers.into_iter();
        move |_| answers.next().ok_or("no answer")
    }

    fn answer(tag: u16, body: &[u8]) -> Vec<u8> {
        let size = u32::try_from(body.len().saturating_add(10)).unwrap_or_default();
        let mut answer = tag.to_be_bytes().to_vec();
        answer.extend(size.to_be_bytes());
        answer.extend([0; 4]);
        answer.extend(body);
        answer
    }

    fn buffer(bytes: u32) -> Vec<u8> {
        let mut body = std::vec![0, 0, 0, 0, 6, 0, 0, 0, 1, 0, 0, 1, 0x2c];
        body.extend(bytes.to_be_bytes());
        answer(0x8001, &body)
    }

    fn size(stored: u16) -> Vec<u8> {
        let mut public = certificate::INDEX.to_be_bytes().to_vec();
        public.extend([0, 0x0b, 0x20, 0x06, 0, 0x02, 0, 0]);
        public.extend(stored.to_be_bytes());
        let mut body = u16::try_from(public.len())
            .unwrap_or_default()
            .to_be_bytes()
            .to_vec();
        body.extend(public);
        body.extend([0, 2, 0, 0x0b]);
        answer(0x8001, &body)
    }

    fn piece(bytes: &[u8]) -> Vec<u8> {
        let len = u16::try_from(bytes.len()).unwrap_or_default();
        let mut body = u32::from(len).saturating_add(2).to_be_bytes().to_vec();
        body.extend(len.to_be_bytes());
        body.extend(bytes);
        body.extend([0, 0, 1, 0, 0]);
        answer(0x8002, &body)
    }

    #[test]
    fn reads_the_certificate_in_pieces_without_its_padding() {
        let stored: Vec<u8> = [0x30, 0x81, 100]
            .into_iter()
            .chain(core::iter::repeat_n(7, 100))
            .chain([0xff; 27])
            .collect();
        let answers = std::vec![
            buffer(64),
            size(130),
            piece(&stored[..64]),
            piece(&stored[64..128]),
            piece(&stored[128..])
        ];
        assert_eq!(
            read_certificate(fake(answers)),
            Ok(Ok(stored[..103].to_vec()))
        );
    }

    #[test]
    fn says_why_there_is_no_certificate() {
        assert_eq!(
            read_certificate(fake(std::vec![buffer(1)])),
            Ok(Err(UNREADABLE_CERTIFICATE))
        );
        let missing = answer(0x8001, &[]);
        let mut missing = missing;
        missing[6..10].copy_from_slice(&0x18b_u32.to_be_bytes());
        assert_eq!(
            read_certificate(fake(std::vec![buffer(64), missing])),
            Ok(Err(NO_CERTIFICATE))
        );
        let short = std::vec![buffer(64), size(70), piece(&[0x30; 63])];
        assert_eq!(
            read_certificate(fake(short)),
            Ok(Err(UNREADABLE_CERTIFICATE))
        );
        assert_eq!(
            read_certificate(fake(std::vec![buffer(64)])),
            Err("no answer")
        );
    }
}
