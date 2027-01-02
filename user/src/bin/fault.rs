//! Raises the fault its argument names, or with [`SPIN`] keeps its CPU in user
//! mode until it is killed, or with [`FILL`] fills its memory with
//! [`FILLED`] times that number, gives half back and ends, or with
//! [`LATE_DMA`] dies while its device can still write to its memory, for the boot
//! scenarios, or with [`ANSWER`] is the service that `selftest` crashes over
//! and over.
//!
//! Attack: pending LF-9, test programs leave the release image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{format, vec, vec::Vec};

use adkos_abi::LARGE_DMA;
use adkos_user::{
    Dma, Error, FOREVER, Fault, MAX_MESSAGE, PAGE, Registers, driver, log, send, sleep, wait_any,
};

adkos_user::entry!(main);

const SPIN: u64 = 5;
const FILL: u64 = 6;
/// How many words each half of [`FILL`] has.
const WORDS: usize = 1 << 15;
/// Odd, so that no other number gives the same words.
const FILLED: u64 = 0x9e37_79b9_7f4a_7c15;
/// The handles of [`LATE_DMA`], those of any driver, and the registers of
/// QEMU's `rtl8139` network card, which writes each packet it receives to the
/// buffer whose address it holds.
const LATE_DMA: u64 = 9;
const REGISTERS: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const BUFFER: usize = 0x30;
const COMMAND: usize = 0x37;
/// How many bytes of the buffer the card has filled.
const FILLED_UP_TO: usize = 0x3a;
const ACCEPT: usize = 0x44;
const RESET: u8 = 1 << 4;
const RECEIVE: u8 = 1 << 3;
const BROADCASTS: u32 = 1 << 3;
/// Has the program send back every message it gets on [`CHANNEL`], its only
/// handle, but for [`driver::CRASH`], at which it reads the kernel's memory.
const ANSWER: u64 = 10;
const CHANNEL: u64 = 0;
/// The pages the driver started again takes, to be given the dead one's if
/// the kernel freed it.
const PAGES: usize = 12;
/// How many large buffers are refused before one is given: more than the
/// memory of the scenario holds, so a refusal that kept one would show.
const REFUSALS: usize = 300;
/// Where in a buffer of [`LARGE_DMA`] the new packet is to land: past
/// its middle, so in no page that one entry for 4 KiB would map.
const NEW_AT: usize = 0x12_3000;

fn main(start: u64) -> u64 {
    let number = adkos_user::number(start).unwrap_or(start);
    let kind = match number {
        1 => Fault::ReadKernel,
        2 => Fault::Privileged,
        3 => Fault::WriteCode,
        4 => Fault::ReadCounter,
        7 => Fault::Vector,
        8 => Fault::FloatingPoint,
        11 => Fault::Segments,
        12 => Fault::OldEntry,
        13 => Fault::Sysenter,
        14 => Fault::SteppedCall,
        SPIN => loop {
            core::hint::spin_loop();
        },
        FILL => {
            let word = core::hint::black_box(number).wrapping_mul(FILLED);
            let [freed, kept] = [(); 2].map(|()| vec![word; WORDS]);
            drop(core::hint::black_box(freed));
            core::mem::forget(core::hint::black_box(kept));
            return 0;
        }
        LATE_DMA => match late_dma() {
            Ok(true) => Fault::WriteCode,
            Ok(false) => return 0,
            Err(_) => return 1,
        },
        ANSWER => match answer() {
            Ok(()) => Fault::ReadKernel,
            Err(_) => return 1,
        },
        _ => return 1,
    };
    adkos_user::fault(kind);
    number
}

/// Answers until it is told to crash.
fn answer() -> Result<(), Error> {
    let mut buffer = [0; MAX_MESSAGE];
    loop {
        wait_any(&[CHANNEL], FOREVER)?;
        let (len, _) = adkos_user::receive(CHANNEL, &mut buffer)?;
        let message = buffer.get(..len).ok_or(Error::BadAddress)?;
        if message == driver::CRASH {
            return Ok(());
        }
        send(CHANNEL, message, None)?;
    }
}

/// Has the card write packets to this program's memory and returns `true`,
/// for it to die so. A program that finds the card already set, by the dead
/// one or by the firmware, waits for a packet before it takes any memory, then
/// takes some, waits for a packet and says whether the dead program's page
/// was given out again or the packet landed in any page; then it resets the
/// card, as a driver does, and checks that the next packet lands where it
/// asked, inside a large buffer: it says at the start of which page one did.
/// Memory for a device that reaches only the first MiB is refused. It says
/// when it is ready for each packet, and returns `false`.
fn late_dma() -> Result<bool, Error> {
    let mut card = Registers::map(REGISTERS)?;
    let old = u64::from(card.read(BUFFER));
    if old == 0 {
        receive(&mut card, Dma::allocate(MEMORY, PAGE)?.address())?;
        return Ok(true);
    }
    log(CONSOLE, b"ready for an early packet");
    wait_for_a_packet(&card, 0);
    let filled = card.read_u16(FILLED_UP_TO);
    let mut own = Dma::allocate(MEMORY, PAGE)?;
    let mut pages = Vec::new();
    for _ in 0..PAGES {
        pages.push(own);
        own = Dma::allocate(MEMORY, PAGE)?;
    }
    log(CONSOLE, b"ready for a late packet");
    wait_for_a_packet(&card, filled);
    let landed = |page: &mut Dma| page.take_back(0..page.len()).is_err() || page.word(0) != Some(0);
    let late = pages
        .iter_mut()
        .chain([&mut own])
        .any(|page| page.address() == old || landed(page));
    card.write_byte(COMMAND, RESET);
    for _ in 0..REFUSALS {
        if Dma::allocate_within(MEMORY, LARGE_DMA, 20).err() != Some(Error::NoMemory) {
            return Err(Error::BadAddress);
        }
    }
    let mut large = Dma::allocate_within(MEMORY, LARGE_DMA, 32)?;
    receive(&mut card, large.bus(NEW_AT)?)?;
    log(CONSOLE, b"ready for a new packet");
    wait_for_a_packet(&card, 0);
    large.take_back(0..large.len())?;
    let mut starts = (0..large.len()).step_by(4096);
    let new = starts.find(|&at| large.word(at) != Some(0));
    let said = match (late, new) {
        (true, _) => "late dma reached new memory".into(),
        (false, Some(at)) => format!("late dma held back, new dma at {at:#x}"),
        (false, None) => "late dma held back, no new dma".into(),
    };
    log(CONSOLE, said.as_bytes());
    Ok(false)
}

fn receive(card: &mut Registers, buffer: u64) -> Result<(), Error> {
    let address = u32::try_from(buffer).map_err(|_| Error::BadAddress)?;
    card.write(BUFFER, address);
    card.write_byte(COMMAND, RECEIVE);
    card.write(ACCEPT, BROADCASTS);
    Ok(())
}

/// Waits until the card has filled more than the `filled` bytes it had.
fn wait_for_a_packet(card: &Registers, filled: u16) {
    while card.read_u16(FILLED_UP_TO) == filled {
        sleep(1);
    }
}
