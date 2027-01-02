//! The driver of virtio network cards: it serves the card to the network
//! service.
//!
//! Attack: `user/src/network_card.rs::a_card_that_lies_about_a_packet_reaches_no_other_memory`

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_serve::network_queue::PACKET;
use adkos_user::{
    Dma, Error, Interrupts, clock,
    driver::{self, Step},
    network_card::{self, SLOTS, packet_in},
    virtio::{DEVICE_WRITES, Device, Queue},
};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const CONFIG: u64 = 4;
const INTERRUPT: u64 = CONFIG + 1;
const MAC_FEATURE: u32 = 1 << 5;
/// A `virtio_net_hdr` with its `num_buffers` field, always there once
/// `VIRTIO_F_VERSION_1` is accepted.
const HEADER: usize = 12;
const SLOT: usize = 2048;
const SLOT_LEN: u32 = 2048;
const _: () = assert!(HEADER + PACKET <= SLOT);
/// What ends a packet that makes the driver crash, and one after which the card
/// seems to send nothing for [`STALL`] milliseconds: only in an image built for
/// the boot scenarios, which see the network come back.
const CRASH: &[u8] = b"crash the network driver";
const STOP: &[u8] = b"stop the network card";
const STALL: u64 = 5000;
/// The memory of each queue, in one piece.
const QUEUE_BYTES: u64 = (SLOTS * SLOT) as u64;

struct Card {
    device: Device,
    parts: Parts,
    interrupts: Option<Interrupts>,
    /// Until when the card seems to send nothing, by the clock.
    stopped: u64,
}

/// What [`Card::start`] sets up: the address, and each queue with its memory.
struct Parts {
    mac: [u8; 6],
    receive: Queue,
    incoming: Dma,
    transmit: Queue,
    outgoing: Dma,
}

impl Card {
    fn open(interrupts: bool) -> Result<Self, driver::Failure> {
        let interrupts = driver::interrupts(interrupts, &[INTERRUPT]).step("interrupt")?;
        let device = Device::open(DEVICE, CONFIG).step("registers")?;
        let (device, parts) = device.set_up(|device| Self::start(device, interrupts.is_some()))?;
        Ok(Self {
            device,
            parts,
            interrupts,
            stopped: 0,
        })
    }

    /// Negotiates the features, reads the address, opens both queues,
    /// says the driver is ready and only then posts every receive buffer,
    /// since a driver must not notify the device before that.
    fn start(device: &mut Device, interrupts: bool) -> Result<Parts, driver::Failure> {
        let features = device.begin(MAC_FEATURE).step("features")?;
        if features & MAC_FEATURE == 0 {
            return Err(Error::NotFound).step("features");
        }
        let mut mac = [0; 6];
        for (offset, byte) in (0..).zip(&mut mac) {
            *byte = device.config_byte(offset).step("address")?;
        }
        let mut receive = Queue::open(device, MEMORY, 0, interrupts).step("queues")?;
        let transmit = Queue::open(device, MEMORY, 1, interrupts).step("queues")?;
        if usize::from(receive.size().min(transmit.size())) < SLOTS {
            return Err(Error::NotFound).step("queue sizes");
        }
        let incoming = Dma::allocate(MEMORY, QUEUE_BYTES).step("memory")?;
        let outgoing = Dma::allocate(MEMORY, QUEUE_BYTES).step("memory")?;
        device.ready();
        for (slot, _) in (0..).zip(0..SLOTS) {
            let address = incoming.bus(start_of(slot)).step("receive buffers")?;
            if !receive.describe(slot, address, SLOT_LEN, DEVICE_WRITES) {
                return Err(Error::BadAddress).step("receive buffers");
            }
            receive.offer(device, slot).step("receive buffers")?;
        }
        Ok(Parts {
            mac,
            receive,
            incoming,
            transmit,
            outgoing,
        })
    }
}

/// Where the memory of `slot` starts.
fn start_of(slot: u16) -> usize {
    usize::from(slot).saturating_mul(SLOT)
}

impl network_card::Hardware for Card {
    fn maker(&self) -> [u8; 6] {
        self.parts.mac
    }

    fn send(&mut self, slot: u16, packet: &[u8]) -> Result<(), Error> {
        let (queue, memory) = (&mut self.parts.transmit, &mut self.parts.outgoing);
        let at = start_of(slot);
        let end = at.saturating_add(HEADER).saturating_add(packet.len());
        let len = u32::try_from(end.saturating_sub(at)).map_err(|_| Error::BadAddress)?;
        let address = memory.bus(at)?;
        if !(memory.write(at, &[0; HEADER])
            && memory.write(at.saturating_add(HEADER), packet)
            && queue.describe(slot, address, len, 0))
        {
            return Err(Error::BadAddress);
        }
        memory.hand_over(at..end)?;
        queue.offer(&mut self.device, slot)
    }

    fn sent(&mut self) -> Result<Option<u16>, Error> {
        if cfg!(feature = "scenarios") && clock() < self.stopped {
            return Ok(None);
        }
        let Some((slot, _)) = self.parts.transmit.take() else {
            return Ok(None);
        };
        if usize::from(slot) >= SLOTS {
            return Err(Error::BadAddress);
        }
        let at = start_of(slot);
        self.parts.outgoing.take_back(at..at.saturating_add(SLOT))?;
        Ok(Some(slot))
    }

    /// A card that names a slot past its queue or the buffers is broken, which
    /// ends the driver.
    fn receive(&mut self, packet: &mut [u8; PACKET]) -> Result<Option<usize>, Error> {
        let (queue, memory) = (&mut self.parts.receive, &mut self.parts.incoming);
        let Some((slot, len)) = queue.take() else {
            return Ok(None);
        };
        let (start, len) = packet_in(slot, len, (SLOT, HEADER)).ok_or(Error::BadAddress)?;
        let at = start_of(slot);
        let whole = at..at.saturating_add(SLOT);
        memory.take_back(whole.clone())?;
        let into = packet.get_mut(..len).ok_or(Error::BadAddress)?;
        if !memory.read_into(start, into) {
            return Err(Error::BadAddress);
        }
        if cfg!(feature = "scenarios") && into.ends_with(CRASH) {
            adkos_user::fault(adkos_user::Fault::ReadKernel);
        }
        if cfg!(feature = "scenarios") && into.ends_with(STOP) {
            self.stopped = clock().saturating_add(STALL);
        }
        memory.hand_over(whole)?;
        queue.offer(&mut self.device, slot)?;
        Ok(Some(len))
    }

    fn interrupts(&self) -> Option<&Interrupts> {
        self.interrupts.as_ref()
    }
}

fn main(argument: u64) -> u64 {
    let mut card = match Card::open(argument & !driver::TEST_MODE == 1) {
        Ok(opened) => opened,
        Err(failure) => {
            driver::report(CONSOLE, "virtio-net", failure);
            return 1;
        }
    };
    let failed = network_card::serve(&mut card, CLIENT).is_err();
    u64::from(card.device.reset().is_err() || failed)
}
