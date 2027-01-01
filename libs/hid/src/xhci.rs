//! Attack: `fuzz xhci_controller`
//!
//! What the `xhci` driver reads back from its controller and from hubs: the
//! transfer request blocks of its rings and events, the place of a device
//! below a hub, and the controller's extended capabilities. Everything here
//! comes from hardware the driver cannot trust, so each reader keeps its
//! answer inside the limits the driver relies on whatever it is given.

use core::fmt;

use crate::{MAX_HUB_PORTS, port_speed};

pub mod capabilities;
pub mod identify;

/// The bytes of a TRB.
pub const TRB: usize = 16;
/// The TRBs of every ring, the last of a transfer or command ring being the
/// link back to its start.
pub const TRBS: usize = 64;
/// The cycle bit of a TRB's control word.
pub const CYCLE: u32 = 1;
/// The TRB type of a transfer event.
pub const TRANSFER_EVENT: u32 = 32;
/// The TRB type of a command completion event.
pub const COMMAND_EVENT: u32 = 33;
/// The speed ID a port reports for a full-speed device.
pub const FULL_SPEED: u32 = 1;
/// The speed ID a port reports for a high-speed device.
pub const HIGH_SPEED: u32 = 3;
/// `SuperSpeed`; a higher speed ID is a faster `SuperSpeed` link.
pub const SUPER_SPEED: u32 = 4;
/// The deepest a device sits below the root port: five hubs, as the 20-bit
/// route string of a slot context allows.
pub const MAX_DEPTH: u32 = 5;
/// The most extended capabilities read before giving up on a list that
/// loops.
const MAX_CAPABILITIES: usize = 64;
const LEGACY_SUPPORT: u32 = 1;
const SUCCESS: u32 = 1;
const SHORT: u32 = 13;
/// The completion code of the event that tells that the command ring stopped;
/// it may carry the address of a command that did not run.
pub const RING_STOPPED: u32 = 24;

/// The speed ID a port reports: bits 13:10 of its status and control register.
#[must_use]
pub const fn speed_id(port: u32) -> u32 {
    port >> 10 & 0xf
}

/// A transfer request block (xHCI specification, "Transfer Request Block
/// (TRB)"): a 64-bit parameter, a 32-bit status and a 32-bit control word.
/// In the control word bit 0 is the cycle bit and bits 15:10 the TRB type.
/// An event carries its completion code in bits 31:24 of the status word
/// and its slot ID in bits 31:24 of the control word; a transfer event also
/// carries the bytes its transfer left unmoved in bits 23:0 of the status
/// word and its endpoint ID in bits 20:16 of the control word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trb {
    pub parameter: u64,
    pub status: u32,
    pub control: u32,
}

impl Trb {
    /// A TRB of type `kind` with the control `flags`; the cycle bit is set
    /// when it is written.
    #[must_use]
    pub const fn new(parameter: u64, status: u32, kind: u32, flags: u32) -> Self {
        Self {
            parameter,
            status,
            control: kind << 10 | flags,
        }
    }

    /// A command TRB of type `kind` that acts on `slot`.
    #[must_use]
    pub const fn command(parameter: u64, kind: u32, slot: u32) -> Self {
        Self::new(parameter, 0, kind, slot << 24)
    }

    /// The TRB as the controller reads it, with the cycle bit `cycle`.
    #[must_use]
    pub fn bytes(self, cycle: u32) -> [u8; TRB] {
        let mut trb = [0; TRB];
        trb[..8].copy_from_slice(&self.parameter.to_le_bytes());
        trb[8..12].copy_from_slice(&self.status.to_le_bytes());
        trb[12..].copy_from_slice(&(self.control | cycle).to_le_bytes());
        trb
    }

    #[must_use]
    pub const fn kind(self) -> u32 {
        self.control >> 10 & 0x3f
    }

    #[must_use]
    pub const fn slot(self) -> u32 {
        self.control >> 24
    }

    #[must_use]
    pub const fn endpoint(self) -> u32 {
        self.control >> 16 & 0x1f
    }

    #[must_use]
    pub const fn code(self) -> u32 {
        self.status >> 24
    }

    /// The bytes of the transfer the event reports that were not moved.
    #[must_use]
    pub const fn residual(self) -> u32 {
        self.status & 0x00ff_ffff
    }

    /// Whether the event reports success, a short packet included.
    #[must_use]
    pub const fn succeeded(self) -> bool {
        matches!(self.code(), SUCCESS | SHORT)
    }
}

/// Where the driver is in one ring of [`TRBS`] TRBs at offset `at` of its
/// memory, and the cycle bit that marks the TRBs of the current lap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ring {
    at: usize,
    index: usize,
    cycle: u32,
}

impl Ring {
    #[must_use]
    pub const fn new(at: usize) -> Self {
        Self {
            at,
            index: 0,
            cycle: CYCLE,
        }
    }

    /// The offset of the TRB at the ring's index.
    #[must_use]
    pub const fn current(self) -> usize {
        self.at.saturating_add(self.index.saturating_mul(TRB))
    }

    /// The offset of the ring's first TRB.
    #[must_use]
    pub const fn start(self) -> usize {
        self.at
    }

    #[must_use]
    pub const fn cycle(self) -> u32 {
        self.cycle
    }

    /// Moves past a TRB the driver wrote. When that fills the ring up to its
    /// link TRB, goes back to the start and gives the cycle bit the link TRB
    /// must carry for the controller to follow it.
    pub const fn produced(&mut self) -> Option<u32> {
        self.index = self.index.saturating_add(1);
        if self.index < TRBS - 1 {
            return None;
        }
        let link = self.cycle;
        self.index = 0;
        self.cycle ^= CYCLE;
        Some(link)
    }

    /// Whether the controller wrote the event TRB whose control word is
    /// `control` in this lap of the event ring.
    #[must_use]
    pub const fn holds(self, control: u32) -> bool {
        control & CYCLE == self.cycle
    }

    /// Moves past an event the controller wrote; the event ring has no link
    /// TRB, so its last TRB is used too.
    pub const fn consumed(&mut self) {
        self.index = self.index.saturating_add(1);
        if self.index >= TRBS {
            self.index = 0;
            self.cycle ^= CYCLE;
        }
    }
}

/// The event the driver waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    /// The completion of the command whose TRB lies at this bus address, not
    /// the late one of a command before it.
    Command(u64),
    /// The command ring stopped, as the driver asked.
    RingStopped,
    /// A transfer event of one endpoint of one slot.
    Transfer { slot: u32, endpoint: u32 },
}

/// What an event means to a driver waiting for a [`Wanted`] one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sorted {
    /// The wanted event, reporting success.
    Done(Trb),
    /// The wanted event, reporting the completion code that failed.
    Failed(u32),
    /// A transfer event of another endpoint, kept for later.
    Other(Trb),
    /// Anything else, dropped.
    Ignored,
}

impl Wanted {
    /// Whether `event` is this one.
    #[must_use]
    pub const fn matches(self, event: Trb) -> bool {
        match self {
            Self::Command(at) => {
                event.kind() == COMMAND_EVENT
                    && event.code() != RING_STOPPED
                    && event.parameter == at
            }
            Self::RingStopped => event.kind() == COMMAND_EVENT && event.code() == RING_STOPPED,
            Self::Transfer { slot, endpoint } => {
                event.kind() == TRANSFER_EVENT
                    && event.slot() == slot
                    && event.endpoint() == endpoint
            }
        }
    }

    #[must_use]
    pub const fn sort(self, event: Trb) -> Sorted {
        if self.matches(event) {
            if event.succeeded()
                || event.code() == RING_STOPPED && matches!(self, Self::RingStopped)
            {
                Sorted::Done(event)
            } else {
                Sorted::Failed(event.code())
            }
        } else if event.kind() == TRANSFER_EVENT {
            Sorted::Other(event)
        } else {
            Sorted::Ignored
        }
    }
}

/// Where a device is: its root hub port, from 1, the route string of hub
/// ports below it (four bits per hub, the nearest lowest), how many hubs
/// that is, its speed ID and, for a device behind a high-speed hub's
/// transaction translator, that hub's slot and port as a slot context's
/// word 2 holds them. The driver adds a high-speed hub's own think time in
/// bits 17:16 of its translator word; [`Place::below`] leaves it out of the
/// devices beneath that hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub root: u32,
    pub route: u32,
    pub depth: u32,
    pub speed: u32,
    pub translator: u32,
}

impl Place {
    /// A device on root hub port `root` at `speed`.
    #[must_use]
    pub const fn root(root: u32, speed: u32) -> Self {
        Self {
            root,
            route: 0,
            depth: 0,
            speed,
            translator: 0,
        }
    }

    /// The device on `port` of the hub at this place, whose slot is
    /// `hub_slot` and which reported `status` for that port. A USB 3 hub's
    /// devices are `SuperSpeed`; a slower device behind a high-speed hub uses
    /// that hub's translator. `None` past [`MAX_DEPTH`] hubs or for a port
    /// a hub cannot have, so the route string never overflows.
    #[must_use]
    pub const fn below(self, port: u8, status: u16, hub_slot: u32) -> Option<Self> {
        if self.depth >= MAX_DEPTH || port == 0 || port > MAX_HUB_PORTS {
            return None;
        }
        let speed = if self.speed >= SUPER_SPEED {
            SUPER_SPEED
        } else {
            port_speed(status)
        };
        let translator = if self.speed == HIGH_SPEED && speed < HIGH_SPEED {
            (hub_slot & 0xff) | (port as u32) << 8
        } else {
            self.translator & 0xffff
        };
        Some(Self {
            root: self.root,
            route: self.route | (port as u32) << self.depth.saturating_mul(4),
            depth: self.depth.saturating_add(1),
            speed,
            translator,
        })
    }
}

/// The root port then each hub port of the route, as `3.1.4`.
impl fmt::Display for Place {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.root)?;
        let mut route = self.route;
        for _ in 0..self.depth.min(MAX_DEPTH) {
            write!(out, ".{}", route & 0xf)?;
            route >>= 4;
        }
        Ok(())
    }
}

/// The offset of the USB Legacy Support capability in the extended
/// capability list that starts at `start`, read with `read` (xHCI
/// specification, "xHCI Extended Capabilities"). Each capability gives the
/// distance to the next in dwords in bits 15:8, and 0 ends the list. At most
/// 64 are read, so a list that loops ends too.
pub fn legacy_support(start: usize, mut read: impl FnMut(usize) -> u32) -> Option<usize> {
    let mut at = start;
    for _ in 0..MAX_CAPABILITIES {
        let header = read(at);
        if header & 0xff == LEGACY_SUPPORT {
            return Some(at);
        }
        let next = capabilities::next_extended_offset(header);
        if next == 0 {
            return None;
        }
        at = at.checked_add(next)?;
    }
    None
}

#[cfg(test)]
mod tests;
