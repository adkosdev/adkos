//! Attack: pending LF-4, register fields in library functions tested over their
//! whole range

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use adkos_bootinfo::Buses;

const ABSENT: u32 = 0xffff;
const STATUS: u8 = 0x04;
const HEADER_TYPE: u8 = 0x0c;
const BUSES: u8 = 0x18;
const CAPABILITY_POINTER: u8 = 0x34;
const CAPABILITIES: u32 = 1 << 20;
const MAX_CAPABILITIES: usize = 48;
const EXPRESS: u32 = 0x10;
const UPSTREAM: u32 = 5;
const TO_PCI: u32 = 7;
const TO_EXPRESS: u32 = 8;
const EXTENDED: u16 = 0x100;
/// One past the last byte of a function's extended configuration space.
const EXTENDED_END: u16 = 0x1000;
const MAX_EXTENDED: usize = 960;
const ACS: u32 = 0x0d;
/// Source validation, translation blocking, request redirect, completion redirect and upstream
/// forwarding: with them on, a port sends every request from below it up to the IOMMU instead of
/// straight to a neighbour, and refuses requests that claim to be translated already, as no device
/// gets ATS.
const ACS_ISOLATION: u32 = 0b1_1111;
/// The controls that let requests skip the redirect and go straight to a neighbour: egress
/// control, for every neighbour whose bit in its vector is clear, and direct translated
/// peer-to-peer, for requests that claim to be translated.
const ACS_BYPASS: u32 = 0b110_0000;

/// How a bridge forwards the requester ID of the requests it carries upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// A PCI Express root or downstream port: requests keep their own ID.
    Express,
    /// The upstream port of a PCI Express switch: requests keep their own ID.
    Upstream,
    /// A PCI Express to PCI bridge: requests take the secondary bus with device and function 0.
    ToPci,
    /// A PCI to PCI Express bridge: requests take the bridge's ID.
    ToExpress,
    /// A conventional PCI bridge: requests take the bridge's ID.
    Conventional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bridge {
    pub source: u16,
    pub secondary: u8,
    pub subordinate: u8,
    pub link: Link,
}

impl Bridge {
    /// Reads a function's configuration space through `config(offset)` and returns it when it is a
    /// PCI-to-PCI bridge whose buses lie below its own, so that walking upstream always ends.
    pub fn read(source: u16, mut config: impl FnMut(u8) -> u32) -> Option<Self> {
        if config(0) & 0xffff == ABSENT || config(HEADER_TYPE) >> 16 & 0x7f != 1 {
            return None;
        }
        let [_, secondary, subordinate, _] = config(BUSES).to_le_bytes();
        if u16::from(secondary) <= source >> 8 || secondary > subordinate {
            return None;
        }
        let mut link = Link::Conventional;
        if config(STATUS) & CAPABILITIES != 0 {
            let mut at = (config(CAPABILITY_POINTER) & 0xfc) as u8;
            for _ in 0..MAX_CAPABILITIES {
                if at < 0x40 {
                    break;
                }
                let header = config(at);
                if header & 0xff == EXPRESS {
                    link = match header >> 20 & 0xf {
                        UPSTREAM => Link::Upstream,
                        TO_PCI => Link::ToPci,
                        TO_EXPRESS => Link::ToExpress,
                        _ => Link::Express,
                    };
                    break;
                }
                at = (header >> 8 & 0xfc) as u8;
            }
        }
        Some(Self {
            source,
            secondary,
            subordinate,
            link,
        })
    }

    #[must_use]
    pub fn sources(&self) -> RangeInclusive<u16> {
        u16::from(self.secondary) << 8..=u16::from(self.subordinate) << 8 | 0xff
    }
}

/// Keeps the bridges the hardware can reach, walking down from the `roots`: each must lead to a bus
/// the bridges above it forward to. A device can answer its configuration reads as a bridge to any
/// bus above its own, but the port above it forwards only the port's own buses, so a claim outside
/// them is false. Where several bridges claim one bus, the one that reaches furthest bounds what lies
/// below, so that a false claim never drops a true one: the clash fails closed.
fn reachable(roots: Buses, mut bridges: Vec<Bridge>) -> Vec<Bridge> {
    let mut last = [None; 256];
    let mut end = u8::MAX;
    for bus in (0..=u8::MAX).rev().filter(|&bus| roots.contains(bus)) {
        if let Some(root) = last.get_mut(usize::from(bus)) {
            *root = Some(end);
        }
        end = bus.saturating_sub(1);
    }
    bridges.sort_unstable_by_key(|bridge| bridge.source);
    bridges.retain(|bridge| {
        let above = last.get(usize::from(bridge.source >> 8)).copied().flatten();
        let Some(above) = above.filter(|&above| bridge.secondary <= above) else {
            return false;
        };
        if let Some(below) = last.get_mut(usize::from(bridge.secondary)) {
            *below = (*below).max(Some(bridge.subordinate.min(above)));
        }
        true
    });
    bridges
}

/// Turns on the access control services (ACS) isolation a function offers, through
/// `config(offset)` and `write(offset, value)` on its extended configuration space, and returns
/// whether it now isolates: it has the capability, every isolation control it offers is on and
/// those that bypass the redirect are off.
/// Controls a function does not offer count as on, as the specification makes them unnecessary
/// there and Linux reads them.
pub fn enable_acs(mut config: impl FnMut(u16) -> u32, mut write: impl FnMut(u16, u32)) -> bool {
    let mut at = EXTENDED;
    for _ in 0..MAX_EXTENDED {
        let header = config(at);
        if header == 0 || header == u32::MAX {
            return false;
        }
        if header & 0xffff == ACS && at.saturating_add(8) <= EXTENDED_END {
            let at = at.saturating_add(4);
            let word = config(at);
            if word == u32::MAX {
                return false;
            }
            let offered = word & ACS_ISOLATION;
            let control = (word >> 16 | offered) & !ACS_BYPASS;
            write(at, word & 0xffff | control << 16);
            let control = config(at) >> 16;
            return control & offered == offered && control & ACS_BYPASS == 0;
        }
        at = (header >> 20 & 0xffc) as u16;
        if at < EXTENDED {
            return false;
        }
    }
    false
}

/// The bridges and functions of segment 0, and which functions isolate their DMA with ACS.
#[derive(Debug)]
pub struct Topology {
    /// The root buses the firmware lists, or `None` when it does not, and then every bus no bridge
    /// leads to counts as one.
    roots: Option<Buses>,
    bridges: Vec<Bridge>,
    functions: Vec<Function>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    pub source: u16,
    pub acs: bool,
}

impl Topology {
    /// The topology of the `bridges` and `functions` found on every bus. With the firmware's root
    /// buses, bridges that claim buses the hardware cannot reach through them are left out.
    #[must_use]
    pub fn new(roots: Option<Buses>, bridges: Vec<Bridge>, functions: Vec<Function>) -> Self {
        let bridges = match roots {
            Some(roots) => reachable(roots, bridges),
            None => bridges,
        };
        Self {
            roots,
            bridges,
            functions,
        }
    }

    /// How many functions isolate with ACS.
    #[must_use]
    pub fn isolating(&self) -> usize {
        self.functions
            .iter()
            .filter(|function| function.acs)
            .count()
    }

    /// Finds the bridge whose secondary bus is `bus`, or `None` for a root bus. `Err` means the
    /// bridges are inconsistent: two claim the bus, none does although it is not a root bus, or the
    /// one that does sits on a bus that is not above it, so every step of a walk upstream climbs to a
    /// lower bus and the walk ends.
    fn parent(&self, bus: u16) -> Result<Option<&Bridge>, ()> {
        let mut parents = self
            .bridges
            .iter()
            .filter(|bridge| u16::from(bridge.secondary) == bus);
        match (parents.next(), parents.next()) {
            (None, _) if self.is_root(bus) => Ok(None),
            (Some(parent), None) if parent.source >> 8 < bus => Ok(Some(parent)),
            _ => Err(()),
        }
    }

    fn is_root(&self, bus: u16) -> bool {
        self.roots
            .is_none_or(|roots| u8::try_from(bus).is_ok_and(|bus| roots.contains(bus)))
    }

    /// Returns the requester IDs other than `source` that the device's DMA may carry when it reaches
    /// the remapping unit, walking the bridges above it the way Linux's `pci_for_each_dma_alias` does.
    /// `None` means the bridges are inconsistent.
    #[must_use]
    pub fn aliases(&self, source: u16) -> Option<Vec<u16>> {
        let mut found = Vec::new();
        let mut bus = source >> 8;
        while let Some(parent) = self.parent(bus).ok()? {
            let alias = match parent.link {
                Link::Express | Link::Upstream => None,
                Link::ToPci => Some(u16::from(parent.secondary) << 8),
                Link::ToExpress | Link::Conventional => Some(parent.source),
            };
            if let Some(alias) = alias.filter(|&alias| alias != source && !found.contains(&alias)) {
                found.push(alias);
            }
            bus = parent.source >> 8;
        }
        Some(found)
    }

    /// Whether `source` isolates with ACS. A bridge to or from conventional PCI never does, as
    /// the specification does not apply ACS to it.
    fn acs(&self, source: u16) -> bool {
        let express = |bridge: &Bridge| {
            bridge.source != source || matches!(bridge.link, Link::Express | Link::Upstream)
        };
        self.bridges.iter().all(express) && self.functions.contains(&Function { source, acs: true })
    }

    fn all_acs(&self, mut on: impl FnMut(u16) -> bool) -> bool {
        self.functions
            .iter()
            .filter(|function| on(function.source))
            .all(|function| self.acs(function.source))
    }

    /// Whether `source` and every other function of its device isolate, so that none of them
    /// sends straight to another.
    fn slot_isolates(&self, source: u16) -> bool {
        self.acs(source) && self.all_acs(|other| other & !0x7 == source & !0x7)
    }

    /// The functions of `source`'s device share a group unless every one of them isolates.
    fn slot(&self, source: u16) -> u16 {
        if self.slot_isolates(source) {
            source
        } else {
            source & !0x7
        }
    }

    /// Whether a root or downstream port keeps the DMA of the devices below it from reaching
    /// anything but the IOMMU: it isolates, and so does every function that could send straight to
    /// it, the other functions of its device and, in a switch, every port beside it.
    fn isolates(&self, port: u16) -> Option<bool> {
        let in_switch = self
            .parent(port >> 8)
            .ok()?
            .is_some_and(|above| above.link == Link::Upstream);
        Some(if in_switch {
            self.acs(port) && self.all_acs(|other| other >> 8 == port >> 8)
        } else {
            self.slot_isolates(port)
        })
    }

    /// Whether every bridge from `bridge` up to the root bus isolates, as Linux requires: a switch's
    /// upstream port passes everything up, so it counts unless it shares its device with functions
    /// that do not all isolate.
    fn path_isolates(&self, mut bridge: Bridge) -> Option<bool> {
        for _ in 0..=u8::MAX {
            let isolates = match bridge.link {
                Link::Express => self.isolates(bridge.source)?,
                Link::Upstream => {
                    self.alone_in_slot(bridge.source) || self.slot_isolates(bridge.source)
                }
                Link::ToPci | Link::ToExpress | Link::Conventional => false,
            };
            if !isolates {
                return Some(false);
            }
            match self.parent(bridge.source >> 8).ok()? {
                Some(above) => bridge = *above,
                None => return Some(true),
            }
        }
        None
    }

    fn alone_in_slot(&self, source: u16) -> bool {
        self.functions
            .iter()
            .all(|function| function.source == source || function.source & !0x7 != source & !0x7)
    }

    /// How many groups the functions fall into; a function whose bridges are
    /// inconsistent is in none.
    #[must_use]
    pub fn groups(&self) -> usize {
        let mut groups: Vec<u16> = self
            .functions
            .iter()
            .filter_map(|function| self.group(function.source))
            .collect();
        groups.sort_unstable();
        groups.dedup();
        groups.len()
    }

    /// Returns the representative of the group of devices that can send `source` DMA that never
    /// reaches the IOMMU, or that it can send such DMA to, at least as coarsely as Linux: walking up
    /// from `source`, a bridge whose whole path to the root bus isolates ends the group, and any
    /// other bridge adds everything below it. The root complex is trusted to route requests between its
    /// slots through the IOMMU, as Linux trusts it. `None` means the bridges are inconsistent.
    #[must_use]
    pub fn group(&self, source: u16) -> Option<u16> {
        let mut member = source;
        for _ in 0..=u8::MAX {
            let Some(above) = self.parent(member >> 8).ok()? else {
                return Some(self.slot(member));
            };
            let ends = match above.link {
                Link::Express => self.path_isolates(*above)?,
                Link::Upstream => self.isolates(member)? && self.path_isolates(*above)?,
                Link::ToPci | Link::ToExpress | Link::Conventional => false,
            };
            if ends {
                return Some(self.slot(member));
            }
            member = above.source;
        }
        None
    }

    /// Whether `source` is the only device of its group among `isolated`, so that its DMA to any of
    /// them passes through the IOMMU. Inconsistent bridges count as a shared group.
    #[must_use]
    pub fn alone(&self, source: u16, isolated: &[u16]) -> bool {
        let own = self.group(source);
        own.is_some()
            && isolated
                .iter()
                .all(|&other| other == source || self.group(other) != own)
    }
}

/// The devices a remapping unit translates, as resolved from its ACPI device scope.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Scope {
    pub devices: Vec<u16>,
    pub ranges: Vec<RangeInclusive<u16>>,
}

impl Scope {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            devices: Vec::new(),
            ranges: Vec::new(),
        }
    }

    pub fn add_bridge(&mut self, bridge: &Bridge) {
        self.devices.push(bridge.source);
        self.ranges.push(bridge.sources());
    }

    #[must_use]
    pub fn covers(&self, source: u16) -> bool {
        self.devices.contains(&source) || self.ranges.iter().any(|range| range.contains(&source))
    }

    /// Whether the scope lists only display controllers, as the unit of an integrated GPU does;
    /// `class` reads a function's class and subclass.
    pub fn graphics_only(&self, mut class: impl FnMut(u16) -> u16) -> bool {
        let display = |&source: &u16| crate::pci::is_display(class(source));
        self.ranges.is_empty() && !self.devices.is_empty() && self.devices.iter().all(display)
    }
}

/// The devices of segment 0 whose explicitly scoped unit could not start, and whether some scope is
/// not fully known. Their DMA still goes through that unit, so the include-all unit must not claim
/// them.
#[derive(Debug, Default)]
pub struct Lost {
    scopes: Vec<Scope>,
    unknown: bool,
}

impl Lost {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scopes: Vec::new(),
            unknown: false,
        }
    }

    /// Records the scope of a unit that did not start, or `None` when a scope could not be fully
    /// resolved, whether or not its unit started, which leaves only explicitly scoped devices
    /// isolated.
    pub fn add(&mut self, scope: Option<Scope>) {
        match scope {
            Some(scope) => self.scopes.push(scope),
            None => self.unknown = true,
        }
    }
}

/// Picks the unit that translates `source`: the first one whose scope lists it, otherwise the first
/// include-all unit, unless a unit that could not start owns it or some unit's scope is not fully
/// known.
pub fn owner<'a>(
    source: u16,
    units: impl IntoIterator<Item = (&'a Scope, bool)> + Clone,
    lost: &Lost,
) -> Option<usize> {
    if lost.scopes.iter().any(|scope| scope.covers(source)) {
        return None;
    }
    let explicit = units
        .clone()
        .into_iter()
        .position(|(scope, _)| scope.covers(source));
    explicit.or_else(|| {
        (!lost.unknown)
            .then(|| units.into_iter().position(|(_, all)| all))
            .flatten()
    })
}

#[cfg(test)]
mod tests;
