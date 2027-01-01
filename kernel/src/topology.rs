//! Attack: pending LF-4, register fields in library functions tested over their
//! whole range

use alloc::vec::Vec;
use core::ops::{Range, RangeInclusive};

use adkos_bootinfo::Buses;
use adkos_pci::registers;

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
/// Above any real list, and low enough that one device of eight functions whose lists loop leaves
/// most of [`MAX_WALKED`] to its neighbours.
const MAX_EXTENDED: usize = 64;
/// Capabilities walked on all the functions below one root port, so that a switch full of lists
/// that loop cannot hold the boot back. A tree of 200 functions with 20 capabilities each fits.
const MAX_WALKED: usize = 4096;
const _: () = assert!(8 * (MAX_CAPABILITIES + MAX_EXTENDED) <= MAX_WALKED / 4);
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
/// In the capability word, the port offers the enhanced controls.
const ACS_OFFERS_ENHANCED: u32 = 1 << 7;
/// In the control word, the port blocks I/O requests from below it.
const ACS_BLOCKS_IO: u32 = 1 << 7;
/// The enhanced controls: I/O requests blocked, two bits each for requests to the memory of the
/// downstream and of the upstream port, and requests no port claims sent up to the IOMMU.
const ACS_ENHANCED: u32 = 0b11_1111 << 7;
/// The low bit of each of the two controls for the ports' own memory, off so that such requests go
/// up to the IOMMU.
const ACS_KEEPS_FROM_IOMMU: u32 = 0b1010 << 7;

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
    pub fn read(source: u16, config: impl FnMut(u8) -> u32) -> Option<Self> {
        Self::read_within(&mut Budget(MAX_CAPABILITIES), source, config)
    }

    /// Reads as [`Bridge::read`] does, while the `budget` lasts. Past it the link counts as
    /// conventional, which never isolates.
    fn read_within(
        budget: &mut Budget,
        source: u16,
        mut config: impl FnMut(u8) -> u32,
    ) -> Option<Self> {
        if config(0) & 0xffff == ABSENT
            || registers::layout(config(HEADER_TYPE)) != registers::BRIDGE
        {
            return None;
        }
        let [_, secondary, subordinate, _] = config(BUSES).to_le_bytes();
        if u16::from(secondary) <= source >> 8 || secondary > subordinate {
            return None;
        }
        let mut link = Link::Conventional;
        if config(STATUS) & CAPABILITIES != 0 {
            let mut at = registers::first_capability(config(CAPABILITY_POINTER));
            for _ in 0..MAX_CAPABILITIES {
                if at < 0x40 || !budget.take() {
                    break;
                }
                let header = config(at);
                if registers::capability_id(header) == EXPRESS {
                    link = match registers::port_type(header) {
                        UPSTREAM => Link::Upstream,
                        TO_PCI => Link::ToPci,
                        TO_EXPRESS => Link::ToExpress,
                        _ => Link::Express,
                    };
                    break;
                }
                at = registers::next_capability(header);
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

/// How many more capabilities may be walked.
struct Budget(usize);

impl Budget {
    /// Counts one more capability, and returns whether it may be walked.
    fn take(&mut self) -> bool {
        let left = self.0.checked_sub(1);
        self.0 = left.unwrap_or(0);
        left.is_some()
    }
}

/// What was found on every bus so far.
struct Scan {
    roots: Option<Buses>,
    bridges: Vec<Bridge>,
    functions: Vec<Function>,
    /// The bridges on root buses, with what is left to walk on all the functions below each.
    root_ports: Vec<(Bridge, Budget)>,
}

impl Scan {
    /// Adds the function at `source`, turning on the ACS isolation it offers. Buses come in
    /// ascending order, so the root port above it was added before.
    fn add(
        &mut self,
        source: u16,
        read: &impl Fn(u16, u16) -> u32,
        write: &impl Fn(u16, u16, u32),
    ) {
        let bus = (source >> 8) as u8;
        let listed_root = self.roots.is_some_and(|roots| roots.contains(bus));
        let root_port = self
            .root_ports
            .iter_mut()
            .find(|(port, _)| !listed_root && port.sources().contains(&source));
        let on_root_bus = root_port.is_none();
        let mut own = Budget(MAX_WALKED);
        let budget = root_port.map_or(&mut own, |(_, budget)| budget);
        let bridge = Bridge::read_within(budget, source, |offset| read(source, offset.into()));
        let acs = enable_acs(
            budget,
            |offset| read(source, offset),
            |offset, value| write(source, offset, value),
        );
        self.functions.push(Function { source, acs });
        self.bridges.extend(bridge);
        if let Some(port) = bridge.filter(|_| on_root_bus) {
            self.root_ports.push((port, Budget(MAX_WALKED)));
        }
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
/// there and Linux reads them. Of the enhanced controls only I/O request blocking must come on: a
/// port without memory of its own leaves the ones for it at zero, and one that does not send up
/// the requests no port claims refuses them. Past the `budget` a function does not isolate.
fn enable_acs(
    budget: &mut Budget,
    mut config: impl FnMut(u16) -> u32,
    mut write: impl FnMut(u16, u32),
) -> bool {
    let mut at = EXTENDED;
    for _ in 0..MAX_EXTENDED {
        if !budget.take() {
            return false;
        }
        let header = config(at);
        if header == 0 || header == u32::MAX {
            return false;
        }
        if registers::extended_id(header) == ACS && at.saturating_add(8) <= EXTENDED_END {
            let at = at.saturating_add(4);
            let word = config(at);
            if word == u32::MAX {
                return false;
            }
            let offered = word & ACS_ISOLATION;
            let enhanced = word & ACS_OFFERS_ENHANCED != 0;
            let mut control = (word >> 16 | offered) & !ACS_BYPASS;
            if enhanced {
                control = (control | ACS_ENHANCED) & !ACS_KEEPS_FROM_IOMMU;
            }
            write(at, word & 0xffff | control << 16);
            let control = config(at) >> 16;
            return control & offered == offered
                && control & ACS_BYPASS == 0
                && (!enhanced || control & ACS_BLOCKS_IO != 0);
        }
        at = registers::next_extended(header);
        if at < EXTENDED {
            return false;
        }
    }
    false
}

/// Finds the bridge whose secondary bus is `bus`, or `None` for a root bus. `Err` means the bridges
/// are inconsistent: two claim the bus, or none does although it is not one of the `roots`.
fn parent(bus: u8, roots: Option<Buses>, bridges: &[Bridge]) -> Result<Option<Bridge>, ()> {
    let mut parents = bridges.iter().filter(|bridge| bridge.secondary == bus);
    match (parents.next(), parents.next()) {
        (None, _) if roots.is_none_or(|roots| roots.contains(bus)) => Ok(None),
        (Some(parent), None) => Ok(Some(*parent)),
        _ => Err(()),
    }
}

/// How the functions of segment 0 reach the IOMMU, and which isolate their DMA with ACS.
#[derive(Debug)]
pub struct Topology {
    /// In ascending order of source.
    functions: Vec<Function>,
    /// What lies above each bus, worked out once from the root buses down, so that a hostile switch
    /// that shows many buses full of functions cannot make every question walk them all.
    above: Vec<Above>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    pub source: u16,
    pub acs: bool,
}

/// What lies above a bus.
#[derive(Debug, Clone, Copy)]
enum Above {
    /// Nothing: a root bus.
    Root,
    Bridge {
        bridge: Bridge,
        /// Whether every bridge from this one up to the root bus isolates, as Linux requires.
        path_isolates: bool,
        /// The group of the bridge itself.
        group: u16,
    },
    /// Bridges that are inconsistent.
    Unknown,
}

impl Topology {
    /// Reads every bridge and function of segment 0 through `read(source, offset)` and
    /// `write(source, offset, value)`, turning on the ACS isolation each offers. An absent function
    /// reads as all ones. `roots` are as in [`Topology::new`].
    #[must_use]
    pub fn scan(
        roots: Option<Buses>,
        read: impl Fn(u16, u16) -> u32,
        write: impl Fn(u16, u16, u32),
    ) -> Self {
        let mut scan = Scan {
            roots,
            bridges: Vec::new(),
            functions: Vec::new(),
            root_ports: Vec::new(),
        };
        let present = |source| read(source, 0) & 0xffff != ABSENT;
        for first in (0..=u16::MAX).step_by(8).filter(|&first| present(first)) {
            let last = if registers::multifunction(read(first, HEADER_TYPE.into())) {
                first.saturating_add(7)
            } else {
                first
            };
            for source in (first..=last).filter(|&source| present(source)) {
                scan.add(source, &read, &write);
            }
        }
        Self::new(roots, scan.bridges, scan.functions)
    }

    /// The topology of the `bridges` and `functions` found on every bus. `roots` are the root buses
    /// the firmware lists, or `None` when it does not, and then every bus no bridge leads to counts
    /// as one. With them, bridges that claim buses the hardware cannot reach through them are left
    /// out. A bridge to or from conventional PCI never isolates, as the specification does not apply
    /// ACS to it.
    #[must_use]
    pub fn new(roots: Option<Buses>, bridges: Vec<Bridge>, mut functions: Vec<Function>) -> Self {
        let bridges = match roots {
            Some(roots) => reachable(roots, bridges),
            None => bridges,
        };
        functions.sort_unstable_by_key(|function| function.source);
        let mut topology = Self {
            functions,
            above: Vec::new(),
        };
        for bridge in &bridges {
            if !matches!(bridge.link, Link::Express | Link::Upstream) {
                let same = topology.range(bridge.source, bridge.source);
                for function in topology.functions.get_mut(same).into_iter().flatten() {
                    function.acs = false;
                }
            }
        }
        for bus in 0..=u8::MAX {
            let above = topology.find_above(parent(bus, roots, &bridges));
            topology.above.push(above);
        }
        topology
    }

    /// What lies above the bus behind `parent`, once every lower bus is worked out.
    fn find_above(&self, parent: Result<Option<Bridge>, ()>) -> Above {
        let bridge = match parent {
            Ok(Some(bridge)) => bridge,
            Ok(None) => return Above::Root,
            Err(()) => return Above::Unknown,
        };
        let Some(group) = self.group(bridge.source) else {
            return Above::Unknown;
        };
        let rest_isolates = match self.above(bridge.source) {
            Above::Root => true,
            Above::Bridge { path_isolates, .. } => path_isolates,
            Above::Unknown => return Above::Unknown,
        };
        Above::Bridge {
            bridge,
            path_isolates: rest_isolates && self.bridge_isolates(bridge),
            group,
        }
    }

    /// What lies above the bus `source` is on. While the topology is built, a bus not worked out yet is
    /// unknown, so a bridge that claims its own bus or a lower one leads nowhere.
    fn above(&self, source: u16) -> Above {
        let bus = usize::from(source >> 8);
        self.above.get(bus).copied().unwrap_or(Above::Unknown)
    }

    /// How many functions isolate with ACS.
    #[must_use]
    pub fn isolating(&self) -> usize {
        self.functions
            .iter()
            .filter(|function| function.acs)
            .count()
    }

    /// Returns the requester IDs other than `source` that the device's DMA may carry when it reaches
    /// the remapping unit, walking the bridges above it the way Linux's `pci_for_each_dma_alias` does.
    /// `None` means the bridges are inconsistent.
    #[must_use]
    pub fn aliases(&self, source: u16) -> Option<Vec<u16>> {
        let mut found = Vec::new();
        let mut member = source;
        loop {
            let bridge = match self.above(member) {
                Above::Root => return Some(found),
                Above::Bridge { bridge, .. } => bridge,
                Above::Unknown => return None,
            };
            let alias = match bridge.link {
                Link::Express | Link::Upstream => None,
                Link::ToPci => Some(u16::from(bridge.secondary) << 8),
                Link::ToExpress | Link::Conventional => Some(bridge.source),
            };
            if let Some(alias) = alias.filter(|&alias| alias != source && !found.contains(&alias)) {
                found.push(alias);
            }
            member = bridge.source;
        }
    }

    /// Where the functions from `first` to `last` are.
    fn range(&self, first: u16, last: u16) -> Range<usize> {
        let start = self
            .functions
            .partition_point(|function| function.source < first);
        let end = self
            .functions
            .partition_point(|function| function.source <= last);
        start..end
    }

    fn between(&self, first: u16, last: u16) -> &[Function] {
        self.functions
            .get(self.range(first, last))
            .unwrap_or_default()
    }

    /// Whether `source` was found and every function from `first` to `last` isolates.
    fn all_isolate(&self, source: u16, first: u16, last: u16) -> bool {
        !self.between(source, source).is_empty()
            && self
                .between(first, last)
                .iter()
                .all(|function| function.acs)
    }

    /// Whether `source` and every other function of its device isolate, so that none of them
    /// sends straight to another.
    fn slot_isolates(&self, source: u16) -> bool {
        self.all_isolate(source, source & !0x7, source | 0x7)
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
    fn port_isolates(&self, port: u16) -> bool {
        match self.above(port) {
            Above::Bridge { bridge, .. } if bridge.link == Link::Upstream => {
                self.all_isolate(port, port & 0xff00, port | 0xff)
            }
            _ => self.slot_isolates(port),
        }
    }

    /// Whether `bridge` isolates what is below it. A switch's upstream port passes everything up, so
    /// it counts unless it shares its device with functions that do not all isolate.
    fn bridge_isolates(&self, bridge: Bridge) -> bool {
        match bridge.link {
            Link::Express => self.port_isolates(bridge.source),
            Link::Upstream => {
                self.alone_in_slot(bridge.source) || self.slot_isolates(bridge.source)
            }
            Link::ToPci | Link::ToExpress | Link::Conventional => false,
        }
    }

    fn alone_in_slot(&self, source: u16) -> bool {
        self.between(source & !0x7, source | 0x7)
            .iter()
            .all(|function| function.source == source)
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
    /// reaches the IOMMU, or that it can send such DMA to, at least as coarsely as Linux: a bridge
    /// whose whole path to the root bus isolates ends the group, and any other bridge adds everything
    /// below it. The root complex is trusted to route requests between its slots through the IOMMU,
    /// as Linux trusts it. `None` means the bridges are inconsistent.
    #[must_use]
    pub fn group(&self, source: u16) -> Option<u16> {
        match self.above(source) {
            Above::Root => Some(self.slot(source)),
            Above::Bridge {
                bridge,
                path_isolates,
                group,
            } => {
                let ends =
                    path_isolates && (bridge.link != Link::Upstream || self.port_isolates(source));
                Some(if ends { self.slot(source) } else { group })
            }
            Above::Unknown => None,
        }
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
