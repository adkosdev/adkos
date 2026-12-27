//! DMA isolation shared by every IOMMU: the units the firmware lists and the
//! devices each serves, a domain per device, DMA mappings, the PCI topology
//! that decides which devices can be told apart, and the boot-time DMA probe.
//! The engine behind each unit comes from the architecture layer.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

use core::ptr::with_exposed_provenance_mut;

use alloc::vec::Vec;

use adkos_acpi::registers::stands_apart;
use adkos_bootinfo::{Buses, MemoryKind, MemoryRegion};
use adkos_iommu::bus::BusAddresses;
use adkos_iommu::faults::Faults;
use adkos_iommu::{DmaRules, Hardware};
use adkos_kernel::Use;
use adkos_kernel::process::{Error, Pci};
use adkos_kernel::topology::{self, Bridge, Function, Lost, Scope, Topology};
use adkos_pci::registers::{class, multifunction};

use crate::arch::{self, Arch, Chipset, Cpu, DeviceIsolation, IommuEngine as Engine, Timer};
use crate::registers;
use crate::sync::SpinLock;

const PROBE_SOURCE: u64 = 0x80;
const PROBE_TARGET: u64 = 0x88;
const PROBE_COUNT: u64 = 0x90;
const PROBE_COMMAND: u64 = 0x98;
const PROBE_BUFFER: u64 = 0x4_0000;
const RUN: u64 = 1;
const TO_MEMORY: u64 = 2;
const MAPPED: u64 = 0x10_0000;
const STRAY: u64 = 0x20_0000;
const PATTERN: u64 = 0x0123_4567_89ab_cdef;
const PROBE_TICKS: u64 = 200;
const PROBE_WAITS: u32 = 100_000;
const MEMORY_SPACE: u32 = 1 << 1;
const BUS_MASTER: u32 = 1 << 2;

const PAGE: u64 = 0x1000;
const CLASS: u8 = 0x08;
const HEADER_TYPE: u8 = 0x0c;

/// The registers of one IOMMU unit and the frames it has taken.
pub struct Unit {
    base: u64,
    /// Frames this unit has taken one at a time so far.
    taken: u64,
}

/// The devices a unit serves, as the firmware lists them.
pub struct Serves {
    /// Whether the unit serves every device the scopes of others do not list.
    pub all: bool,
    pub scope: Scope,
    /// Whether every entry of the firmware's scope resolved to a device.
    pub resolved: bool,
}

/// An IOMMU unit, the devices it serves and how the kernel found it.
pub struct Remapper {
    pub engine: Engine,
    pub unit: Unit,
    /// The bytes of registers at the unit's base.
    size: u64,
    serves: Serves,
    /// Whether the unit already translated when the kernel took it.
    found_translating: bool,
}

struct State {
    units: Vec<Remapper>,
    registers: Vec<(u64, u64)>,
    lost: Lost,
    topology: Option<Topology>,
    present: bool,
    /// A probe saw the units let a stray DMA through.
    distrusted: bool,
    remapping: bool,
    isolated: Vec<u16>,
    rules: DmaRules,
    /// Devices isolated only because test mode relaxed the group rule, and
    /// those that bypass the IOMMU, which test mode gives a domain for their
    /// DMA handles but leaves out of `isolated`, so that they never take a
    /// group from a device beside them.
    shared: Vec<u16>,
    /// Devices whose DMA goes around the IOMMU, so that no domain holds it
    /// back: virtio devices that do not offer `VIRTIO_F_ACCESS_PLATFORM`.
    bypassing: Vec<u16>,
    /// Table frames each domain's DMA mappings have added, by source.
    tables: Vec<(u16, u64)>,
    addresses: BusAddresses,
    /// Blocked DMA read from a fault log for one device, kept for another.
    faults: Faults,
}

static IOMMU: SpinLock<State> = SpinLock::new(State {
    units: Vec::new(),
    registers: Vec::new(),
    lost: Lost::new(),
    topology: None,
    present: false,
    distrusted: false,
    remapping: false,
    isolated: Vec::new(),
    rules: DmaRules::Strict,
    shared: Vec::new(),
    bypassing: Vec::new(),
    tables: Vec::new(),
    addresses: BusAddresses::new(),
    faults: Faults::new(),
});

fn config(source: u16, offset: u8) -> u32 {
    crate::pci::read(source, offset.into())
}

pub(crate) fn bridge(source: u16) -> Option<Bridge> {
    Bridge::read(source, |offset| config(source, offset))
}

/// Reads every bridge and function of segment 0, whose root buses are `roots`, turning on the ACS
/// isolation each offers.
fn topology(roots: Option<Buses>) -> Topology {
    let (mut bridges, mut functions) = (Vec::new(), Vec::new());
    for bus in 0..=u16::from(u8::MAX) {
        for device in 0..32 {
            let first = bus << 8 | device << 3;
            if config(first, 0) & 0xffff == 0xffff {
                continue;
            }
            let last = if multifunction(config(first, HEADER_TYPE)) {
                first | 7
            } else {
                first
            };
            for source in first..=last {
                if config(source, 0) & 0xffff == 0xffff {
                    continue;
                }
                bridges.extend(bridge(source));
                let acs = topology::enable_acs(
                    |offset| crate::pci::read(source, offset),
                    |offset, value| crate::pci::write(source, offset, value),
                );
                functions.push(Function { source, acs });
            }
        }
    }
    Topology::new(roots, bridges, functions)
}

fn owner<'a>(units: &'a mut [Remapper], lost: &Lost, source: u16) -> Option<&'a mut Remapper> {
    let scopes = units
        .iter()
        .map(|remapper| (&remapper.serves.scope, remapper.serves.all));
    let index = topology::owner(source, scopes, lost)?;
    units.get_mut(index)
}

fn window<T>(physical: u64) -> *mut T {
    with_exposed_provenance_mut(arch::physical_window(physical))
}

impl Unit {
    /// Clears `frame` and writes that back to memory, where a unit that does
    /// not look in the CPU's caches would find what the frame held before.
    fn blank(&mut self, frame: u64) {
        arch::clear_frame(frame);
        self.flush(frame);
    }
}

impl Hardware for Unit {
    fn read(&mut self, offset: u32, wide: bool) -> u64 {
        let at = self.base.saturating_add(u64::from(offset));
        // SAFETY: the registers of the remapping unit lie inside the physical window and are only reached under the IOMMU lock.
        unsafe {
            if wide {
                window::<u64>(at).read_volatile()
            } else {
                u64::from(window::<u32>(at).read_volatile())
            }
        }
    }

    fn write(&mut self, offset: u32, value: u64, wide: bool) {
        let at = self.base.saturating_add(u64::from(offset));
        // SAFETY: the registers of the remapping unit lie inside the physical window and are only reached under the IOMMU lock.
        unsafe {
            if wide {
                window::<u64>(at).write_volatile(value);
            } else {
                window::<u32>(at).write_volatile(value as u32);
            }
        }
    }

    fn allocate(&mut self) -> Option<u64> {
        let frame = crate::allocate_table()?;
        self.blank(frame);
        self.taken = self.taken.saturating_add(1);
        Some(frame)
    }

    fn allocate_run(&mut self, pages: u32) -> Option<u64> {
        let first = crate::allocate_contiguous(pages, Use::Table)?;
        (0..u64::from(pages))
            .for_each(|page| self.blank(first.saturating_add(page.saturating_mul(PAGE))));
        Some(first)
    }

    fn free(&mut self, frame: u64) {
        crate::free_frame(frame);
    }

    fn table(&mut self, frame: u64) -> &mut [u64; 512] {
        // SAFETY: translation tables are frames owned by the IOMMU and mapped through the physical window.
        unsafe { &mut *window::<[u64; 512]>(frame) }
    }

    fn flush(&mut self, frame: u64) {
        arch::flush_frame(window::<u8>(frame));
    }

    fn load(&mut self, frame: u64, index: usize) -> u64 {
        // SAFETY: the frame belongs to the IOMMU, is mapped through the physical window and `index` is below 512.
        unsafe { window::<u64>(frame).add(index.min(511)).read_volatile() }
    }
}

/// Whether a unit at `base` can be driven: on segment 0, on a whole page, where
/// [`registers::allowed`] lets registers lie, and apart from the started units, the interrupt
/// controllers and the PCI configuration space, so that no register is driven as two things.
fn usable(
    units: &[Remapper],
    memory: &[MemoryRegion],
    (segment, base, size): (u16, u64, u64),
) -> bool {
    segment == 0
        && base.is_multiple_of(PAGE)
        && registers::allowed(memory, base, size)
        && stands_apart(
            (base, size),
            units
                .iter()
                .map(|remapper| (remapper.unit.base, remapper.size))
                .chain(Arch::interrupt_controller_registers())
                .chain(crate::pci::regions()),
        )
}

/// The bytes of registers `measure` reads from the unit at `base`, or one
/// page when the unit cannot be driven and its registers are not read.
pub fn register_bytes(
    memory: &[MemoryRegion],
    (segment, base): (u16, u64),
    measure: impl FnOnce(&mut Unit) -> u64,
) -> u64 {
    let units = &IOMMU.lock().units;
    if !usable(units, memory, (segment, base, PAGE)) {
        return PAGE;
    }
    measure(&mut Unit { base, taken: 0 })
}

/// Records the unit the firmware lists at `base`, with `size` bytes of
/// registers, and starts it with `start` when it can be driven. `start`
/// returns the unit's engine and whether the unit already translated. A unit
/// that does not start gives back what it serves.
pub fn add_unit(
    memory: &[MemoryRegion],
    (segment, base, size): (u16, u64, u64),
    serves: Serves,
    start: impl FnOnce(&mut Unit) -> Option<(Engine, bool)>,
) -> Result<(), Serves> {
    let state = &mut *IOMMU.lock();
    state.present = true;
    state.registers.push((base, size));
    if !usable(&state.units, memory, (segment, base, size)) {
        return Err(serves);
    }
    let mut unit = Unit { base, taken: 0 };
    let Some((engine, found_translating)) = start(&mut unit) else {
        return Err(serves);
    };
    state.units.push(Remapper {
        engine,
        unit,
        size,
        serves,
        found_translating,
    });
    Ok(())
}

/// Records devices that no started unit isolates: `devices`, or with `None`
/// some the kernel could not name, which then get no DMA anywhere.
pub fn lose(devices: Option<Scope>) {
    IOMMU.lock().lost.add(devices);
}

/// Runs `action` on every started unit under the IOMMU lock.
pub fn with_units<T>(action: impl FnOnce(&mut [Remapper]) -> T) -> T {
    action(&mut IOMMU.lock().units)
}

/// Starts interrupt remapping with `start`, which says whether every unit
/// now remaps. Devices get DMA only once it does.
pub fn start_remapping(start: impl FnOnce(&mut [Remapper]) -> bool) -> bool {
    let state = &mut *IOMMU.lock();
    state.remapping = start(&mut state.units);
    state.remapping
}

/// Turns every started unit on with its own tables, so that every device not yet isolated for a
/// driver is blocked, and returns how many units block. While the boot `framebuffer` is shown, a
/// unit whose whole scope resolved to display controllers stays as the firmware left it when its
/// engine needs reserved memory regions, which the kernel does not map yet: an integrated GPU
/// blocked from them stops scanning out. A unit with an unresolved scope entry blocks, since the kernel gives that entry's
/// device no DMA and it would otherwise reach memory through the firmware's state of the unit.
pub fn block(framebuffer: bool) -> usize {
    let units = &mut IOMMU.lock().units;
    units
        .iter_mut()
        .filter(|remapper| !(framebuffer && serves_only_graphics(remapper)))
        .filter_map(|Remapper { engine, unit, .. }| engine.enable(unit).ok())
        .count()
}

/// How many units already translated when the kernel took them, through tables the loader or the
/// firmware set.
pub fn found_translating() -> usize {
    let units = &IOMMU.lock().units;
    units
        .iter()
        .filter(|remapper| remapper.found_translating)
        .count()
}

fn serves_only_graphics(remapper: &Remapper) -> bool {
    let class = |source| (class(config(source, CLASS)) >> 8) as u16;
    remapper.engine.needs_reserved_regions()
        && !remapper.serves.all
        && remapper.serves.resolved
        && remapper.serves.scope.graphics_only(class)
}

pub const fn source(pci: &Pci) -> u16 {
    (pci.bus as u16) << 8 | (pci.device as u16) << 3 | pci.function as u16
}

pub fn isolate(pci: &Pci) -> bool {
    let State {
        units,
        lost,
        topology,
        isolated,
        rules,
        shared,
        bypassing,
        ..
    } = &mut *IOMMU.lock();
    let source = source(pci);
    let Some(Remapper { engine, unit, .. }) = owner(units, lost, source) else {
        return false;
    };
    let bypasses = bypassing.contains(&source);
    let Some(topology) = topology else {
        return false;
    };
    if bypasses || !topology.alone(source, isolated) {
        if *rules != DmaRules::Relaxed {
            return false;
        }
        if !shared.contains(&source) {
            shared.push(source);
        }
    }
    let done = topology.aliases(source).is_some_and(|aliases| {
        engine.attach(unit, source).is_ok()
            && aliases
                .into_iter()
                .chain(engine.firmware_aliases(source))
                .all(|alias| engine.alias(unit, source, alias).is_ok())
            && engine.enable(unit).is_ok()
    });
    if done && !bypasses && !isolated.contains(&source) {
        isolated.push(source);
    }
    done
}

/// Reads the bridges and functions of segment 0, turning on ACS where they offer it, and returns
/// how many functions isolate with it and how many groups the devices fall into (see
/// [`Topology::groups`]). `roots` are the root buses the firmware lists, if it does. No device is
/// isolated before this has run.
pub fn read_topology(roots: Option<Buses>) -> (usize, usize) {
    let mut state = IOMMU.lock();
    let topology = state.topology.insert(topology(roots));
    (topology.isolating(), topology.groups())
}

/// The register ranges of every IOMMU unit the firmware lists, started or not.
pub fn registers() -> Vec<(u64, u64)> {
    IOMMU.lock().registers.clone()
}

pub fn mark_present(parsed: bool) {
    let mut state = IOMMU.lock();
    state.present = true;
    if !parsed {
        state.lost.add(None);
    }
}

/// Whether the firmware lists an IOMMU, and whether every unit remaps
/// interrupts.
pub fn found() -> (bool, bool) {
    let state = IOMMU.lock();
    (state.present, state.remapping)
}

/// Whether `pci` would get no DMA in a normal boot, and gets it only
/// because test mode relaxed the rules.
pub fn only_relaxed(pci: &Pci) -> bool {
    let state = IOMMU.lock();
    state.rules == DmaRules::Relaxed
        && (state.distrusted
            || !state.present
            || !state.remapping
            || state.shared.contains(&source(pci)))
}

/// Whether `pci` gets DMA under the [`DmaRules`] in force: test mode
/// ([`relax`]) or the `no-iommu` install mode ([`allow_without_iommu`]).
pub fn allows_dma(pci: &Pci) -> bool {
    let state = IOMMU.lock();
    if state.distrusted {
        return state.rules == DmaRules::Relaxed;
    }
    let source = source(pci);
    let bypassing = state.bypassing.contains(&source) && state.shared.contains(&source);
    let isolated = state.isolated.contains(&source) || bypassing;
    state.rules.allow(state.present, state.remapping, isolated)
}

/// Whether `pci` gets DMA that no domain of its own holds back, as without an
/// IOMMU, so it may still write to a frame of its driver once bus mastering
/// comes back.
pub fn unconfined(pci: &Pci) -> bool {
    let held = {
        let state = IOMMU.lock();
        !state.distrusted && state.isolated.contains(&source(pci))
    };
    !held && allows_dma(pci)
}

/// Records that `pci`'s DMA goes around the IOMMU: it is never isolated and
/// gets DMA only where a device the IOMMU cannot isolate would.
pub fn bypass(pci: &Pci) {
    let mut state = IOMMU.lock();
    let source = source(pci);
    if !state.bypassing.contains(&source) {
        state.bypassing.push(source);
    }
}

pub fn bypasses(pci: &Pci) -> bool {
    IOMMU.lock().bypassing.contains(&source(pci))
}

/// A probe saw the units let a stray DMA through: from now on only test
/// mode gives DMA, as on a machine without an IOMMU.
pub fn distrust() {
    IOMMU.lock().distrusted = true;
}

/// Test mode only, for diagnosing machines the base does not support: lets
/// a device have DMA without an IOMMU or without interrupt remapping, and
/// isolates every device of a group the hardware cannot split, each in a
/// domain of its own, though they may then reach each other. A device whose
/// bridge alias another device's domain already holds still gets none.
pub fn relax() {
    IOMMU.lock().rules = DmaRules::Relaxed;
}

/// The `no-iommu` install mode: gives every device DMA on a machine without
/// an IOMMU, and changes nothing on one with an IOMMU, where every rule
/// stays.
pub fn allow_without_iommu() {
    let mut state = IOMMU.lock();
    state.rules = state.rules.without_iommu();
}

/// Runs `action` on the engine and unit that serve `pci`, if any, under the IOMMU lock.
pub fn with_domain<T>(pci: &Pci, action: impl FnOnce(&mut Engine, &mut Unit) -> T) -> Option<T> {
    let State { units, lost, .. } = &mut *IOMMU.lock();
    owner(units, lost, source(pci)).map(|Remapper { engine, unit, .. }| action(engine, unit))
}

/// The address of the next DMA of `pci` its unit blocked, if any. Faults
/// of other devices read from the unit's shared log on the way are kept for
/// them. [`Error::NotFound`] when no unit serves `pci`, when its DMA goes
/// around the units ([`bypass`]), or when a probe saw the units let a stray
/// DMA through ([`distrust`]), so that no test-mode proof sends a device to
/// stray memory a unit would not block.
pub fn blocked_dma(pci: &Pci) -> Result<Option<u64>, Error> {
    let State {
        units,
        lost,
        faults,
        distrusted,
        bypassing,
        ..
    } = &mut *IOMMU.lock();
    let source = source(pci);
    let served =
        owner(units, lost, source).filter(|_| !*distrusted && !bypassing.contains(&source));
    let Remapper { engine, unit, .. } = served.ok_or(Error::NotFound)?;
    Ok(faults.take(source, || engine.fault(unit)))
}

/// Chooses the bus addresses of every domain, among those of the free
/// `memory`.
pub fn choose_addresses(memory: &[MemoryRegion]) {
    let free = memory
        .iter()
        .filter(|region| region.kind == MemoryKind::Usable)
        .map(|region| region.start..region.end());
    IOMMU.lock().addresses.choose(free);
}

/// Maps `frames` in a row for `pci` and returns the address the device uses
/// for the first: one of its domain, which says nothing of where they lie, or
/// its physical address if the device is not `confined`. That is the opposite
/// of what [`unconfined`] said when the frames were taken; if false, they must
/// lie in a row in memory. A device that gets no DMA is given an address all
/// the same. `None` if they could not all be mapped, when the device may
/// still reach some.
pub fn map(pci: &Pci, frames: &[u64], confined: bool) -> Option<u64> {
    let State {
        units,
        lost,
        tables,
        addresses,
        ..
    } = &mut *IOMMU.lock();
    let address = if confined {
        addresses.take(source(pci), frames.len() as u64)?
    } else {
        *frames.first()?
    };
    let Some(Remapper { engine, unit, .. }) = owner(units, lost, source(pci)) else {
        return Some(address);
    };
    let before = unit.taken;
    let mapped = engine.map(unit, source(pci), address, frames);
    let added = unit.taken.saturating_sub(before);
    match tables.iter_mut().find(|(owner, _)| *owner == source(pci)) {
        Some((_, count)) => *count = count.saturating_add(added),
        None => tables.push((source(pci), added)),
    }
    mapped.ok().map(|()| address)
}

/// Table frames the DMA mappings of `pci`'s domain have added since it was last cleared.
pub fn tables(pci: &Pci) -> u64 {
    let state = IOMMU.lock();
    let found = state.tables.iter().find(|(owner, _)| *owner == source(pci));
    found.map_or(0, |&(_, count)| count)
}

/// Empties `pci`'s domain. One that cannot be emptied no longer counts as
/// isolating the device, which gets no DMA again outside test mode.
#[must_use]
pub fn clear(pci: &Pci) -> bool {
    let source = source(pci);
    IOMMU.lock().tables.retain(|(owner, _)| *owner != source);
    let cleared =
        with_domain(pci, |iommu, unit| iommu.clear(unit, source)).is_none_or(|done| done.is_ok());
    if !cleared {
        give_back(pci);
    }
    cleared
}

pub type ProbeFailure = (&'static str, u64);

/// No longer counts `pci` as isolated, though it stays in its own domain: a
/// device whose domain could not be emptied, or the probe once it is done, so
/// a device of its group can still get a domain of its own.
fn give_back(pci: &Pci) {
    IOMMU.lock().isolated.retain(|&owner| owner != source(pci));
}

/// Drives QEMU's `edu` device through its registers at `bar`, which the
/// kernel claimed as a driver's, to check that the IOMMU lets a mapped DMA
/// through and blocks a stray one, then gives its place in the group back.
pub fn probe(
    pci: &Pci,
    bar: u64,
    config: &mut impl FnMut(u8, Option<u32>) -> u32,
) -> Option<(Result<(), ProbeFailure>, Result<(), ProbeFailure>)> {
    if bar == 0
        || bar.saturating_add(0x1000) > adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW
        || !(isolate(pci) && allows_dma(pci))
    {
        return None;
    }
    let command = config(0x04, None) & 0xffff;
    config(0x04, Some(command | MEMORY_SPACE | BUS_MASTER));
    let from = crate::allocate_frame()?;
    let Some(to) = crate::allocate_frame() else {
        crate::free_frame(from);
        return None;
    };
    arch::clear_frame(to);
    // SAFETY: the frame was just allocated and is mapped through the physical window.
    unsafe { window::<u64>(from).write_volatile(PATTERN) };
    let mapped = with_domain(pci, |iommu, unit| {
        iommu.map(unit, source(pci), MAPPED, &[from, to]).is_ok()
    }) == Some(true);
    let register = |offset: u64| window::<u64>(bar.saturating_add(offset));
    let transfer = |source: u64, target: u64, command: u64| {
        // SAFETY: the probe device's registers lie inside the physical window and nothing else drives it.
        unsafe {
            register(PROBE_SOURCE).write_volatile(source);
            register(PROBE_TARGET).write_volatile(target);
            register(PROBE_COUNT).write_volatile(8);
            register(PROBE_COMMAND).write_volatile(command | RUN);
        }
        // SAFETY: as above.
        let finished = || unsafe { register(PROBE_COMMAND).read_volatile() & RUN == 0 };
        let deadline = Arch::ticks().saturating_add(PROBE_TICKS);
        for _ in 0..PROBE_WAITS {
            if finished() || Arch::ticks() >= deadline {
                break;
            }
            Arch::wait_for_interrupt();
        }
        finished()
    };
    // SAFETY: the frame is mapped through the physical window and the device finished writing it.
    let landed = || unsafe { window::<u64>(to).read_volatile() };
    let allowed = if !mapped {
        Err(("map", 0))
    } else if !transfer(MAPPED, PROBE_BUFFER, 0) {
        Err(("read", 0))
    } else if !transfer(PROBE_BUFFER, MAPPED + 0x1000, TO_MEMORY) {
        Err(("write", 0))
    } else if landed() != PATTERN {
        Err(("compare", landed()))
    } else {
        Ok(())
    };
    let stray = || {
        // SAFETY: the address lies inside the physical window; it is only read.
        unsafe { window::<u64>(STRAY).read_volatile() }
    };
    let fault = || {
        let address = blocked_dma(pci).ok().flatten()?;
        let at = Some((source(pci), address));
        with_domain(pci, |engine, _| {
            (engine.is_fault_at(at, source(pci), STRAY), address)
        })
    };
    let untouched = stray() != PATTERN;
    let blocked = if !untouched {
        Err(("untouched", PATTERN))
    } else if !transfer(PROBE_BUFFER, STRAY, TO_MEMORY) {
        Err(("stray", 0))
    } else if stray() == PATTERN {
        Err(("landed", PATTERN))
    } else {
        match fault() {
            Some((true, _)) => Ok(()),
            Some((false, value)) => Err(("fault", value)),
            None => Err(("fault", 0)),
        }
    };
    let cleared = clear(pci);
    config(0x04, Some(command));
    give_back(pci);
    if cleared {
        crate::free_frame(from);
        crate::free_frame(to);
    }
    Some((allowed, blocked))
}
