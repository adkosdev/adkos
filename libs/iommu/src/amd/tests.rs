extern crate std;

use std::boxed::Box;
use std::collections::HashMap;
use std::vec::Vec;

use super::registers::RING;
use super::*;

mod limits;

/// Bits 11:9 of a page entry, 0 for a page.
const NEXT_LEVEL: u64 = 7 << 9;
const VALID: u64 = 1;
const TRANSLATED: u64 = 1 << 1;
const READ_WRITE: u64 = 3 << 61;
const PRESENT: u64 = 1;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const PAGE_FAULT: u64 = 2;
const INTERRUPT_FAULT: u64 = 1 << 51;
const INTERRUPTS_CHECKED: u64 = 1;
const INTERRUPTS_256: u64 = 8 << 1;
const INTERRUPTS_REMAPPED: u64 = 2 << 60;
/// `ExEn` and `Allow`: the exclusion range is on, for every device.
const EXCLUDES_ALL: u64 = 0b11;
const EVENT_LOG_RUNNING: u64 = 1 << 3;
const COMMAND_BUFFER_RUNNING: u64 = 1 << 4;

struct Fake {
    registers: HashMap<u32, u64>,
    tables: HashMap<u64, Box<[u64; 512]>>,
    next: u64,
    frames: usize,
    commands: Vec<u64>,
    head: u64,
    freed: usize,
    flushed: Vec<u64>,
    stuck: bool,
    /// Status bits of the rings the unit never lets go of.
    busy: u64,
    /// Whether the interrupts of device 0 were ever blocked in a table the unit reads.
    blocked_interrupts: bool,
    /// Times the unit was turned off while it translated.
    stops: usize,
    /// Reserved bits the unit sets in the command head pointer it reports.
    noise: u64,
    /// Word 0 of the device table entries the unit has read, kept until an
    /// `INVALIDATE_DEVTAB_ENTRY` drops them, as the specification lets it.
    cached: HashMap<u16, u64>,
}

impl Fake {
    fn new() -> Self {
        Self {
            registers: HashMap::from([(EXTENDED_FEATURES, INVALIDATE_ALL)]),
            tables: HashMap::new(),
            next: 0x10_0000,
            frames: 1024,
            commands: Vec::new(),
            head: 0,
            freed: 0,
            flushed: Vec::new(),
            stuck: false,
            busy: 0,
            blocked_interrupts: false,
            stops: 0,
            noise: 0,
            cached: HashMap::new(),
        }
    }

    /// The bits of the status register that say which rings the unit uses.
    fn rings_in_use(&self) -> u64 {
        let control = self.registers.get(&CONTROL).copied().unwrap_or(0);
        if control & ENABLE == 0 {
            return 0;
        }
        let used = |on, bit| if control & on == 0 { 0 } else { bit };
        used(COMMANDS_ON, COMMAND_BUFFER_RUNNING)
            | used(EVENT_LOG_ON, EVENT_LOG_RUNNING)
            | self.busy
    }

    /// Whether `address` lies in an exclusion range that is on for every device, whose limit names
    /// the last page.
    fn excluded(&mut self, address: u64) -> bool {
        let base = self.read(EXCLUSION_BASE, true);
        let limit = self.read(EXCLUSION_LIMIT, true) | 0xfff;
        base & EXCLUDES_ALL == EXCLUDES_ALL && (base & ADDRESS..=limit).contains(&address)
    }

    /// Where `source`'s DMA to `address` lands, through the entry the unit cached or else the
    /// one in the device table its register names.
    fn translate(&mut self, source: u16, address: u64) -> Option<u64> {
        if self.excluded(address) {
            return Some(address & ADDRESS);
        }
        let at = (self.registers[&DEVICE_TABLE] & ADDRESS)
            .saturating_add(u64::from(source).saturating_mul(32));
        let stored = self.table(at & !0xfff)[((at & 0xfff) / 8) as usize];
        let entry = *self.cached.entry(source).or_insert(stored);
        if entry & READ_WRITE != READ_WRITE {
            return None;
        }
        let mut frame = entry & ADDRESS;
        for level in (0..4_u64).rev() {
            let shift = level.saturating_mul(9).saturating_add(12);
            let entry = self.table(frame)[(address >> shift & 0x1ff) as usize];
            if entry & PRESENT == 0 {
                return None;
            }
            frame = entry & ADDRESS;
            if level > 0 && entry & NEXT_LEVEL == 0 {
                let inside = ADDRESS & !(u64::MAX << shift);
                assert_eq!((level, frame & inside), (1, 0));
                return Some(frame | address & inside);
            }
        }
        Some(frame)
    }
}

impl Hardware for Fake {
    fn read(&mut self, offset: u32, _: bool) -> u64 {
        if offset == COMMAND_HEAD {
            return self.head | self.noise;
        }
        if offset == STATUS {
            return self.rings_in_use();
        }
        self.registers.get(&offset).copied().unwrap_or(0)
    }

    fn write(&mut self, offset: u32, value: u64, _: bool) {
        let in_use = self.rings_in_use();
        assert!(
            !(in_use & COMMAND_BUFFER_RUNNING != 0
                && [COMMAND_BUFFER, COMMAND_HEAD].contains(&offset)
                || in_use & EVENT_LOG_RUNNING != 0 && [EVENT_LOG, EVENT_TAIL].contains(&offset)),
            "a ring changes only while the unit does not use it"
        );
        let stops = offset == CONTROL && translating(self) && value & ENABLE == 0;
        self.stops = self.stops.saturating_add(usize::from(stops));
        self.registers.insert(offset, value);
        if offset == COMMAND_HEAD {
            self.head = value;
        }
        if offset == COMMAND_TAIL && !self.stuck {
            let ring = self.registers[&COMMAND_BUFFER] & ADDRESS;
            while self.head != value {
                let index = (self.head / 8) as usize;
                let (low, high) = (
                    self.table(ring)[index],
                    self.table(ring)[index.saturating_add(1)],
                );
                self.commands.push(low >> 60);
                if low >> 60 == 2 {
                    self.cached.remove(&((low & 0xffff) as u16));
                }
                if low >> 60 == 8 {
                    self.cached.clear();
                }
                if low >> 60 == 1 {
                    self.table(low & ADDRESS & !7)[0] = high;
                }
                self.head = self.head.saturating_add(16) % RING;
            }
        }
    }

    fn allocate(&mut self) -> Option<u64> {
        self.allocate_run(1)
    }

    fn allocate_run(&mut self, pages: u32) -> Option<u64> {
        if self.tables.len().saturating_add(pages as usize) > self.frames {
            return None;
        }
        let first = self.next.saturating_add(PAGE);
        for _ in 0..pages {
            self.next = self.next.saturating_add(PAGE);
            self.tables.insert(self.next, Box::new([0; 512]));
        }
        Some(first)
    }

    fn free(&mut self, frame: u64) {
        self.tables.remove(&frame);
        self.freed = self.freed.saturating_add(1);
    }

    fn table(&mut self, frame: u64) -> &mut [u64; 512] {
        self.tables.get_mut(&frame).unwrap()
    }

    fn flush(&mut self, frame: u64) {
        self.flushed.push(frame);
        let table = self.registers.get(&DEVICE_TABLE).copied().unwrap_or(0) & ADDRESS;
        self.blocked_interrupts |=
            frame == table && self.table(frame)[device::INTERRUPTS] == INTERRUPTS_CHECKED;
    }

    fn load(&mut self, frame: u64, index: usize) -> u64 {
        self.table(frame)[index]
    }
}

/// Word `word` of `source`'s 32-byte device table entry, found apart from
/// `AmdIommu::device_entry`.
fn device_word(fake: &mut Fake, iommu: &AmdIommu, source: u16, word: usize) -> u64 {
    let address = iommu
        .devices
        .saturating_add(u64::from(source).saturating_mul(32));
    let index = ((address & 0xfff) / 8) as usize;
    fake.table(address & !0xfff)[index.saturating_add(word)]
}

#[test]
fn each_table_written_is_flushed_once_even_when_a_mapping_stops_midway() {
    const AT: u64 = 0x40_0000;
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    let around = [0x5000, 0x6000, 0x7000, 0x8000];
    iommu
        .map_frames(&mut fake, 0x0018, AT - 2 * PAGE, &around)
        .unwrap();
    fake.flushed.clear();
    iommu
        .map_frames(&mut fake, 0x0018, AT - 2 * PAGE, &around)
        .unwrap();
    let [first, second, ring] = fake.flushed[..] else {
        panic!("{:x?}", fake.flushed);
    };
    assert_ne!(first, second);
    assert_eq!(ring, fake.registers[&COMMAND_BUFFER] & ADDRESS);

    let large: Vec<u64> = (0x60_0000..).step_by(0x1000).take(512).collect();
    iommu.map_frames(&mut fake, 0x0018, 2 * AT, &large).unwrap();
    iommu
        .map_frames(&mut fake, 0x0018, 2 * AT - PAGE, &[0x5000])
        .unwrap();
    fake.flushed.clear();
    fake.commands.clear();
    let stopped = iommu.map_frames(&mut fake, 0x0018, 2 * AT - PAGE, &[0x7000, 0x8000]);
    assert_eq!(stopped, Err(Error::Unsupported));
    assert_eq!((fake.flushed.len(), fake.commands.len()), (2, 2));
    assert_eq!(fake.flushed[1], ring);

    fake.flushed.clear();
    iommu
        .map_frames(&mut fake, 0x0018, 4 * AT, &[0x5000])
        .unwrap();
    assert_eq!(fake.flushed.len(), 3);

    fake.stuck = true;
    let untold = iommu.map_frames(&mut fake, 0x0018, 4 * AT, &[0x7000]);
    assert_eq!(untold, Err(Error::Timeout));
}

#[test]
fn a_whole_large_page_takes_one_entry() {
    const AT: u64 = 0x4000_0000;
    const FROM: u64 = 0x60_0000;
    let row = |first: u64| -> Vec<u64> { (first..).step_by(0x1000).take(512).collect() };
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    let tables = fake.tables.len();
    iommu.map_frames(&mut fake, 0x0018, AT, &row(FROM)).unwrap();
    assert_eq!(fake.tables.len(), tables + 2);
    for offset in [0, PAGE, 511 * PAGE] {
        assert_eq!(fake.translate(0x0018, AT + offset), Some(FROM + offset));
    }
    for beside in [AT - PAGE, AT + 512 * PAGE] {
        assert_eq!(fake.translate(0x0018, beside), None);
    }
    let inside = iommu.map_frames(&mut fake, 0x0018, AT + PAGE, &[0x5000]);
    assert_eq!(inside, Err(Error::Unsupported));

    let small = AT + 512 * PAGE;
    iommu
        .map_frames(&mut fake, 0x0018, small, &[0x5000])
        .unwrap();
    assert_eq!(fake.translate(0x0018, small), Some(0x5000));
    let over = iommu.map_frames(&mut fake, 0x0018, small, &row(FROM));
    assert_eq!(over, Err(Error::Unsupported));

    let freed = fake.freed;
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.freed, freed + 4);
    assert_eq!(fake.translate(0x0018, AT), None);
}

#[test]
fn scattered_frames_are_mapped_in_a_row_with_one_invalidation() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    fake.commands.clear();
    let frames = [0x9000, 0x5000, 0x7000];
    iommu
        .map_frames(&mut fake, 0x0018, 0x10_0000, &frames)
        .unwrap();
    assert_eq!(fake.commands, [3, 1]);
    for (at, frame) in (0x10_0000..).step_by(0x1000).zip(frames) {
        assert_eq!(fake.translate(0x0018, at), Some(frame));
    }
    assert_eq!(fake.translate(0x0018, 0x10_3000), None);
    for wrong in [[0x5000, 0x5001], [0x5000, crate::PHYSICAL_END]] {
        let refused = iommu.map_frames(&mut fake, 0x0018, 0x20_0000, &wrong);
        assert_eq!(refused, Err(Error::Unsupported));
        assert_eq!(fake.translate(0x0018, 0x20_0000), None);
    }
    let end = LIMIT;
    for wrong in [0x2_0800, end - 0x1000, u64::MAX - 0xfff] {
        let refused = iommu.map_frames(&mut fake, 0x0018, wrong, &[0x5000, 0x6000]);
        assert_eq!(refused, Err(Error::Unsupported), "{wrong:#x}");
    }
    iommu
        .map_frames(&mut fake, 0x0018, end - 0x2000, &[0x5000, 0x6000])
        .unwrap();
    assert_eq!(fake.translate(0x0018, end - 0x1000), Some(0x6000));
}

#[test]
fn devices_are_blocked_until_attached_and_reach_only_their_pages() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0010).unwrap();
    assert!(fake.commands.is_empty());
    iommu.enable(&mut fake).unwrap();
    assert!(iommu.enabled());
    assert_eq!(fake.registers[&CONTROL] & ENABLE, ENABLE);
    assert_eq!(fake.registers[&DEVICE_TABLE] & 0x1ff, 511);
    assert_eq!(fake.commands, [8, 1, 3, 1]);
    fake.commands.clear();
    assert_eq!(
        device_word(&mut fake, &iommu, 0xffff, 0),
        VALID | TRANSLATED
    );
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.map(&mut fake, 0x0018, 0x10_0000, 0x5000, 2).unwrap();
    assert_eq!(fake.translate(0x0018, 0x10_1000), Some(0x6000));
    assert_eq!(fake.translate(0x0018, 0x20_0000), None);
    assert_eq!(fake.translate(0x0019, 0x10_0000), None);
    assert_eq!(fake.commands, [2, 3, 1, 3, 1]);
    assert_eq!(fake.translate(0x0010, 0), None);
    assert_eq!(
        iommu.map(&mut fake, 0x0019, 0, 0, 1),
        Err(Error::Unsupported)
    );
    assert_eq!(
        iommu.map(&mut fake, 0x0018, LIMIT - PAGE, 0, 2),
        Err(Error::Unsupported)
    );
    let before = fake.tables.len();
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.translate(0x0018, 0x10_1000), None);
    assert_eq!(fake.tables.len(), before - 3);
}

#[test]
fn an_exclusion_range_the_firmware_left_on_opens_no_memory() {
    let mut fake = Fake::new();
    fake.registers
        .insert(EXCLUSION_BASE, 0x20_0000 | EXCLUDES_ALL);
    fake.registers.insert(EXCLUSION_LIMIT, 0x2f_f000);
    fake.registers.insert(CONTROL, ENABLE);
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    assert_eq!(fake.translate(0x0018, 0x20_1000), Some(0x20_1000));
    iommu.enable(&mut fake).unwrap();
    assert_eq!(fake.translate(0x0018, 0x20_1000), None);
    assert_eq!(fake.registers[&EXCLUSION_LIMIT], 0);
}

#[test]
fn page_faults_are_read_from_the_event_log_once() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    assert_eq!(iommu.fault(&mut fake), None);
    let log = fake.registers[&EVENT_LOG] & ADDRESS;
    fake.table(log)[..6].copy_from_slice(&[
        1 << 60,
        0,
        PAGE_FAULT << 60 | INTERRUPT_FAULT | 0x10,
        0xfee0_0000,
        PAGE_FAULT << 60 | INTERRUPT_FAULT | 0x18,
        0x20_0123,
    ]);
    fake.registers.insert(EVENT_TAIL, 48);
    let interrupt = Some((0x10, crate::INTERRUPT_REQUESTS));
    assert_eq!(iommu.fault(&mut fake), interrupt);
    assert_eq!(iommu.fault(&mut fake), Some((0x18, 0x20_0000)));
    assert_eq!(fake.registers[&EVENT_HEAD], 48);
    assert_eq!(iommu.fault(&mut fake), None);
}

#[test]
fn each_read_takes_one_page_fault_and_leaves_the_rest_in_the_log() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    let log = fake.registers[&EVENT_LOG] & ADDRESS;
    fake.table(log)[..4].copy_from_slice(&[
        PAGE_FAULT << 60 | INTERRUPT_FAULT | 0x10,
        0x10_0000,
        PAGE_FAULT << 60 | INTERRUPT_FAULT | 0x18,
        0x20_0000,
    ]);
    fake.registers.insert(EVENT_TAIL, 32);
    assert_eq!(iommu.fault(&mut fake), Some((0x10, 0x10_0000)));
    assert_eq!(fake.registers[&EVENT_HEAD], 16);
    assert_eq!(iommu.fault(&mut fake), Some((0x18, 0x20_0000)));
    assert_eq!(iommu.fault(&mut fake), None);
}

#[test]
fn missing_memory_and_hangs_are_errors() {
    let mut fake = Fake::new();
    fake.frames = 513;
    assert_eq!(AmdIommu::new(&mut fake).map(|_| ()), Err(Error::NoMemory));
    assert!(fake.tables.is_empty());
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.enable(&mut fake), Err(Error::Timeout));
}

#[test]
fn only_remapped_vectors_reach_the_processor() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    assert_eq!(
        iommu.remap(&mut fake, 0x18, 0x40, 0),
        Err(Error::Unsupported)
    );
    assert_eq!(
        iommu.start_remapping(&mut fake, 0xff),
        Err(Error::Unsupported)
    );
    iommu.start_remapping(&mut fake, 0).unwrap();
    assert!(iommu.remapping() && iommu.enabled() && fake.blocked_interrupts);
    iommu.start_remapping(&mut fake, 0).unwrap();
    fake.commands.clear();
    assert_eq!(
        device_word(&mut fake, &iommu, 0xffff, 2),
        INTERRUPTS_CHECKED
    );
    iommu.remap(&mut fake, 0x18, 0x41, 3).unwrap();
    iommu.remap(&mut fake, 0x18, 0x42, 3).unwrap();
    assert_eq!(fake.commands, [2, 5, 1, 2, 5, 1]);
    let control = device_word(&mut fake, &iommu, 0x18, 2);
    assert_eq!(
        control & !ADDRESS,
        INTERRUPTS_CHECKED | INTERRUPTS_256 | INTERRUPTS_REMAPPED
    );
    let table = control & ADDRESS;
    assert_eq!(fake.table(table)[0x20], 0x0041_0301 << 32);
    assert_eq!(fake.table(table)[0x21], 0x0042_0301);
    iommu.remap(&mut fake, 0x18, 0x42, 2).unwrap();
    assert_eq!(fake.table(table)[0x21], 0x0042_0201);
    assert_eq!(fake.tables.len(), 512 + 3 + 1);
    assert_eq!(
        iommu.remap(&mut fake, 0x18, 0x43, 0x100),
        Err(Error::Unsupported)
    );
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, 0).unwrap();
    assert!(iommu.remapping());
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.start_remapping(&mut fake, 0), Err(Error::Timeout));
    assert!(iommu.enabled() && !iommu.remapping());
    assert_eq!(fake.translate(0x18, 0x1000), None);
    assert!(!fake.blocked_interrupts);
    assert_eq!(device_word(&mut fake, &iommu, 0x18, 2), 0);
}

#[test]
fn device_entries_leave_ats_off() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    let iotlb = 1 << (96 - 64);
    iommu.attach(&mut fake, 0x0018).unwrap();
    assert_eq!(device_word(&mut fake, &iommu, 0x0018, 1) & iotlb, 0);
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(device_word(&mut fake, &iommu, 0x0018, 1) & iotlb, 0);
}

#[test]
fn a_domain_that_cannot_be_cleared_keeps_its_tables() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu.map(&mut fake, 0x0018, 0x10_0000, 0x5000, 1).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.clear(&mut fake, 0x0018), Err(Error::Timeout));
    assert_eq!(fake.freed, 0);
    fake.stuck = false;
    fake.frames = fake.tables.len();
    assert_eq!(iommu.clear(&mut fake, 0x0018), Err(Error::NoMemory));
    assert_eq!(fake.freed, 0);
}

#[test]
fn a_new_device_table_drops_every_entry_the_unit_cached() {
    let fake = new_device_table_drops_cached_entries(true);
    assert_eq!(
        fake.commands
            .iter()
            .filter(|&&command| command == 2)
            .count(),
        0
    );
}

#[test]
#[cfg_attr(miri, ignore = "65 536 commands take twenty minutes under Miri")]
fn a_unit_without_invalidate_all_drops_each_device_entry() {
    let fake = new_device_table_drops_cached_entries(false);
    let invalidated = fake.commands.iter().filter(|&&command| command == 2);
    assert_eq!(invalidated.count(), 1 << 16);
}

/// A unit the firmware left translating, with device `0x0018` mapped and cached.
fn firmware_left_on() -> Fake {
    let mut fake = Fake::new();
    fake.frames = 2048;
    let mut firmware = AmdIommu::new(&mut fake).unwrap();
    firmware.attach(&mut fake, 0x0018).unwrap();
    firmware.enable(&mut fake).unwrap();
    firmware
        .map(&mut fake, 0x0018, 0x10_0000, 0x5000, 1)
        .unwrap();
    assert_eq!(fake.translate(0x0018, 0x10_0000), Some(0x5000));
    fake
}

/// The loader's unit replaces the firmware's tables, with or without `INVALIDATE_IOMMU_ALL`.
fn new_device_table_drops_cached_entries(invalidate_all: bool) -> Fake {
    let mut fake = firmware_left_on();
    if !invalidate_all {
        fake.registers.remove(&EXTENDED_FEATURES);
    }
    let mut loader = AmdIommu::new(&mut fake).unwrap();
    loader.enable(&mut fake).unwrap();
    assert_eq!(fake.translate(0x0018, 0x10_0000), None);
    assert_eq!(fake.stops, 0, "the unit never stopped translating");
    fake
}

#[test]
fn a_unit_that_keeps_an_old_ring_blocks_and_is_not_counted_enabled() {
    let mut fake = firmware_left_on();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    for ring in [COMMAND_BUFFER_RUNNING, EVENT_LOG_RUNNING] {
        fake.busy = ring;
        assert_eq!(iommu.enable(&mut fake), Err(Error::Timeout));
        assert!(!iommu.enabled() && translating(&mut fake));
        assert_eq!(fake.translate(0x0020, 0x10_0000), None);
    }
    assert_eq!(iommu.attach(&mut fake, 0x0018), Err(Error::Timeout));
    assert_eq!(iommu.start_remapping(&mut fake, 0), Err(Error::Timeout));
    fake.busy = 0;
    iommu.enable(&mut fake).unwrap();
    assert_eq!(fake.translate(0x0018, 0x10_0000), None);
    assert_eq!(fake.stops, 0);
}

#[test]
fn an_adopted_unit_drops_what_the_loader_could_not() {
    let mut fake = firmware_left_on();
    let mut loader = AmdIommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(loader.enable(&mut fake), Err(Error::Timeout));
    assert_eq!(fake.translate(0x0018, 0x10_0000), Some(0x5000));
    let mut kernel = AmdIommu::adopt(&mut fake, |_, _| true).unwrap();
    assert_eq!(kernel.enable(&mut fake), Err(Error::Timeout));
    fake.stuck = false;
    fake.write(COMMAND_TAIL, kernel.command_tail, true);
    kernel.enable(&mut fake).unwrap();
    assert_eq!(fake.translate(0x0018, 0x10_0000), None);
}

#[test]
fn a_unit_running_the_loader_tables_is_adopted_without_turning_it_off() {
    let mut fake = Fake::new();
    let mut loader = AmdIommu::new(&mut fake).unwrap();
    loader.enable(&mut fake).unwrap();
    let tables = (loader.devices, loader.commands, loader.events);
    let running = (fake.registers[&CONTROL], fake.registers[&DEVICE_TABLE]);
    let mut kernel = AmdIommu::adopt(&mut fake, |_, _| true).unwrap();
    assert!(kernel.enabled());
    assert_eq!((kernel.devices, kernel.commands, kernel.events), tables);
    kernel.start_remapping(&mut fake, 0).unwrap();
    kernel.enable(&mut fake).unwrap();
    assert_eq!(
        (fake.registers[&CONTROL], fake.registers[&DEVICE_TABLE]),
        running
    );
    assert!(kernel.remapping());
    kernel.attach(&mut fake, 0x18).unwrap();
    kernel.map(&mut fake, 0x18, 0x1000, 0x7000, 1).unwrap();
    assert_eq!(fake.translate(0x18, 0x1000), Some(0x7000));
    assert_eq!(fake.translate(0x20, 0x1000), None);
}

#[test]
fn only_a_running_unit_with_tables_in_kept_memory_is_adopted() {
    let mut fake = Fake::new();
    assert!(AmdIommu::adopt(&mut fake, |_, _| true).is_none());
    let mut loader = AmdIommu::new(&mut fake).unwrap();
    loader.enable(&mut fake).unwrap();
    assert!(AmdIommu::adopt(&mut fake, |_, _| false).is_none());
    let devices = loader.devices;
    assert!(AmdIommu::adopt(&mut fake, |start, _| start != devices).is_none());
    fake.registers
        .insert(DEVICE_TABLE, devices | u64::from(DEVICE_PAGES - 2));
    assert!(AmdIommu::adopt(&mut fake, |_, _| true).is_none());
}

#[test]
fn an_adopted_unit_that_stops_answering_keeps_blocking() {
    let mut fake = Fake::new();
    AmdIommu::new(&mut fake).unwrap().enable(&mut fake).unwrap();
    let mut kernel = AmdIommu::adopt(&mut fake, |_, _| true).unwrap();
    fake.stuck = true;
    assert_eq!(kernel.start_remapping(&mut fake, 0), Err(Error::Timeout));
    assert!(kernel.enabled() && !kernel.remapping());
    assert_eq!(fake.registers[&CONTROL] & ENABLE, ENABLE);
    assert_eq!(device_word(&mut fake, &kernel, 0x18, 2), 0);
}

#[test]
fn commands_the_loader_left_unread_are_never_overwritten() {
    let mut fake = firmware_left_on();
    let mut loader = AmdIommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(loader.enable(&mut fake), Err(Error::Timeout));
    fake.stuck = false;
    let mut kernel = AmdIommu::adopt(&mut fake, |_, _| true).unwrap();
    assert_eq!(kernel.start_remapping(&mut fake, 0), Err(Error::Timeout));
    assert!(!kernel.remapping());
}

#[test]
fn an_event_tail_off_the_entry_size_ends_the_read() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    fake.registers.insert(EVENT_TAIL, u64::MAX);
    assert_eq!(iommu.fault(&mut fake), None);
}

/// Every head position the 256-entry log allows, every number of new events
/// from one to 255, and a tail register with its reserved bits set.
#[test]
#[cfg_attr(
    miri,
    ignore = "65 280 rounds over the whole log take too long under Miri"
)]
fn a_page_fault_is_found_from_any_head_after_any_number_of_events() {
    const OTHER_EVENT: u64 = 1 << 60;
    const RESERVED: u64 = !0x7_fff0;
    const ENTRIES: u64 = RING / ENTRY;
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    let log = fake.registers[&EVENT_LOG] & ADDRESS;
    let at = |entry: u64| (entry % ENTRIES * ENTRY) as usize / 8;
    for start in 0..ENTRIES {
        for count in 1..ENTRIES {
            fake.table(log)[..].fill(OTHER_EVENT);
            fake.registers
                .insert(EVENT_TAIL, (start * ENTRY) | RESERVED);
            assert_eq!(iommu.fault(&mut fake), None);
            let last = at(start + count - 1);
            let source = (start << 8 | count) as u16;
            let address = 0x20_0000 | count << 12 | 0x123;
            fake.table(log)[last] = PAGE_FAULT << 60 | INTERRUPT_FAULT | u64::from(source);
            fake.table(log)[last + 1] = address;
            let tail = (start + count) % ENTRIES * ENTRY;
            fake.registers.insert(EVENT_TAIL, tail | RESERVED);
            let found = Some((source, address & ADDRESS));
            assert_eq!(iommu.fault(&mut fake), found, "start {start} count {count}");
            assert_eq!(fake.registers[&EVENT_HEAD], tail);
        }
    }
}

#[test]
fn an_adopted_unit_with_reserved_pointer_bits_set_still_takes_commands() {
    let mut fake = Fake::new();
    AmdIommu::new(&mut fake).unwrap().enable(&mut fake).unwrap();
    let tail = fake.registers[&COMMAND_TAIL];
    fake.registers
        .insert(COMMAND_TAIL, tail | 0xf | 0xfff8_0000);
    fake.noise = 0x7 | 0xfff8_0000;
    let mut kernel = AmdIommu::adopt(&mut fake, |_, _| true).unwrap();
    assert_eq!(kernel.command_tail, tail);
    kernel.start_remapping(&mut fake, 0).unwrap();
    assert!(kernel.remapping());
}

#[test]
fn a_unit_that_did_not_drop_its_cached_entries_is_never_counted_enabled() {
    let mut fake = firmware_left_on();
    let mut loader = AmdIommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(loader.enable(&mut fake), Err(Error::Timeout));
    assert_eq!(loader.enable(&mut fake), Err(Error::Timeout));
}

#[test]
fn only_whole_frames_a_page_entry_can_name_are_mapped() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    for (address, physical, pages) in [
        (0x5000, 0x9200, 1),
        (0x5100, 0x9000, 1),
        (0x5000, (1 << 52) - 0x1000, 2),
        (0, 0, 1 << 52),
    ] {
        assert_eq!(
            iommu.map(&mut fake, 0x0018, address, physical, pages),
            Err(Error::Unsupported)
        );
    }
}

#[test]
fn aliases_share_the_device_domain_and_are_cleared_with_it() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    let (card, alias, bridge, other) = (0x0308, 0x0300, 0x0010, 0x0310);
    assert_eq!(iommu.alias(&mut fake, card, alias), Err(Error::Unsupported));
    iommu.attach(&mut fake, card).unwrap();
    assert_eq!(fake.translate(alias, 0x8000), None);
    for requester in [alias, alias, bridge, card] {
        iommu.alias(&mut fake, card, requester).unwrap();
    }
    iommu.map(&mut fake, card, 0x8000, 0x9000, 1).unwrap();
    for requester in [card, alias, bridge] {
        assert_eq!(fake.translate(requester, 0x8000), Some(0x9000));
    }
    assert_eq!(iommu.attach(&mut fake, alias), Err(Error::Shared));
    iommu.attach(&mut fake, other).unwrap();
    assert_eq!(iommu.alias(&mut fake, other, bridge), Err(Error::Shared));
    assert_eq!(iommu.alias(&mut fake, other, card), Err(Error::Shared));
    fake.stuck = true;
    assert_eq!(iommu.clear(&mut fake, card), Err(Error::Timeout));
    fake.stuck = false;
    fake.write(COMMAND_TAIL, iommu.command_tail, true);
    iommu.clear(&mut fake, card).unwrap();
    for requester in [card, alias, bridge] {
        assert_eq!(fake.translate(requester, 0x8000), None);
    }
    iommu.map(&mut fake, card, 0x8000, 0x9000, 1).unwrap();
    assert_eq!(fake.translate(bridge, 0x8000), Some(0x9000));
}

/// The other tests use these by name, so they would not notice a wrong one.
#[test]
fn the_bits_of_the_registers_are_those_of_the_specification() {
    assert_eq!([ENABLE, EVENT_LOG_ON], [0x1, 0x4]);
    assert_eq!([COHERENT, COMMANDS_ON], [0x400, 0x1000]);
    assert_eq!([RINGS_RUNNING, INVALIDATE_ALL], [0x18, 0x40]);
    assert_eq!(LIMIT, 0x1_0000_0000_0000);
}

#[test]
fn the_registers_are_where_the_specification_puts_them() {
    assert_eq!([DEVICE_TABLE, COMMAND_BUFFER, EVENT_LOG], [0, 0x8, 0x10]);
    assert_eq!(
        [CONTROL, EXCLUSION_BASE, EXCLUSION_LIMIT],
        [0x18, 0x20, 0x28]
    );
    assert_eq!([EXTENDED_FEATURES, STATUS], [0x30, 0x2020]);
    assert_eq!([COMMAND_HEAD, COMMAND_TAIL], [0x2000, 0x2008]);
    assert_eq!([EVENT_HEAD, EVENT_TAIL], [0x2010, 0x2018]);
}

#[test]
fn a_unit_taken_over_runs_both_its_rings_and_sees_the_caches() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    assert_eq!(fake.registers[&CONTROL], 0x1405);
}

#[test]
fn two_vectors_in_one_word_of_the_table_keep_their_own_entry() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, 0).unwrap();
    for (vector, destination) in [(48, 1), (49, 2), (48, 3), (49, 4)] {
        iommu.remap(&mut fake, 0x18, vector, destination).unwrap();
    }
    let table = device_word(&mut fake, &iommu, 0x18, device::INTERRUPTS) & ADDRESS;
    let [even, odd] = [(48, 3), (49, 4)]
        .map(|(vector, destination)| u64::from(InterruptEntry::new(vector, destination).0));
    assert_eq!(fake.table(table)[24], odd << 32 | even);
}
