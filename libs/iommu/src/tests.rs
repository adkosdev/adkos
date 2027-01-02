extern crate std;

use std::boxed::Box;
use std::collections::HashMap;
use std::vec::Vec;

use super::*;

const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const PRESENT: u64 = 1;
const READ_WRITE: u64 = 0b11;
const LEVEL_TRIGGERED: u64 = 1 << 4;
const VERIFY_SOURCE: u64 = 1 << 18;
const IOTLB: u32 = 0x108;
const RECORDS: u32 = 0x220;
const DRAIN: u64 = 1 << 49 | 1 << 48;
const QUEUE_DRAIN_WRITES: u64 = 1 << 6;

struct Fake {
    registers: HashMap<u32, u64>,
    writes: Vec<(u32, u64)>,
    tables: HashMap<u64, Box<[u64; 512]>>,
    next: u64,
    freed: Vec<u64>,
    flushed: usize,
    stuck: bool,
    refused: Option<u32>,
    frames: usize,
    head: u64,
    descriptors: Vec<u64>,
    /// Status bits the unit keeps on whatever a command write asks.
    pinned: u32,
    /// Status bits that never turn on.
    missing: u32,
}

/// Stands in [`Fake::writes`] for the flush of the frame beside it, so that
/// its order against the register writes shows.
const FLUSH: u32 = u32::MAX;

impl Fake {
    fn new(capability: u64, extended: u64) -> Self {
        Self {
            registers: HashMap::from([(CAPABILITY, capability), (EXTENDED, extended)]),
            writes: Vec::new(),
            tables: HashMap::new(),
            next: 0x10_0000,
            freed: Vec::new(),
            flushed: 0,
            stuck: false,
            refused: None,
            frames: 16,
            head: 0,
            descriptors: Vec::new(),
            pinned: 0,
            missing: 0,
        }
    }

    /// Whether queued invalidation is on, which makes the unit ignore register-based requests.
    fn queued(&self) -> bool {
        self.registers
            .get(&STATUS)
            .is_some_and(|&status| status as u32 & QUEUE_ON != 0)
    }

    fn entry(&mut self, frame: u64, index: usize) -> u64 {
        self.table(frame)[index]
    }

    fn translate(&mut self, root: u64, source: u16, address: u64) -> Option<u64> {
        self.walk(root, source, address, 4)
    }

    fn walk(&mut self, root: u64, source: u16, address: u64, levels: u32) -> Option<u64> {
        let [function, bus] = source.to_le_bytes();
        let context = self.entry(root, 2 * usize::from(bus)) & ADDRESS;
        let mut frame = self.entry(context, 2 * usize::from(function)) & ADDRESS;
        for level in (0..levels).rev() {
            let shift = level.saturating_mul(9).saturating_add(12);
            let entry = self.entry(frame, (address >> shift & 0x1ff) as usize);
            if entry & READ_WRITE != READ_WRITE {
                return None;
            }
            frame = entry & ADDRESS;
            if level > 0 && entry & 1 << 7 != 0 {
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
        self.registers.get(&offset).copied().unwrap_or(0)
    }

    fn write(&mut self, offset: u32, value: u64, _: bool) {
        self.writes.push((offset, value));
        match offset {
            COMMAND => {
                let status = value & !u64::from(FLUSH_WRITES) | u64::from(self.pinned);
                let status = status & !u64::from(self.missing);
                self.registers.insert(STATUS, status);
            }
            CONTEXT_COMMAND | IOTLB if !self.stuck && !self.queued() => {
                let done = if offset == IOTLB { 1 << 57 } else { 1 << 59 };
                let refused = self.refused == Some(offset);
                self.registers
                    .insert(offset, if refused { 0 } else { done });
            }
            QUEUE_TAIL if !self.stuck && value != 0 => {
                let queue = self.registers[&QUEUE_ADDRESS];
                while self.head != value >> 4 {
                    let slot = (self.head as usize).saturating_mul(2);
                    let [low, high] = [self.entry(queue, slot), self.entry(queue, slot | 1)];
                    self.descriptors.push(low);
                    if low & 0xf == 5 {
                        self.table(high)[0] = low >> 32;
                    }
                    self.head = self.head.saturating_add(1) % QUEUE_ENTRIES;
                }
            }
            _ => {
                self.registers.insert(offset, value);
            }
        }
    }

    fn allocate(&mut self) -> Option<u64> {
        if self.tables.len() >= self.frames {
            return None;
        }
        self.next = self.next.saturating_add(PAGE);
        self.tables.insert(self.next, Box::new([0; 512]));
        Some(self.next)
    }

    fn allocate_run(&mut self, _: u32) -> Option<u64> {
        None
    }

    fn free(&mut self, frame: u64) {
        self.tables.remove(&frame);
        self.freed.push(frame);
    }

    fn table(&mut self, frame: u64) -> &mut [u64; 512] {
        self.tables.get_mut(&frame).unwrap()
    }

    fn flush(&mut self, frame: u64) {
        self.writes.push((FLUSH, frame));
        self.flushed = self.flushed.saturating_add(1);
    }

    fn load(&mut self, frame: u64, index: usize) -> u64 {
        self.table(frame)[index]
    }
}

const CAPABILITIES: u64 = FOUR_LEVELS | 0x22 << 24 | 1 << 40;
const EXTENDED_CAPABILITIES: u64 = 0x10 << 8 | COHERENT;

#[test]
fn devices_reach_only_the_pages_mapped_for_them() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    let (disk, card) = (0x0018, 0x0110);
    iommu.attach(&mut fake, disk).unwrap();
    iommu.attach(&mut fake, card).unwrap();
    iommu.attach(&mut fake, disk).unwrap();
    iommu
        .map(&mut fake, disk, 0x4000_0000, 0x4000_0000, 2)
        .unwrap();
    iommu.map(&mut fake, card, 0x1234_5000, 0x9000, 1).unwrap();
    assert_eq!(
        iommu.map(&mut fake, 0x0200, 0, 0, 1),
        Err(Error::Unsupported)
    );
    let root = iommu.root;
    assert_eq!(fake.translate(root, disk, 0x4000_1000), Some(0x4000_1000));
    assert_eq!(fake.translate(root, disk, 0x4000_2000), None);
    assert_eq!(fake.translate(root, disk, 0x1234_5000), None);
    assert_eq!(fake.translate(root, card, 0x1234_5000), Some(0x9000));
    let context = fake.entry(root, 2) & ADDRESS;
    assert_eq!(fake.entry(context, 2 * 0x10 + 1), 2 | 2 << 8);
    assert!(!iommu.enabled());
    iommu.enable(&mut fake).unwrap();
    assert!(iommu.enabled());
    assert_eq!(fake.registers[&ROOT], root);
    assert_eq!(fake.read(STATUS, false) as u32 & TRANSLATE, TRANSLATE);
    assert!(fake.writes.contains(&(IOTLB, INVALIDATE | IOTLB_GLOBAL)));
    assert_eq!(fake.flushed, 0);
}

#[test]
fn scattered_frames_are_mapped_in_a_row() {
    let mut fake = Fake::new(CAPABILITIES | CACHING_MODE, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    let flushes = |fake: &Fake| {
        let flush = (IOTLB, INVALIDATE | IOTLB_GLOBAL);
        fake.writes.iter().filter(|&&write| write == flush).count()
    };
    let before = flushes(&fake);
    let frames = [0x9000, 0x5000, 0x7000];
    iommu
        .map_frames(&mut fake, 0x0018, 0x8000, &frames)
        .unwrap();
    assert_eq!(flushes(&fake), before + 1);
    for (at, frame) in (0x8000..).step_by(0x1000).zip(frames) {
        assert_eq!(fake.translate(iommu.root, 0x0018, at), Some(frame));
    }
    assert_eq!(fake.translate(iommu.root, 0x0018, 0xb000), None);
    for wrong in [[0x5000, 0x5001], [0x5000, PHYSICAL_END]] {
        let refused = iommu.map_frames(&mut fake, 0x0018, 0x2_0000, &wrong);
        assert_eq!(refused, Err(Error::Unsupported));
        assert_eq!(fake.translate(iommu.root, 0x0018, 0x2_0000), None);
    }
    let end = iommu.address_limit();
    for wrong in [0x2_0800, end - 0x1000, u64::MAX - 0xfff] {
        let refused = iommu.map_frames(&mut fake, 0x0018, wrong, &[0x5000, 0x6000]);
        assert_eq!(refused, Err(Error::Unsupported), "{wrong:#x}");
    }
    iommu
        .map_frames(&mut fake, 0x0018, end - 0x2000, &[0x5000, 0x6000])
        .unwrap();
    assert_eq!(
        fake.translate(iommu.root, 0x0018, end - 0x1000),
        Some(0x6000)
    );
}

fn row(first: u64, pages: usize) -> Vec<u64> {
    (first..).step_by(PAGE_BYTES).take(pages).collect()
}

#[test]
fn a_whole_large_page_takes_one_entry() {
    const AT: u64 = 0x4000_0000;
    const FROM: u64 = 0x60_0000;
    let mut fake = Fake::new(CAPABILITIES | LARGE_PAGES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    let tables = fake.tables.len();
    let frames = row(FROM, 512);
    iommu.map_frames(&mut fake, 0x0018, AT, &frames).unwrap();
    assert_eq!(fake.tables.len(), tables + 2);
    for offset in [0, PAGE, 511 * PAGE] {
        let found = fake.translate(iommu.root, 0x0018, AT + offset);
        assert_eq!(found, Some(FROM + offset));
    }
    for beside in [AT - PAGE, AT + 512 * PAGE] {
        assert_eq!(fake.translate(iommu.root, 0x0018, beside), None);
    }
    let writes = fake.writes.len();
    iommu
        .map_frames(&mut fake, 0x0018, AT, &row(2 * FROM, 512))
        .unwrap();
    assert!(fake.writes[writes..].contains(&(IOTLB, INVALIDATE | IOTLB_GLOBAL)));
    assert_eq!(fake.translate(iommu.root, 0x0018, AT), Some(2 * FROM));

    let inside = iommu.map_frames(&mut fake, 0x0018, AT + PAGE, &[0x5000]);
    assert_eq!(inside, Err(Error::Unsupported));
    let small = AT + 512 * PAGE;
    iommu
        .map_frames(&mut fake, 0x0018, small, &[0x5000])
        .unwrap();
    let over = iommu.map_frames(&mut fake, 0x0018, small, &frames);
    assert_eq!(over, Err(Error::Unsupported));
    assert_eq!(fake.translate(iommu.root, 0x0018, small), Some(0x5000));

    fake.freed.clear();
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.freed.len(), 4);
    assert!(!fake.freed.contains(&FROM) && !fake.freed.contains(&(2 * FROM)));
    assert_eq!(fake.translate(iommu.root, 0x0018, AT), None);
}

#[test]
fn a_mapping_that_stops_midway_still_drops_what_it_replaced() {
    const AT: u64 = 0x40_0000;
    let mut fake = Fake::new(CAPABILITIES | LARGE_PAGES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu
        .map_frames(&mut fake, 0x0018, AT, &row(0x60_0000, 512))
        .unwrap();
    let last = AT - PAGE;
    iommu
        .map_frames(&mut fake, 0x0018, last, &[0x5000])
        .unwrap();
    let writes = fake.writes.len();
    let stopped = iommu.map_frames(&mut fake, 0x0018, last, &[0x7000, 0x8000]);
    assert_eq!(stopped, Err(Error::Unsupported));
    assert!(fake.writes[writes..].contains(&(IOTLB, INVALIDATE | IOTLB_GLOBAL)));
}

#[test]
fn each_table_written_is_flushed_once_for_a_unit_that_needs_it() {
    let mut fake = Fake::new(CAPABILITIES, 0x10 << 8);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu
        .map_frames(&mut fake, 0x0018, 0x40_0000 - PAGE, &[0x5000, 0x6000])
        .unwrap();
    let flushed = fake.flushed;
    iommu
        .map_frames(&mut fake, 0x0018, 0x40_0000 - 9 * PAGE, &row(0x9000, 17))
        .unwrap();
    assert_eq!(fake.flushed, flushed + 2);
}

#[test]
fn what_a_mapping_wrote_is_flushed_before_the_unit_is_told() {
    const AT: u64 = 0x40_0000;
    let told = (IOTLB, INVALIDATE | IOTLB_GLOBAL);
    let flushes = |writes: &[(u32, u64)]| {
        let at = writes.iter().position(|&write| write == told).unwrap();
        let count = |part: &[(u32, u64)]| part.iter().filter(|write| write.0 == FLUSH).count();
        (count(&writes[..at]), count(&writes[at..]))
    };
    let mut fake = Fake::new(CAPABILITIES | CACHING_MODE | LARGE_PAGES, 0x10 << 8);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    fake.writes.clear();
    iommu
        .map_frames(&mut fake, 0x0018, AT, &row(0x60_0000, 512))
        .unwrap();
    assert_eq!(flushes(&fake.writes), (3, 0));

    fake.writes.clear();
    let stopped = iommu.map_frames(&mut fake, 0x0018, AT - PAGE, &[0x7000, 0x8000]);
    assert_eq!(stopped, Err(Error::Unsupported));
    assert_eq!(flushes(&fake.writes), (2, 0));
}

#[test]
fn a_mapping_the_unit_was_not_told_of_is_an_error() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x5000, 1).unwrap();
    fake.refused = Some(IOTLB);
    let refused = iommu.map(&mut fake, 0x0018, 0x8000, 0x7000, 1);
    assert_eq!(refused, Err(Error::Unsupported));
}

#[test]
fn only_a_whole_aligned_row_fills_a_large_page() {
    const AT: u64 = 0x4000_0000;
    const FROM: u64 = 0x60_0000;
    assert!(fills_a_large_page(AT, &row(FROM, 512)));
    let mut swapped = row(FROM, 512);
    swapped.swap(510, 511);
    for (address, frames) in [
        (AT, swapped),
        (AT, row(FROM + PAGE, 512)),
        (AT + PAGE, row(FROM, 512)),
        (AT, row(FROM, 511)),
        (AT, row(FROM, 513)),
        (AT, Vec::new()),
    ] {
        let (first, count) = (frames.first(), frames.len());
        assert!(
            !fills_a_large_page(address, &frames),
            "{count} from {first:x?} at {address:#x}"
        );
    }
}

#[test]
fn a_unit_without_large_pages_takes_small_ones() {
    const AT: u64 = 0x4000_0000;
    const FROM: u64 = 0x60_0000;
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    let tables = fake.tables.len();
    iommu
        .map_frames(&mut fake, 0x0018, AT, &row(FROM, 512))
        .unwrap();
    assert_eq!(fake.tables.len(), tables + 3);
    for offset in [0, PAGE, 511 * PAGE] {
        let found = fake.translate(iommu.root, 0x0018, AT + offset);
        assert_eq!(found, Some(FROM + offset));
    }
}

#[test]
fn one_replaced_page_of_a_buffer_drops_what_the_unit_cached() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x5000, 1).unwrap();
    let writes = fake.writes.len();
    iommu
        .map_frames(&mut fake, 0x0018, 0x8000, &[0x9000, 0x7000])
        .unwrap();
    assert!(fake.writes[writes..].contains(&(IOTLB, INVALIDATE | IOTLB_GLOBAL)));
}

#[test]
fn clearing_a_domain_cuts_its_device_off_and_frees_its_tables() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x8000, 1).unwrap();
    let writes = fake.writes.len();
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.translate(iommu.root, 0x0018, 0x8000), None);
    assert_eq!(fake.freed.len(), 4);
    assert!(fake.writes[writes..].contains(&(CONTEXT_COMMAND, INVALIDATE | CONTEXT_GLOBAL)));
    iommu.clear(&mut fake, 0x0700).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x8000, 1).unwrap();
    assert_eq!(fake.translate(iommu.root, 0x0018, 0x8000), Some(0x8000));
}

#[test]
fn faults_are_reported_once_and_cleared() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    assert_eq!(iommu.fault(&mut fake), None);
    fake.registers
        .insert(FAULT_STATUS, u64::from(PRIMARY_FAULT) | 1 << 8);
    fake.registers.insert(RECORDS + 16, 0x3_0123);
    fake.registers.insert(RECORDS + 24, FAULT_PENDING | 0x0018);
    assert_eq!(iommu.fault(&mut fake), Some((0x0018, 0x3_0000)));
    assert!(fake.writes.contains(&(RECORDS + 24, FAULT_PENDING)));
    assert!(
        fake.writes
            .contains(&(FAULT_STATUS, u64::from(FAULT_CLEAR)))
    );
}

#[test]
fn only_a_blocked_interrupt_is_reported_at_the_interrupt_address() {
    for reason in 0..=0xff_u64 {
        let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
        let mut iommu = Iommu::new(&mut fake).unwrap();
        fake.registers
            .insert(FAULT_STATUS, u64::from(PRIMARY_FAULT) | 1 << 8);
        fake.registers.insert(RECORDS + 16, 0xff00 << 48 | 0x3_0000);
        fake.registers
            .insert(RECORDS + 24, FAULT_PENDING | reason << 32 | 0x18);
        let interrupt = (0x20..0x30).contains(&reason);
        let (_, at) = iommu.fault(&mut fake).unwrap();
        assert_eq!(at == INTERRUPT_REQUESTS, interrupt, "{reason:#x}");
    }
}

#[test]
fn unsupported_hardware_missing_memory_and_hangs_are_errors() {
    assert_eq!(
        Iommu::new(&mut Fake::new(0, 0)).map(|_| ()),
        Err(Error::Unsupported)
    );
    let mut fake = Fake::new(CAPABILITIES | CACHING_MODE, 0x10 << 8);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    assert!(fake.flushed > 0);
    assert_eq!(
        iommu.map(&mut fake, 0x0018, 0, 0, 512 * 20),
        Err(Error::NoMemory)
    );
    fake.stuck = true;
    assert_eq!(iommu.enable(&mut fake), Err(Error::Timeout));
}

#[test]
fn three_level_units_get_narrower_domains() {
    let mut fake = Fake::new(THREE_LEVELS | 0x22 << 24, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu
        .map(&mut fake, 0x0018, 0x7f_ffff_f000, 0x5000, 1)
        .unwrap();
    assert_eq!(
        iommu.map(&mut fake, 0x0018, 0x80_0000_0000, 0x5000, 1),
        Err(Error::Unsupported)
    );
    assert_eq!(
        fake.walk(iommu.root, 0x0018, 0x7f_ffff_f000, 3),
        Some(0x5000)
    );
    let context = fake.entry(iommu.root, 0) & ADDRESS;
    assert_eq!(fake.entry(context, 2 * 0x18 + 1) & 7, 1);
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.freed.len(), 3);
}

#[test]
fn domain_ids_stop_at_the_unit_limit() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    fake.frames = 64;
    let mut iommu = Iommu::new(&mut fake).unwrap();
    for source in 1..16 {
        iommu.attach(&mut fake, source).unwrap();
    }
    assert_eq!(iommu.attach(&mut fake, 16), Err(Error::NoDomains));
    assert_eq!(iommu.attach(&mut fake, 1), Ok(()));
    assert_eq!(
        iommu.map(&mut fake, 1, 0, 0, u64::MAX / 2),
        Err(Error::Unsupported)
    );
}

const REMAPPING: u64 = 0x10 << 8 | COHERENT | HAS_QUEUE | HAS_REMAP;

#[test]
fn interrupts_are_remapped_through_the_invalidation_queue() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    assert!(iommu.can_remap(false) && !iommu.can_remap(true));
    assert_eq!(
        iommu.start_remapping(&mut fake, true),
        Err(Error::Unsupported)
    );
    iommu.start_remapping(&mut fake, false).unwrap();
    assert!(iommu.remapping());
    let status = fake.registers[&STATUS] as u32;
    assert_eq!(status & (QUEUE_ON | REMAP_ON), QUEUE_ON | REMAP_ON);
    let table = fake.registers[&REMAP_TABLE];
    assert_eq!(table & 0xfff, REMAP_ENTRIES);
    assert_eq!(iommu.remap(&mut fake, 49, 0x0018, 49, 3, true), Ok(49));
    let table = table & ADDRESS;
    assert_eq!(
        fake.entry(table, 98),
        PRESENT | LEVEL_TRIGGERED | 49 << 16 | 3 << 40
    );
    assert_eq!(fake.entry(table, 99), 0x0018 | VERIFY_SOURCE);
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    assert!(!fake.writes.iter().any(|&(at, _)| at == CONTEXT_COMMAND));
    let kinds: Vec<_> = fake.descriptors.iter().map(|low| low & 0xf).collect();
    assert_eq!(kinds, [4, 5, 4, 5, 1, 2, 5]);
    for _ in 0..200 {
        iommu.remap(&mut fake, 50, 0x0018, 50, 3, false).unwrap();
    }
    assert_eq!(iommu.start_remapping(&mut fake, false), Ok(()));
    fake.stuck = true;
    assert_eq!(
        iommu.remap(&mut fake, 50, 0x0018, 50, 3, false),
        Err(Error::Timeout)
    );
}

#[test]
fn x2apic_remapping_keeps_the_whole_destination() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING | HAS_X2APIC);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, true).unwrap();
    assert_ne!(fake.registers[&REMAP_TABLE] & X2APIC_MODE, 0);
    iommu
        .remap(&mut fake, 0, 0x0100, 48, 0x1234, false)
        .unwrap();
    let table = fake.registers[&REMAP_TABLE] & ADDRESS;
    assert_eq!(fake.entry(table, 0) >> 32, 0x1234);
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    fake.frames = 2;
    let mut iommu = Iommu::new(&mut fake).unwrap();
    assert_eq!(
        iommu.start_remapping(&mut fake, false),
        Err(Error::NoMemory)
    );
    assert_eq!(fake.tables.len(), 1);
    assert_eq!(
        iommu.remap(&mut fake, 0, 0, 48, 0, false),
        Err(Error::Unsupported)
    );
}

#[test]
fn a_retried_start_reuses_the_queue() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.start_remapping(&mut fake, false), Err(Error::Timeout));
    assert!(!iommu.remapping());
    let frames = fake.tables.len();
    fake.stuck = false;
    iommu.start_remapping(&mut fake, false).unwrap();
    assert_eq!(fake.tables.len(), frames + 1);
}

#[test]
fn bridge_aliases_share_the_device_domain_and_are_cleared_with_it() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    let (card, alias, other) = (0x0308, 0x0300, 0x0310);
    assert_eq!(iommu.alias(&mut fake, card, alias), Err(Error::Unsupported));
    iommu.attach(&mut fake, card).unwrap();
    iommu.alias(&mut fake, card, alias).unwrap();
    iommu.alias(&mut fake, card, alias).unwrap();
    iommu.alias(&mut fake, card, card).unwrap();
    iommu.map(&mut fake, card, 0x8000, 0x9000, 1).unwrap();
    let root = iommu.root;
    assert_eq!(fake.translate(root, alias, 0x8000), Some(0x9000));
    let context = fake.entry(root, 2 * 3) & ADDRESS;
    assert_eq!(fake.entry(context, 1), fake.entry(context, 2 * 8 + 1));
    assert_eq!(iommu.attach(&mut fake, alias), Err(Error::Shared));
    iommu.attach(&mut fake, other).unwrap();
    assert_eq!(iommu.alias(&mut fake, other, alias), Err(Error::Shared));
    assert_eq!(iommu.alias(&mut fake, other, card), Err(Error::Shared));
    iommu.clear(&mut fake, card).unwrap();
    assert_eq!(fake.translate(root, card, 0x8000), None);
    assert_eq!(fake.translate(root, alias, 0x8000), None);
    iommu.map(&mut fake, card, 0x8000, 0x9000, 1).unwrap();
    assert_eq!(fake.translate(root, alias, 0x8000), Some(0x9000));
}

#[test]
fn invalidations_flush_the_write_buffer_drain_dma_and_check_they_were_done() {
    let mut fake = Fake::new(
        CAPABILITIES | NEEDS_WRITE_FLUSH | DRAINS_READS | DRAINS_WRITES,
        EXTENDED_CAPABILITIES,
    );
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    let flushes = |fake: &Fake| {
        fake.writes
            .iter()
            .filter(|&&(at, value)| at == COMMAND && value as u32 & FLUSH_WRITES != 0)
            .count()
    };
    assert_eq!(flushes(&fake), 0);
    iommu.enable(&mut fake).unwrap();
    assert_eq!(flushes(&fake), 1);
    iommu.attach(&mut fake, 0x0020).unwrap();
    assert_eq!(flushes(&fake), 2);
    let iotlb = fake.writes.iter().find(|&&(at, _)| at == IOTLB).unwrap().1;
    assert_eq!(iotlb & DRAIN, DRAIN);
}

#[test]
fn an_invalidation_the_unit_did_not_perform_is_an_error() {
    for register in [CONTEXT_COMMAND, IOTLB] {
        let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
        let mut iommu = Iommu::new(&mut fake).unwrap();
        fake.refused = Some(register);
        assert_eq!(iommu.enable(&mut fake), Err(Error::Unsupported));
    }
}

#[test]
fn queued_invalidations_drain_only_what_the_unit_can() {
    let mut fake = Fake::new(CAPABILITIES | DRAINS_WRITES, REMAPPING);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, false).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    let iotlb = fake
        .descriptors
        .iter()
        .find(|&&low| low & 0xf == 2)
        .unwrap();
    assert_eq!(iotlb & 0xc0, QUEUE_DRAIN_WRITES);
}

#[test]
fn a_domain_that_cannot_be_cleared_keeps_its_tables() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x8000, 1).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.clear(&mut fake, 0x0018), Err(Error::Timeout));
    assert!(fake.freed.is_empty());
    fake.stuck = false;
    fake.frames = fake.tables.len();
    assert_eq!(iommu.clear(&mut fake, 0x0018), Err(Error::NoMemory));
    assert!(fake.freed.is_empty());
}

#[test]
fn context_entries_accept_untranslated_requests_only() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.alias(&mut fake, 0x0018, 0x0010).unwrap();
    let context = fake.entry(iommu.root, 0) & ADDRESS;
    let translation_type = 0b11 << 2;
    for function in [0x10, 0x18] {
        assert_eq!(fake.entry(context, 2 * function) & translation_type, 0);
    }
    iommu.clear(&mut fake, 0x0018).unwrap();
    for function in [0x10, 0x18] {
        assert_eq!(fake.entry(context, 2 * function) & translation_type, 0);
    }
}

#[test]
fn an_enabled_unit_blocks_devices_until_they_are_attached() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    assert_eq!(fake.registers[&ROOT], iommu.root);
    assert!(fake.table(iommu.root).iter().all(|&entry| entry == 0));
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x8000, 1).unwrap();
    assert_eq!(fake.translate(iommu.root, 0x0018, 0x8000), Some(0x8000));
    let context = fake.entry(iommu.root, 0) & ADDRESS;
    assert_eq!(fake.entry(context, 2 * 0x20), 0);
    assert_eq!(fake.entry(iommu.root, 2), 0);
}

#[test]
fn translation_left_on_by_the_firmware_is_never_turned_off() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    fake.registers.insert(STATUS, u64::from(TRANSLATE));
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    let commands = fake.writes.iter().filter(|&&(offset, _)| offset == COMMAND);
    assert!(commands.clone().count() >= 2);
    assert!(
        commands
            .into_iter()
            .all(|&(_, value)| value & u64::from(TRANSLATE) != 0)
    );
}

#[test]
fn protected_memory_is_released_only_behind_the_unit_own_tables() {
    let protected = 1 << 31;
    let mut fake = Fake::new(CAPABILITIES | PROTECTED_REGIONS, EXTENDED_CAPABILITIES);
    fake.registers.insert(PROTECTED_MEMORY, protected);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.enable(&mut fake), Err(Error::Timeout));
    assert_eq!(fake.registers[&PROTECTED_MEMORY], protected);
    fake.stuck = false;
    iommu.enable(&mut fake).unwrap();
    assert_eq!(fake.registers[&PROTECTED_MEMORY], 0);
    let released = fake
        .writes
        .iter()
        .position(|&(offset, _)| offset == PROTECTED_MEMORY);
    let translating = fake
        .writes
        .iter()
        .position(|&(offset, value)| offset == COMMAND && value & u64::from(TRANSLATE) != 0);
    assert!(translating < released);
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    Iommu::new(&mut fake).unwrap().enable(&mut fake).unwrap();
    assert!(
        !fake
            .writes
            .iter()
            .any(|&(offset, _)| offset == PROTECTED_MEMORY)
    );
}

#[test]
fn tables_built_before_the_unit_is_enabled_leave_its_registers_alone() {
    let mut fake = Fake::new(
        CAPABILITIES | CACHING_MODE | NEEDS_WRITE_FLUSH,
        EXTENDED_CAPABILITIES,
    );
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.alias(&mut fake, 0x0018, 0x0100).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x8000, 1).unwrap();
    assert_eq!(fake.writes, []);
}

#[test]
fn a_queue_the_firmware_left_on_is_emptied_and_stopped_before_the_unit_is_taken() {
    let queued = |fake: &Fake| fake.registers[&STATUS] as u32 & QUEUE_ON != 0;
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    fake.registers
        .insert(STATUS, u64::from(TRANSLATE | QUEUE_ON));
    fake.registers.insert(QUEUE_TAIL, 2 << 4);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    assert_eq!(iommu.enable(&mut fake), Err(Error::Timeout));
    assert!(queued(&fake) && !fake.registers.contains_key(&ROOT));
    fake.registers.insert(QUEUE_HEAD, 2 << 4);
    iommu.enable(&mut fake).unwrap();
    assert!(!queued(&fake));
    assert_eq!(fake.registers[&STATUS] as u32 & TRANSLATE, TRANSLATE);
    assert_eq!(fake.registers[&ROOT], iommu.root);

    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    fake.registers.insert(STATUS, u64::from(QUEUE_ON));
    fake.registers.insert(QUEUE_ADDRESS, 0x9000);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, false).unwrap();
    let stopped = fake
        .writes
        .iter()
        .position(|&(at, value)| at == COMMAND && value as u32 & QUEUE_ON == 0);
    let moved = fake.writes.iter().position(|&(at, _)| at == QUEUE_ADDRESS);
    assert!(stopped.is_some() && stopped < moved);
}

#[test]
fn only_test_and_no_iommu_mode_give_dma_without_an_iommu_and_only_test_mode_past_one() {
    use DmaRules::{Relaxed, Strict, WithoutIommu};
    for rules in [Strict, WithoutIommu, Relaxed] {
        assert_eq!(rules.allow(false, false, false), rules != Strict);
        assert!(rules.allow(true, true, true));
        assert!(!rules.allow(true, true, false));
        assert_eq!(rules.allow(true, false, true), rules == Relaxed);
    }
    assert_eq!(Strict.without_iommu(), WithoutIommu);
    assert_eq!(Relaxed.without_iommu(), Relaxed);
}

#[test]
fn a_fault_index_past_the_units_records_touches_no_other_register() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    fake.registers
        .insert(FAULT_STATUS, u64::from(PRIMARY_FAULT) | 0xff << 8);
    assert_eq!(iommu.fault(&mut fake), None);
    let records = RECORDS..RECORDS + 2 * 16;
    assert!(
        fake.writes
            .iter()
            .all(|(at, _)| *at == FAULT_STATUS || records.contains(at))
    );
}

#[test]
fn registers_span_the_iotlb_and_every_fault_record() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    assert_eq!(Iommu::register_bytes(&mut fake), 4096);
    let iotlb_on_third_page = 0x200 << 8;
    let mut fake = Fake::new(CAPABILITIES, iotlb_on_third_page);
    assert_eq!(Iommu::register_bytes(&mut fake), 3 * 4096);
    let records_past_the_first_page = 0x0f0 << 24 | 0x1f << 40;
    let mut fake = Fake::new(records_past_the_first_page, 0);
    assert_eq!(Iommu::register_bytes(&mut fake), 2 * 4096);
}

#[test]
fn the_span_comes_from_the_values_the_driver_keeps() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let measured = Iommu::register_bytes(&mut fake);
    let records_on_the_fifth_page = 0x3ff << 24 | 0xff << 40;
    fake.registers
        .insert(CAPABILITY, CAPABILITIES | records_on_the_fifth_page);
    let iommu = Iommu::new(&mut fake).unwrap();
    assert_eq!(measured, 4096);
    assert_eq!(iommu.span(), 5 * 4096);
}

/// The values of the command writes, in order.
fn commands(fake: &Fake) -> Vec<u32> {
    fake.writes
        .iter()
        .filter(|(offset, _)| *offset == COMMAND)
        .map(|&(_, value)| value as u32)
        .collect()
}

#[test]
fn turning_remapping_on_turns_off_the_firmware_s_compatibility_format_interrupts() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    fake.registers
        .insert(STATUS, u64::from(COMPATIBILITY_FORMAT));
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, false).unwrap();
    assert!(iommu.remapping());
    assert_eq!(fake.registers[&REMAP_TABLE] & X2APIC_MODE, 0);
    let status = fake.registers[&STATUS] as u32;
    assert_eq!(status & (REMAP_ON | COMPATIBILITY_FORMAT), REMAP_ON);
    let commands = commands(&fake);
    let [.., enable, last] = commands[..] else {
        panic!("{commands:x?}");
    };
    assert_eq!(enable ^ last, COMPATIBILITY_FORMAT, "a write of its own");
}

#[test]
fn compatibility_format_interrupts_already_off_cost_no_command_write() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, false).unwrap();
    let commands = commands(&fake);
    assert_eq!(commands.last().copied(), Some(QUEUE_ON | REMAP_ON));
    assert!(
        commands.windows(2).all(|pair| pair[0] != pair[1]),
        "{commands:x?}"
    );
}

#[test]
fn a_unit_that_keeps_compatibility_format_interrupts_on_does_not_count_as_remapping() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    fake.pinned = COMPATIBILITY_FORMAT;
    let mut iommu = Iommu::new(&mut fake).unwrap();
    assert_eq!(iommu.start_remapping(&mut fake, false), Err(Error::Timeout));
    assert!(!iommu.remapping());
    assert_eq!(fake.registers[&STATUS] as u32 & REMAP_ON, 0);
    let table = fake.registers[&REMAP_TABLE] & ADDRESS;
    assert!(fake.freed.contains(&table), "the table is freed");
}

#[test]
fn a_table_the_unit_may_still_read_is_never_freed() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    fake.pinned = COMPATIBILITY_FORMAT | REMAP_ON;
    let mut iommu = Iommu::new(&mut fake).unwrap();
    assert_eq!(iommu.start_remapping(&mut fake, false), Err(Error::Timeout));
    assert!(!iommu.remapping());
    let table = fake.registers[&REMAP_TABLE] & ADDRESS;
    assert!(!fake.freed.contains(&table));
}

#[test]
fn compatibility_format_interrupts_are_left_alone_in_x2apic_mode() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING | HAS_X2APIC);
    fake.pinned = COMPATIBILITY_FORMAT;
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, true).unwrap();
    assert!(iommu.remapping());
}

#[test]
fn mapping_over_a_page_drops_its_old_translation_and_only_then() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    let disk = 0x0018;
    iommu.attach(&mut fake, disk).unwrap();
    iommu.enable(&mut fake).unwrap();
    let invalidations = |fake: &Fake| fake.writes.iter().filter(|&&(at, _)| at == IOTLB).count();
    let before = invalidations(&fake);
    iommu.map(&mut fake, disk, 0x5000, 0x9000, 1).unwrap();
    iommu.map(&mut fake, disk, 0x5000, 0x9000, 1).unwrap();
    assert_eq!(invalidations(&fake), before);
    iommu.map(&mut fake, disk, 0x5000, 0xa000, 1).unwrap();
    assert_eq!(invalidations(&fake), before + 1);
    assert_eq!(fake.translate(iommu.root, disk, 0x5000), Some(0xa000));
}

#[test]
fn only_whole_frames_a_page_entry_can_name_are_mapped() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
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

/// The other tests use these by name, so they would not notice a wrong one.
#[test]
fn the_bits_of_the_registers_are_those_of_the_specification() {
    assert_eq!([THREE_LEVELS, FOUR_LEVELS], [0x200, 0x400]);
    assert_eq!([CACHING_MODE, PROTECTED_REGIONS], [0x80, 0x60]);
    assert_eq!([NEEDS_WRITE_FLUSH, LARGE_PAGES], [0x10, 0x4_0000_0000]);
    assert_eq!([DRAINS_WRITES, DRAINS_READS], [0x40 << 48, 0x80 << 48]);
    assert_eq!([HAS_QUEUE, HAS_REMAP, HAS_X2APIC], [0x2, 0x8, 0x10]);
    assert_eq!([X2APIC_MODE, INVALIDATE], [0x800, 0x80 << 56]);
    assert_eq!([CONTEXT_GLOBAL, CONTEXT_DONE], [0x20 << 56, 0x18 << 56]);
    assert_eq!([IOTLB_GLOBAL, IOTLB_DONE], [0x10 << 56, 0x06 << 56]);
    assert_eq!([TRANSLATE, SET_ROOT], [0x8000_0000, 0x4000_0000]);
    assert_eq!([FLUSH_WRITES, QUEUE_ON], [0x0800_0000, 0x0400_0000]);
    assert_eq!([REMAP_ON, SET_REMAP_TABLE], [0x0200_0000, 0x0100_0000]);
    assert_eq!([COMPATIBILITY_FORMAT, PRIMARY_FAULT], [0x0080_0000, 0x2]);
    assert_eq!([CONTEXT_DESCRIPTOR, IOTLB_DESCRIPTOR], [0x11, 0x12]);
    assert_eq!(
        [ENTRY_CACHE_DESCRIPTOR, WAIT_DESCRIPTOR],
        [4, 0x1_0000_0025]
    );
    assert_eq!([ONE_SHOT, FAULT_CLEAR], [0x96ff_ffff, 0x7f]);
    assert_eq!([FAULT_PENDING, REMAP_ENTRIES], [0x80 << 56, 7]);
}

#[test]
fn the_registers_are_where_the_specification_puts_them() {
    assert_eq!(
        [CAPABILITY, EXTENDED, COMMAND, STATUS],
        [0x8, 0x10, 0x18, 0x1c]
    );
    assert_eq!([ROOT, CONTEXT_COMMAND, FAULT_STATUS], [0x20, 0x28, 0x34]);
    assert_eq!([PROTECTED_MEMORY, REMAP_TABLE], [0x64, 0xb8]);
    assert_eq!([QUEUE_HEAD, QUEUE_TAIL, QUEUE_ADDRESS], [0x80, 0x88, 0x90]);
}

#[test]
fn a_unit_says_whether_it_was_found_translating() {
    for status in [0, TRANSLATE, !TRANSLATE] {
        let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
        fake.registers.insert(STATUS, status.into());
        let found = Iommu::new(&mut fake).unwrap().found_translating();
        assert_eq!(found, status == TRANSLATE, "{status:#x}");
    }
}

#[test]
fn a_unit_without_a_fault_reports_none_whatever_its_records_hold() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    fake.registers.insert(RECORDS + 8, FAULT_PENDING | 0x18);
    for status in [0, 1, u64::from(!PRIMARY_FAULT & 0xff)] {
        fake.registers.insert(FAULT_STATUS, status);
        assert_eq!(iommu.fault(&mut fake), None, "{status:#x}");
    }
    assert_eq!(fake.writes, []);
}

#[test]
fn a_command_keeps_what_is_on_and_repeats_nothing_done_once() {
    let once = SET_ROOT | SET_REMAP_TABLE | FLUSH_WRITES;
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    fake.pinned = once;
    let found = TRANSLATE | QUEUE_ON | once;
    fake.registers.insert(STATUS, found.into());
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    let expected = [TRANSLATE, TRANSLATE | SET_ROOT, TRANSLATE];
    assert_eq!(commands(&fake), expected);
}

#[test]
fn a_unit_that_does_not_take_a_command_is_not_on() {
    for missing in [SET_ROOT, TRANSLATE] {
        let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
        fake.missing = missing;
        let mut iommu = Iommu::new(&mut fake).unwrap();
        assert_eq!(iommu.enable(&mut fake), Err(Error::Timeout));
        assert!(!iommu.enabled());
    }
}

#[test]
fn a_unit_without_a_write_buffer_is_not_told_to_flush_it() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    assert_eq!(commands(&fake), [SET_ROOT, TRANSLATE]);
}

#[test]
fn the_queue_reaches_memory_before_its_tail_only_if_the_unit_needs_it() {
    for (extended, flushes) in [(REMAPPING, false), (REMAPPING & !COHERENT, true)] {
        let mut fake = Fake::new(CAPABILITIES, extended);
        let mut iommu = Iommu::new(&mut fake).unwrap();
        iommu.start_remapping(&mut fake, false).unwrap();
        let queue = iommu.queue.as_ref().unwrap();
        let flushed = [(FLUSH, queue.frame), (FLUSH, queue.status)];
        fake.writes.clear();
        iommu.submit(&mut fake, &[ENTRY_CACHE_DESCRIPTOR]).unwrap();
        let (tail, before) = fake.writes.split_last().unwrap();
        assert_eq!(tail.0, QUEUE_TAIL);
        let flushed = if flushes { &flushed[..] } else { &[] };
        assert_eq!(before, flushed);
    }
}

#[test]
fn a_queued_invalidation_drains_reads_too() {
    let mut fake = Fake::new(CAPABILITIES | DRAINS_READS | DRAINS_WRITES, REMAPPING);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, false).unwrap();
    iommu.enable(&mut fake).unwrap();
    assert!(fake.descriptors.contains(&0xd2));
}
