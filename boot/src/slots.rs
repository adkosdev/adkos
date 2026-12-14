//! Attack: pending COB-4, fuzz the boot handoff and the release index

use core::fmt::Write;
use core::ops::Range;

use adkos_gpt::installed::{self, Data};
use adkos_gpt::{BLOCK, Disk, Slot, TABLE_BUFFER, Table};
use adkos_keys::List;

use crate::uefi::{Firmware, PAGE_SIZE};
use crate::{BootError, Console, Image, check};

const MAGIC: &[u8; 16] = b"adkos-slot-2\0\0\0\0";
const SIGNATURE_AT: usize = BLOCK;
const KERNEL_AT: usize = PAGE_SIZE;
const MAX_SLOTS: usize = 4;

/// Says why the boot disk gives no base slots, so the ESP files boot.
fn without_slots(firmware: &Firmware, reason: &str) {
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: no base slots on the boot disk ({reason})"
    );
}

/// The image of the base slot to boot, checked against `list` and the
/// floor `kept` in the TPM, and the floor in force; `None` without slots.
pub fn boot(
    firmware: &Firmware,
    list: &List<'_>,
    kept: u64,
) -> Result<Option<(Image<'static>, u64)>, BootError> {
    let buffer = firmware.allocate_pages(TABLE_BUFFER / PAGE_SIZE)?;
    let Some(mut disk) = firmware.boot_disk() else {
        without_slots(firmware, "no whole disk of 512-byte blocks found");
        return Ok(None);
    };
    let Some(mut table) = Table::load(&mut disk, buffer) else {
        without_slots(firmware, "no valid partition table");
        return Ok(None);
    };
    if table.slots().next().is_none() {
        without_slots(firmware, "no slot partitions");
        return Ok(None);
    }
    let data = installed::data(&table).ok_or(BootError::ModeUnknown)?;
    let mut indices = [0; MAX_SLOTS];
    let mut slots = [Slot::from_attributes(0); MAX_SLOTS];
    let mut count = 0usize;
    for ((index, partition), (entry, slot)) in
        table.slots().zip(indices.iter_mut().zip(slots.iter_mut()))
    {
        *entry = index;
        *slot = Slot::from_attributes(partition.attributes);
        count = count.saturating_add(1);
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "the zip above stops count at MAX_SLOTS"
    )]
    let slots = &mut slots[..count];
    loop {
        let mut before = [Slot::from_attributes(0); MAX_SLOTS];
        for (old, slot) in before.iter_mut().zip(slots.iter()) {
            *old = *slot;
        }
        let Some(chosen) = adkos_gpt::start(slots) else {
            return Err(BootError::NoBootableSlot);
        };
        let mut recorded = true;
        for ((slot, old), &index) in slots.iter().zip(before).zip(&indices) {
            if *slot != old {
                let partition = table.partition(index).ok_or(BootError::SlotTable)?;
                recorded &= table.set(&mut disk, index, slot.attributes(partition.attributes));
            }
        }
        if !recorded {
            return Err(BootError::SlotUnrecorded);
        }
        #[expect(clippy::indexing_slicing, reason = "start returns an index into slots")]
        let (index, chosen) = (indices[chosen], &mut slots[chosen]);
        let slot = *chosen;
        let facts = Facts {
            confirmed: slot.successful,
            data,
        };
        let result = layout(&mut disk, &table, index)
            .and_then(|layout| admit(firmware, &mut disk, (list, kept), &layout, &facts));
        match result {
            Ok(chosen) => {
                let _ = writeln!(
                    Console(firmware),
                    "adkos-boot: slot {} {}",
                    index,
                    if slot.successful {
                        "confirmed"
                    } else {
                        "on trial"
                    }
                );
                let _ = writeln!(Console(firmware), "adkos-boot: tries left={}", slot.tries);
                return Ok(Some(chosen));
            }
            Err(BootError::FloorUnrecorded) => return Err(BootError::FloorUnrecorded),
            Err(error) => {
                let _ = writeln!(
                    Console(firmware),
                    "adkos-boot: slot {index} refused: {error}"
                );
                let refused = Slot {
                    priority: 0,
                    trying: false,
                    ..slot
                };
                *chosen = refused;
                if slot.successful {
                    continue;
                }
                let partition = table.partition(index).ok_or(BootError::SlotTable)?;
                if !table.set(&mut disk, index, refused.attributes(partition.attributes)) {
                    return Err(BootError::SlotUnrecorded);
                }
            }
        }
    }
}

/// What the boot needs to know of a slot besides its image.
struct Facts {
    confirmed: bool,
    /// The disk's data partition.
    data: Data,
}

/// Where a slot image lies on the disk and where its parts lie in it.
struct Layout {
    first: u64,
    len: usize,
    token: u64,
    kernel: Range<usize>,
    initrd: Range<usize>,
    loader: Range<usize>,
}

/// Reads the slot image `layout` places into pages of its own and checks it
/// against `list` and the floor `kept` in the TPM; answers it
/// with the floor in force. A refused image's pages go back to the firmware.
fn admit(
    firmware: &Firmware,
    disk: &mut impl Disk,
    (list, kept): (&List<'_>, u64),
    layout: &Layout,
    facts: &Facts,
) -> Result<(Image<'static>, u64), BootError> {
    let pages = firmware.allocate_pages(layout.len.div_ceil(PAGE_SIZE))?;
    let admitted = read_blocks(disk, layout, pages)
        .and_then(|()| image(pages, layout, facts))
        .and_then(|image| check(firmware, list, &image, kept));
    match admitted {
        Ok(floor) => {
            let pages: &'static [u8] = pages;
            Ok((image(pages, layout, facts)?, floor))
        }
        Err(error) => {
            // SAFETY: `pages` is the whole allocation above, and the image checked from it is gone.
            unsafe { firmware.free_pages(pages) };
            Err(error)
        }
    }
}

/// Reads the blocks of the slot image `layout` places into `pages`.
fn read_blocks(disk: &mut impl Disk, layout: &Layout, pages: &mut [u8]) -> Result<(), BootError> {
    let end = layout.len.checked_next_multiple_of(BLOCK);
    let blocks = end.and_then(|end| pages.get_mut(..end));
    if blocks.is_some_and(|blocks| disk.read(layout.first, blocks)) {
        Ok(())
    } else {
        Err(BootError::SlotImage)
    }
}

/// The slot image in `pages`, with its parts where `layout` places them.
fn image<'a>(pages: &'a [u8], layout: &Layout, facts: &Facts) -> Result<Image<'a>, BootError> {
    let part = |range: &Range<usize>| pages.get(range.clone()).ok_or(BootError::SlotImage);
    Ok(Image {
        kernel: part(&layout.kernel)?,
        initrd: part(&layout.initrd)?,
        loader: part(&layout.loader)?,
        release: pages
            .get(32..)
            .and_then(<[u8]>::first_chunk)
            .ok_or(BootError::SlotImage)?,
        signature: pages
            .get(SIGNATURE_AT..)
            .and_then(<[u8]>::first_chunk)
            .ok_or(BootError::SlotImage)?,
        confirmed: facts.confirmed,
        token: layout.token,
        without_data: facts.data.missing,
        mode: facts.data.mode,
    })
}

/// Where the base slot at `index` in `table` lies, from its first block.
fn layout(disk: &mut impl Disk, table: &Table<'_>, index: usize) -> Result<Layout, BootError> {
    let partition = table.partition(index).ok_or(BootError::SlotImage)?;
    let mut first = [0; BLOCK];
    if !disk.read(partition.first, &mut first) || first[..16] != *MAGIC {
        return Err(BootError::SlotImage);
    }
    let length = |at: usize| {
        first
            .get(at..)
            .and_then(<[u8]>::first_chunk)
            .map(|bytes| u64::from_le_bytes(*bytes))
            .and_then(|value| usize::try_from(value).ok())
    };
    let (kernel, initrd, loader) = (
        length(16).ok_or(BootError::SlotImage)?,
        length(24).ok_or(BootError::SlotImage)?,
        length(48).ok_or(BootError::SlotImage)?,
    );
    let after = |start: usize, len: usize| {
        len.checked_next_multiple_of(BLOCK)
            .and_then(|len| start.checked_add(len))
            .ok_or(BootError::SlotImage)
    };
    let initrd_at = after(KERNEL_AT, kernel)?;
    let loader_at = after(initrd_at, initrd)?;
    if loader == 0 {
        return Err(BootError::SlotImage);
    }
    let len = loader_at.checked_add(loader).ok_or(BootError::SlotImage)?;
    let capacity = partition
        .last
        .checked_sub(partition.first)
        .and_then(|blocks| blocks.checked_add(1))
        .ok_or(BootError::SlotImage)?
        .saturating_mul(BLOCK as u64);
    if u64::try_from(len).map_or(true, |len| len > capacity) {
        return Err(BootError::SlotImage);
    }
    Ok(Layout {
        first: partition.first,
        len,
        token: partition.token(),
        kernel: KERNEL_AT..KERNEL_AT.saturating_add(kernel),
        initrd: initrd_at..initrd_at.saturating_add(initrd),
        loader: loader_at..len,
    })
}
