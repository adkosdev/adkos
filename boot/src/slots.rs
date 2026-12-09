use core::fmt::Write;

use adkos_gpt::installed::Mode;
use adkos_gpt::{BLOCK, DATA, Disk, Slot, TABLE_BUFFER, Table};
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
) -> Result<Option<(Image, u64)>, BootError> {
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
    let data = table.of_kind(DATA).next();
    let mode = data.map_or(Some(Mode::Strict), |(_, data)| {
        Mode::from_attributes(data.attributes)
    });
    let place = (data.is_none(), mode.ok_or(BootError::ModeUnknown)?);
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
        let result = read(firmware, &mut disk, &table, index, slot.successful, place)
            .and_then(|image| check(firmware, list, &image, kept).map(|floor| (image, floor)));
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

/// Reads the base slot at `index` in `table`, on a disk whose data
/// partition is missing or not and names the mode, as the last argument
/// gives.
fn read(
    firmware: &Firmware,
    disk: &mut impl Disk,
    table: &Table<'_>,
    index: usize,
    confirmed: bool,
    (without_data, mode): (bool, Mode),
) -> Result<Image, BootError> {
    let partition = table.partition(index).ok_or(BootError::SlotTable)?;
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
    let total = loader_at.checked_add(loader).ok_or(BootError::SlotImage)?;
    let capacity = partition
        .last
        .checked_sub(partition.first)
        .and_then(|blocks| blocks.checked_add(1))
        .ok_or(BootError::SlotImage)?
        .saturating_mul(BLOCK as u64);
    if u64::try_from(total).map_or(true, |total| total > capacity) {
        return Err(BootError::SlotImage);
    }
    let image = firmware.allocate_pages(total.div_ceil(PAGE_SIZE))?;
    let blocks = total
        .checked_next_multiple_of(BLOCK)
        .and_then(|end| image.get_mut(..end))
        .ok_or(BootError::SlotImage)?;
    if !disk.read(partition.first, blocks) {
        return Err(BootError::SlotImage);
    }
    let image: &'static [u8] = image;
    let part = |start: usize, len: usize| {
        image
            .get(start..)
            .and_then(|rest| rest.get(..len))
            .ok_or(BootError::SlotImage)
    };
    Ok(Image {
        kernel: part(KERNEL_AT, kernel)?,
        initrd: part(initrd_at, initrd)?,
        loader: part(loader_at, loader)?,
        release: image
            .get(32..)
            .and_then(<[u8]>::first_chunk)
            .ok_or(BootError::SlotImage)?,
        signature: image
            .get(SIGNATURE_AT..)
            .and_then(<[u8]>::first_chunk)
            .ok_or(BootError::SlotImage)?,
        confirmed,
        token: partition.token(),
        without_data,
        mode,
    })
}
