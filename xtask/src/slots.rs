use std::fs;
use std::os::unix::fs::FileExt;
use std::path::Path;

use adkos_gpt::{BLOCK, DATA, Disk, ESP, Layout, SLOT, STAGING, Slot, TABLE_BUFFER, Table};

use crate::Result;
use crate::build::{INITRD_PATH, KERNEL_PATH, RELEASE_PATH, SIGNATURE_PATH};

const MAGIC: &[u8; 16] = b"adkos-slot-1\0\0\0\0";
const KERNEL_AT: usize = 4096;
const ENTRIES: usize = 128;
const ALIGN: u64 = 2048;
/// The staging partition's size: 4 MiB.
const STAGING_BLOCKS: u64 = 8192;

pub fn image(esp: &Path) -> Result<Vec<u8>> {
    let kernel = fs::read(esp.join(KERNEL_PATH))?;
    let initrd = fs::read(esp.join(INITRD_PATH)).unwrap_or_default();
    let mut image = vec![0; KERNEL_AT];
    image[..16].copy_from_slice(MAGIC);
    image[16..24].copy_from_slice(&u64::try_from(kernel.len())?.to_le_bytes());
    image[24..32].copy_from_slice(&u64::try_from(initrd.len())?.to_le_bytes());
    image[32..48].copy_from_slice(&fs::read(esp.join(RELEASE_PATH))?);
    let signature = fs::read(esp.join(SIGNATURE_PATH))?;
    image[BLOCK..BLOCK + signature.len()].copy_from_slice(&signature);
    image.extend_from_slice(&kernel);
    image.resize(image.len().next_multiple_of(BLOCK), 0);
    image.extend_from_slice(&initrd);
    image.resize(image.len().next_multiple_of(BLOCK), 0);
    Ok(image)
}

pub struct File(Vec<[u8; BLOCK]>);

impl Disk for File {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        let Ok(start) = usize::try_from(block) else {
            return false;
        };
        let Some(blocks) = self.0.get(start..start + data.len().div_ceil(BLOCK)) else {
            return false;
        };
        for (chunk, stored) in data.chunks_mut(BLOCK).zip(blocks) {
            chunk.copy_from_slice(&stored[..chunk.len()]);
        }
        true
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        let Ok(start) = usize::try_from(block) else {
            return false;
        };
        let Some(blocks) = self.0.get_mut(start..start + data.len().div_ceil(BLOCK)) else {
            return false;
        };
        for (chunk, stored) in data.chunks(BLOCK).zip(blocks) {
            stored[..chunk.len()].copy_from_slice(chunk);
        }
        true
    }

    fn last_block(&self) -> u64 {
        self.0.len() as u64 - 1
    }
}

pub fn write_disk(path: &Path, slots: &[(&[u8], Slot)]) -> Result {
    let size = slots
        .iter()
        .map(|(image, _)| image.len())
        .max()
        .unwrap_or(0)
        .div_ceil(BLOCK) as u64;
    let span = (size + ALIGN).next_multiple_of(ALIGN);
    let blocks = ALIGN + span * slots.len() as u64 + 64;
    let mut disk = File(vec![[0; BLOCK]; usize::try_from(blocks)?]);
    let mut entries = vec![0; ENTRIES * 128];
    for (index, (image, slot)) in slots.iter().enumerate() {
        let first = ALIGN + span * index as u64;
        let mut unique = [0; 16];
        unique[0] = u8::try_from(index)? + 1;
        unique[1..6].copy_from_slice(b"adkos");
        adkos_gpt::entry(
            &mut entries,
            index,
            SLOT,
            unique,
            (first, first + span - 1),
            slot.attributes(0),
        )
        .ok_or("too many slots")?;
        if !disk.write(first, image) {
            return Err("slot image does not fit".into());
        }
    }
    seal_disk(&mut disk, &entries, *b"adkos-slot-disk\0")?;
    fs::write(path, disk.0.concat())?;
    Ok(())
}

/// Writes an installed disk ([installer](../../docs/installer.md)): the EFI
/// system partition with the FAT32 image of `esp`, base slot A holding the
/// base built in `esp` and confirmed, an empty slot B, an empty staging
/// partition, and the data partition holding `volume`. Slots are as large as
/// the base, not the 256 MiB the installer gives them, to keep test disks
/// small; the file is sparse.
pub fn write_installed_disk(path: &Path, esp: &Path, volume: &[u8]) -> Result {
    let base = image(esp)?;
    let slot_blocks = blocks(&base).next_multiple_of(ALIGN);
    let confirmed = Slot {
        priority: 1,
        tries: 0,
        successful: true,
        trying: false,
    };
    let partitions = [
        (ESP, u64::from(crate::fat::SECTORS), 0),
        (SLOT, slot_blocks, confirmed.attributes(0)),
        (SLOT, slot_blocks, 0),
        (STAGING, STAGING_BLOCKS, 0),
        (DATA, blocks(volume), 0),
    ];
    let mut entries = vec![0; ENTRIES * 128];
    let mut starts = Vec::new();
    let mut first = ALIGN;
    for (index, (kind, size, attributes)) in partitions.into_iter().enumerate() {
        if size == 0 {
            return Err("an installed disk partition is empty".into());
        }
        let mut unique = *b"adkos-partition-";
        unique[15] = b'0' + u8::try_from(index)?;
        adkos_gpt::entry(
            &mut entries,
            index,
            kind,
            unique,
            (first, first + size - 1),
            attributes,
        )
        .ok_or("cannot add a partition")?;
        starts.push(first);
        first = (first + size).next_multiple_of(ALIGN);
    }
    let mut disk = Sparse::create(path, first + 64)?;
    let esp_image = crate::fat::image(esp, u32::try_from(starts[0])?)?;
    disk.fill(starts[0], &esp_image)?;
    disk.fill(starts[1], &base)?;
    disk.fill(starts[4], volume)?;
    seal_disk(&mut disk, &entries, *b"adkos-installed\0")
}

/// Writes the ESP image and the base built in `esp` again into the
/// installed disk at `path`, keeping its slot states, staging and data, so
/// that a kept disk boots what `esp` holds now, as a machine with the ESP
/// drive did.
pub fn refresh_installed_disk(path: &Path, esp: &Path) -> Result {
    let mut disk = Sparse::open(path)?;
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid installed disk")?;
    let esp_partition = table.sole(ESP).ok_or("no ESP")?;
    let (_, slot) = table.slots().next().ok_or("no base slot")?;
    let base = image(esp)?;
    if blocks(&base) > slot.last - slot.first + 1 {
        return Err("the base outgrew its slot".into());
    }
    let esp_image = crate::fat::image(esp, u32::try_from(esp_partition.first)?)?;
    if !(disk.write(esp_partition.first, &esp_image) && disk.write(slot.first, &base)) {
        return Err("cannot write the installed disk".into());
    }
    Ok(())
}

/// The bytes of the data partition of the installed disk at `path`.
pub fn data_partition(path: &Path) -> Result<Vec<u8>> {
    let mut disk = Sparse::open(path)?;
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid installed disk")?;
    let data = table.sole(DATA).ok_or("no data partition")?;
    let mut bytes = vec![0; usize::try_from(data.last - data.first + 1)? * BLOCK];
    if !disk.read(data.first, &mut bytes) {
        return Err("cannot read the data partition".into());
    }
    Ok(bytes)
}

fn blocks(data: &[u8]) -> u64 {
    data.len().div_ceil(BLOCK) as u64
}

/// A disk image file written in place, so blocks never written stay holes.
struct Sparse {
    file: fs::File,
    blocks: u64,
}

impl Sparse {
    fn open(path: &Path) -> Result<Self> {
        let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
        let blocks = file.metadata()?.len() / BLOCK as u64;
        Ok(Self { file, blocks })
    }

    fn create(path: &Path, blocks: u64) -> Result<Self> {
        let file = fs::File::create(path)?;
        file.set_len(blocks * BLOCK as u64)?;
        Ok(Self { file, blocks })
    }

    /// Writes `data` from `block` on a new disk, skipping pages of zeros.
    fn fill(&mut self, block: u64, data: &[u8]) -> Result {
        const PAGE: usize = 4096;
        if block + blocks(data) > self.blocks {
            return Err("data does not fit the disk".into());
        }
        for (index, page) in data.chunks(PAGE).enumerate() {
            if page.iter().any(|&byte| byte != 0) {
                let at = block * BLOCK as u64 + u64::try_from(index * PAGE)?;
                self.file.write_all_at(page, at)?;
            }
        }
        Ok(())
    }

    fn range(&self, block: u64, len: usize) -> Option<u64> {
        let end = block.checked_add(len.div_ceil(BLOCK) as u64)?;
        (end <= self.blocks).then_some(block * BLOCK as u64)
    }
}

impl Disk for Sparse {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        self.range(block, data.len())
            .is_some_and(|at| self.file.read_exact_at(data, at).is_ok())
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        self.range(block, data.len())
            .is_some_and(|at| self.file.write_all_at(data, at).is_ok())
    }

    fn last_block(&self) -> u64 {
        self.blocks - 1
    }
}

/// Writes both copies of the GPT holding `entries`, and the protective MBR.
fn seal_disk(disk: &mut impl Disk, entries: &[u8], guid: [u8; 16]) -> Result {
    let last = disk.last_block();
    let tables = entries.len().div_ceil(BLOCK) as u64;
    for (current, alternate, at) in [(1, last, 2), (last, 1, last - tables)] {
        let layout = Layout {
            current,
            alternate,
            first_usable: 2 + tables,
            last_usable: last - tables - 1,
            entries: at,
            disk: guid,
        };
        let mut header = [0; BLOCK];
        adkos_gpt::seal(&layout, &mut header, entries).ok_or("cannot seal the table")?;
        if !(disk.write(current, &header) && disk.write(at, entries)) {
            return Err("table does not fit".into());
        }
    }
    let mut mbr = [0; BLOCK];
    mbr[446 + 4] = 0xee;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16]
        .copy_from_slice(&u32::try_from(last.min(u64::from(u32::MAX)))?.to_le_bytes());
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    if !disk.write(0, &mbr) {
        return Err("cannot write the protective MBR".into());
    }
    Ok(())
}

pub fn states(path: &Path) -> Result<Vec<Slot>> {
    let bytes = fs::read(path)?;
    let mut disk = File(
        bytes
            .chunks_exact(BLOCK)
            .map(|chunk| chunk.try_into().unwrap_or([0; BLOCK]))
            .collect(),
    );
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid slot table")?;
    Ok(table
        .slots()
        .map(|(_, partition)| Slot::from_attributes(partition.attributes))
        .collect())
}

pub fn set(path: &Path, index: usize, slot: Slot) -> Result {
    let bytes = fs::read(path)?;
    let mut disk = File(
        bytes
            .chunks_exact(BLOCK)
            .map(|chunk| chunk.try_into().unwrap_or([0; BLOCK]))
            .collect(),
    );
    let mut buffer = vec![0; TABLE_BUFFER];
    let mut table = Table::load(&mut disk, &mut buffer).ok_or("invalid slot table")?;
    let partition = table.partition(index).ok_or("no such slot")?;
    if !table.set(&mut disk, index, slot.attributes(partition.attributes)) {
        return Err("cannot write the slot table".into());
    }
    fs::write(path, disk.0.concat())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use adkos_gpt::Partition;

    #[test]
    fn an_installed_disk_holds_each_partition_once() -> Result {
        let root = std::env::temp_dir().join(format!("adkos-installed-{}", std::process::id()));
        let esp = root.join("esp");
        fs::create_dir_all(esp.join("adkos"))?;
        for (path, bytes) in [
            (KERNEL_PATH, &b"kernel"[..]),
            (INITRD_PATH, b"initrd"),
            (RELEASE_PATH, &[1; 16]),
            (SIGNATURE_PATH, b"signature"),
        ] {
            fs::write(esp.join(path), bytes)?;
        }
        let volume = vec![7; 3 * BLOCK];
        let path = root.join("disk.img");
        let written = write_installed_disk(&path, &esp, &volume);
        let bytes = fs::read(&path);
        let empty = write_installed_disk(&path, &esp, &[]);
        fs::remove_dir_all(&root)?;
        written?;
        let bytes = bytes?;
        assert!(empty.is_err());
        let mut disk = File(
            bytes
                .chunks_exact(BLOCK)
                .map(|chunk| chunk.try_into().unwrap_or([0; BLOCK]))
                .collect(),
        );
        let mut buffer = vec![0; TABLE_BUFFER];
        let table = Table::load(&mut disk, &mut buffer).ok_or("invalid table")?;
        for kind in [ESP, STAGING, DATA] {
            table.sole(kind).ok_or("a partition is missing")?;
        }
        let esp_start = usize::try_from(table.sole(ESP).ok_or("no ESP")?.first)? * BLOCK;
        assert_eq!(&bytes[esp_start + 82..esp_start + 90], b"FAT32   ");
        let slots: Vec<Partition> = table.slots().map(|(_, slot)| slot).collect();
        assert_eq!(slots.len(), 2);
        assert!(Slot::from_attributes(slots[0].attributes).successful);
        assert_eq!(slots[1].attributes, 0);
        let slot_start = usize::try_from(slots[0].first)? * BLOCK;
        assert_eq!(&bytes[slot_start..slot_start + 16], MAGIC);
        let data = usize::try_from(table.sole(DATA).ok_or("no data")?.first)? * BLOCK;
        assert_eq!(bytes[data..data + volume.len()], volume);
        Ok(())
    }
}
