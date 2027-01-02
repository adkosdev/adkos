use std::fs;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::Path;

use adkos_bytes::Fields;
use adkos_gpt::{BLOCK, Disk, ESP, Header, Partition, Slot, TABLE_BUFFER, Table, installed};
use adkos_vault::header::{COPY, Copies, read};

use crate::Result;
use crate::build::{INITRD_PATH, KERNEL_PATH, LOADER_PATH, RELEASE_PATH, SIGNATURE_PATH};

const MAGIC: &[u8; 16] = b"adkos-slot-2\0\0\0\0";
/// Up to the end of the last field of a slot's header.
const HEADER: usize = 56;
const KERNEL_AT: usize = 4096;
/// The unique GUIDs of an installed test disk's partitions, in order. The
/// two slots' GUIDs differ where their boot tokens look, so a boot from one
/// is confirmed on that one.
const INSTALLED_UNIQUE: [[u8; 16]; 5] = [
    *b"adkos-part-esp\0\0",
    *b"adkos-slota-part",
    *b"adkos-slotb-part",
    *b"adkos-part-stage",
    *b"adkos-part-data\0",
];

/// The image of a base slot (`adkos-slot-2`): a header with the lengths and
/// the release record, the signature at byte 512, then the kernel, the
/// initrd and the loader, each from a block.
pub fn image(esp: &Path) -> Result<Vec<u8>> {
    let kernel = fs::read(esp.join(KERNEL_PATH))?;
    let initrd = fs::read(esp.join(INITRD_PATH)).unwrap_or_default();
    let loader = fs::read(esp.join(LOADER_PATH))?;
    let mut image = vec![0; KERNEL_AT];
    image[..16].copy_from_slice(MAGIC);
    image[16..24].copy_from_slice(&u64::try_from(kernel.len())?.to_le_bytes());
    image[24..32].copy_from_slice(&u64::try_from(initrd.len())?.to_le_bytes());
    image[32..48].copy_from_slice(&fs::read(esp.join(RELEASE_PATH))?);
    image[48..56].copy_from_slice(&u64::try_from(loader.len())?.to_le_bytes());
    let signature = fs::read(esp.join(SIGNATURE_PATH))?;
    image[BLOCK..BLOCK + signature.len()].copy_from_slice(&signature);
    for part in [&kernel, &initrd, &loader] {
        image.extend_from_slice(part);
        image.resize(image.len().next_multiple_of(BLOCK), 0);
    }
    fits_half_a_slot(image.len())?;
    Ok(image)
}

/// The size of the slot the installer makes, in bytes.
const SLOT_BYTES: u64 = installed::SLOT_BLOCKS * BLOCK as u64;
/// Half of it.
const HALF_A_SLOT: u64 = SLOT_BYTES / 2;

/// Refuses a slot image larger than half of the slot the installer makes,
/// so a base that grows is noticed long before it no longer fits the slots
/// of machines already installed.
pub fn fits_half_a_slot(bytes: usize) -> Result {
    if u64::try_from(bytes)? > HALF_A_SLOT {
        return Err(format!(
            "the base slot image takes {} MiB, over half of a {} MiB slot; \
             see the base slots in docs/installer.md",
            bytes.div_ceil(1 << 20),
            SLOT_BYTES >> 20
        )
        .into());
    }
    Ok(())
}

/// Where the loader starts in a slot `image`.
pub fn loader_offset(image: &[u8]) -> Result<usize> {
    let [.., loader] = parts(image)?;
    Ok(loader.start)
}

/// What the loader reads of a slot `image`: the fields of its header, the
/// signature, the kernel, the initrd and the loader.
pub fn parts(image: &[u8]) -> Result<[Range<usize>; 5]> {
    let length = |at: usize| -> Result<usize> {
        let length = Fields::new(image).u64_le(at).ok_or("short slot image")?;
        Ok(usize::try_from(length)?)
    };
    let (kernel, initrd, loader) = (length(16)?, length(24)?, length(48)?);
    let initrd_at = KERNEL_AT + kernel.next_multiple_of(BLOCK);
    let loader_at = initrd_at + initrd.next_multiple_of(BLOCK);
    Ok([
        0..HEADER,
        BLOCK..BLOCK + adkos_sign::SIGNATURE,
        KERNEL_AT..KERNEL_AT + kernel,
        initrd_at..initrd_at + initrd,
        loader_at..loader_at + loader,
    ])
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

    fn flush(&mut self) -> bool {
        true
    }

    fn last_block(&self) -> u64 {
        self.0.len() as u64 - 1
    }
}

/// Writes an installed disk ([installer](../../docs/installer.md)): the EFI
/// system partition with the FAT32 image of `esp`, base slot A holding the
/// base built in `esp` and confirmed, an empty slot B, an empty staging
/// partition, and the data partition holding `volume`. Slots are as large as
/// the base, not the 1 GiB the installer gives them, to keep test disks
/// small; the file is sparse.
pub fn write_installed_disk(path: &Path, esp: &Path, volume: &[u8]) -> Result {
    write_disk(path, esp, Some(volume))
}

/// Writes an install image: the ESP and base slot A of an installed disk,
/// where they start on one, and no other partition.
pub fn write_install_image(path: &Path, esp: &Path) -> Result {
    write_disk(path, esp, None)
}

fn write_disk(path: &Path, esp: &Path, volume: Option<&[u8]>) -> Result {
    let base = image(esp)?;
    let slot_blocks = blocks(&base).next_multiple_of(installed::ALIGN);
    let sizes = [
        u64::from(crate::fat::SECTORS),
        slot_blocks,
        slot_blocks,
        installed::STAGING_BLOCKS,
        volume.map_or(0, blocks),
    ];
    let attributes = [0, installed::CONFIRMED.attributes(0), 0, 0, 0];
    let parts: [installed::Part; installed::PARTITIONS] =
        core::array::from_fn(|index| installed::Part {
            blocks: sizes[index],
            unique: INSTALLED_UNIQUE[index],
            attributes: attributes[index],
        });
    let laid_out = if volume.is_some() {
        &parts[..]
    } else {
        &parts[..2]
    };
    let mut entries = [0; installed::TABLE];
    let (starts, size) =
        installed::table(&mut entries, laid_out).ok_or("cannot lay out an installed disk")?;
    let mut disk = Sparse::create(path, size)?;
    let esp_image = crate::fat::image(esp, u32::try_from(starts[0])?)?;
    disk.fill(starts[0], &esp_image)?;
    disk.fill(starts[1], &base)?;
    if let Some(volume) = volume {
        disk.fill(starts[4], volume)?;
    }
    installed::seal(&mut disk, &entries, *b"adkos-installed\0").ok_or("cannot seal the table")?;
    Ok(())
}

/// Sets the attributes of the data partition of the installed disk at
/// `path` to `mode`, as someone with the disk in hand could.
pub fn set_mode(path: &Path, mode: installed::Mode) -> Result {
    let mut disk = Sparse::open(path)?;
    let mut buffer = vec![0; TABLE_BUFFER];
    let mut table = Table::load(&mut disk, &mut buffer).ok_or("invalid installed disk")?;
    let (index, _) = table
        .of_kind(adkos_gpt::DATA)
        .next()
        .ok_or("no data partition")?;
    if !table.set(&mut disk, index, mode.attributes()) {
        return Err("cannot write the table".into());
    }
    Ok(())
}

/// The sector where the copy at `place`, 0 or 1, of the volume header of the
/// installed disk at `path` begins.
pub fn header_sector(path: &Path, place: usize) -> Result<u64> {
    let mut disk = Sparse::open(path)?;
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid installed disk")?;
    let data = table.sole(adkos_gpt::DATA).ok_or("no data partition")?;
    Ok(data.first + u64::try_from(place * COPY / BLOCK)?)
}

/// Both copies of the volume header of the installed disk at `path`.
pub fn volume_headers(path: &Path) -> Result<Vec<u8>> {
    let first = header_sector(path, 0)?;
    let mut copies = vec![0; 2 * COPY];
    if !Sparse::open(path)?.read(first, &mut copies) {
        return Err("cannot read the volume header".into());
    }
    Ok(copies)
}

/// Fails unless the disk at `path` has two tables without a partition and only
/// zeros where both copies of its volume header were, from the sector `header`.
pub fn is_erased(path: &Path, header: u64) -> Result {
    let mut disk = Sparse::open(path)?;
    let mut copies = vec![1; 2 * COPY];
    if !disk.read(header, &mut copies) || copies.iter().any(|&byte| byte != 0) {
        return Err("the erased disk keeps its volume header".into());
    }
    let last = disk.last_block();
    for at in [1, last] {
        let mut block = [0; BLOCK];
        let read = disk.read(at, &mut block);
        let table = Header::parse(&block, at)
            .filter(|_| read)
            .ok_or("no table")?;
        let mut entries = vec![1; installed::TABLE];
        let first = if at == last {
            last - blocks(&entries)
        } else {
            2
        };
        if !disk.read(first, &mut entries) || !table.entries_valid(&entries) {
            return Err("bad table on the erased disk".into());
        }
        if entries.iter().any(|&byte| byte != 0) {
            return Err("the erased disk keeps a partition".into());
        }
    }
    Ok(())
}

/// Replaces the volume header of the installed disk at `path` with what
/// `change` makes of its copies, as someone with the disk in hand could:
/// the copy to write over, 0 or 1, and its bytes.
pub fn change_volume_header(
    path: &Path,
    change: impl FnOnce(&Copies<'_>) -> Result<(usize, Vec<u8>)>,
) -> Result {
    let mut disk = Sparse::open(path)?;
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid installed disk")?;
    let data = table.sole(adkos_gpt::DATA).ok_or("no data partition")?;
    let mut copies = vec![0; 2 * COPY];
    if !disk.read(data.first, &mut copies) {
        return Err("cannot read the volume header".into());
    }
    let (first, second) = copies.split_at(COPY);
    let partition = (data.last - data.first + 1) * u64::try_from(BLOCK)?;
    let copies = read([first, second], partition)
        .map_err(|refused| format!("bad volume header: {refused:?}"))?;
    let (place, mut bytes) = change(&copies)?;
    bytes.resize(bytes.len().next_multiple_of(BLOCK), 0);
    let block = data.first + u64::try_from(place * COPY / BLOCK)?;
    if !disk.write(block, &bytes) {
        return Err("cannot write the volume header".into());
    }
    Ok(())
}

/// Writes the ESP image of `esp` again into the installed disk at `path`,
/// keeping everything else, so that a kept disk boots the loader and options
/// `esp` holds now, as a machine with the ESP drive did.
pub fn refresh_esp(path: &Path, esp: &Path) -> Result {
    let mut disk = Sparse::open(path)?;
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid installed disk")?;
    let partition = table.sole(ESP).ok_or("no ESP")?;
    let image = crate::fat::image(esp, u32::try_from(partition.first)?)?;
    if blocks(&image) > partition.last - partition.first + 1 || !disk.write(partition.first, &image)
    {
        return Err("cannot write the ESP image".into());
    }
    Ok(())
}

/// Clears the start of the ESP of the installed disk at `path`, so the
/// firmware cannot boot it, as a disk holding slots but no loader.
pub fn clear_esp(path: &Path) -> Result {
    let mut disk = Sparse::open(path)?;
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid installed disk")?;
    let partition = table.sole(ESP).ok_or("no ESP")?;
    if !disk.write(partition.first, &[0; 8 * BLOCK]) {
        return Err("cannot clear the ESP".into());
    }
    Ok(())
}

/// Writes each image into the next base slot of the installed disk at
/// `path`, with its state, as an update or a test of the slots would.
pub fn write_slots(path: &Path, slots: &[(&[u8], Slot)]) -> Result {
    let mut disk = Sparse::open(path)?;
    let mut buffer = vec![0; TABLE_BUFFER];
    let mut table = Table::load(&mut disk, &mut buffer).ok_or("invalid installed disk")?;
    let partitions: Vec<(usize, Partition)> = table.slots().collect();
    if slots.len() > partitions.len() {
        return Err("more images than base slots".into());
    }
    for ((index, partition), (image, slot)) in partitions.into_iter().zip(slots) {
        if blocks(image) > partition.last - partition.first + 1
            || !disk.write(partition.first, image)
        {
            return Err("a base does not fit its slot".into());
        }
        if !table.set(&mut disk, index, slot.attributes(partition.attributes)) {
            return Err("cannot record the slot".into());
        }
    }
    Ok(())
}

/// The installed disk at `path` with its ESP and base slot A zeroed: what
/// is left holds only what the running system wrote.
pub fn outside_the_system(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = fs::read(path)?;
    let mut disk = Sparse::open(path)?;
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid installed disk")?;
    let esp = table.sole(ESP).ok_or("no ESP")?;
    let (_, slot) = table.slots().next().ok_or("no base slot")?;
    for partition in [esp, slot] {
        let start = usize::try_from(partition.first)? * BLOCK;
        let end = usize::try_from(partition.last + 1)? * BLOCK;
        bytes
            .get_mut(start..end)
            .ok_or("partition outside the disk")?
            .fill(0);
    }
    Ok(bytes)
}

/// Writes `image` to a new file at `path`, skipping pages of zeros, so they
/// stay holes.
pub fn write_sparse(path: &Path, image: &[u8]) -> Result {
    let mut disk = Sparse::create(path, blocks(image))?;
    disk.fill(0, image)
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

    fn flush(&mut self) -> bool {
        self.file.sync_data().is_ok()
    }

    fn last_block(&self) -> u64 {
        self.blocks - 1
    }
}

pub fn states(path: &Path) -> Result<Vec<Slot>> {
    let bytes = fs::read(path)?;
    let mut disk = File(bytes.as_chunks::<BLOCK>().0.to_vec());
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid slot table")?;
    Ok(table
        .slots()
        .map(|(_, partition)| Slot::from_attributes(partition.attributes))
        .collect())
}

pub fn set(path: &Path, index: usize, slot: Slot) -> Result {
    let bytes = fs::read(path)?;
    let mut disk = File(bytes.as_chunks::<BLOCK>().0.to_vec());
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
    use adkos_gpt::{DATA, SLOT, STAGING};

    /// A temporary directory holding an ESP with a base, removed on drop.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Result<Self> {
            let root = std::env::temp_dir().join(format!("adkos-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("esp/adkos"))?;
            let scratch = Self(root);
            scratch.base(b"kernel")?;
            Ok(scratch)
        }

        fn esp(&self) -> std::path::PathBuf {
            self.0.join("esp")
        }

        fn disk(&self) -> std::path::PathBuf {
            self.0.join("disk.img")
        }

        fn base(&self, kernel: &[u8]) -> Result {
            let esp = self.esp();
            fs::write(esp.join(KERNEL_PATH), kernel)?;
            fs::write(esp.join(INITRD_PATH), b"initrd")?;
            fs::write(esp.join(RELEASE_PATH), [1; 16])?;
            fs::write(esp.join(SIGNATURE_PATH), b"signature")?;
            fs::create_dir_all(esp.join("EFI/BOOT"))?;
            fs::write(esp.join(LOADER_PATH), b"loader")?;
            Ok(())
        }

        fn table(&self) -> Result<(Vec<u8>, Vec<Partition>)> {
            let bytes = fs::read(self.disk())?;
            let mut disk = File(bytes.as_chunks::<BLOCK>().0.to_vec());
            let mut buffer = vec![0; TABLE_BUFFER];
            let table = Table::load(&mut disk, &mut buffer).ok_or("invalid table")?;
            let partitions = (0..5).filter_map(|index| table.partition(index)).collect();
            Ok((bytes, partitions))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn start(partition: &Partition) -> usize {
        usize::try_from(partition.first).unwrap_or(usize::MAX) * BLOCK
    }

    #[test]
    fn a_slot_image_lays_out_its_parts_from_blocks() -> Result {
        let scratch = Scratch::new("image")?;
        scratch.base(&[9; BLOCK + 1])?;
        let image = image(&scratch.esp())?;
        let length = |at: usize| Fields::new(&image).u64_le(at).unwrap_or_default();
        assert_eq!(&image[..16], MAGIC);
        assert_eq!((length(16), length(24), length(48)), (513, 6, 6));
        assert_eq!(&image[32..48], &[1; 16]);
        assert_eq!(&image[BLOCK..BLOCK + 9], b"signature");
        let initrd = KERNEL_AT + 2 * BLOCK;
        assert_eq!(&image[initrd..initrd + 6], b"initrd");
        assert_eq!(&image[initrd + BLOCK..initrd + BLOCK + 6], b"loader");
        assert_eq!(loader_offset(&image)?, initrd + BLOCK);
        assert_eq!(image.len(), initrd + 2 * BLOCK);
        Ok(())
    }

    #[test]
    fn an_installed_disk_holds_each_partition_once() -> Result {
        let scratch = Scratch::new("installed")?;
        let volume = vec![7; 3 * BLOCK];
        write_installed_disk(&scratch.disk(), &scratch.esp(), &volume)?;
        assert!(write_installed_disk(&scratch.disk(), &scratch.esp(), &[]).is_err());
        write_installed_disk(&scratch.disk(), &scratch.esp(), &volume)?;
        let (bytes, partitions) = scratch.table()?;
        let kinds: Vec<[u8; 16]> = partitions.iter().map(|partition| partition.kind).collect();
        assert_eq!(kinds, [ESP, SLOT, SLOT, STAGING, DATA]);
        for pair in partitions.windows(2) {
            assert!(pair[0].last < pair[1].first);
        }
        assert!(
            partitions
                .iter()
                .all(|partition| partition.first % installed::ALIGN == 0)
        );
        let [esp, slot_a, slot_b, _, data] = &partitions[..] else {
            return Err("five partitions".into());
        };
        assert_eq!(&bytes[start(esp) + 82..start(esp) + 90], b"FAT32   ");
        assert!(Slot::from_attributes(slot_a.attributes).successful);
        assert_eq!(slot_b.attributes, 0);
        assert_eq!(&bytes[start(slot_a)..start(slot_a) + 16], MAGIC);
        assert_eq!(bytes[start(data)..start(data) + volume.len()], volume);
        Ok(())
    }

    #[test]
    fn each_slot_of_an_installed_disk_has_its_own_boot_token() {
        let token = |unique| {
            Partition {
                kind: SLOT,
                unique,
                first: 0,
                last: 0,
                attributes: 0,
            }
            .token()
        };
        assert_ne!(token(INSTALLED_UNIQUE[1]), token(INSTALLED_UNIQUE[2]));
    }

    #[test]
    fn an_install_image_holds_the_esp_and_slot_a_where_an_installed_disk_does() -> Result {
        let scratch = Scratch::new("install-image")?;
        write_installed_disk(&scratch.disk(), &scratch.esp(), &[7; BLOCK])?;
        let (_, installed) = scratch.table()?;
        write_install_image(&scratch.disk(), &scratch.esp())?;
        let (bytes, partitions) = scratch.table()?;
        assert_eq!(partitions, installed[..2]);
        let slot_a = start(&partitions[1]);
        assert_eq!(&bytes[slot_a..slot_a + 16], MAGIC);
        assert_eq!(bytes.len() as u64, (partitions[1].last + 34) * BLOCK as u64);
        Ok(())
    }

    #[test]
    fn a_refresh_writes_only_the_esp() -> Result {
        let scratch = Scratch::new("refresh")?;
        write_installed_disk(&scratch.disk(), &scratch.esp(), &[7; BLOCK])?;
        let (before, partitions) = scratch.table()?;
        fs::write(scratch.esp().join("adkos/cmdline"), b"options")?;
        refresh_esp(&scratch.disk(), &scratch.esp())?;
        let (after, _) = scratch.table()?;
        let slot_a = start(&partitions[1]);
        assert_eq!(after[slot_a..], before[slot_a..]);
        assert!(
            after[..slot_a]
                .windows(7)
                .any(|window| window == b"options")
        );
        Ok(())
    }

    #[test]
    fn slots_take_their_images_and_states() -> Result {
        let scratch = Scratch::new("slots")?;
        write_installed_disk(&scratch.disk(), &scratch.esp(), &[7; BLOCK])?;
        let (_, partitions) = scratch.table()?;
        let trial = Slot {
            priority: 2,
            tries: 1,
            successful: false,
            trying: false,
        };
        let size = usize::try_from(partitions[1].last - partitions[1].first + 1)? * BLOCK;
        write_slots(
            &scratch.disk(),
            &[(b"old", Slot::from_attributes(0)), (b"new", trial)],
        )?;
        let (bytes, _) = scratch.table()?;
        assert_eq!(
            &bytes[start(&partitions[2])..start(&partitions[2]) + 3],
            b"new"
        );
        assert_eq!(states(&scratch.disk())?, [Slot::from_attributes(0), trial]);
        assert!(write_slots(&scratch.disk(), &[(&vec![1; size + 1], trial)]).is_err());
        Ok(())
    }

    #[test]
    fn only_what_the_system_wrote_is_left_outside_it() -> Result {
        let scratch = Scratch::new("outside")?;
        write_installed_disk(&scratch.disk(), &scratch.esp(), &[7; BLOCK])?;
        let (_, partitions) = scratch.table()?;
        let left = outside_the_system(&scratch.disk())?;
        assert!(!left.windows(6).any(|window| window == b"kernel"));
        assert!(!left.windows(8).any(|window| window == b"FAT32   "));
        assert_eq!(left[start(&partitions[4])], 7);
        Ok(())
    }

    #[test]
    fn a_slot_image_may_take_half_a_slot_and_no_more() {
        let half = usize::try_from(HALF_A_SLOT).unwrap();
        assert!(fits_half_a_slot(half).is_ok());
        let error = fits_half_a_slot(half + 1).unwrap_err().to_string();
        assert!(error.contains("over half of a 1024 MiB slot"), "{error}");
    }
}
