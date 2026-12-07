//! A FAT32 writer for the EFI system partition image: the firmware reads the
//! loader from it, and the installer copies it whole, so the system itself
//! never needs a FAT driver ([installer](../../docs/installer.md)).
//!
//! Clusters are one sector, files and directories lie in consecutive
//! clusters, and every name gets long-name entries, so any name the
//! firmware looks up is found as written. Timestamps are fixed, so the same
//! tree always gives the same image.

use std::fs;
use std::path::Path;

use crate::Result;

/// The size of the image: 64 MiB, enough clusters for FAT32.
pub const SECTORS: u32 = 131_072;
const SECTOR: usize = 512;
const RESERVED: u32 = 32;
const FATS: u32 = 2;
const ROOT: u32 = 2;
const ENTRY: usize = 32;
const END: u32 = 0x0fff_ffff;
const DIRECTORY: u8 = 0x10;
const ARCHIVE: u8 = 0x20;
const LONG_NAME: u8 = 0x0f;
const UNITS_PER_ENTRY: usize = 13;
/// 1 January 1980, the first date FAT can hold.
const DATE: u16 = 0x21;

enum Node {
    File(Vec<u8>),
    Directory(Vec<(String, Node)>),
}

/// The image of a FAT32 volume holding the tree under `root`, for a
/// partition that starts at block `hidden` of its disk.
pub fn image(root: &Path, hidden: u32) -> Result<Vec<u8>> {
    let Node::Directory(children) = read_tree(root)? else {
        return Err("the ESP root is not a directory".into());
    };
    let mut volume = Volume::new();
    let unknown = vec![0; children.len()];
    let first = volume.allocate(directory_entries(&children, None, &unknown)?.len())?;
    if first != ROOT {
        return Err("the root directory must start the data area".into());
    }
    let clusters = volume.write_children(&children, 0)?;
    volume.write(ROOT, &directory_entries(&children, None, &clusters)?)?;
    Ok(volume.finish(hidden))
}

fn read_tree(path: &Path) -> Result<Node> {
    if !fs::metadata(path)?.is_dir() {
        return Ok(Node::File(fs::read(path)?));
    }
    let mut children = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "ESP names must be Unicode")?;
        children.push((name, read_tree(&entry.path())?));
    }
    children.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(Node::Directory(children))
}

struct Volume {
    bytes: Vec<u8>,
    fat: Vec<u32>,
    fat_sectors: u32,
    next: u32,
}

impl Volume {
    fn new() -> Self {
        let fat_sectors = fat_sectors();
        let clusters = SECTORS - RESERVED - FATS * fat_sectors;
        Self {
            bytes: vec![0; SECTORS as usize * SECTOR],
            fat: vec![0; clusters as usize + 2],
            fat_sectors,
            next: ROOT,
        }
    }

    /// Chains enough consecutive clusters for `len` bytes and returns the
    /// first, or 0 for an empty file.
    fn allocate(&mut self, len: usize) -> Result<u32> {
        let count = u32::try_from(len.div_ceil(SECTOR))?;
        if count == 0 {
            return Ok(0);
        }
        let first = self.next;
        let end = first + count;
        if end as usize > self.fat.len() {
            return Err("the ESP tree does not fit the image".into());
        }
        for cluster in first..end {
            self.fat[cluster as usize] = if cluster + 1 == end { END } else { cluster + 1 };
        }
        self.next = end;
        Ok(first)
    }

    fn write(&mut self, cluster: u32, data: &[u8]) -> Result {
        let at = (self.data_start() + (cluster as usize - 2)) * SECTOR;
        self.bytes
            .get_mut(at..at + data.len())
            .ok_or("cluster outside the image")?
            .copy_from_slice(data);
        Ok(())
    }

    /// Writes each child of the directory at cluster `parent` (0 for the
    /// root), a directory before what it holds, and returns the first
    /// cluster of each.
    fn write_children(&mut self, children: &[(String, Node)], parent: u32) -> Result<Vec<u32>> {
        let mut clusters = Vec::new();
        for (_, node) in children {
            let first = match node {
                Node::File(data) => {
                    let first = self.allocate(data.len())?;
                    if first != 0 {
                        self.write(first, data)?;
                    }
                    first
                }
                Node::Directory(inner) => self.write_directory(inner, parent)?,
            };
            clusters.push(first);
        }
        Ok(clusters)
    }

    fn write_directory(&mut self, children: &[(String, Node)], parent: u32) -> Result<u32> {
        let unknown = vec![0; children.len()];
        let len = directory_entries(children, Some((0, 0)), &unknown)?.len();
        let first = self.allocate(len)?;
        let clusters = self.write_children(children, first)?;
        self.write(
            first,
            &directory_entries(children, Some((first, parent)), &clusters)?,
        )?;
        Ok(first)
    }

    fn data_start(&self) -> usize {
        (RESERVED + FATS * self.fat_sectors) as usize
    }

    fn finish(mut self, hidden: u32) -> Vec<u8> {
        self.fat[0] = 0x0fff_fff8;
        self.fat[1] = END;
        let table: Vec<u8> = self
            .fat
            .iter()
            .flat_map(|entry| entry.to_le_bytes())
            .collect();
        for copy in 0..FATS {
            let at = (RESERVED + copy * self.fat_sectors) as usize * SECTOR;
            self.bytes[at..at + table.len()].copy_from_slice(&table);
        }
        let boot = boot_sector(self.fat_sectors, hidden);
        let info = information_sector();
        for at in [0, 6] {
            self.bytes[at * SECTOR..(at + 1) * SECTOR].copy_from_slice(&boot);
            self.bytes[(at + 1) * SECTOR..(at + 2) * SECTOR].copy_from_slice(&info);
        }
        self.bytes
    }
}

/// The sectors one FAT needs to chain every cluster left beside both FATs.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the layout constants fit their fields"
)]
fn fat_sectors() -> u32 {
    let mut sectors = 1;
    while (SECTORS - RESERVED - FATS * sectors + 2) * 4 > sectors * SECTOR as u32 {
        sectors += 1;
    }
    sectors
}

/// The entries of a directory: `.` and `..` (`dots`, the directory's own
/// cluster and its parent's) unless it is the root, then each child with
/// its long name, starting at the cluster in `clusters`.
fn directory_entries(
    children: &[(String, Node)],
    dots: Option<(u32, u32)>,
    clusters: &[u32],
) -> Result<Vec<u8>> {
    let mut entries = Vec::new();
    if let Some((own, parent)) = dots {
        entries.extend(short_entry(*b".          ", DIRECTORY, own, 0));
        entries.extend(short_entry(*b"..         ", DIRECTORY, parent, 0));
    }
    for (index, ((name, node), &first)) in children.iter().zip(clusters).enumerate() {
        let short = short_name(index)?;
        entries.extend(long_entries(name, &short)?);
        let (attributes, size) = match node {
            Node::File(data) => (ARCHIVE, u32::try_from(data.len())?),
            Node::Directory(_) => (DIRECTORY, 0),
        };
        entries.extend(short_entry(short, attributes, first, size));
    }
    Ok(entries)
}

/// A short name unique in its directory; the firmware finds the file by
/// its long name.
fn short_name(index: usize) -> Result<[u8; 11]> {
    let text = format!("ADK{index:05}   ");
    let bytes: [u8; 11] = text
        .as_bytes()
        .try_into()
        .map_err(|_| "too many ESP entries")?;
    Ok(bytes)
}

fn short_entry(name: [u8; 11], attributes: u8, first: u32, size: u32) -> [u8; ENTRY] {
    let mut entry = [0; ENTRY];
    entry[..11].copy_from_slice(&name);
    entry[11] = attributes;
    let [low0, low1, high0, high1] = first.to_le_bytes();
    entry[20..22].copy_from_slice(&[high0, high1]);
    for at in [16, 18, 24] {
        entry[at..at + 2].copy_from_slice(&DATE.to_le_bytes());
    }
    entry[26..28].copy_from_slice(&[low0, low1]);
    entry[28..32].copy_from_slice(&size.to_le_bytes());
    entry
}

/// The long-name entries for `name`, last part first, as they precede the
/// short entry named `short`.
fn long_entries(name: &str, short: &[u8; 11]) -> Result<Vec<u8>> {
    let mut units: Vec<u16> = name.encode_utf16().collect();
    if units.is_empty() || units.len() > 255 || name.contains(['/', '\\']) {
        return Err(format!("invalid ESP name {name:?}").into());
    }
    if !units.len().is_multiple_of(UNITS_PER_ENTRY) {
        units.push(0);
    }
    units.resize(
        units.len().div_ceil(UNITS_PER_ENTRY) * UNITS_PER_ENTRY,
        0xffff,
    );
    let checksum = short
        .iter()
        .fold(0u8, |sum, &byte| sum.rotate_right(1).wrapping_add(byte));
    let parts: Vec<&[u16]> = units.chunks(UNITS_PER_ENTRY).collect();
    let mut entries = Vec::new();
    for (index, part) in parts.iter().enumerate().rev() {
        let mut entry = [0; ENTRY];
        let order = u8::try_from(index + 1)?;
        entry[0] = if index + 1 == parts.len() {
            order | 0x40
        } else {
            order
        };
        entry[11] = LONG_NAME;
        entry[13] = checksum;
        let places = (1..11)
            .step_by(2)
            .chain((14..26).step_by(2))
            .chain((28..32).step_by(2));
        for (at, unit) in places.zip(part.iter()) {
            entry[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        }
        entries.extend(entry);
    }
    Ok(entries)
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "the layout constants fit their fields"
)]
fn boot_sector(fat_sectors: u32, hidden: u32) -> [u8; SECTOR] {
    let mut sector = [0; SECTOR];
    sector[..11].copy_from_slice(b"\xeb\x58\x90adkos   ");
    sector[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    sector[13] = 1;
    sector[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
    sector[16] = FATS as u8;
    sector[21] = 0xf8;
    sector[24..26].copy_from_slice(&63u16.to_le_bytes());
    sector[26..28].copy_from_slice(&255u16.to_le_bytes());
    sector[28..32].copy_from_slice(&hidden.to_le_bytes());
    sector[32..36].copy_from_slice(&SECTORS.to_le_bytes());
    sector[36..40].copy_from_slice(&fat_sectors.to_le_bytes());
    sector[44..48].copy_from_slice(&ROOT.to_le_bytes());
    sector[48..50].copy_from_slice(&1u16.to_le_bytes());
    sector[50..52].copy_from_slice(&6u16.to_le_bytes());
    sector[64] = 0x80;
    sector[66] = 0x29;
    sector[67..71].copy_from_slice(b"adk1");
    sector[71..90].copy_from_slice(b"ADKOS ESP  FAT32   ");
    sector[510..].copy_from_slice(&[0x55, 0xaa]);
    sector
}

/// The `FSInfo` sector, which leaves the free count and next free cluster
/// unknown, so the firmware works them out from the FAT.
fn information_sector() -> [u8; SECTOR] {
    let mut sector = [0; SECTOR];
    sector[..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    sector[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    sector[488..496].fill(0xff);
    sector[508..].copy_from_slice(&0xaa55_0000u32.to_le_bytes());
    sector
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Reader<'a>(&'a [u8]);

    impl Reader<'_> {
        fn word(&self, at: usize) -> u32 {
            u32::from_le_bytes(self.0[at..at + 4].try_into().unwrap_or_default())
        }

        /// The bytes of the chain from `cluster`, following the first FAT.
        fn chain(&self, mut cluster: u32) -> Vec<u8> {
            let fat = RESERVED as usize * SECTOR;
            let data = (RESERVED + FATS * self.word(36)) as usize;
            let mut bytes = Vec::new();
            while (2..END).contains(&cluster) {
                let at = (data + cluster as usize - 2) * SECTOR;
                bytes.extend(&self.0[at..at + SECTOR]);
                cluster = self.word(fat + cluster as usize * 4) & END;
            }
            bytes
        }

        /// The first cluster and size of `name` in the directory at `cluster`.
        fn find(&self, cluster: u32, name: &str) -> Option<(u32, usize)> {
            let mut long = Vec::new();
            for entry in self.chain(cluster).chunks(ENTRY) {
                if entry[11] == LONG_NAME {
                    let places = (1..11)
                        .step_by(2)
                        .chain((14..26).step_by(2))
                        .chain((28..32).step_by(2));
                    let part = places.map(|at| u16::from_le_bytes([entry[at], entry[at + 1]]));
                    let mut part: Vec<u16> = part
                        .take_while(|&unit| unit != 0 && unit != 0xffff)
                        .collect();
                    part.extend(long);
                    long = part;
                    continue;
                }
                let found = String::from_utf16_lossy(&long) == name;
                long = Vec::new();
                if found {
                    let high = u32::from(u16::from_le_bytes([entry[20], entry[21]]));
                    let low = u32::from(u16::from_le_bytes([entry[26], entry[27]]));
                    let size = u32::from_le_bytes(entry[28..32].try_into().ok()?);
                    return Some((high << 16 | low, size as usize));
                }
            }
            None
        }

        fn read(&self, path: &str) -> Option<Vec<u8>> {
            let mut at = (self.word(44), 0);
            for name in path.split('/') {
                at = self.find(at.0, name)?;
            }
            let mut bytes = self.chain(at.0);
            bytes.truncate(at.1);
            Some(bytes)
        }
    }

    #[test]
    fn files_read_back_by_their_long_names() -> Result {
        let root = std::env::temp_dir().join(format!("adkos-fat-{}", std::process::id()));
        let loader: Vec<u8> = (0..1500u32).map(|byte| byte.to_le_bytes()[0]).collect();
        fs::create_dir_all(root.join("EFI/BOOT"))?;
        fs::create_dir_all(root.join("adkos"))?;
        fs::write(root.join("EFI/BOOT/BOOTX64.EFI"), &loader)?;
        fs::write(root.join("adkos/signature of fourteen+ units"), b"signed")?;
        fs::write(root.join("adkos/empty"), b"")?;
        let built = image(&root, 2048);
        fs::remove_dir_all(&root)?;
        let bytes = built?;
        let reader = Reader(&bytes);
        assert_eq!(bytes.len(), SECTORS as usize * SECTOR);
        assert_eq!(&bytes[82..90], b"FAT32   ");
        assert_eq!(reader.word(28), 2048);
        assert_eq!(bytes[..SECTOR], bytes[6 * SECTOR..7 * SECTOR]);
        assert_eq!(reader.read("EFI/BOOT/BOOTX64.EFI"), Some(loader));
        assert_eq!(
            reader.read("adkos/signature of fourteen+ units").as_deref(),
            Some(&b"signed"[..])
        );
        assert_eq!(reader.read("adkos/empty"), Some(Vec::new()));
        let (efi, _) = reader.find(2, "EFI").ok_or("no EFI")?;
        let (boot, _) = reader.find(efi, "BOOT").ok_or("no BOOT")?;
        let dots = reader.chain(boot);
        assert_eq!(&dots[..11], b".          ");
        assert_eq!(
            u32::from(u16::from_le_bytes([dots[ENTRY + 26], dots[ENTRY + 27]])),
            efi
        );
        assert!(image(Path::new("/nonexistent-adkos"), 0).is_err());
        Ok(())
    }

    #[test]
    fn the_volume_has_enough_clusters_to_be_fat32() {
        let clusters = SECTORS - RESERVED - FATS * fat_sectors();
        assert!(clusters >= 65_525);
        assert!((clusters + 2) * 4 <= fat_sectors() * u32::try_from(SECTOR).unwrap_or(0));
    }
}
