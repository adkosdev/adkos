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
/// The first cluster of the data area.
const FIRST_CLUSTER: u32 = 2;
const ENTRY: usize = 32;
const END: u32 = 0x0fff_ffff;
const DIRECTORY: u8 = 0x10;
const ARCHIVE: u8 = 0x20;
const LONG_NAME: u8 = 0x0f;
const UNITS_PER_ENTRY: usize = 13;
/// 1 January 1980, the first date FAT can hold.
const DATE: u16 = 0x21;

/// The most entries a FAT directory may hold.
const MAX_ENTRIES: usize = 65_536;
/// The characters a short name may hold besides letters and digits.
const SHORT_EXTRA: &str = "!#$%&'()-@^_`{}~";
/// The characters a long name may not hold besides control characters.
const FORBIDDEN: &str = "\"*/:<>?\\|";

enum Node {
    File(Vec<u8>),
    Directory(Vec<Child>),
}

struct Child {
    name: String,
    short: [u8; 11],
    node: Node,
}

/// The image of a FAT32 volume holding the tree under `root`, for a
/// partition that starts at block `hidden` of its disk.
pub fn image(root: &Path, hidden: u32) -> Result<Vec<u8>> {
    let Node::Directory(children) = read_tree(root)? else {
        return Err("the ESP root is not a directory".into());
    };
    let mut volume = Volume::new();
    let root = volume.write_directory(&children, None)?;
    Ok(volume.finish(root, hidden))
}

fn read_tree(path: &Path) -> Result<Node> {
    if !fs::metadata(path)?.is_dir() {
        return Ok(Node::File(fs::read(path)?));
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "ESP names must be Unicode")?;
        check_name(&name)?;
        found.push((name, read_tree(&entry.path())?));
    }
    found.sort_by(|left, right| left.0.cmp(&right.0));
    let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
    let shorts = short_names(&names)?;
    let children = found
        .into_iter()
        .zip(shorts)
        .map(|((name, node), short)| Child { name, short, node })
        .collect();
    Ok(Node::Directory(children))
}

/// Refuses a name FAT cannot hold: empty, too long, with a character it
/// forbids, or ending in a dot or space.
fn check_name(name: &str) -> Result {
    let valid = !name.is_empty()
        && name.encode_utf16().count() <= 255
        && !name
            .chars()
            .any(|character| character.is_control() || FORBIDDEN.contains(character))
        && !name.ends_with(['.', ' ']);
    if valid {
        Ok(())
    } else {
        Err(format!("invalid ESP name {name:?}").into())
    }
}

/// The short name of each of `names`: the name itself in capitals when it
/// fits 8.3, so firmware that reads only short names finds `EFI/BOOT`, or
/// else `ADK~` and a number no other entry of the directory uses. FAT
/// ignores case, so names that differ only by it are refused.
fn short_names(names: &[&str]) -> Result<Vec<[u8; 11]>> {
    let mut folded: Vec<String> = names.iter().map(|name| name.to_uppercase()).collect();
    folded.sort();
    if folded.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("ESP names that differ only by case".into());
    }
    let fitting: Vec<Option<[u8; 11]>> = names.iter().map(|name| fits_8_3(name)).collect();
    let mut taken: Vec<[u8; 11]> = fitting.iter().flatten().copied().collect();
    let mut number = 0u32;
    let mut shorts = Vec::new();
    for short in fitting {
        let short = match short {
            Some(short) => short,
            None => loop {
                number += 1;
                let numbered: [u8; 11] = format!("ADK~{number:04}   ")
                    .into_bytes()
                    .try_into()
                    .map_err(|_| "too many ESP entries")?;
                if !taken.contains(&numbered) {
                    taken.push(numbered);
                    break numbered;
                }
            },
        };
        shorts.push(short);
    }
    Ok(shorts)
}

/// The 8.3 form of `name` in capitals, when it has one.
fn fits_8_3(name: &str) -> Option<[u8; 11]> {
    let (base, extension) = name.split_once('.').unwrap_or((name, ""));
    let allowed = |part: &str| {
        part.chars()
            .all(|character| character.is_ascii_alphanumeric() || SHORT_EXTRA.contains(character))
    };
    if !(1..=8).contains(&base.len())
        || extension.len() > 3
        || !allowed(base)
        || !allowed(extension)
    {
        return None;
    }
    let mut short = [b' '; 11];
    short[..base.len()].copy_from_slice(base.to_ascii_uppercase().as_bytes());
    short[8..8 + extension.len()].copy_from_slice(extension.to_ascii_uppercase().as_bytes());
    Some(short)
}

struct Volume {
    bytes: Vec<u8>,
    fat: Vec<u32>,
    fat_sectors: u32,
    /// The next cluster to allocate, and the end of the clusters.
    next: u32,
    end: u32,
}

impl Volume {
    fn new() -> Self {
        let fat_sectors = fat_sectors();
        let end = FIRST_CLUSTER + SECTORS - RESERVED - FATS * fat_sectors;
        Self {
            bytes: vec![0; SECTORS as usize * SECTOR],
            fat: vec![0; end as usize],
            fat_sectors,
            next: FIRST_CLUSTER,
            end,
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
        let after = first
            .checked_add(count)
            .filter(|&after| after <= self.end)
            .ok_or("the ESP tree does not fit the image")?;
        for cluster in first..after {
            self.fat[cluster as usize] = if cluster + 1 == after {
                END
            } else {
                cluster + 1
            };
        }
        self.next = after;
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

    /// Writes a directory, then what it holds, and returns its first
    /// cluster. `parent` is the cluster of the directory holding it (0 for
    /// the root), or `None` for the root itself, which has no `.` or `..`.
    fn write_directory(&mut self, children: &[Child], parent: Option<u32>) -> Result<u32> {
        let len = directory_len(children, parent.is_some())?;
        let first = self.allocate(len.max(SECTOR))?;
        let holder = if parent.is_some() { first } else { 0 };
        let mut clusters = Vec::new();
        for child in children {
            clusters.push(self.write_node(&child.node, holder)?);
        }
        let dots = parent.map(|parent| (first, parent));
        self.write(first, &directory_entries(children, dots, &clusters)?)?;
        Ok(first)
    }

    /// Writes a file, or a directory held by the one at cluster `holder`,
    /// and returns its first cluster, 0 for an empty file.
    fn write_node(&mut self, node: &Node, holder: u32) -> Result<u32> {
        match node {
            Node::File(data) => {
                let first = self.allocate(data.len())?;
                if first != 0 {
                    self.write(first, data)?;
                }
                Ok(first)
            }
            Node::Directory(children) => self.write_directory(children, Some(holder)),
        }
    }

    fn data_start(&self) -> usize {
        (RESERVED + FATS * self.fat_sectors) as usize
    }

    fn finish(mut self, root: u32, hidden: u32) -> Vec<u8> {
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
        let boot = boot_sector(self.fat_sectors, root, hidden);
        let free = self.end - self.next;
        let info = information_sector(free, self.next);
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

/// The bytes of a directory's entries, with `.` and `..` when `dots`.
fn directory_len(children: &[Child], dots: bool) -> Result<usize> {
    let mut count = if dots { 2 } else { 0 };
    for child in children {
        count += long_entry_count(&child.name) + 1;
    }
    if count > MAX_ENTRIES {
        return Err("an ESP directory holds too many entries".into());
    }
    Ok(count * ENTRY)
}

/// The entries of a directory: `.` and `..` (`dots`, the directory's own
/// cluster and its parent's) unless it is the root, then each child with
/// its long name, starting at the cluster in `clusters`.
fn directory_entries(
    children: &[Child],
    dots: Option<(u32, u32)>,
    clusters: &[u32],
) -> Result<Vec<u8>> {
    let mut entries = Vec::new();
    if let Some((own, parent)) = dots {
        entries.extend(short_entry(*b".          ", DIRECTORY, own, 0));
        entries.extend(short_entry(*b"..         ", DIRECTORY, parent, 0));
    }
    for (child, &first) in children.iter().zip(clusters) {
        entries.extend(long_entries(&child.name, &child.short)?);
        let (attributes, size) = match &child.node {
            Node::File(data) => (ARCHIVE, u32::try_from(data.len())?),
            Node::Directory(_) => (DIRECTORY, 0),
        };
        entries.extend(short_entry(child.short, attributes, first, size));
    }
    Ok(entries)
}

fn long_entry_count(name: &str) -> usize {
    name.encode_utf16().count().div_ceil(UNITS_PER_ENTRY)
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
fn boot_sector(fat_sectors: u32, root: u32, hidden: u32) -> [u8; SECTOR] {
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
    sector[44..48].copy_from_slice(&root.to_le_bytes());
    sector[48..50].copy_from_slice(&1u16.to_le_bytes());
    sector[50..52].copy_from_slice(&6u16.to_le_bytes());
    sector[64] = 0x80;
    sector[66] = 0x29;
    sector[67..71].copy_from_slice(b"adk1");
    sector[71..90].copy_from_slice(b"NO NAME    FAT32   ");
    sector[510..].copy_from_slice(&[0x55, 0xaa]);
    sector
}

/// The `FSInfo` sector, with the count of free clusters and the first of
/// them.
fn information_sector(free: u32, next: u32) -> [u8; SECTOR] {
    let mut sector = [0; SECTOR];
    sector[..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    sector[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    sector[488..492].copy_from_slice(&free.to_le_bytes());
    sector[492..496].copy_from_slice(&next.to_le_bytes());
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

    /// The image of a tree with `directories` and `files`, built in a
    /// temporary directory named after `tag`.
    fn build(tag: &str, directories: &[&str], files: &[(&str, &[u8])]) -> Result<Vec<u8>> {
        let root = std::env::temp_dir().join(format!("adkos-fat-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root)?;
        for directory in directories {
            fs::create_dir_all(root.join(directory))?;
        }
        for (path, data) in files {
            fs::write(root.join(path), data)?;
        }
        let built = image(&root, 2048);
        fs::remove_dir_all(&root)?;
        built
    }

    #[test]
    fn files_read_back_by_their_long_names() -> Result {
        let loader: Vec<u8> = (0..1500u32).map(|byte| byte.to_le_bytes()[0]).collect();
        let thirteen = "adkos/thirteen-unit";
        let longest = format!("adkos/{}", "n".repeat(255));
        let bytes = build(
            "names",
            &["EFI/BOOT", "adkos", "empty directory"],
            &[
                ("EFI/BOOT/BOOTX64.EFI", &loader),
                ("adkos/signature of fourteen+ units", b"signed"),
                ("adkos/empty", b""),
                (thirteen, b"13"),
                (&longest, b"255"),
            ],
        )?;
        let reader = Reader(&bytes);
        assert_eq!(reader.read("EFI/BOOT/BOOTX64.EFI"), Some(loader));
        assert_eq!(
            reader.read("adkos/signature of fourteen+ units").as_deref(),
            Some(&b"signed"[..])
        );
        assert_eq!(reader.read("adkos/empty"), Some(Vec::new()));
        assert_eq!(reader.read(thirteen).as_deref(), Some(&b"13"[..]));
        assert_eq!(reader.read(&longest).as_deref(), Some(&b"255"[..]));
        let (empty, _) = reader
            .find(reader.word(44), "empty directory")
            .ok_or("no directory")?;
        assert_eq!(&reader.chain(empty)[ENTRY..ENTRY + 11], b"..         ");
        Ok(())
    }

    #[test]
    fn the_volume_follows_the_fat32_layout() -> Result {
        let bytes = build(
            "layout",
            &["EFI/BOOT"],
            &[("EFI/BOOT/BOOTX64.EFI", b"loader")],
        )?;
        let reader = Reader(&bytes);
        assert_eq!(bytes.len(), SECTORS as usize * SECTOR);
        assert_eq!(&bytes[82..90], b"FAT32   ");
        assert_eq!(reader.word(28), 2048);
        assert_eq!(bytes[..2 * SECTOR], bytes[6 * SECTOR..8 * SECTOR]);
        assert_eq!(reader.word(SECTOR), 0x4161_5252);
        assert_eq!(reader.word(SECTOR + 484), 0x6141_7272);
        let used = reader.word(SECTOR + 492) - FIRST_CLUSTER;
        assert_eq!(
            reader.word(SECTOR + 488) + used + FIRST_CLUSTER,
            Volume::new().end
        );
        let fat = RESERVED as usize * SECTOR;
        assert_eq!((reader.word(fat), reader.word(fat + 4)), (0x0fff_fff8, END));
        let (efi, _) = reader.find(reader.word(44), "EFI").ok_or("no EFI")?;
        let (boot, _) = reader.find(efi, "BOOT").ok_or("no BOOT")?;
        let dots = reader.chain(boot);
        assert_eq!(&dots[..11], b".          ");
        assert_eq!(u32::from(u16::from_le_bytes([dots[26], dots[27]])), boot);
        assert_eq!(
            u32::from(u16::from_le_bytes([dots[ENTRY + 26], dots[ENTRY + 27]])),
            efi
        );
        let root = reader.chain(reader.word(44));
        assert!(
            root.chunks(ENTRY)
                .any(|entry| &entry[..11] == b"EFI        ")
        );
        Ok(())
    }

    /// Checks the image with `fsck.fat` from dosfstools, when the host has it.
    #[test]
    fn fsck_finds_nothing_to_repair() -> Result {
        let Ok(found) = std::process::Command::new("fsck.fat")
            .arg("--help")
            .output()
        else {
            return Ok(());
        };
        drop(found);
        let bytes = build(
            "fsck",
            &["EFI/BOOT", "adkos"],
            &[
                ("EFI/BOOT/BOOTX64.EFI", b"loader"),
                ("adkos/signature", b"s"),
            ],
        )?;
        let path = std::env::temp_dir().join(format!("adkos-fat-fsck-{}.img", std::process::id()));
        fs::write(&path, bytes)?;
        let output = std::process::Command::new("fsck.fat")
            .arg("-n")
            .arg(&path)
            .output();
        fs::remove_file(&path)?;
        let output = output?;
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{report}");
        assert_eq!(report.lines().count(), 2, "{report}");
        Ok(())
    }

    #[test]
    fn a_directory_spans_several_clusters() -> Result {
        let names: Vec<String> = (0..40)
            .map(|index| format!("adkos/file number {index}"))
            .collect();
        let files: Vec<(&str, &[u8])> = names
            .iter()
            .map(|name| (name.as_str(), &b"x"[..]))
            .collect();
        let bytes = build("wide", &["adkos"], &files)?;
        let reader = Reader(&bytes);
        let (directory, _) = reader
            .find(reader.word(44), "adkos")
            .ok_or("no directory")?;
        assert!(reader.chain(directory).len() > 4 * SECTOR);
        for name in &names {
            assert_eq!(reader.read(name).as_deref(), Some(&b"x"[..]), "{name}");
        }
        Ok(())
    }

    #[test]
    fn names_fat_cannot_hold_are_refused() {
        for name in ["a:b", "a?", "ends.", "ends ", "tab\t"] {
            assert!(build("refused", &[], &[(name, b"")]).is_err(), "{name:?}");
        }
        assert!(build("case", &[], &[("boot", b""), ("BOOT", b"")]).is_err());
        assert!(image(Path::new("/nonexistent-adkos"), 0).is_err());
    }

    #[test]
    fn short_names_keep_8_3_names_and_number_the_rest() -> Result {
        let shorts = short_names(&["BOOTX64.EFI", "kernel", "signature", "ADK~0001"])?;
        assert_eq!(&shorts[0], b"BOOTX64 EFI");
        assert_eq!(&shorts[1], b"KERNEL     ");
        assert_eq!(&shorts[2], b"ADK~0002   ");
        assert_eq!(&shorts[3], b"ADK~0001   ");
        Ok(())
    }

    #[test]
    fn the_volume_has_enough_clusters_to_be_fat32() {
        let clusters = SECTORS - RESERVED - FATS * fat_sectors();
        assert!(clusters >= 65_525);
        assert!((clusters + 2) * 4 <= fat_sectors() * u32::try_from(SECTOR).unwrap_or(0));
    }
}
