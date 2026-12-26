//! How `files` opens the encrypted volume of a disk: it asks `users` for the
//! key, refuses a volume that is not sealed or is out of step with the boot
//! counter, and stores the headers `users` answers in an order that a power
//! loss at any point leaves whole.
//!
//! Attack: `mutants user/src/volume_mount.rs`

use alloc::vec::Vec;

use adkos_crypto::{Secret, Xts};
use adkos_fs::{BLOCK, Device, Error, Fs, MAX_BLOCKS};
use adkos_vault::header::disk::{self, Held, Stored};
use adkos_vault::header::{FILE_SYSTEM, block_seal_key};

const BLOCK_BYTES: u64 = BLOCK as u64;
/// The block of the disk where the volume's file system starts.
const FIRST_BLOCK: u64 = FILE_SYSTEM / BLOCK_BYTES;
/// Bytes of a volume's key.
pub const KEY: usize = 64;

/// The line `files` says when it opens no volume on a disk that holds one,
/// before it ends.
pub type Refusal = &'static [u8];

const OUT_OF_STEP: Refusal = b"files refused a volume out of step with the boot counter";
const RECORD_EPOCH: Refusal = b"files cannot record the boot counter in the volume";
const NO_KEY: Refusal = b"files was refused the volume key";
const NOT_FORMATTED: Refusal = b"files cannot format the disk";

/// The partition that holds the volume.
pub trait Part: Device + disk::Disk {
    /// Its size in bytes.
    fn bytes(&self) -> u64;
}

/// The users service, which holds the volume's key and the boot counter.
pub trait Users {
    /// A new volume in a partition of `partition` bytes.
    fn new_volume(&mut self, partition: u64) -> Option<New>;
    /// The volume in a partition of `partition` bytes with these `copies` of
    /// its header.
    fn open(&mut self, partition: u64, copies: &[Vec<u8>; 2]) -> Option<Opened>;
    /// Moves the boot counter on, told whether the disk `kept` its header
    /// before, and answers its new value.
    fn advance(&mut self, kept: bool) -> Option<u64>;
}

/// What the service needs of the machine.
pub trait System {
    /// Fills `bytes` from the kernel's entropy, and says whether it could.
    fn random(&self, bytes: &mut [u8]) -> bool;
    /// Writes `line` to the console.
    fn say(&self, line: &[u8]);
}

/// A new volume: its key, the header of a volume being made and the finished
/// one, and the boot counter's value.
#[expect(
    missing_debug_implementations,
    reason = "it holds the volume's key, which is never printed"
)]
pub struct New {
    pub key: Secret<[u8; KEY]>,
    pub first: Vec<u8>,
    pub finished: Vec<u8>,
    pub epoch: u64,
}

/// A volume `users` opened: its key, the copy its header goes in first and
/// that header, when `users` has one to store, the boot counter's value and
/// whether the volume adopts it.
#[expect(
    missing_debug_implementations,
    reason = "it holds the volume's key, which is never printed"
)]
pub struct Opened {
    pub key: Secret<[u8; KEY]>,
    pub header: Option<(usize, Vec<u8>)>,
    pub epoch: u64,
    pub adopt: bool,
}

/// The blocks of the file system on a partition, encrypted.
#[expect(
    missing_debug_implementations,
    reason = "it holds the volume's key, which is never printed"
)]
pub struct Volume<D> {
    disk: D,
    cipher: Xts,
}

impl<D> Volume<D> {
    fn new(disk: D, key: &Secret<[u8; KEY]>) -> Self {
        Self {
            disk,
            cipher: Xts::new(key.expose()),
        }
    }
}

/// Where the volume's `block` lies on the disk.
const fn on_disk(block: u64) -> Option<u64> {
    block.checked_add(FIRST_BLOCK)
}

impl<D: Device> Device for Volume<D> {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let read = on_disk(block).is_some_and(|at| self.disk.read(at, data));
        if read {
            self.cipher.decrypt(block, data);
        }
        read
    }

    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        let read = on_disk(block).is_some_and(|at| self.disk.read_blocks(at, data));
        if read {
            for (index, data) in (block..).zip(data) {
                self.cipher.decrypt(index, data);
            }
        }
        read
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let Some(at) = on_disk(block) else {
            return false;
        };
        let mut sealed = *data;
        self.cipher.encrypt(block, &mut sealed);
        self.disk.write(at, &sealed)
    }

    fn flush(&mut self) -> bool {
        self.disk.flush()
    }
}

/// Sets up or mounts the encrypted `disk` that holds `held`.
pub fn open<D: Part>(
    disk: D,
    held: &Held,
    users: &mut impl Users,
    system: &impl System,
) -> Result<Fs<Volume<D>>, Refusal> {
    match held {
        Held::Scratch => format_encrypted(disk, users, system),
        Held::Header(copies) => mount_encrypted(disk, copies, users, system),
        Held::Older | Held::Unknown => Err(b"files cannot open that disk"),
    }
}

/// Asks `users` for the key that opens the volume with these `copies` of its
/// header, then mounts it if it is sealed and in step with the boot counter.
/// A header `users` answers is stored only in a volume in step, and before
/// the counter moves, which tells `users` whether it was; a cut in between
/// leaves the old one, which `users` changes again on the next boot. A new
/// boot counter is adopted as the volume's epoch.
fn mount_encrypted<D: Part>(
    disk: D,
    copies: &[Vec<u8>; 2],
    users: &mut impl Users,
    system: &impl System,
) -> Result<Fs<Volume<D>>, Refusal> {
    let opened = users.open(disk.bytes(), copies).ok_or(NO_KEY)?;
    let seal = *block_seal_key(opened.key.expose()).expose();
    let volume = Volume::new(disk, &opened.key);
    let mut fs = Fs::mount_sealed(volume, seal).map_err(unmounted)?;
    if opened.adopt {
        fs.set_epoch(opened.epoch).map_err(|_| RECORD_EPOCH)?;
    }
    let next = next_epoch(fs.epoch(), opened.epoch)?;
    let stored = opened
        .header
        .map(|(place, header)| store_header(&mut fs.device_mut().disk, place, &header, system));
    if let Some(next) = next {
        record_epoch(&mut fs, next, stored == Some(Stored::Failed), users)?;
    }
    Ok(fs)
}

/// What `files` says when the volume does not mount for `error`.
fn unmounted(error: Error) -> Refusal {
    match error {
        Error::Denied => b"files refused an encrypted volume that is not sealed",
        Error::Device => b"files cannot mount the volume: the disk failed to read or write it",
        Error::Corrupt => b"files cannot mount the volume: it is damaged",
        _ => b"files cannot mount the volume",
    }
}

/// The epoch the volume records next, or `None` when `counter`, the boot
/// counter, is 0: there is no TPM, and nothing to check. Refuses a volume
/// whose `recorded` epoch is behind the counter, which a copy put back from
/// an earlier boot would be. One that recorded the next epoch but lost power
/// before the counter moved is one ahead, and is accepted.
fn next_epoch(recorded: Option<u64>, counter: u64) -> Result<Option<u64>, Refusal> {
    if counter == 0 {
        return Ok(None);
    }
    let next = counter.checked_add(1).ok_or(OUT_OF_STEP)?;
    let recorded = recorded.ok_or(OUT_OF_STEP)?;
    if recorded == counter || recorded == next {
        Ok(Some(next))
    } else {
        Err(OUT_OF_STEP)
    }
}

/// Records the epoch `next` in the volume and moves the boot counter to it.
fn record_epoch<D: Part>(
    fs: &mut Fs<Volume<D>>,
    next: u64,
    kept: bool,
    users: &mut impl Users,
) -> Result<(), Refusal> {
    if fs.epoch() != Some(next) {
        fs.set_epoch(next).map_err(|_| RECORD_EPOCH)?;
    }
    if users.advance(kept) == Some(next) {
        Ok(())
    } else {
        Err(b"files cannot move the boot counter")
    }
}

/// Stores `header` in the copy at `place` and then in the other, and tells
/// the console how it went.
fn store_header(
    disk: &mut impl disk::Disk,
    place: usize,
    header: &[u8],
    system: &impl System,
) -> Stored {
    let stored = disk::store_both(disk, place, header);
    system.say(match stored {
        Stored::Whole => b"files replaced the volume header",
        Stored::OldLeft => b"files replaced the volume header, but the disk keeps an old copy",
        Stored::Failed => b"files cannot replace the volume header",
    });
    stored
}

/// Asks `users` for a new volume and makes it: the disk asks for its setup
/// again until the volume holds its file system and first epoch, and only
/// then takes its finished header.
fn format_encrypted<D: Part>(
    mut disk: D,
    users: &mut impl Users,
    system: &impl System,
) -> Result<Fs<Volume<D>>, Refusal> {
    let partition = disk.bytes();
    let new = users.new_volume(partition).ok_or(NO_KEY)?;
    if !disk::begin(&mut disk, &new.first) {
        return Err(NOT_FORMATTED);
    }
    let seal = *block_seal_key(new.key.expose()).expose();
    let volume = Volume::new(disk, &new.key);
    let mut directory_key = [0; 16];
    if !system.random(&mut directory_key) {
        return Err(NOT_FORMATTED);
    }
    let len = disk::file_system_len(partition).ok_or(NOT_FORMATTED)?;
    let blocks = (len / BLOCK_BYTES).min(MAX_BLOCKS);
    let mut fs =
        Fs::format_sealed(volume, blocks, directory_key, seal).map_err(|_| NOT_FORMATTED)?;
    fs.set_epoch(new.epoch).map_err(|_| RECORD_EPOCH)?;
    match disk::store_both(&mut fs.device_mut().disk, 0, &new.finished) {
        Stored::Failed => Err(NOT_FORMATTED),
        Stored::Whole | Stored::OldLeft => Ok(fs),
    }
}

#[cfg(test)]
mod tests;
