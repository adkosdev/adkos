//! How `files` opens the encrypted volume of a disk: it asks `users` for the
//! key, refuses a volume that is out of step with its header or with the boot
//! counter, and stores the headers `users` answers in an order that a power
//! loss at any point leaves whole.
//!
//! Attack: `mutants user/src/volume_mount.rs`

use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::volume::{self, Device, Error};
use adkos_fs::v7::{BLOCK, Block, Refused};
use adkos_vault::header::disk::{self, Held, Stored};
use adkos_vault::header::{self, FILE_SYSTEM};

const BLOCK_BYTES: u64 = BLOCK as u64;
const _: () = assert!(BLOCK == disk::UNIT);
/// The date of what is made without a clock, which none serves yet.
const NO_DATE: u64 = 0;
/// Bytes of a volume's key.
pub const KEY: usize = 64;

/// The line `files` says when it opens no volume on a disk that holds one,
/// before it ends.
pub type Refusal = &'static [u8];

const OUT_OF_STEP: Refusal = b"files refused a volume out of step with the boot counter";
const OLD_HEADER: Refusal = b"files refused a volume header older than its volume";
const RECORD_EPOCH: Refusal = b"files cannot record the boot counter in the volume";
const READ_ONLY: Refusal =
    b"files cannot record the boot counter in the volume: a newer release changed it";
const SERVED_TO_READ: &[u8] = b"files serves the volume to be read only";
const NO_KEY: Refusal = b"files was refused the volume key";
const NOT_SEALED: Refusal = b"files cannot seal the disk again: the disk refused its header";
const NO_SEAL: Refusal = b"files was refused a new seal of the disk";
const NO_HEADER: Refusal = b"files does not take the volume header";
const NOT_FORMATTED: Refusal = b"files cannot format the disk";

/// The partition that holds the volume.
pub trait Part: disk::Disk {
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
    /// Seals the disk again, asked once the volume took its header.
    fn reseal(&mut self) -> Option<Settled>;
    /// Whether the person agrees that the volume, which is out of step with
    /// the boot counter, takes the counter's value.
    fn adopt(&mut self) -> bool;
    /// Whether the person agrees that the volume, which cannot record the boot
    /// counter, is only read on this boot; told whether the disk `kept` its
    /// header before.
    fn only_read(&mut self, kept: bool) -> bool;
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

/// A volume `users` opened: its key and what `files` settles of it, `None`
/// when `users` first seals the disk again (see [`Users::reseal`]).
#[expect(
    missing_debug_implementations,
    reason = "it holds the volume's key, which is never printed"
)]
pub struct Opened {
    pub key: Secret<[u8; KEY]>,
    pub settled: Option<Settled>,
}

/// The copy a volume's header goes in first and that header, when `users` has
/// one to store, the boot counter's value and whether the volume adopts it.
#[derive(Debug, Clone)]
pub struct Settled {
    pub header: Option<(usize, Vec<u8>)>,
    pub epoch: u64,
    pub adopt: bool,
}

/// The blocks of the file system on a partition.
#[derive(Debug)]
pub struct Blocks<D>(D);

impl<D> Blocks<D> {
    /// The partition.
    pub const fn part(&self) -> &D {
        &self.0
    }
}

/// The files of a volume on a partition.
pub type Volume<D> = Files<Blocks<D>>;

/// Where the volume's `block` lies on the disk, in bytes.
fn on_disk(block: u64) -> Option<u64> {
    block.checked_mul(BLOCK_BYTES)?.checked_add(FILE_SYSTEM)
}

impl<D: disk::Disk> Device for Blocks<D> {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        on_disk(first).is_some_and(|at| self.0.read(at, blocks.as_flattened_mut()))
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        on_disk(first).is_some_and(|at| self.0.write(at, blocks.as_flattened()))
    }

    fn flush(&mut self) -> bool {
        self.0.flush()
    }

    fn discard(&mut self, _first: u64, _len: u64) {}
}

/// The generation of the header `stored`, which `key` proves.
fn generation(stored: &[u8], partition: u64, key: &[u8; KEY]) -> Option<u64> {
    let copies = header::read([stored, &[]], partition).ok()?;
    Some(copies.prove(key)?.header().generation())
}

/// What was found on the disks before the first that could not be looked at, and
/// why that one could not. The looks at the rest are made too, since each also
/// confirms the base slot on trial of its disk.
pub fn before_unseen<T, E>(
    looks: impl Iterator<Item = Result<Option<T>, E>>,
) -> (Vec<T>, Option<E>) {
    let (mut found, mut unseen) = (Vec::new(), None);
    for look in looks {
        match look {
            Ok(look) if unseen.is_none() => found.extend(look),
            Ok(_) => {}
            Err(why) => unseen = unseen.or(Some(why)),
        }
    }
    (found, unseen)
}

/// Sets up or mounts the encrypted `disk` that holds `held`.
pub fn open<D: Part>(
    disk: D,
    held: &Held,
    users: &mut impl Users,
    system: &impl System,
) -> Result<Volume<D>, Refusal> {
    match held {
        Held::Scratch => format_encrypted(disk, users, system),
        Held::Header(copies) => mount_encrypted(disk, copies, users, system),
        Held::Older | Held::Unknown => Err(b"files cannot open that disk"),
    }
}

/// Asks `users` for the key that opens the volume with these `copies` of its
/// header, then mounts it if it is in step with that header and with the boot
/// counter. A header `users` answers is stored only in a volume in step, and
/// before the counter moves, which tells `users` whether it was; a cut in
/// between leaves the old one, which `users` changes again on the next boot. A
/// new boot counter is adopted as the volume's epoch, and so is one the volume
/// is out of step with, once the person agrees. `users` seals a disk again
/// only once the volume took its header, so an older one costs nothing. A
/// volume that cannot record the counter, or whose disk refuses the header it
/// is sealed again with, is only read, once the person agrees (see
/// [`serve_to_read`]).
fn mount_encrypted<D: Part>(
    disk: D,
    copies: &[Vec<u8>; 2],
    users: &mut impl Users,
    system: &impl System,
) -> Result<Volume<D>, Refusal> {
    let partition = disk.bytes();
    let opened = users.open(partition, copies).ok_or(NO_KEY)?;
    let key = opened.key.expose();
    let copies = header::read([&copies[0], &copies[1]], partition).map_err(|_| NO_HEADER)?;
    let header = copies.prove(key).ok_or(NO_HEADER)?.header();
    let (keys, identity) = header.file_system(key);
    let mut files = volume::Volume::mount(Blocks(disk), keys, identity)
        .and_then(Files::mount)
        .map_err(unmounted)?;
    let recorded = *files.superblock().map_err(unmounted)?;
    if header.generation() < recorded.header_generation {
        return Err(OLD_HEADER);
    }
    let resealed = opened.settled.is_none();
    let settled = opened.settled.or_else(|| users.reseal()).ok_or(NO_SEAL)?;
    let mut epoch = recorded.epoch;
    if settled.adopt || agreed(epoch, settled.epoch, users, system)? {
        epoch = settled.epoch;
        if let Err(error) = files.record_boot(epoch, recorded.header_generation) {
            let kept = settled.header.is_some();
            return serve_to_read(files, unrecorded(error), kept, users, system);
        }
    }
    let next = next_epoch(epoch, settled.epoch)?;
    let (mut in_force, mut is_kept) = (header.generation(), false);
    if let Some((place, changed)) = &settled.header {
        let changed_generation = generation(changed, partition, key).ok_or(NO_HEADER)?;
        is_kept = store_header(&mut files.device().0, *place, changed, system) == Stored::Failed;
        if !is_kept {
            in_force = changed_generation;
        }
    }
    if resealed && is_kept {
        return serve_to_read(files, NOT_SEALED, true, users, system);
    }
    if next.is_some() || in_force != recorded.header_generation {
        let recorded = files.record_boot(next.unwrap_or(epoch), in_force);
        match recorded {
            Err(error) if next.is_some() => {
                return serve_to_read(files, unrecorded(error), is_kept, users, system);
            }
            Err(error) => system.say(unrecorded(error)),
            Ok(()) => {}
        }
    }
    if next.is_some() && users.advance(is_kept) != next {
        return Err(b"files cannot move the boot counter");
    }
    Ok(files)
}

/// Whether a volume that records the epoch `recorded`, out of step with
/// `counter`, adopts it, which the person has to agree to; one in step has
/// nothing to adopt.
fn agreed(
    recorded: u64,
    counter: u64,
    users: &mut impl Users,
    system: &impl System,
) -> Result<bool, Refusal> {
    if next_epoch(recorded, counter).is_ok() {
        return Ok(false);
    }
    system.say(b"files found a volume out of step with the boot counter");
    if users.adopt() {
        Ok(true)
    } else {
        Err(OUT_OF_STEP)
    }
}

/// The mounted `files`, to be read only for what `refusal` says, once the person
/// agrees. The boot counter stays, so the
/// volume is still in step on the next boot, and nothing is written, which a
/// copy of the disk made before would undo unseen. `kept` says whether the disk
/// has its header before.
fn serve_to_read<D: Part>(
    mut files: Volume<D>,
    refusal: Refusal,
    kept: bool,
    users: &mut impl Users,
    system: &impl System,
) -> Result<Volume<D>, Refusal> {
    system.say(refusal);
    files.only_read();
    files.superblock().map_err(unmounted)?;
    if !users.only_read(kept) {
        return Err(refusal);
    }
    system.say(SERVED_TO_READ);
    Ok(files)
}

/// What `files` says when the volume does not record the boot counter for
/// `error`.
const fn unrecorded(error: Error) -> Refusal {
    match error {
        Error::ReadOnly => READ_ONLY,
        _ => RECORD_EPOCH,
    }
}

/// What `files` says when the volume does not mount for `error`.
fn unmounted(error: Error) -> Refusal {
    match error {
        Error::Device => b"files cannot mount the volume: the disk failed to read or write it",
        Error::Refused(Refused::Corrupt) => b"files cannot mount the volume: it is damaged",
        Error::Refused(Refused::Unsupported) => {
            b"files cannot mount the volume: a newer release made it"
        }
        _ => b"files cannot mount the volume",
    }
}

/// The epoch the volume records next, or `None` when `counter`, the boot
/// counter, is 0: there is no TPM, and nothing to check. Refuses a volume
/// whose `recorded` epoch is behind the counter, which a copy put back from
/// an earlier boot would be. One that recorded the next epoch but lost power
/// before the counter moved is one ahead, and is accepted.
fn next_epoch(recorded: u64, counter: u64) -> Result<Option<u64>, Refusal> {
    if counter == 0 {
        return Ok(None);
    }
    let next = counter.checked_add(1).ok_or(OUT_OF_STEP)?;
    if recorded == counter || recorded == next {
        Ok(Some(next))
    } else {
        Err(OUT_OF_STEP)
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

/// The copies of the header that the disk of the mounted `files` holds.
pub fn headers<D: Part>(files: &mut Volume<D>) -> Option<[Vec<u8>; 2]> {
    match disk::find(&mut files.device().0)? {
        Held::Header(copies) => Some(copies),
        Held::Scratch | Held::Older | Held::Unknown => None,
    }
}

/// Why [`replace_header`] did not store the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotReplaced {
    /// It is not the one that follows the disk's.
    BadHeader,
    /// The disk refused it, and may hold it all the same.
    Device,
}

/// Stores `header`, which follows the newest one on the disk of the mounted
/// `files`, over the copy at `place` and then over the other, which must claim
/// to be the newest, so a cut in between leaves one of the two whole. The
/// volume then takes no older one; when it cannot record that, the next boot
/// tries again.
///
/// # Errors
///
/// Why the header was not stored.
pub fn replace_header<D: Part>(
    files: &mut Volume<D>,
    place: u8,
    header: &[u8],
    system: &impl System,
) -> Result<(), NotReplaced> {
    if files.is_only_read() {
        return Err(NotReplaced::Device);
    }
    let partition = files.device().0.bytes();
    let claimed = |copy: &[u8]| {
        let copies = header::read([copy, &[]], partition).ok()?;
        Some(copies.claims().generation())
    };
    let copies = headers(files).ok_or(NotReplaced::Device)?;
    let [first, second] = copies.each_ref().map(|copy| claimed(copy));
    let newest = first.max(second);
    let kept = match place {
        0 => second,
        1 => first,
        _ => None,
    };
    let next = newest.and_then(|newest| newest.checked_add(1));
    let generation = claimed(header)
        .filter(|generation| Some(*generation) == next && kept == newest)
        .ok_or(NotReplaced::BadHeader)?;
    let place = usize::from(place);
    if store_header(&mut files.device().0, place, header, system) == Stored::Failed {
        return Err(NotReplaced::Device);
    }
    let epoch = files.superblock().map(|recorded| recorded.epoch);
    if let Err(error) = epoch.and_then(|epoch| files.record_boot(epoch, generation)) {
        system.say(unrecorded(error));
    }
    Ok(())
}

/// Asks `users` for a new volume and makes it: the disk asks for its setup
/// again until the volume holds its file system and first epoch, and only
/// then takes its finished header.
fn format_encrypted<D: Part>(
    mut disk: D,
    users: &mut impl Users,
    system: &impl System,
) -> Result<Volume<D>, Refusal> {
    let partition = disk.bytes();
    let new = users.new_volume(partition).ok_or(NO_KEY)?;
    if !disk::begin(&mut disk, &new.first) {
        return Err(NOT_FORMATTED);
    }
    let key = new.key.expose();
    let copies = header::read([&new.first, &[]], partition).map_err(|_| NO_HEADER)?;
    let header = copies.prove(key).ok_or(NO_HEADER)?.header();
    let header_generation = generation(&new.finished, partition, key).ok_or(NO_HEADER)?;
    let mut name_key = [0; 16];
    if !system.random(&mut name_key) {
        return Err(NOT_FORMATTED);
    }
    let (keys, identity) = header.file_system(key);
    let start = volume::New {
        name_key,
        epoch: new.epoch,
        header_generation,
        created: NO_DATE,
    };
    let mut files = volume::Volume::create(Blocks(disk), keys, identity, &start)
        .and_then(Files::mount)
        .map_err(|_| NOT_FORMATTED)?;
    match disk::store_both(&mut files.device().0, 0, &new.finished) {
        Stored::Failed => Err(NOT_FORMATTED),
        Stored::Whole | Stored::OldLeft => Ok(files),
    }
}

#[cfg(test)]
mod tests;
