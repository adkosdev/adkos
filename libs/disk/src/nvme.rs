//! Attack: `fuzz nvme_answers`
//!
//! `NVMe` (NVM Express Base Specification 2.0): the controller capabilities
//! register, completion queue entries and the `IDENTIFY` namespace data.

use adkos_bytes::Fields;

/// `CAP.CSS` bit 37: the controller runs the NVM command set.
const NVM_COMMANDS: u64 = 1 << 37;
/// The shortest wait for the controller to become ready, in milliseconds,
/// whatever `CAP.TO` says.
const MIN_TIMEOUT: u64 = 500;
/// `CAP.TO` counts in units of 500 ms.
const TIMEOUT_UNIT: u64 = 500;
/// The base-2 logarithm of the only sector size the driver uses, 512 bytes.
const SECTOR_SHIFT: u32 = 9;
/// The bytes of a completion queue entry.
pub const COMPLETION: usize = 16;
/// Where `IDENTIFY` namespace data gives the number of LBA formats
/// (`NLBAF`).
const FORMATS_AT: usize = 25;
/// Where it gives the format in use (`FLBAS`).
const CHOSEN_AT: usize = 26;
/// Where its list of LBA formats starts, 4 bytes each.
const FORMAT_LIST_AT: usize = 128;
/// The most LBA formats a namespace lists: `NLBAF` counts them from 0.
const MAX_FORMATS: u8 = 64;
/// The bytes at the start of `IDENTIFY` namespace data that
/// [`namespace_sectors`] reads: up to the last LBA format.
pub const NAMESPACE_FIELDS: usize = FORMAT_LIST_AT + 4 * MAX_FORMATS as usize;

/// Where `IDENTIFY` controller data tells of a volatile write cache (`VWC`).
const CACHE_AT: usize = 525;
/// Where it gives the most data of one command (`MDTS`).
const LONGEST_AT: usize = 77;
/// The bytes at the start of `IDENTIFY` controller data that [`cached`] and
/// [`longest`] read.
pub const CONTROLLER_FIELDS: usize = CACHE_AT + 1;

/// Whether what the controller says is written may still be lost with the
/// power, until a flush, from its `IDENTIFY` data: it has a volatile write
/// cache, even if turned off.
#[must_use]
pub fn cached(identify: &[u8; CONTROLLER_FIELDS]) -> bool {
    let [.., cache] = *identify;
    cache & 1 != 0
}

/// The most bytes one command may move, up to `limit`, from the controller's
/// `IDENTIFY` data: a power of two of memory pages of 4 KiB, or any amount if
/// it says 0.
#[must_use]
pub fn longest(identify: &[u8; CONTROLLER_FIELDS], limit: usize) -> usize {
    let most = match identify[LONGEST_AT] {
        0 => None,
        pages => 4096_usize.checked_shl(pages.into()),
    };
    most.filter(|&most| most > 0)
        .map_or(limit, |most| most.min(limit))
}

/// What the driver needs from the capabilities register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// The entries each queue gets, at least 2.
    pub depth: u16,
    /// How long the controller may take to become ready or reset, in
    /// milliseconds.
    pub timeout: u64,
    /// The bytes between doorbell registers: 4 times a power of two up to
    /// 2^15.
    pub stride: usize,
}

impl Capabilities {
    /// Reads `CAP`, giving each queue at most `limit` entries. `None` for a
    /// controller without the NVM command set, one whose smallest memory
    /// page is not 4 KiB, or one whose queues take fewer than two entries.
    #[must_use]
    pub fn read(capabilities: u64, limit: u16) -> Option<Self> {
        let smallest_page = capabilities >> 48 & 0xf;
        if capabilities & NVM_COMMANDS == 0 || smallest_page != 0 {
            return None;
        }
        Some(Self {
            depth: queue_depth(capabilities, limit)?,
            timeout: ready_timeout(capabilities),
            stride: 4 << (capabilities >> 32 & 0xf),
        })
    }
}

/// How long the controller may take to become ready or reset, in
/// milliseconds, from `CAP.TO` in `capabilities`: at least 500 ms.
#[must_use]
pub fn ready_timeout(capabilities: u64) -> u64 {
    (capabilities >> 24 & 0xff)
        .saturating_mul(TIMEOUT_UNIT)
        .max(MIN_TIMEOUT)
}

/// The entries a queue gets: the controller's maximum (`CAP.MQES`, a
/// count from zero) capped at `limit`, or `None` when the controller
/// reports fewer than the two entries a queue needs.
fn queue_depth(capabilities: u64, limit: u16) -> Option<u16> {
    let entries = (capabilities & 0xffff).saturating_add(1);
    let depth = u16::try_from(entries).map_or(limit, |entries| entries.min(limit));
    (depth >= 2).then_some(depth)
}

/// What the last word of a completion queue entry says about the command
/// `expected` (its command identifier), when the queue's current phase is
/// `phase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completion {
    /// The controller has not written this entry in this lap yet.
    Pending,
    /// The entry completes the command, successfully.
    Done,
    /// The entry fails the command, or answers another one.
    Failed,
}

impl Completion {
    /// Dword 3 holds the command identifier in bits 15:0, the phase tag in
    /// bit 16 and the status in bits 31:17, 0 on success.
    #[must_use]
    pub const fn read(word: u32, phase: bool, expected: u16) -> Self {
        if (word >> 16 & 1 == 1) != phase {
            Self::Pending
        } else if word & 0xffff == expected as u32 && word >> 17 == 0 {
            Self::Done
        } else {
            Self::Failed
        }
    }
}

/// Where a queue of `depth` entries is: the next entry and the phase tag
/// that marks the entries of this lap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub index: u16,
    pub phase: bool,
}

impl Position {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            index: 0,
            phase: true,
        }
    }

    /// Moves to the next of `depth` entries, flipping the phase on each
    /// wrap. `depth` is at least 1.
    pub const fn advance(&mut self, depth: u16) {
        let next = self.index.saturating_add(1);
        self.index = if next >= depth {
            self.phase = !self.phase;
            0
        } else {
            next
        };
    }
}

impl Default for Position {
    fn default() -> Self {
        Self::new()
    }
}

/// The sectors of a namespace from its `IDENTIFY` data: its size (`NSZE`)
/// when the format in use has 512-byte sectors and no metadata, `None`
/// otherwise or for an empty namespace. Metadata would make each block
/// longer than a sector, interleaved or sent to a pointer the driver never
/// sets, so such a format is refused. `FLBAS` names the format in bits 3:0, with bits 6:5
/// above them only when the namespace lists more than 16 formats (`NLBAF`,
/// counted from 0); a format past the list is refused.
#[must_use]
pub fn namespace_sectors(identify: &[u8]) -> Option<u64> {
    let fields = Fields::new(identify);
    let sectors = fields.u64_le(0)?;
    let formats = fields
        .u8(FORMATS_AT)?
        .checked_add(1)
        .filter(|&formats| formats <= MAX_FORMATS)?;
    let flbas = fields.u8(CHOSEN_AT)?;
    let high = if formats > 16 { flbas >> 5 & 3 } else { 0 };
    let chosen = flbas & 0xf | high << 4;
    if chosen >= formats || sectors == 0 {
        return None;
    }
    let at = FORMAT_LIST_AT.saturating_add(usize::from(chosen).saturating_mul(4));
    let format = fields.u32_le(at)?;
    let metadata = format & 0xffff;
    (format >> 16 & 0xff == SECTOR_SHIFT && metadata == 0).then_some(sectors)
}

#[cfg(test)]
mod tests;
