//! Boots the system on machines drawn from a seed, to find the failures
//! that show up only once in many boots. Each boot draws one kind:
//!
//! - none: the checks of an ordinary boot scenario, with the `stress`
//!   option;
//! - a reset at a drawn moment, and the boot after it gets those checks;
//! - a power cut while it writes files, and the boot after it is checked
//!   for its volume and those files;
//! - the same cut, and a second while the next boot opens its disk and
//!   recovers its volume; the boot after both is checked the same way;
//! - a stop of 1 to 30 seconds while it writes files, as a machine whose
//!   host runs other work, so that its clocks jump;
//! - a disk slowed to 10 to 100 operations a second from a moment of those
//!   writes; after a stop or a slow disk every write must finish and every
//!   file read back whole, with no process killed and no fault or restart;
//! - 1 to 2048 bits of the volume flipped after the files are written and
//!   before the next boot: each file must then read back whole or be
//!   refused, never with other content;
//! - 1 to 2048 bits flipped in the newer of two base slots, and one time in
//!   four in the older one too: the loader refuses what it finds damaged,
//!   starts the other slot, and with none left stops with an error;
//! - a disk that fails every read or every write of one sector, or its
//!   flushes from a drawn one on, once or every time, while the files are
//!   written and read: each write answers `ok` or an error, and none
//!   `ok` after one whose flush a disk refuses for good; each file reads back whole or as an error, and
//!   the next boot holds every file whose write answered `ok`;
//! - the disk taken out at a drawn moment of those writes: the same holds,
//!   and no write answers `ok` after the first refused;
//! - a disk that fills up once some of those files are written: the others
//!   find no room until a large file is removed, the small ones there stay
//!   as they were, and the next boot holds them all;
//! - the network cable pulled for 1 to 20 seconds: the echo is silent
//!   meanwhile, answers again after, and a TCP connection opened before
//!   echoes what it sent while the cable was out or ends with an error,
//!   never hangs;
//! - a network that loses, doubles and holds back packets both ways from the
//!   start, so that they arrive out of order too: connections at once still
//!   echo all they send and the shell opens connections and resolves names;
//! - the TPM lost, or its storage so that it answers errors, 0 to 8 seconds
//!   after the first user's passwords are typed: the shell still answers,
//!   nothing faults and no process is killed or restarted, and the next boot,
//!   with the TPM back, makes the disk anew or opens the one it sealed, and
//!   uses the TPM again;
//! - a run of drawn changes to files whose every write and flush is recorded:
//!   the volume that power cuts at 600 drawn places leave holds what the
//!   shell had answered, that of 300 more on a disk that confirmed flushes it
//!   did not do holds nothing false, and the system boots from one of them;
//! - a power cut at a drawn moment of the first setup, of the boot after it,
//!   of a seal to a new TPM, of a new disk password, of the first boot of a
//!   newer release or of an account made, claimed and removed, with the TPM as
//!   it was then: the next boot asks for the setup or the recovery code again
//!   or opens the disk, with the TPM's release index raised and the account
//!   whole or not there;
//! - 64, 80, 112 or 160 MiB of memory, around the least that opens the
//!   disk, which the line shows as its memory: the loader stops with
//!   an error, or the kernel stops and names the service the memory left
//!   cannot start, or the right password, typed up to four times, opens the
//!   disk and the shell answers, or each time `users` says it had no
//!   memory to check it, which counts as no attempt, and the shell asks
//!   again; never a wrong password, never a wait, nothing faults;
//! - one page or page table, drawn from the first 6000 that programs take,
//!   refused once: a service that could not start is started again, and the
//!   disk opens or the boot ends as one low on memory does; then at most one
//!   program fails, and what it took comes back.
//!
//! `--seed <n> --shrink` looks for a plainer machine that fails as the
//! seed's does ([`shrink`]), booting each one `--boots` times, so that a
//! failure that comes in some boots only is seen too.
//!
//! The run ends with one line a script can count: how many machines there
//! were, how many failed, were skipped or drew a power cut, and of the boots
//! whose console told it, the fastest, mean and slowest time from the loader
//! to the start of the drivers. A failed boot prints
//! the command that boots its machine again and keeps what it printed in
//! `target/chaos/failed-seed-<seed>.txt`, which stays until it is removed.
//!
//! A seed whose boot once failed is kept as a file of its own in
//! `xtask/chaos-seeds/`, named `<seed>.txt`, whose first line is the machine
//! the seed drew, or a plainer one that fails alike, and whose rest says what it found.
//! A kind of machine none of whose seeds failed has one kept too, so that a change that
//! breaks its checks fails before it merges; a host test fails for a kind with none. `--kept` boots the
//! machine each kept file names, which stays the same when later changes
//! make the seed draw another; a host test fails if a file names a machine
//! `--kept` cannot read. A run of the kept seeds ends with
//! that line, with `chaos kept` in place of `chaos seed=<n>`.

mod shrink;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::Result;
use crate::bad_network;
use crate::broken_slots;
use crate::build::{self, Profile};
use crate::flush_cuts;
use crate::little_memory;
use crate::qemu::{self, Machine, Session};
use crate::refused_frame;
use crate::scenarios::{self, Broken, Failing};
use crate::setup_cuts::{self, Stage};

const DEFAULT_BOOTS: u64 = 8;
/// Where the seeds whose boots once failed, and one of each kind, are kept,
/// one file each.
const KEPT_SEEDS: &str = "xtask/chaos-seeds";

/// How the CPUs of a machine are laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Topology {
    cpus: u32,
    /// The `-smp` option when two threads share a core.
    layout: Option<&'static str>,
    /// The CPUs the kernel keeps online: one per core.
    online: u32,
}

const fn topology(cpus: u32, layout: Option<&'static str>, online: u32) -> Topology {
    Topology {
        cpus,
        layout,
        online,
    }
}

const TOPOLOGIES: [Topology; 6] = [
    topology(1, None, 1),
    topology(2, None, 2),
    topology(3, None, 3),
    topology(4, None, 4),
    topology(2, Some("2,sockets=1,cores=1,threads=2"), 1),
    topology(4, Some("4,sockets=1,cores=2,threads=2"), 2),
];
const MOST_CPUS: usize = 4;
const MEMORY_MIB: [u32; 4] = [224, 256, 512, 1024];
/// `qemu64` has no RDRAND, the others do: both sources of the address
/// layout get their boots.
const CPU_MODELS: &[&str] = &["qemu64", scenarios::PROTECTED_CPU, "max"];
/// A reset comes within this long of the start, in steps of a tenth of a
/// second: from inside the firmware to, on a fast host, a kernel that waits
/// for the disk's password.
const LATEST_RESET_TENTHS: u64 = 300;
/// A power cut or the loss of the disk comes within this many milliseconds of
/// the start of a write.
const LATEST_CUT_MS: u64 = 100;
/// The last file of those writes; a disk that fills up does so before it.
const LAST_FILE: usize = scenarios::CUT_FILES - 1;
/// A second cut comes within this many thousandths, after the disk's
/// password on the boot that recovers from a first, of the time the first
/// boot took from its password to its mount: a recovery may take longer
/// than a mount after a clean stop.
const LATEST_RECOVERY_CUT_PERMILLE: u64 = 1500;
/// How many powers of two the bits that rot in the volume between two boots
/// are drawn from: 1 to 2^11 = 2048, from one bit, which most often hits a
/// block no file uses, to enough that the volume no longer mounts.
const ROTTEN_BITS_POWERS: u64 = 12;
/// The memories, in MiB, of a machine short of it: around the least that
/// opens the disk.
const LOW_MEMORY_MIB: [u32; 4] = [64, 80, 112, 160];
/// The stages of sealing a disk that a cut comes in, as a line names them.
const STAGES: &[(&str, Stage)] = &[
    ("setup", Stage::Setup),
    ("boot", Stage::Boot),
    ("seal", Stage::Seal),
    ("renew", Stage::Renew),
    ("raise", Stage::Raise),
    ("accounts", Stage::Accounts),
];
/// What a disk may fail to do, as a line names it.
const FAILING: &[(&str, Failing)] = &[
    ("read", Failing::Read),
    ("write", Failing::Write),
    ("flush", Failing::Flush),
];
/// The longest the network cable stays out, in seconds.
const LONGEST_LINK_DOWN_SECONDS: u64 = 20;
/// The longest a machine stops while it writes, in seconds.
const LONGEST_FREEZE_SECONDS: u64 = 30;
/// The fewest and the most operations a second a slowed disk does.
const SLOW_DISK_IOPS: (u64, u64) = (10, 100);
/// What a slowed disk may add to the writes and the reads, at one operation
/// a second: the time scales down with the operations a second it does.
const SLOW_DISK_TIME: Duration = Duration::from_mins(50);

/// What happens to a first boot before the boot that is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interruption {
    /// The machine is reset this long after it starts.
    Reset(Duration),
    /// The power goes this long into the write of the file of this number.
    PowerCut(usize, Duration),
    /// As [`Self::PowerCut`], and the power goes again on the boot that
    /// recovers from that cut, these thousandths of the first boot's time
    /// from password to mount after the password.
    CutWhileRecovering(usize, Duration, u32),
    /// The machine stops this long from the write of the file of this
    /// number, as a host that runs other work stops it; its clocks jump.
    Freeze(usize, Duration),
    /// From the write of the file of this number, the disk does at most
    /// this many operations a second.
    SlowDisk(usize, u64),
    /// After the files are written, this many bits of the volume rot before
    /// the next boot, at places this number picks.
    RottenBits(usize, u64),
    /// Bits of the base slots flip before the boot; this number picks which.
    BrokenSlots(u64),
    /// The disk fails the reads or the writes that touch one sector, or a
    /// flush, once (`true`) or every time, while the files are written and
    /// read. This number picks the sector or the flush.
    DiskError(Failing, bool, u64),
    /// The disk is taken out this long into the write of the file of this
    /// number.
    DiskLost(usize, Duration),
    /// The disk fills up once the file of this number is written.
    DiskFull(usize),
    /// The network cable is out for this long once the echo answers.
    LinkDown(Duration),
    /// The network loses, doubles and holds back the packets that this number
    /// draws.
    BadNetwork(u64),
    /// The TPM fails so, this long after the first user's passwords are typed.
    TpmLost(Broken, Duration),
    /// The power goes at places of a run of file changes that this number
    /// draws.
    FlushCuts(u64),
    /// The power goes in this stage of sealing the disk to the TPM, at the
    /// moment this number picks.
    SealCut(Stage, u64),
    /// The machine has this many MiB, less than the [`MEMORY_MIB`] the system is
    /// built for, in place of the memory drawn for it.
    LowMemory(u32),
    /// The kernel refuses, once, the page or page table of this number that
    /// programs take, from the first a service takes as it starts.
    RefusedFrame(u64),
}

impl Interruption {
    /// Every number drawn for the kind is as likely; some kinds share one. The
    /// moment is drawn first, so that the draws after it do not depend on the
    /// kind.
    fn draw(state: &mut u64) -> Option<Self> {
        let moment = next(state);
        let file = usize::try_from(moment >> 32).unwrap_or_default() % scenarios::CUT_FILES;
        let (slowest, fastest) = SLOW_DISK_IOPS;
        let latest_tpm_loss_ms = u64::try_from(scenarios::LATEST_TPM_LOSS.as_millis()).unwrap_or(0);
        match next(state) % 15 {
            0 => None,
            1 => Some(Self::Reset(Duration::from_millis(
                100 * (moment % LATEST_RESET_TENTHS),
            ))),
            2 => Some(Self::PowerCut(
                file,
                Duration::from_millis(moment % LATEST_CUT_MS),
            )),
            3 => Some(Self::Freeze(
                file,
                Duration::from_secs(1 + moment % LONGEST_FREEZE_SECONDS),
            )),
            4 => Some(Self::SlowDisk(
                file,
                slowest + moment % (fastest - slowest + 1),
            )),
            5 if moment >> 32 & 1 == 1 => Some(Self::BrokenSlots(next(state))),
            5 => Some(Self::RottenBits(
                1 << (moment % ROTTEN_BITS_POWERS),
                next(state),
            )),
            6 => Some(Self::DiskError(
                pick(FAILING, state).1,
                moment & 1 == 1,
                next(state),
            )),
            7 if moment >> 32 & 1 == 1 => Some(Self::BadNetwork(next(state))),
            7 => Some(Self::LinkDown(Duration::from_secs(
                1 + moment % LONGEST_LINK_DOWN_SECONDS,
            ))),
            8 => Some(Self::TpmLost(
                if moment >> 32 & 1 == 0 {
                    Broken::Chip
                } else {
                    Broken::Storage
                },
                Duration::from_millis(moment % (latest_tpm_loss_ms + 1)),
            )),
            9 if moment >> 32 & 1 == 1 => Some(Self::RefusedFrame(1 + moment % LAST_REFUSED_FRAME)),
            9 => Some(Self::LowMemory(pick(&LOW_MEMORY_MIB, state))),
            10 => Some(Self::FlushCuts(moment)),
            11 => Some(Self::SealCut(pick(STAGES, state).1, moment)),
            12 => Some(Self::DiskLost(
                file,
                Duration::from_millis(moment % LATEST_CUT_MS),
            )),
            13 => Some(Self::DiskFull(file % LAST_FILE)),
            _ => Some(Self::CutWhileRecovering(
                file,
                Duration::from_millis(moment % LATEST_CUT_MS),
                u32::try_from(next(state) % LATEST_RECOVERY_CUT_PERMILLE).unwrap_or_default(),
            )),
        }
    }
}

/// The last page or page table that may be refused. The disk is open after
/// 1900 to 3300, and each program run after it takes some 600.
const LAST_REFUSED_FRAME: u64 = 6000;

/// The machine one seed draws.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Draw {
    topology: Topology,
    memory_mib: u32,
    cpu: &'static str,
    interruption: Option<Interruption>,
}

impl Draw {
    /// The machine `seed` draws; a machine short of memory gets the memory
    /// its kind drew in place of the usual one.
    fn from_seed(seed: u64) -> Self {
        let mut state = seed;
        let topology = pick(&TOPOLOGIES, &mut state);
        let usual = pick(&MEMORY_MIB, &mut state);
        let cpu = pick(CPU_MODELS, &mut state);
        let interruption = Interruption::draw(&mut state);
        let memory_mib = match interruption {
            Some(Interruption::LowMemory(mib)) => mib,
            _ => usual,
        };
        Self {
            topology,
            memory_mib,
            cpu,
            interruption,
        }
    }

    fn machine(&self, esp: PathBuf) -> Machine {
        let machine = Machine::new(esp)
            .cpus(self.topology.cpus)
            .memory(self.memory_mib)
            .option("-cpu", self.cpu);
        match self.topology.layout {
            Some(layout) => machine.option("-smp", layout),
            None => machine,
        }
    }

    /// Whether the power goes while this machine sets up, writes or recovers.
    const fn draws_a_power_cut(&self) -> bool {
        matches!(
            self.interruption,
            Some(
                Interruption::PowerCut(..)
                    | Interruption::CutWhileRecovering(..)
                    | Interruption::FlushCuts(_)
                    | Interruption::SealCut(..)
            )
        )
    }

    fn hardware(&self) -> String {
        let Topology { cpus, online, .. } = self.topology;
        format!("cpus={cpus} online={online} io-apics=1 apic=any clock=acpi-pm")
    }
}

impl fmt::Display for Draw {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Topology { cpus, online, .. } = self.topology;
        write!(
            formatter,
            "cpus={cpus} online={online} memory={} cpu={}",
            self.memory_mib, self.cpu
        )?;
        match self.interruption {
            Some(Interruption::Reset(after)) => {
                write!(formatter, " reset-after={}ms", after.as_millis())
            }
            Some(Interruption::PowerCut(file, after)) => {
                write!(formatter, " power-cut=file-{file}+{}ms", after.as_millis())
            }
            Some(Interruption::DiskLost(file, after)) => {
                write!(formatter, " disk-lost=file-{file}+{}ms", after.as_millis())
            }
            Some(Interruption::DiskFull(file)) => write!(formatter, " disk-full=file-{file}"),
            Some(Interruption::CutWhileRecovering(file, after, recovering)) => write!(
                formatter,
                " power-cut=file-{file}+{}ms recovery-cut={recovering}permille-of-mount",
                after.as_millis()
            ),
            Some(Interruption::RottenBits(flips, places)) => {
                write!(formatter, " rotten-bits={flips}@{places:x}")
            }
            Some(Interruption::LinkDown(down)) => {
                write!(formatter, " link-down={}s", down.as_secs())
            }
            Some(Interruption::DiskError(failing, once, pick)) => write!(
                formatter,
                " disk-error={}-{}@{pick:x}",
                name_of(FAILING, failing),
                if once { "once" } else { "always" }
            ),
            Some(Interruption::Freeze(file, pause)) => {
                write!(formatter, " freeze=file-{file}+{}s", pause.as_secs())
            }
            Some(Interruption::SlowDisk(file, iops)) => {
                write!(formatter, " slow-disk=file-{file}@{iops}iops")
            }
            Some(Interruption::TpmLost(Broken::Chip, after)) => {
                write!(formatter, " tpm-lost-after={}ms", after.as_millis())
            }
            Some(Interruption::TpmLost(Broken::Storage, after)) => {
                write!(formatter, " tpm-storage-lost-after={}ms", after.as_millis())
            }
            Some(Interruption::BadNetwork(draw)) => write!(formatter, " bad-network={draw:x}"),
            Some(Interruption::BrokenSlots(draw)) => write!(formatter, " broken-slots={draw:x}"),
            Some(Interruption::FlushCuts(draw)) => write!(formatter, " flush-cuts={draw:x}"),
            Some(Interruption::SealCut(stage, draw)) => {
                write!(formatter, " seal-cut={}@{draw:x}", name_of(STAGES, stage))
            }
            Some(Interruption::LowMemory(_)) => write!(formatter, " low-memory"),
            Some(Interruption::RefusedFrame(number)) => {
                write!(formatter, " refused-frame={number}")
            }
            None => Ok(()),
        }
    }
}

impl Draw {
    /// The machine `line` names, as a draw prints it; `None` unless every word is read.
    fn parse(line: &str) -> Option<Self> {
        let mut words = line.split_whitespace();
        let cpus: u32 = value(words.next()?, "cpus")?.parse().ok()?;
        let online: u32 = value(words.next()?, "online")?.parse().ok()?;
        let memory_mib = value(words.next()?, "memory")?.parse().ok()?;
        let cpu_name = value(words.next()?, "cpu")?;
        let topology = *TOPOLOGIES
            .iter()
            .find(|topology| topology.cpus == cpus && topology.online == online)?;
        let cpu = *CPU_MODELS.iter().find(|model| **model == cpu_name)?;
        let rest: Vec<&str> = words.collect();
        Some(Self {
            topology,
            memory_mib,
            cpu,
            interruption: match rest.as_slice() {
                [] => None,
                ["low-memory"] => Some(Interruption::LowMemory(
                    *LOW_MEMORY_MIB.iter().find(|mib| **mib == memory_mib)?,
                )),
                words => Some(Interruption::parse(words)?),
            },
        })
    }
}

impl Interruption {
    /// The interruption `words` name, as a draw prints it.
    fn parse(words: &[&str]) -> Option<Self> {
        let (first, second) = match words {
            [first] => (*first, None),
            [first, second] => (*first, Some(*second)),
            _ => return None,
        };
        let (key, text) = first.split_once('=')?;
        let interruption = match (key, second) {
            ("reset-after", None) => Self::Reset(Duration::from_millis(number(text, "ms")?)),
            ("power-cut", None) => {
                let (file, after) = in_file(text, '+', "ms")?;
                Self::PowerCut(file, Duration::from_millis(after))
            }
            ("disk-lost", None) => {
                let (file, after) = in_file(text, '+', "ms")?;
                Self::DiskLost(file, Duration::from_millis(after))
            }
            ("refused-frame", None) => Self::RefusedFrame(text.parse().ok()?),
            ("disk-full", None) => {
                let file = text.strip_prefix("file-")?.parse().ok()?;
                (file < LAST_FILE).then_some(Self::DiskFull(file))?
            }
            ("power-cut", Some(recovery)) => {
                let (file, after) = in_file(text, '+', "ms")?;
                let permille = number(value(recovery, "recovery-cut")?, "permille-of-mount")?;
                Self::CutWhileRecovering(file, Duration::from_millis(after), permille)
            }
            ("rotten-bits", None) => {
                let (flips, places) = text.split_once('@')?;
                Self::RottenBits(flips.parse().ok()?, u64::from_str_radix(places, 16).ok()?)
            }
            ("tpm-lost-after", None) => {
                Self::TpmLost(Broken::Chip, Duration::from_millis(number(text, "ms")?))
            }
            ("tpm-storage-lost-after", None) => {
                Self::TpmLost(Broken::Storage, Duration::from_millis(number(text, "ms")?))
            }
            ("bad-network", None) => Self::BadNetwork(u64::from_str_radix(text, 16).ok()?),
            ("broken-slots", None) => Self::BrokenSlots(u64::from_str_radix(text, 16).ok()?),
            ("flush-cuts", None) => Self::FlushCuts(u64::from_str_radix(text, 16).ok()?),
            ("seal-cut", None) => {
                let (name, draw) = text.split_once('@')?;
                Self::SealCut(named(STAGES, name)?, u64::from_str_radix(draw, 16).ok()?)
            }
            ("link-down", None) => Self::LinkDown(Duration::from_secs(number(text, "s")?)),
            ("disk-error", None) => {
                let (kind, pick) = text.split_once('@')?;
                let (operation, times) = kind.split_once('-')?;
                let failing = named(FAILING, operation)?;
                let once = choice(times, "once", "always")?;
                Self::DiskError(failing, once, u64::from_str_radix(pick, 16).ok()?)
            }
            ("freeze", None) => {
                let (file, pause) = in_file(text, '+', "s")?;
                Self::Freeze(file, Duration::from_secs(pause))
            }
            ("slow-disk", None) => {
                let (file, iops) = in_file(text, '@', "iops")?;
                Self::SlowDisk(file, iops)
            }
            _ => return None,
        };
        Some(interruption)
    }
}

/// The name `list` gives `wanted`.
fn name_of<T: Copy + PartialEq>(list: &[(&'static str, T)], wanted: T) -> &'static str {
    let named = list.iter().find(|(_, listed)| *listed == wanted);
    named.map_or("", |(name, _)| name)
}

/// What `list` names `name`.
fn named<T: Copy>(list: &[(&str, T)], name: &str) -> Option<T> {
    let (_, found) = list.iter().find(|(listed, _)| *listed == name)?;
    Some(*found)
}

/// Whether `word` is `yes` rather than `no`; `None` when it is neither.
fn choice(word: &str, yes: &str, no: &str) -> Option<bool> {
    if word == yes {
        Some(true)
    } else if word == no {
        Some(false)
    } else {
        None
    }
}

/// The value of `word` when it is `key=value`.
fn value<'a>(word: &'a str, key: &str) -> Option<&'a str> {
    word.strip_prefix(key)?.strip_prefix('=')
}

/// The number `text` gives before `unit`.
fn number<T: std::str::FromStr>(text: &str, unit: &str) -> Option<T> {
    text.strip_suffix(unit)?.parse().ok()
}

/// The file number and the number after `separator` and before `unit` of `file-<n><separator>`.
fn in_file(text: &str, separator: char, unit: &str) -> Option<(usize, u64)> {
    let (file, rest) = text.strip_prefix("file-")?.split_once(separator)?;
    Some((file.parse().ok()?, number(rest, unit)?))
}

/// `SplitMix64`: enough to spread a seed over a few small tables.
pub fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mixed = (*state ^ (*state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

fn pick<T: Copy>(choices: &[T], state: &mut u64) -> T {
    let random = usize::try_from(next(state) >> 32).unwrap_or(usize::MAX);
    choices[random % choices.len()]
}

/// What the command line asks for: the seed of the first boot, if given, and
/// how many boots; each later boot takes the next seed. With `kept`, the kept
/// seeds instead; with `shrink`, only the first seed, and plainer machines.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    seed: Option<u64>,
    boots: u64,
    kept: bool,
    shrink: bool,
}

fn parse(options: &[String]) -> Result<Request> {
    let mut request = Request {
        seed: None,
        boots: DEFAULT_BOOTS,
        kept: false,
        shrink: false,
    };
    let mut words = options.iter().map(String::as_str);
    while let Some(word) = words.next() {
        let mut number = || {
            words
                .next()
                .and_then(|text| text.parse::<u64>().ok())
                .ok_or_else(|| format!("{word} takes a number\n\n{}", crate::USAGE))
        };
        match word {
            "--seed" => request.seed = Some(number()?),
            "--boots" => request.boots = number()?.max(1),
            "--kept" => request.kept = true,
            "--shrink" => request.shrink = true,
            "--release" | "--kasan" => {}
            _ => return Err(format!("unknown option {word}\n\n{}", crate::USAGE).into()),
        }
    }
    if request.shrink && (request.seed.is_none() || request.kept) {
        return Err(format!("--shrink takes a --seed\n\n{}", crate::USAGE).into());
    }
    let counted = request.seed.is_some() || request.boots != DEFAULT_BOOTS;
    if request.kept && counted {
        return Err(format!("--kept takes no --seed or --boots\n\n{}", crate::USAGE).into());
    }
    Ok(request)
}

/// The option that builds `profile`, as the command to repeat a boot needs it.
const fn flag(profile: Profile) -> &'static str {
    match profile {
        Profile::Debug => "",
        Profile::Release => " --release",
        Profile::Kasan => " --kasan",
    }
}

fn seed_from_the_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Without KVM a boot gets a host core for each CPU it may draw: its sleep
/// and idle checks measure the host's time.
fn boots_at_once(cores: usize, kvm: bool) -> usize {
    if kvm {
        cores
    } else {
        (cores / MOST_CPUS).max(1)
    }
}

/// Every kept seed, read from its file's name, with the machine its first line names. Every
/// file there must be named `<seed>.txt`, the seed written as it prints, and name a machine
/// [`Draw::parse`] reads.
fn kept_seeds(folder: &Path) -> Result<Vec<(u64, Draw)>> {
    let mut seeds = Vec::new();
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        let seed = path
            .file_name()
            .and_then(|name| seed_named(name.to_str()?))
            .ok_or_else(|| format!("{} is not named <seed>.txt", path.display()))?;
        let text = fs::read_to_string(&path)?;
        let line = text.lines().next().unwrap_or_default();
        let machine = Draw::parse(line)
            .ok_or_else(|| format!("{} names no machine: {line:?}", path.display()))?;
        seeds.push((seed, machine));
    }
    if seeds.is_empty() {
        return Err(format!("no seeds kept in {}", folder.display()).into());
    }
    seeds.sort_unstable_by_key(|(seed, _)| *seed);
    Ok(seeds)
}

/// The seed a kept file's `name` gives, written as the seed prints.
fn seed_named(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".txt")?;
    let seed = digits.parse::<u64>().ok()?;
    (seed.to_string() == digits).then_some(seed)
}

/// Boots the drawn machines, or shrinks one, as `options` ask.
pub fn run(profile: Profile, options: &[String]) -> Result {
    let request = parse(options)?;
    scenarios::note_profile(profile);
    let first = request.seed.unwrap_or_else(seed_from_the_clock);
    let (from, machines): (String, Vec<(u64, Draw)>) = if request.kept {
        (
            "kept".to_owned(),
            kept_seeds(&build::workspace().join(KEPT_SEEDS))?,
        )
    } else {
        let machines = (0..request.boots)
            .map(|index| first.wrapping_add(index))
            .map(|seed| (seed, Draw::from_seed(seed)))
            .collect();
        (format!("seed={first}"), machines)
    };
    let esp = build::system(profile, true)?;
    if request.shrink {
        return shrink::run(first, request.boots, |machines| {
            boot_all(&esp, machines, |seed, draw| {
                (draw == Draw::from_seed(seed)).then(|| repeat_seed(seed, profile))
            })
        });
    }
    let ends = boot_all(&esp, &machines, |seed, _| {
        Some(if request.kept {
            format!("cargo xtask chaos --kept{}", flag(profile))
        } else {
            repeat_seed(seed, profile)
        })
    });
    let failed = ends
        .iter()
        .filter(|end| matches!(end, End::Failed(_)))
        .count();
    let skipped = ends
        .iter()
        .filter(|end| matches!(end, End::Skipped))
        .count();
    println!(
        "chaos {from} scenarios={} failed={failed} skipped={skipped} power-cuts={} {}",
        machines.len(),
        machines
            .iter()
            .filter(|(_, draw)| draw.draws_a_power_cut())
            .count(),
        spread(&qemu::take_boot_times())
    );
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} boots failed").into())
    }
}

/// How many boots told how long they took to start the drivers, and the
/// fastest, the mean and the slowest of those `times`, in milliseconds.
fn spread(times: &[u64]) -> String {
    let (Some(fastest), Some(slowest)) = (times.iter().min(), times.iter().max()) else {
        return "booted=0".to_owned();
    };
    let boots = times.len();
    let mean = times.iter().sum::<u64>() / boots as u64;
    format!("booted={boots} fastest={fastest}ms mean={mean}ms slowest={slowest}ms")
}

/// The command that boots the machine of `seed` again.
fn repeat_seed(seed: u64, profile: Profile) -> String {
    format!("cargo xtask chaos --seed {seed} --boots 1{}", flag(profile))
}

/// Boots `machines`, several at once, and prints how each ended; `again`
/// gives the command that repeats a boot, whose output is then kept if it fails.
fn boot_all(
    esp: &Path,
    machines: &[(u64, Draw)],
    again: impl Fn(u64, Draw) -> Option<String> + Sync,
) -> Vec<End> {
    let cores = thread::available_parallelism().map_or(1, usize::from);
    let started = AtomicUsize::new(0);
    let boots = |worker: usize| {
        let mut ends = Vec::new();
        while let Some(&(seed, draw)) = machines.get(started.fetch_add(1, Ordering::Relaxed)) {
            ends.push(boot(esp, worker, seed, draw, again(seed, draw)));
        }
        ends
    };
    thread::scope(|scope| {
        let workers: Vec<_> = (0..boots_at_once(cores, qemu::has_kvm()))
            .map(|worker| {
                scope.spawn({
                    let boots = &boots;
                    move || boots(worker)
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| {
                let ends = worker.join();
                ends.unwrap_or_else(|_| vec![End::Failed("the boot's thread panicked".to_owned())])
            })
            .collect()
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum End {
    Passed,
    Skipped,
    /// With the error it ended with.
    Failed(String),
}

impl End {
    fn error(&self) -> Option<&str> {
        match self {
            Self::Failed(error) => Some(error),
            Self::Passed | Self::Skipped => None,
        }
    }
}

/// Boots the machine `seed` draws and prints how it ended; keeps the output
/// of a failed boot that `again` repeats.
fn boot(esp: &Path, worker: usize, seed: u64, draw: Draw, again: Option<String>) -> End {
    qemu::take_last_console();
    let result = scenarios::prepare(esp, &format!("chaos-{worker}")).and_then(|copy| {
        let machine = draw.machine(copy);
        match draw.interruption {
            Some(Interruption::Reset(after)) => {
                scenarios::boots_after_a_reset(machine, &draw.hardware(), after)
            }
            Some(Interruption::PowerCut(file, after)) => {
                scenarios::survives_a_power_cut(machine, file, after)
            }
            Some(Interruption::DiskLost(file, after)) => {
                scenarios::survives_losing_the_disk(machine, file, after)
            }
            Some(Interruption::DiskFull(file)) => scenarios::survives_a_full_disk(machine, file),
            Some(Interruption::CutWhileRecovering(file, after, recovering)) => {
                scenarios::survives_a_cut_while_it_recovers(machine, file, after, recovering)
            }
            Some(Interruption::RottenBits(flips, places)) => {
                scenarios::survives_rotten_bits(machine, flips, places)
            }
            Some(Interruption::LinkDown(down)) => {
                scenarios::reconnects_after_the_link_drops(machine, down)
            }
            Some(Interruption::TpmLost(broken, after)) => {
                scenarios::survives_losing_the_tpm(machine, broken, after)
            }
            Some(Interruption::BadNetwork(draw)) => bad_network::survives(machine, draw),
            Some(Interruption::BrokenSlots(draw)) => broken_slots::survives(machine, draw),
            Some(Interruption::FlushCuts(draw)) => flush_cuts::survives_drawn_cuts(&machine, draw),
            Some(Interruption::SealCut(stage, draw)) => {
                setup_cuts::survives_a_drawn_cut(machine, stage, draw)
            }
            Some(Interruption::LowMemory(_)) => little_memory::opens_or_lacks_memory(machine),
            Some(Interruption::RefusedFrame(number)) => refused_frame::survives(machine, number),
            Some(Interruption::DiskError(failing, once, pick)) => {
                scenarios::survives_a_disk_error(machine, failing, once, pick)
            }
            Some(Interruption::Freeze(file, pause)) => {
                scenarios::writes_through(machine, file, |session| {
                    session.allow(pause);
                    session.freeze(pause)
                })
            }
            Some(Interruption::SlowDisk(file, iops)) => {
                scenarios::writes_through(machine, file, |session| slow_the_disk(session, iops))
            }
            None => scenarios::boots(machine, &draw.hardware()),
        }
    });
    match result {
        Ok(()) => {
            println!("chaos boot seed={seed} {draw} ... ok");
            End::Passed
        }
        Err(error) if scenarios::is_skipped(error.as_ref()) => {
            println!("chaos boot seed={seed} {draw} ... skipped: {error}");
            End::Skipped
        }
        Err(error) => {
            let failure = format!("chaos boot seed={seed} {draw} ... FAILED\n{error}");
            match again {
                Some(again) => {
                    let failure = with_console(failure, &qemu::take_last_console());
                    let failure = format!("{failure}\nrepeat it with: {again}");
                    let kept = keep_failure(&build::target_directory(), seed, &failure);
                    println!("{failure}\n{kept}");
                }
                None => println!("{failure}"),
            }
            End::Failed(error.to_string())
        }
    }
}

/// `failure` with all that the machine wrote to its `console`, unless it tells it
/// already.
fn with_console(failure: String, console: &str) -> String {
    if failure.contains(qemu::CONSOLE_LINE) || console.is_empty() {
        return failure;
    }
    format!("{failure}\n{}", console.trim_end())
}

/// Slows the scratch disk to `iops` operations a second and gives the
/// session the time that costs.
fn slow_the_disk(session: &mut Session, iops: u64) -> Result {
    scenarios::throttle_the_disk(session, iops)?;
    session.allow(SLOW_DISK_TIME / u32::try_from(iops)?);
    Ok(())
}

/// Keeps what a failed boot printed in a file of its own under `target`, so
/// that it outlives a terminal that scrolled or an output that was filtered,
/// and says where. No run removes the file: a loop of runs keeps every
/// failure it met.
fn keep_failure(target: &Path, seed: u64, failure: &str) -> String {
    let folder = target.join("chaos");
    let file = folder.join(format!("failed-seed-{seed}.txt"));
    let written = std::fs::create_dir_all(&folder)
        .and_then(|()| std::fs::write(&file, format!("{failure}\n")));
    match written {
        Ok(()) => format!("its output is kept in {}", file.display()),
        Err(error) => format!(
            "its output could not be kept in {}: {error}",
            file.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::mem::{Discriminant, discriminant};

    use super::*;

    #[test]
    fn a_failed_boot_keeps_its_output_in_a_file_named_after_its_seed() {
        let target = build::target_directory().join("chaos-test");
        let _ = std::fs::remove_dir_all(&target);
        let said = keep_failure(&target, 7, "what the boot printed");
        let file = target.join("chaos").join("failed-seed-7.txt");
        assert_eq!(said, format!("its output is kept in {}", file.display()));
        assert_eq!(
            std::fs::read_to_string(&file).ok().as_deref(),
            Some("what the boot printed\n")
        );
    }

    #[test]
    fn a_failure_tells_the_console_once() {
        let console = format!("{}adkos: idle\n", qemu::CONSOLE_LINE);
        let told = with_console("no answer".to_owned(), &console);
        assert_eq!(told, "no answer\n    | adkos: idle");
        assert_eq!(with_console(told.clone(), &console), told);
        assert_eq!(with_console("no QEMU".to_owned(), ""), "no QEMU");
    }

    #[test]
    fn says_the_spread_of_the_boot_times() {
        assert_eq!(spread(&[]), "booted=0");
        assert_eq!(
            spread(&[900, 300, 600, 601]),
            "booted=4 fastest=300ms mean=600ms slowest=900ms"
        );
    }

    #[test]
    fn a_seed_keeps_drawing_the_machine_it_drew() {
        for (seed, machine) in [
            (
                0,
                "cpus=4 online=4 memory=512 cpu=qemu64,+smep,+smap,+umip,+rdrand link-down=5s",
            ),
            (
                1,
                "cpus=2 online=1 memory=256 cpu=qemu64 disk-error=write-once@e099ec6cd7363ca5",
            ),
            (
                2,
                "cpus=2 online=1 memory=224 cpu=qemu64 slow-disk=file-2@88iops",
            ),
            (
                4,
                "cpus=3 online=3 memory=512 cpu=qemu64 reset-after=28200ms",
            ),
            (
                6,
                "cpus=4 online=2 memory=512 cpu=qemu64,+smep,+smap,+umip,+rdrand disk-lost=file-18+8ms",
            ),
            (
                9,
                "cpus=2 online=1 memory=512 cpu=max seal-cut=accounts@c8e98cd697316060",
            ),
            (
                11,
                "cpus=2 online=2 memory=512 cpu=qemu64,+smep,+smap,+umip,+rdrand tpm-storage-lost-after=1610ms",
            ),
            (
                14,
                "cpus=3 online=3 memory=224 cpu=qemu64 power-cut=file-1+14ms recovery-cut=790permille-of-mount",
            ),
            (
                15,
                "cpus=4 online=2 memory=1024 cpu=qemu64 flush-cuts=3746860b62f45d47",
            ),
            (18, "cpus=2 online=1 memory=224 cpu=qemu64"),
            (19, "cpus=3 online=3 memory=256 cpu=max refused-frame=3746"),
            (
                21,
                "cpus=2 online=2 memory=256 cpu=max seal-cut=raise@a6ad050a0bbb75c1",
            ),
            (25, "cpus=3 online=3 memory=80 cpu=max low-memory"),
            (
                24,
                "cpus=2 online=1 memory=1024 cpu=qemu64,+smep,+smap,+umip,+rdrand seal-cut=boot@90de9a11db7fe1f7",
            ),
            (
                30,
                "cpus=1 online=1 memory=224 cpu=qemu64,+smep,+smap,+umip,+rdrand broken-slots=7ad41208056d6fd8",
            ),
            (
                32,
                "cpus=4 online=2 memory=256 cpu=qemu64,+smep,+smap,+umip,+rdrand disk-error=read-once@8825bc05de847e20",
            ),
            (33, "cpus=2 online=2 memory=256 cpu=max disk-full=file-5"),
            (
                34,
                "cpus=4 online=2 memory=256 cpu=max power-cut=file-9+39ms",
            ),
            (
                43,
                "cpus=3 online=3 memory=256 cpu=qemu64,+smep,+smap,+umip,+rdrand freeze=file-0+12s",
            ),
            (
                52,
                "cpus=2 online=2 memory=256 cpu=max seal-cut=renew@3372e10c0f6ef2d3",
            ),
            (
                98,
                "cpus=1 online=1 memory=1024 cpu=qemu64,+smep,+smap,+umip,+rdrand rotten-bits=1024@94954a56b2611752",
            ),
            (
                103,
                "cpus=2 online=2 memory=224 cpu=qemu64,+smep,+smap,+umip,+rdrand disk-error=flush-once@32a7ccedb7ba1795",
            ),
            (
                127,
                "cpus=2 online=2 memory=1024 cpu=max seal-cut=setup@98f249c2f0aa869f",
            ),
            (
                205,
                "cpus=2 online=1 memory=256 cpu=max disk-error=flush-always@cf3a92b068e52f5d",
            ),
            (
                257,
                "cpus=2 online=2 memory=256 cpu=qemu64 seal-cut=seal@4d0d6590e615d8ec",
            ),
        ] {
            assert_eq!(Draw::from_seed(seed).to_string(), machine);
        }
    }

    #[test]
    fn every_kept_file_names_a_machine() {
        assert!(
            !kept_seeds(&build::workspace().join(KEPT_SEEDS))
                .unwrap()
                .is_empty()
        );
    }

    /// `draw` without what only says when or where, so that two draws of a
    /// kind are equal: the kind of its interruption, the stage of sealing the
    /// disk that a cut comes in, which accesses a disk fails and whether each
    /// time, and what of the TPM fails.
    type Kind = (
        Option<Discriminant<Interruption>>,
        Option<Stage>,
        Option<(Failing, bool)>,
        Option<Broken>,
    );

    fn kind(draw: &Draw) -> Kind {
        let interruption = draw.interruption.as_ref().map(discriminant);
        match draw.interruption {
            Some(Interruption::SealCut(stage, _)) => (interruption, Some(stage), None, None),
            Some(Interruption::DiskError(failing, once, _)) => {
                (interruption, None, Some((failing, once)), None)
            }
            Some(Interruption::TpmLost(broken, _)) => (interruption, None, None, Some(broken)),
            _ => (interruption, None, None, None),
        }
    }

    #[test]
    fn every_kind_a_seed_draws_has_a_kept_machine() {
        let kept = kept_seeds(&build::workspace().join(KEPT_SEEDS)).unwrap();
        for seed in 0..1000 {
            let draw = Draw::from_seed(seed);
            assert!(
                kept.iter().any(|(_, machine)| kind(machine) == kind(&draw)),
                "no file in {KEPT_SEEDS} has the kind of `{draw}`, so `--kept` boots none: \
                 keep it as {seed}.txt"
            );
            assert!(
                kept.iter()
                    .any(|(_, machine)| machine.topology == draw.topology)
                    && kept.iter().any(|(_, machine)| machine.cpu == draw.cpu),
                "no file in {KEPT_SEEDS} has the CPUs of `{draw}`: keep it as {seed}.txt"
            );
        }
    }

    #[test]
    fn every_machine_a_seed_draws_reads_back_from_its_line() {
        for seed in 0..5000 {
            let draw = Draw::from_seed(seed);
            assert_eq!(
                Draw::parse(&draw.to_string()),
                Some(draw),
                "seed {seed}: a new kind of machine must be read back by `Draw::parse`"
            );
        }
        for line in [
            "",
            "cpus=4 online=3 memory=224 cpu=qemu64",
            "cpus=4 online=2 memory=224 cpu=pentium",
            "cpus=4 online=2 memory=224 cpu=qemu64 reset-after=9200",
            "cpus=4 online=2 memory=224 cpu=qemu64 reset-after=9200ms extra",
            "cpus=4 online=2 memory=224 cpu=qemu64 low-memory",
        ] {
            assert_eq!(Draw::parse(line), None, "{line}");
        }
    }

    #[test]
    fn a_kept_file_is_named_after_its_seed_as_it_prints() {
        assert_eq!(
            seed_named("17945034163949841795.txt"),
            Some(17_945_034_163_949_841_795)
        );
        for name in ["007.txt", "+7.txt", "7", "7.md", "README.txt", ".txt"] {
            assert_eq!(seed_named(name), None, "{name}");
        }
    }

    #[test]
    fn without_kvm_each_boot_has_a_core_per_cpu() {
        assert_eq!(boots_at_once(8, true), 8);
        assert_eq!(boots_at_once(8, false), 2);
        assert_eq!(boots_at_once(2, false), 1);
    }

    #[test]
    fn a_thousand_seeds_draw_every_choice() {
        let draws: Vec<Draw> = (0..1000).map(Draw::from_seed).collect();
        assert!(
            TOPOLOGIES
                .iter()
                .all(|topology| draws.iter().any(|draw| draw.topology == *topology))
        );
        assert!(
            MEMORY_MIB
                .iter()
                .all(|memory| draws.iter().any(|draw| draw.memory_mib == *memory))
        );
        assert!(
            CPU_MODELS
                .iter()
                .all(|cpu| draws.iter().any(|draw| draw.cpu == *cpu))
        );
        let count = |wanted: fn(&Draw) -> bool| draws.iter().filter(|draw| wanted(draw)).count();
        let kinds = [
            count(|draw| draw.interruption.is_none()),
            count(|draw| matches!(draw.interruption, Some(Interruption::Reset(_)))),
            count(|draw| matches!(draw.interruption, Some(Interruption::PowerCut(..)))),
            count(|draw| {
                matches!(
                    draw.interruption,
                    Some(Interruption::CutWhileRecovering(..))
                )
            }),
            count(|draw| matches!(draw.interruption, Some(Interruption::Freeze(..)))),
            count(|draw| matches!(draw.interruption, Some(Interruption::SlowDisk(..)))),
            count(|draw| {
                matches!(
                    draw.interruption,
                    Some(Interruption::RottenBits(..) | Interruption::BrokenSlots(_))
                )
            }),
            count(|draw| matches!(draw.interruption, Some(Interruption::DiskError(..)))),
            count(|draw| matches!(draw.interruption, Some(Interruption::DiskLost(..)))),
            count(|draw| matches!(draw.interruption, Some(Interruption::DiskFull(_)))),
            count(|draw| {
                matches!(
                    draw.interruption,
                    Some(Interruption::LinkDown(_) | Interruption::BadNetwork(_))
                )
            }),
            count(|draw| matches!(draw.interruption, Some(Interruption::TpmLost(..)))),
            count(|draw| {
                matches!(
                    draw.interruption,
                    Some(Interruption::LowMemory(_) | Interruption::RefusedFrame(_))
                )
            }),
            count(|draw| matches!(draw.interruption, Some(Interruption::FlushCuts(_)))),
            count(|draw| matches!(draw.interruption, Some(Interruption::SealCut(..)))),
        ];
        assert!(
            kinds.iter().all(|kind| (50..130).contains(kind)),
            "{kinds:?}"
        );
        let refused =
            count(|draw| matches!(draw.interruption, Some(Interruption::RefusedFrame(_))));
        let low = count(|draw| matches!(draw.interruption, Some(Interruption::LowMemory(_))));
        assert!(refused.min(low) >= 20, "{refused} and {low}");
        assert!(count(|draw| matches!(draw.interruption, Some(Interruption::LinkDown(_)))) > 0);
        assert!(count(|draw| matches!(draw.interruption, Some(Interruption::BadNetwork(_)))) > 0);
        assert!(count(|draw| matches!(draw.interruption, Some(Interruption::RottenBits(..)))) > 0);
        assert!(count(|draw| matches!(draw.interruption, Some(Interruption::BrokenSlots(_)))) > 0);
        let (slowest, fastest) = SLOW_DISK_IOPS;
        assert!(draws.iter().all(|draw| match draw.interruption {
            Some(Interruption::Freeze(_, pause)) => {
                (1..=LONGEST_FREEZE_SECONDS).contains(&pause.as_secs())
            }
            Some(Interruption::SlowDisk(_, iops)) => (slowest..=fastest).contains(&iops),
            Some(Interruption::RottenBits(flips, _)) => {
                flips.is_power_of_two() && flips < 1 << ROTTEN_BITS_POWERS
            }
            Some(Interruption::CutWhileRecovering(_, _, recovering)) => {
                u64::from(recovering) < LATEST_RECOVERY_CUT_PERMILLE
            }
            Some(Interruption::TpmLost(_, after)) => after <= scenarios::LATEST_TPM_LOSS,
            Some(Interruption::LowMemory(mib)) => LOW_MEMORY_MIB.contains(&mib),
            Some(Interruption::RefusedFrame(number)) => {
                (1..=LAST_REFUSED_FRAME).contains(&number)
            }
            _ => true,
        }));
    }

    #[test]
    fn reads_the_seed_and_the_boots() {
        let parsed = |words: &[&str]| {
            let options: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            parse(&options).ok()
        };
        let request = |seed, boots| {
            Some(Request {
                seed,
                boots,
                kept: false,
                shrink: false,
            })
        };
        assert_eq!(parsed(&[]), request(None, DEFAULT_BOOTS));
        assert_eq!(
            parsed(&["--seed", "9", "--kasan"]),
            request(Some(9), DEFAULT_BOOTS)
        );
        assert_eq!(
            parsed(&["--boots", "1", "--seed", "9"]),
            request(Some(9), 1)
        );
        assert_eq!(parsed(&["--seed"]), None);
        assert_eq!(parsed(&["--seed", "many"]), None);
        assert_eq!(parsed(&["--boots", "0"]), request(None, 1));
        assert_eq!(parsed(&["9"]), None);
        assert_eq!(parsed(&["--kept", "--seed", "9"]), None);
        assert_eq!(parsed(&["--kept", "--boots", "2"]), None);
        assert_eq!(
            parsed(&["--kept", "--release"]),
            Some(Request {
                seed: None,
                boots: DEFAULT_BOOTS,
                kept: true,
                shrink: false,
            })
        );
        assert_eq!(
            parsed(&["--shrink", "--seed", "9", "--boots", "4"]),
            Some(Request {
                seed: Some(9),
                boots: 4,
                kept: false,
                shrink: true,
            })
        );
        assert_eq!(parsed(&["--shrink"]), None);
        assert_eq!(parsed(&["--shrink", "--kept"]), None);
    }
}
