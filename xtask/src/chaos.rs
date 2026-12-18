//! Boots the system on machines drawn from a seed, to find the failures
//! that show up only once in many boots. Each boot draws one of eleven kinds:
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
//! - a disk that fails every read or every write of one sector, once or
//!   every time, while the files are written and read: each write answers
//!   `ok` or an error, each file reads back whole or as an error, and the
//!   next boot holds every file whose write answered `ok`;
//! - the network cable pulled for 1 to 20 seconds: the echo is silent
//!   meanwhile, answers again after, and a TCP connection opened before
//!   echoes what it sent while the cable was out or ends with an error,
//!   never hangs;
//! - the TPM lost 0 to 8 seconds after the first user's passwords are
//!   typed: the shell still answers, nothing faults and no process is
//!   killed or restarted, and the next boot, with the TPM back, makes the
//!   disk anew or opens the one it sealed, and uses the TPM again; a debug
//!   build boots this kind with at least 256 MiB, which its line shows;
//! - 64, 80, 96 or 112 MiB of memory, below the 128 MiB the system is
//!   built for, which the line shows as its memory: the loader stops with
//!   an error, or the right password, typed up to four times, opens the
//!   disk and the shell answers, or each time `users` says it had no
//!   memory to check it, which counts as no attempt, and the shell asks
//!   again; never a wrong password, never a wait, nothing faults.
//!
//! The run ends with one line a script can count, and a failed boot prints
//! the command that boots its machine again and keeps what it printed in
//! `target/chaos/failed-seed-<seed>.txt`, which stays until it is removed.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::Result;
use crate::build::{self, Profile};
use crate::qemu::{self, Machine, Session};
use crate::scenarios;

const DEFAULT_BOOTS: u64 = 8;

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
const MEMORY_MIB: [u32; 4] = [128, 256, 512, 1024];
/// `qemu64` has no RDRAND, the others do: both sources of the address
/// layout get their boots.
const CPU_MODELS: [&str; 3] = ["qemu64", scenarios::PROTECTED_CPU, "max"];
/// A reset comes within this long of the start, in steps of a tenth of a
/// second: from inside the firmware to, on a fast host, a kernel that waits
/// for the disk's password.
const LATEST_RESET_TENTHS: u64 = 300;
/// A power cut comes within this many milliseconds of the start of a write.
const LATEST_CUT_MS: u64 = 100;
/// A second cut comes within this many thousandths, after the disk's
/// password on the boot that recovers from a first, of the time the first
/// boot took from its password to its mount: a recovery may take longer
/// than a mount after a clean stop.
const LATEST_RECOVERY_CUT_PERMILLE: u64 = 1500;
/// How many powers of two the bits that rot in the volume between two boots
/// are drawn from: 1 to 2^11 = 2048, from one bit, which most often hits a
/// block no file uses, to enough that the volume no longer mounts.
const ROTTEN_BITS_POWERS: u64 = 12;
/// The least memory a debug boot from an installed disk gets, in MiB.
const DEBUG_INSTALLED_MIB: u32 = 256;
/// The memories, in MiB, a machine short of the 128 MiB the system is
/// built for may have.
const LOW_MEMORY_MIB: [u32; 4] = [64, 80, 96, 112];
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
    /// The disk fails every write (`true`) or every read that touches one
    /// sector, which this number picks, once (`true`) or every time, while
    /// the files are written and read.
    DiskError(bool, bool, u64),
    /// The network cable is out for this long once the echo answers.
    LinkDown(Duration),
    /// The TPM fails this long after the first user's passwords are typed.
    TpmLost(Duration),
    /// The machine has this many MiB, less than the 128 MiB the system is
    /// built for, in place of the memory drawn for it.
    LowMemory(u32),
}

impl Interruption {
    /// One boot of eleven has each kind, and one has none. The moment is
    /// drawn first, so that the draws after it do not depend on the kind.
    fn draw(state: &mut u64) -> Option<Self> {
        let moment = next(state);
        let file = usize::try_from(moment >> 32).unwrap_or_default() % scenarios::CUT_FILES;
        let (slowest, fastest) = SLOW_DISK_IOPS;
        let latest_tpm_loss_ms = u64::try_from(scenarios::LATEST_TPM_LOSS.as_millis()).unwrap_or(0);
        match next(state) % 11 {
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
            5 => Some(Self::RottenBits(
                1 << (moment % ROTTEN_BITS_POWERS),
                next(state),
            )),
            6 => Some(Self::DiskError(
                moment & 1 == 1,
                moment & 2 == 2,
                next(state),
            )),
            7 => Some(Self::LinkDown(Duration::from_secs(
                1 + moment % LONGEST_LINK_DOWN_SECONDS,
            ))),
            8 => Some(Self::TpmLost(Duration::from_millis(
                moment % (latest_tpm_loss_ms + 1),
            ))),
            9 => Some(Self::LowMemory(pick(&LOW_MEMORY_MIB, state))),
            _ => Some(Self::CutWhileRecovering(
                file,
                Duration::from_millis(moment % LATEST_CUT_MS),
                u32::try_from(next(state) % LATEST_RECOVERY_CUT_PERMILLE).unwrap_or_default(),
            )),
        }
    }
}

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
        let cpu = pick(&CPU_MODELS, &mut state);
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

    /// The draw as a boot of `profile` runs it. A boot that loses the TPM
    /// starts from an installed disk's slot; a debug image, whose kernel
    /// keeps its debug information, is about 40 MiB, and the loader cannot
    /// read it into the memory the firmware leaves free on a machine of
    /// 128 MiB, so a debug boot gets at least [`DEBUG_INSTALLED_MIB`], and
    /// its line says so. A release image fits in 128 MiB.
    fn for_profile(mut self, profile: Profile) -> Self {
        let lost = matches!(self.interruption, Some(Interruption::TpmLost(_)));
        if lost && matches!(profile, Profile::Debug) {
            self.memory_mib = self.memory_mib.max(DEBUG_INSTALLED_MIB);
        }
        self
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
            Some(Interruption::DiskError(write, once, pick)) => write!(
                formatter,
                " disk-error={}-{}@{pick:x}",
                if write { "write" } else { "read" },
                if once { "once" } else { "always" }
            ),
            Some(Interruption::Freeze(file, pause)) => {
                write!(formatter, " freeze=file-{file}+{}s", pause.as_secs())
            }
            Some(Interruption::SlowDisk(file, iops)) => {
                write!(formatter, " slow-disk=file-{file}@{iops}iops")
            }
            Some(Interruption::TpmLost(after)) => {
                write!(formatter, " tpm-lost-after={}ms", after.as_millis())
            }
            Some(Interruption::LowMemory(_)) => write!(formatter, " low-memory"),
            None => Ok(()),
        }
    }
}

/// `SplitMix64`: enough to spread a seed over a few small tables.
fn next(state: &mut u64) -> u64 {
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
/// how many boots; each later boot takes the next seed.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    seed: Option<u64>,
    boots: u64,
}

fn parse(options: &[String]) -> Result<Request> {
    let mut request = Request {
        seed: None,
        boots: DEFAULT_BOOTS,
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
            "--release" | "--kasan" => {}
            _ => return Err(format!("unknown option {word}\n\n{}", crate::USAGE).into()),
        }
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

/// Boots the drawn machines, several at once, and prints how each ended and
/// the totals; fails if a boot failed.
pub fn run(profile: Profile, options: &[String]) -> Result {
    let request = parse(options)?;
    let first = request.seed.unwrap_or_else(seed_from_the_clock);
    let esp = build::system(profile, true)?;
    let cores = thread::available_parallelism().map_or(1, usize::from);
    let started = AtomicU64::new(0);
    let boots = |worker: usize| {
        let mut ends = Vec::new();
        loop {
            let index = started.fetch_add(1, Ordering::Relaxed);
            if index >= request.boots {
                return ends;
            }
            ends.push(boot(&esp, worker, first.wrapping_add(index), profile));
        }
    };
    let ends: Vec<End> = thread::scope(|scope| {
        let workers: Vec<_> = (0..boots_at_once(cores, qemu::has_kvm()))
            .map(|worker| scope.spawn(move || boots(worker)))
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap_or_else(|_| vec![End::Failed]))
            .collect()
    });
    let count = |end: End| ends.iter().filter(|other| **other == end).count();
    let failed = count(End::Failed);
    println!(
        "chaos seed={first} scenarios={} failed={failed} skipped={}",
        request.boots,
        count(End::Skipped)
    );
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} boots failed").into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Passed,
    Skipped,
    Failed,
}

/// Boots the machine `seed` draws and prints how it ended.
fn boot(esp: &Path, worker: usize, seed: u64, profile: Profile) -> End {
    let draw = Draw::from_seed(seed).for_profile(profile);
    let result = scenarios::prepare(esp, &format!("chaos-{worker}")).and_then(|copy| {
        let machine = draw.machine(copy);
        match draw.interruption {
            Some(Interruption::Reset(after)) => {
                scenarios::boots_after_a_reset(machine, &draw.hardware(), after)
            }
            Some(Interruption::PowerCut(file, after)) => {
                scenarios::survives_a_power_cut(machine, file, after)
            }
            Some(Interruption::CutWhileRecovering(file, after, recovering)) => {
                scenarios::survives_a_cut_while_it_recovers(machine, file, after, recovering)
            }
            Some(Interruption::RottenBits(flips, places)) => {
                scenarios::survives_rotten_bits(machine, flips, places)
            }
            Some(Interruption::LinkDown(down)) => {
                scenarios::reconnects_after_the_link_drops(machine, down)
            }
            Some(Interruption::TpmLost(after)) => {
                scenarios::survives_losing_the_tpm(machine, after)
            }
            Some(Interruption::LowMemory(_)) => scenarios::opens_or_lacks_memory(machine),
            Some(Interruption::DiskError(write, once, pick)) => {
                scenarios::survives_a_disk_error(machine, write, once, pick)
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
            let failure = format!(
                "chaos boot seed={seed} {draw} ... FAILED\n{error}\nrepeat it with: cargo xtask chaos --seed {seed} --boots 1{}",
                flag(profile)
            );
            println!(
                "{failure}\n{}",
                keep_failure(&build::target_directory(), seed, &failure)
            );
            End::Failed
        }
    }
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
    fn a_debug_boot_that_loses_the_tpm_gets_and_shows_more_memory() {
        let draw = (0..1000)
            .map(Draw::from_seed)
            .find(|draw| {
                draw.memory_mib < DEBUG_INSTALLED_MIB
                    && matches!(draw.interruption, Some(Interruption::TpmLost(_)))
            })
            .expect("a draw that loses the TPM on a small machine");
        assert_eq!(draw.for_profile(Profile::Release), draw);
        let debug = draw.for_profile(Profile::Debug);
        assert_eq!(debug.memory_mib, DEBUG_INSTALLED_MIB);
        assert!(debug.to_string().contains(" memory=256 "));
    }

    #[test]
    fn a_seed_keeps_drawing_the_machine_it_drew() {
        for (seed, machine) in [
            (3, "cpus=1 online=1 memory=512 cpu=qemu64"),
            (
                18,
                "cpus=2 online=1 memory=128 cpu=qemu64 reset-after=8000ms",
            ),
            (
                2,
                "cpus=2 online=1 memory=128 cpu=qemu64 power-cut=file-2+36ms recovery-cut=219permille-of-mount",
            ),
            (
                16,
                "cpus=1 online=1 memory=512 cpu=qemu64,+smep,+smap,+umip,+rdrand power-cut=file-6+66ms",
            ),
            (9, "cpus=2 online=1 memory=512 cpu=max freeze=file-22+25s"),
            (
                5,
                "cpus=3 online=3 memory=256 cpu=max slow-disk=file-2@54iops",
            ),
            (
                43,
                "cpus=3 online=3 memory=256 cpu=qemu64,+smep,+smap,+umip,+rdrand rotten-bits=2048@18e47d0995aecbfe",
            ),
            (
                6,
                "cpus=4 online=2 memory=512 cpu=qemu64,+smep,+smap,+umip,+rdrand disk-error=read-always@d2dd37ded7172a70",
            ),
            (
                0,
                "cpus=4 online=4 memory=512 cpu=qemu64,+smep,+smap,+umip,+rdrand link-down=5s",
            ),
            (
                21,
                "cpus=2 online=2 memory=256 cpu=max tpm-lost-after=3550ms",
            ),
            (160, "cpus=2 online=1 memory=112 cpu=qemu64 low-memory"),
        ] {
            assert_eq!(Draw::from_seed(seed).to_string(), machine);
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
            count(|draw| matches!(draw.interruption, Some(Interruption::RottenBits(..)))),
            count(|draw| matches!(draw.interruption, Some(Interruption::DiskError(..)))),
            count(|draw| matches!(draw.interruption, Some(Interruption::LinkDown(_)))),
            count(|draw| matches!(draw.interruption, Some(Interruption::TpmLost(_)))),
            count(|draw| matches!(draw.interruption, Some(Interruption::LowMemory(_)))),
        ];
        assert!(
            kinds.iter().all(|kind| (70..160).contains(kind)),
            "{kinds:?}"
        );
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
            Some(Interruption::TpmLost(after)) => after <= scenarios::LATEST_TPM_LOSS,
            Some(Interruption::LowMemory(mib)) => LOW_MEMORY_MIB.contains(&mib),
            _ => true,
        }));
    }

    #[test]
    fn reads_the_seed_and_the_boots() {
        let parsed = |words: &[&str]| {
            let options: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            parse(&options).ok()
        };
        let request = |seed, boots| Some(Request { seed, boots });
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
    }
}
