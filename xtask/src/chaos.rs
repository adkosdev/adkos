//! Boots the system on machines drawn from a seed, to find the failures
//! that show up only once in many boots. Each boot runs the checks of an
//! ordinary boot scenario with the `stress` option. The run ends with one
//! line a script can count, and a failed boot prints the command that boots
//! its machine again.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Result;
use crate::build::{self, Profile};
use crate::qemu::{self, Machine};
use crate::scenarios;

const DEFAULT_BOOTS: u64 = 8;

/// CPUs, the `-smp` layout when two threads share a core, and the CPUs the
/// kernel then keeps online.
const TOPOLOGIES: [(u32, Option<&str>, u32); 6] = [
    (1, None, 1),
    (2, None, 2),
    (3, None, 3),
    (4, None, 4),
    (2, Some("2,sockets=1,cores=1,threads=2"), 1),
    (4, Some("4,sockets=1,cores=2,threads=2"), 2),
];
const MEMORY_MIB: [u32; 4] = [128, 256, 512, 1024];
/// QEMU's default CPU has no RDRAND, the others do: both sources of the
/// address layout get their boots.
const CPU_MODELS: [Option<&str>; 3] = [None, Some(scenarios::PROTECTED_CPU), Some("max")];

/// The machine one seed draws.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Draw {
    topology: (u32, Option<&'static str>, u32),
    memory_mib: u32,
    cpu: Option<&'static str>,
}

impl Draw {
    fn from_seed(seed: u64) -> Self {
        let mut state = seed;
        Self {
            topology: pick(&TOPOLOGIES, &mut state),
            memory_mib: pick(&MEMORY_MIB, &mut state),
            cpu: pick(&CPU_MODELS, &mut state),
        }
    }

    fn machine(&self, esp: PathBuf) -> Machine {
        let (cpus, layout, _) = self.topology;
        let mut machine = Machine::new(esp).cpus(cpus).memory(self.memory_mib);
        if let Some(layout) = layout {
            machine = machine.option("-smp", layout);
        }
        if let Some(cpu) = self.cpu {
            machine = machine.option("-cpu", cpu);
        }
        machine
    }

    fn hardware(&self) -> String {
        let (cpus, _, online) = self.topology;
        format!("cpus={cpus} online={online} io-apics=1 apic=any clock=acpi-pm")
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
    let index = usize::try_from(next(state) % choices.len() as u64).unwrap_or_default();
    choices[index]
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
            "--boots" => request.boots = number()?,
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

/// Boots the drawn machines, several at once, and prints how each ended and
/// the totals; fails if a boot failed.
pub fn run(profile: Profile, options: &[String]) -> Result {
    let request = parse(options)?;
    let count = request.boots;
    let first = request.seed.unwrap_or_else(seed_from_the_clock);
    let flag = flag(profile);
    let esp = build::system(profile, true)?;
    let cores = thread::available_parallelism().map_or(1, usize::from);
    let workers = scenarios::scenarios_at_once(cores, qemu::has_kvm());
    let (started, failed, skipped) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    thread::scope(|scope| {
        for worker in 0..workers {
            let (esp, started, failed, skipped) = (&esp, &started, &failed, &skipped);
            scope.spawn(move || {
                loop {
                    let index = started.fetch_add(1, Ordering::Relaxed);
                    if index >= count {
                        break;
                    }
                    let seed = first.wrapping_add(index);
                    let draw = Draw::from_seed(seed);
                    match boot(esp, worker, &draw) {
                        Ok(()) => println!("chaos boot seed={seed} {draw:?} ... ok"),
                        Err(error) if scenarios::is_skipped(error.as_ref()) => {
                            skipped.fetch_add(1, Ordering::Relaxed);
                            println!("chaos boot seed={seed} {draw:?} ... skipped: {error}");
                        }
                        Err(error) => {
                            failed.fetch_add(1, Ordering::Relaxed);
                            println!(
                                "chaos boot seed={seed} {draw:?} ... FAILED\n{error}\nrepeat it with: cargo xtask chaos --seed {seed} --boots 1{flag}"
                            );
                        }
                    }
                }
            });
        }
    });
    let (failed, skipped) = (failed.into_inner(), skipped.into_inner());
    println!("chaos seed={first} scenarios={count} failed={failed} skipped={skipped}");
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} boots failed").into())
    }
}

fn boot(esp: &Path, worker: usize, draw: &Draw) -> Result {
    let copy = scenarios::prepare(esp, &format!("chaos-{worker}"))?;
    scenarios::boots(draw.machine(copy), &draw.hardware())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_always_draws_the_same_machine() {
        assert_eq!(Draw::from_seed(7), Draw::from_seed(7));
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
        assert_eq!(parsed(&["9"]), None);
    }
}
