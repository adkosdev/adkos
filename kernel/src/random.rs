//! The kernel's random generator: several sources are hashed into a pool
//! that keys `ChaCha20`, and the key is replaced after each use.

use adkos_sign::Sha512;
use chacha20::ChaCha20Rng;
use chacha20::rand_core::{Rng, SeedableRng};

#[cfg(all(target_os = "none", not(chacha20_backend = "soft")))]
compile_error!("the kernel saves no vector state: build with --cfg chacha20_backend=\"soft\"");

pub const MAX_REQUEST: usize = 256;
/// Jitter samples that pass the stuck test, each credited with 1/16 bit,
/// that stand for 256 bits; under Miri, which hashes slowly, 16 bits.
const JITTER_SAMPLES: u32 = if cfg!(miri) { 16 * 16 } else { 256 * 16 };
const FIRST_SAMPLES: usize = if cfg!(miri) { 64 } else { 1024 };
const TOPUP_SAMPLES: usize = 64;
const HARDWARE_WORDS: usize = 4;
/// Harvests `word` takes before giving up: with jitter alone, 16 of 1024
/// samples are four times the 4096 credited samples that 256 bits need.
const MAX_HARVESTS: usize = 16;

/// Where the randomness comes from. The kernel asks for it on every
/// `entropy` call; the CPU's generators may be missing or fail.
pub trait Sources {
    /// A word from `RDSEED`, the CPU's entropy source.
    fn seed(&mut self) -> Option<u64>;
    /// A word from `RDRAND`, the CPU's generator.
    fn random(&mut self) -> Option<u64>;
    /// Time stamp counter ticks taken by a short memory-bound workload.
    fn jitter(&mut self) -> u64;
}

#[derive(Debug, Clone, Copy)]
enum Source {
    Seed = 1,
    Random = 2,
    Jitter = 3,
}

/// Inputs are hashed into two SHA-512 pools, as in Fortuna. CPU words rekey
/// the `ChaCha20` generator on the next call; jitter rekeys it only in whole
/// batches credited with 256 bits, so one who knows the CPU words cannot
/// guess the few jitter bits of each call. The first rekey takes both pools,
/// and until it nothing is handed out.
#[derive(Debug)]
pub struct Pool {
    hardware: Sha512,
    jitter: Sha512,
    strong: bool,
    credited: u32,
    last_delta: u64,
    last_change: u64,
    key: [u8; 32],
    seeded: bool,
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

impl Pool {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            hardware: Sha512::new(),
            jitter: Sha512::new(),
            strong: false,
            credited: 0,
            last_delta: 0,
            last_change: 0,
            key: [0; 32],
            seeded: false,
        }
    }

    /// Takes up to four words from each CPU generator, stopping at the first
    /// failure, and a batch of jitter samples.
    pub fn harvest(&mut self, sources: &mut impl Sources) {
        for seed in (0..HARDWARE_WORDS).map_while(|_| sources.seed()) {
            self.add_strong(Source::Seed, seed);
        }
        for random in (0..HARDWARE_WORDS).map_while(|_| sources.random()) {
            self.add_strong(Source::Random, random);
        }
        let samples = if self.seeded {
            TOPUP_SAMPLES
        } else {
            FIRST_SAMPLES
        };
        for _ in 0..samples {
            self.add_jitter(sources.jitter());
        }
    }

    /// Fills `out`, or returns false without touching it while no strong
    /// source has delivered and jitter is not yet credited with 256 bits.
    pub fn fill(&mut self, out: &mut [u8]) -> bool {
        if self.credited >= JITTER_SAMPLES || (self.strong && !self.seeded) {
            self.credited = 0;
            let batch = core::mem::take(&mut self.jitter);
            self.reseed(batch);
        }
        if core::mem::take(&mut self.strong) {
            let words = core::mem::take(&mut self.hardware);
            self.reseed(words);
        }
        if !self.seeded {
            return false;
        }
        let mut generator = ChaCha20Rng::from_seed(self.key);
        let mut next = [0; 64];
        generator.fill_bytes(&mut next);
        generator.fill_bytes(out);
        self.set_key(&next);
        true
    }

    /// A word for placing memory, harvesting first only while the pool is
    /// unseeded; `None` when it is still unseeded after `MAX_HARVESTS`.
    pub fn word(&mut self, sources: &mut impl Sources) -> Option<u64> {
        let mut bytes = [0; 8];
        let mut harvests = 0..MAX_HARVESTS;
        while !self.fill(&mut bytes) {
            harvests.next()?;
            self.harvest(sources);
        }
        Some(u64::from_le_bytes(bytes))
    }

    fn add_strong(&mut self, source: Source, value: u64) {
        add(&mut self.hardware, source, value);
        self.strong = true;
    }

    /// Credits a sample only when its delta and the delta's first and second
    /// changes are all non-zero, the stuck test of jitterentropy.
    fn add_jitter(&mut self, delta: u64) {
        add(&mut self.jitter, Source::Jitter, delta);
        let change = delta.wrapping_sub(self.last_delta);
        let change_of_change = change.wrapping_sub(self.last_change);
        if delta != 0 && change != 0 && change_of_change != 0 {
            self.credited = self.credited.saturating_add(1);
        }
        self.last_delta = delta;
        self.last_change = change;
    }

    /// Replaces the key with the first 256 bits of SHA-512 over `pool` and
    /// the old key.
    fn reseed(&mut self, mut pool: Sha512) {
        pool.update(&self.key);
        self.set_key(&pool.finish());
        self.seeded = true;
    }

    fn set_key(&mut self, bytes: &[u8]) {
        for (byte, new) in self.key.iter_mut().zip(bytes) {
            *byte = *new;
        }
    }
}

fn add(pool: &mut Sha512, source: Source, value: u64) {
    let mut entry = [source as u8; 9];
    entry[1..].copy_from_slice(&value.to_le_bytes());
    pool.update(&entry);
}

#[cfg(test)]
mod tests {
    use super::{FIRST_SAMPLES, JITTER_SAMPLES, MAX_HARVESTS, Pool, Sources};
    use chacha20::ChaCha20Rng;
    use chacha20::rand_core::{Rng, SeedableRng};

    #[test]
    fn keystream_matches_rfc_8439() {
        let mut generator = ChaCha20Rng::from_seed([0; 32]);
        let mut block = [0; 16];
        generator.fill_bytes(&mut block);
        let expected = [
            0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5, 0x53, 0x86,
            0xbd, 0x28,
        ];
        assert_eq!(block, expected);
    }

    struct Fake {
        seed: Option<u64>,
        random: Option<u64>,
        jitter: u64,
    }

    impl Sources for Fake {
        fn seed(&mut self) -> Option<u64> {
            self.seed
        }

        fn random(&mut self) -> Option<u64> {
            self.random
        }

        fn jitter(&mut self) -> u64 {
            self.jitter ^= self.jitter << 13;
            self.jitter ^= self.jitter >> 7;
            self.jitter ^= self.jitter << 17;
            self.jitter % 1000
        }
    }

    const fn cpu(seed: Option<u64>, random: Option<u64>) -> Fake {
        Fake {
            seed,
            random,
            jitter: 1,
        }
    }

    const fn jitter_only(jitter: u64) -> Fake {
        Fake {
            seed: None,
            random: None,
            jitter,
        }
    }

    fn draw(pool: &mut Pool, sources: &mut impl Sources) -> Option<[u8; 100]> {
        let mut out = [0; 100];
        pool.harvest(sources);
        pool.fill(&mut out).then_some(out)
    }

    #[test]
    fn a_cpu_generator_seeds_at_once_and_output_never_repeats() {
        let mut pool = Pool::new();
        let first = draw(&mut pool, &mut cpu(None, Some(7))).unwrap();
        let key = pool.key;
        let second = draw(&mut pool, &mut cpu(None, Some(7))).unwrap();
        assert_ne!(first, second);
        assert_ne!(key, pool.key);
        assert_ne!(first[..36], first[64..]);
    }

    #[test]
    fn the_next_key_and_the_output_never_overlap() {
        let mut pool = Pool::new();
        draw(&mut pool, &mut cpu(None, Some(7))).unwrap();
        let mut stream = [0; 164];
        ChaCha20Rng::from_seed(pool.key).fill_bytes(&mut stream);
        let mut out = [0; 100];
        assert!(pool.fill(&mut out));
        assert_eq!(pool.key, stream[..32]);
        assert_eq!(out, stream[64..]);
    }

    #[test]
    fn every_source_changes_the_output() {
        let outputs = [
            cpu(Some(1), Some(2)),
            cpu(Some(1), Some(3)),
            cpu(Some(4), Some(2)),
            cpu(Some(1), None),
            Fake {
                jitter: 2,
                ..cpu(Some(1), Some(2))
            },
        ]
        .map(|mut sources| draw(&mut Pool::new(), &mut sources).unwrap());
        for (index, output) in outputs.iter().enumerate() {
            assert!(outputs[index + 1..].iter().all(|other| other != output));
        }
        let again = draw(&mut Pool::new(), &mut cpu(Some(1), Some(2))).unwrap();
        assert_eq!(again, outputs[0]);
    }

    #[test]
    fn jitter_alone_seeds_only_once_credited_with_256_bits() {
        let mut pool = Pool::new();
        let rounds = JITTER_SAMPLES as usize / FIRST_SAMPLES;
        let mut sources = jitter_only(1);
        for _ in 1..rounds {
            assert_eq!(draw(&mut pool, &mut sources), None);
        }
        assert!((0..2).any(|_| draw(&mut pool, &mut sources).is_some()));
    }

    #[test]
    fn a_stuck_counter_never_yields_output() {
        let mut pool = Pool::new();
        let mut stuck = jitter_only(0);
        for _ in 0..=JITTER_SAMPLES as usize / FIRST_SAMPLES {
            assert_eq!(draw(&mut pool, &mut stuck), None);
        }
        assert!(!pool.seeded);
    }

    #[test]
    fn known_cpu_words_never_expose_a_partial_jitter_batch() {
        let seeded = || {
            let mut pool = Pool::new();
            draw(&mut pool, &mut cpu(None, Some(9))).unwrap();
            pool
        };
        let (mut plain, mut jittered) = (seeded(), seeded());
        let mut known = cpu(None, Some(9));
        let mut other = Fake {
            jitter: 5,
            ..cpu(None, Some(9))
        };
        assert_eq!(
            draw(&mut plain, &mut known),
            draw(&mut jittered, &mut other)
        );
        while jittered.credited < JITTER_SAMPLES {
            jittered.harvest(&mut other);
        }
        assert_ne!(
            draw(&mut plain, &mut known),
            draw(&mut jittered, &mut other)
        );
    }

    #[test]
    fn words_never_repeat_with_constant_cpu_words() {
        let mut pool = Pool::new();
        let mut same = cpu(Some(3), Some(3));
        let words: alloc::vec::Vec<u64> =
            (0..1000).map(|_| pool.word(&mut same).unwrap()).collect();
        let mut sorted = words.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), words.len());
    }

    #[test]
    fn words_wait_for_jitter_and_give_up_on_a_stuck_counter() {
        assert!(Pool::new().word(&mut jitter_only(1)).is_some());
        let mut pool = Pool::new();
        assert_eq!(pool.word(&mut jitter_only(0)), None);
        assert!(!pool.seeded);
        assert!(MAX_HARVESTS * FIRST_SAMPLES >= 4 * JITTER_SAMPLES as usize);
    }

    #[test]
    fn words_read_no_source_once_seeded() {
        struct Counted(u32);
        impl Sources for Counted {
            fn seed(&mut self) -> Option<u64> {
                self.0 += 1;
                Some(1)
            }
            fn random(&mut self) -> Option<u64> {
                self.0 += 1;
                Some(2)
            }
            fn jitter(&mut self) -> u64 {
                self.0 += 1;
                u64::from(self.0)
            }
        }
        let mut pool = Pool::new();
        let mut sources = Counted(0);
        pool.word(&mut sources).unwrap();
        let reads = sources.0;
        assert!(reads > 0);
        for _ in 0..100 {
            pool.word(&mut sources).unwrap();
        }
        assert_eq!(sources.0, reads);
    }
}
