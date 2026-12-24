//! The kernel's random generator: several sources are hashed into a pool
//! that keys `ChaCha20`, and the key is replaced after each use.
//!
//! Crypto: wraps chacha20; wraps adkos-sign; ours: Random pool
//!
//! Attack: none, mixes processor and TPM entropy into a generator; parses
//! nothing

use adkos_sign::Sha512;
use chacha20::ChaCha20Rng;
use chacha20::rand_core::{Rng, SeedableRng};
use zeroize::Zeroize;

#[cfg(all(target_os = "none", not(chacha20_backend = "soft")))]
compile_error!("the kernel saves no vector state: build with --cfg chacha20_backend=\"soft\"");

pub const MAX_REQUEST: usize = 256;
/// More words of stack than a draw takes, which `tests/wiped_stack.rs` checks:
/// a debug build on the host, which runs the vector code, takes the most.
const DRAWING_STACK: usize = if cfg!(debug_assertions) { 2048 } else { 512 };
/// Jitter samples that pass the stuck test, each credited with 1/16 bit,
/// that stand for 256 bits; under Miri, which hashes slowly, 16 bits.
const JITTER_SAMPLES: u32 = if cfg!(miri) { 16 * 16 } else { 256 * 16 };
const FIRST_SAMPLES: usize = if cfg!(miri) { 64 } else { 1024 };
const TOPUP_SAMPLES: usize = 64;
const HARDWARE_WORDS: usize = 4;
/// Harvests a [`Pool::word`] takes at most while the pool is unseeded: four
/// first batches of jitter stand for 256 bits when every sample passes the
/// stuck test, so sixteen leave room for a counter that jitters less.
const SEEDING_ROUNDS: usize = 16;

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
    Other = 4,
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

    /// Hashes in `bytes` from elsewhere, as the TPM's, with the jitter. The
    /// first rekey takes them, so whoever knows the CPU's words cannot follow
    /// it, but they earn no credit: a TPM sends its bytes over a bus that can
    /// be watched.
    pub fn mix(&mut self, bytes: &[u8; 32]) {
        self.jitter.update(&[Source::Other as u8]);
        self.jitter.update(bytes);
    }

    /// Mixes in 32 bytes drawn from `other`, once that pool is seeded.
    pub fn mix_from(&mut self, other: &mut Self) {
        let mut bytes = [0; 32];
        if other.fill(&mut bytes) {
            self.mix(&bytes);
        }
        bytes.zeroize();
    }

    /// Fills `out`, or returns false without touching it while no strong
    /// source has delivered and jitter is not yet credited with 256 bits.
    /// Wipes the stack where it drew them.
    pub fn fill(&mut self, out: &mut [u8]) -> bool {
        let filled = self.draw(out);
        crate::wipe_stack::<DRAWING_STACK>();
        filled
    }

    #[inline(never)]
    fn draw(&mut self, out: &mut [u8]) -> bool {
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

    /// A word for address layout, harvesting `sources` while the pool is
    /// unseeded, or `None` when sixteen harvests do not seed it: a CPU
    /// without `RDSEED` and `RDRAND` whose counter does not jitter.
    pub fn word(&mut self, sources: &mut impl Sources) -> Option<u64> {
        let mut bytes = [0; 8];
        for _ in 0..SEEDING_ROUNDS {
            if self.fill(&mut bytes) {
                return Some(u64::from_le_bytes(bytes));
            }
            self.harvest(sources);
        }
        self.fill(&mut bytes).then(|| u64::from_le_bytes(bytes))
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
    use super::{FIRST_SAMPLES, JITTER_SAMPLES, Pool, SEEDING_ROUNDS, Sources};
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
    fn mixed_bytes_change_the_first_output_but_never_seed() {
        let first = |bytes: Option<[u8; 32]>| {
            let mut pool = Pool::new();
            if let Some(bytes) = bytes {
                pool.mix(&bytes);
            }
            assert!(!pool.fill(&mut [0; 8]));
            draw(&mut pool, &mut cpu(Some(1), Some(2))).unwrap()
        };
        let outputs = [first(None), first(Some([1; 32])), first(Some([2; 32]))];
        assert_ne!(outputs[0], outputs[1]);
        assert_ne!(outputs[0], outputs[2]);
        assert_ne!(outputs[1], outputs[2]);
    }

    #[test]
    fn a_pool_passes_on_what_was_mixed_into_it_once_seeded() {
        let first = |bytes: [u8; 32], seeded: bool| {
            let mut layout = Pool::new();
            layout.mix(&bytes);
            if seeded {
                layout.harvest(&mut cpu(Some(1), Some(2)));
            }
            let mut pool = Pool::new();
            pool.mix_from(&mut layout);
            draw(&mut pool, &mut cpu(Some(1), Some(2))).unwrap()
        };
        let alone = draw(&mut Pool::new(), &mut cpu(Some(1), Some(2))).unwrap();
        assert_ne!(first([1; 32], true), first([2; 32], true));
        assert_eq!(first([1; 32], false), alone);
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

    /// Layout words drawn from `sources`, as many as `count`.
    fn words(sources: &mut impl Sources, count: usize) -> alloc::vec::Vec<u64> {
        let mut pool = Pool::new();
        (0..count).map(|_| pool.word(sources).unwrap()).collect()
    }

    fn all_distinct(words: &mut [u64]) -> bool {
        words.sort_unstable();
        words.windows(2).all(|pair| pair[0] != pair[1])
    }

    /// The class of the `SameLayout` failure: two programs got the same code
    /// address from a hash of the time stamp counter on a CPU without
    /// `RDRAND`. Every source mix must give distinct words.
    #[test]
    fn layout_words_never_repeat_with_or_without_cpu_generators() {
        const COUNT: usize = if cfg!(miri) { 64 } else { 20_000 };
        for mut sources in [cpu(Some(1), Some(1)), cpu(None, Some(1)), jitter_only(1)] {
            assert!(all_distinct(&mut words(&mut sources, COUNT)));
        }
    }

    #[test]
    fn jitter_alone_seeds_a_layout_word_within_its_rounds() {
        let rounds = JITTER_SAMPLES as usize / FIRST_SAMPLES;
        assert!(rounds < SEEDING_ROUNDS);
        assert!(Pool::new().word(&mut jitter_only(7)).is_some());
    }

    /// A counter that moves by a fixed step, or not at all, is no source:
    /// layout fails closed instead of using it.
    #[test]
    fn a_counter_without_jitter_gives_no_layout_word() {
        struct Steady(u64);
        impl Sources for Steady {
            fn seed(&mut self) -> Option<u64> {
                None
            }
            fn random(&mut self) -> Option<u64> {
                None
            }
            fn jitter(&mut self) -> u64 {
                self.0
            }
        }
        for step in [0, 1, 37, u64::MAX] {
            assert_eq!(Pool::new().word(&mut Steady(step)), None);
        }
        assert_eq!(Pool::new().word(&mut jitter_only(0)), None);
    }
}
