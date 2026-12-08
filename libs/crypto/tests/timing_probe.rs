//! Temporary probe: splits sealing into its parts to find which one differs on some CPUs.
#![allow(clippy::all, clippy::pedantic, clippy::restriction, missing_docs, reason = "probe")]

use std::hint::black_box;
use std::time::Instant;

use adkos_crypto::Aes256;

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| self.next() as u8)
    }
}

fn welch(times: &[(bool, u64)], keep: f64) -> f64 {
    let mut sorted: Vec<u64> = times.iter().map(|&(_, t)| t).collect();
    sorted.sort_unstable();
    let cutoff = sorted[((sorted.len() as f64) * keep) as usize - 1];
    let m = |class: bool| {
        let kept: Vec<f64> = times
            .iter()
            .filter(|&&(c, t)| c == class && t <= cutoff)
            .map(|&(_, t)| t as f64)
            .collect();
        let n = kept.len() as f64;
        let mean = kept.iter().sum::<f64>() / n;
        let var = kept.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / (n - 1.0);
        (mean, var, n)
    };
    let (f, r) = (m(false), m(true));
    (f.0 - r.0) / (f.1 / f.2 + r.1 / r.2).sqrt()
}

fn probe<const N: usize>(name: &str, samples: usize, fixed: [u8; N], op: impl Fn(&[u8; N])) {
    for seed in 1..=3u64 {
        let mut random = Random(seed);
        let inputs: Vec<(bool, [u8; N])> = (0..samples)
            .map(|_| {
                let c = random.next() & 1 == 1;
                (c, if c { random.bytes() } else { fixed })
            })
            .collect();
        for (_, i) in inputs.iter().take(samples / 10) {
            op(i);
        }
        let times: Vec<(bool, u64)> = inputs
            .iter()
            .map(|(c, i)| {
                let s = Instant::now();
                op(black_box(i));
                (*c, s.elapsed().as_nanos() as u64)
            })
            .collect();
        let mut med: Vec<u64> = times.iter().map(|t| t.1).collect();
        med.sort_unstable();
        println!(
            "PROBE {name:<28} n={samples:>8} seed={seed} median_ns={:>6} t90={:>7.2} t50={:>7.2} t99={:>7.2}",
            med[med.len() / 2],
            welch(&times, 0.9),
            welch(&times, 0.5),
            welch(&times, 0.99),
        );
        let cutoff = med[med.len() * 9 / 10];
        let mut groups = [(0f64, 0f64, 0f64); 4];
        for pair in times.windows(2) {
            let (prev, cur) = (pair[0], pair[1]);
            if cur.1 <= cutoff {
                let g = usize::from(prev.0) * 2 + usize::from(cur.0);
                groups[g].0 += cur.1 as f64;
                groups[g].1 += 1.0;
                groups[g].2 += (cur.1 as f64).powi(2);
            }
        }
        let mean = |g: usize| {
            let (sum, n, sq) = groups[g];
            let m = sum / n;
            format!("{m:.1}±{:.2}", ((sq / n - m * m) / n).sqrt())
        };
        println!(
            "GROUP {name:<28} seed={seed} FF={} RF={} FR={} RR={}",
                mean(0), mean(2), mean(1), mean(3)
        );
    }
}

fn scattered<const N: usize>() -> [u8; N] {
    Random(0x9e37_79b9_7f4a_7c15).bytes()
}

fn counter64(key: &[u8; 32]) {
    let cipher = Aes256::new(key);
    let mut data = [0u8; 64];
    let mut block = [0u8; 16];
    for chunk in data.chunks_mut(16) {
        let stream = cipher.encrypt(&block);
        for (b, m) in chunk.iter_mut().zip(stream) {
            *b ^= m;
        }
        block[15] = block[15].wrapping_add(1);
    }
    black_box(data);
}

#[test]
#[ignore = "probe"]
fn probe_sealing_parts() {
    let n = std::env::var("PROBE_SAMPLES").ok().and_then(|s| s.parse().ok()).unwrap_or(1_000_000);
    let key = scattered::<64>();
    let mac: [u8; 32] = key[32..].try_into().unwrap();
    let cipher: [u8; 32] = key[..32].try_into().unwrap();

    probe("counter 64 (key varies)", n, cipher, |k| counter64(k));
    probe("aes key schedule", n, cipher, |k| {
        black_box(Aes256::new(k));
    });
    probe("aes encrypt block", n, scattered::<16>(), |b| {
        black_box(Aes256::new(&cipher).encrypt(b));
    });
    let mut seeds = Random(77);
    let pool: Vec<Aes256> = (0..64).map(|i| Aes256::new(&if i == 0 { cipher } else { seeds.bytes() })).collect();
    probe("encrypt 4 blocks, prebuilt key", n, [0u8; 1], |i| {
        let c = &pool[usize::from(i[0]) % 64];
        let mut block = [0u8; 16];
        for _ in 0..4 {
            black_box(c.encrypt(black_box(&block)));
            block[15] = block[15].wrapping_add(1);
        }
    });
    probe("seal cipher key", n, cipher, |c| {
        let mut k = key;
        k[..32].copy_from_slice(c);
        let mut d = [0; 64];
        black_box(adkos_crypto::seal(&k, &[0; 16], &mut d));
    });
    probe("seal mac key", n, mac, |m| {
        let mut k = key;
        k[32..].copy_from_slice(m);
        let mut d = [0; 64];
        black_box(adkos_crypto::seal(&k, &[0; 16], &mut d));
    });
    probe("seal zero cipher key", n, [0u8; 32], |c| {
        let mut k = key;
        k[..32].copy_from_slice(c);
        let mut d = [0; 64];
        black_box(adkos_crypto::seal(&k, &[0; 16], &mut d));
    });
}
