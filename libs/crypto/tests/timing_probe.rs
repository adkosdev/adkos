//! Temporary probe for the HMAC timing gap on some AMD runners. Not for merging.
#![allow(clippy::all, clippy::pedantic, clippy::restriction, reason = "temporary probe")]
use std::hint::black_box;
use std::time::Instant;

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

fn stats(times: &[(bool, u64)]) -> (f64, f64, f64) {
    let mut sorted: Vec<u64> = times.iter().map(|&(_, t)| t).collect();
    sorted.sort_unstable();
    let cutoff = sorted[sorted.len() * 9 / 10];
    let m = |class: bool| {
        let kept: Vec<f64> = times.iter().filter(|&&(c, t)| c == class && t <= cutoff).map(|&(_, t)| t as f64).collect();
        let n = kept.len() as f64;
        let mean = kept.iter().sum::<f64>() / n;
        let var = kept.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / (n - 1.0);
        (mean, var, n)
    };
    let (a, b) = (m(false), m(true));
    ((a.0 - b.0) / (a.1 / a.2 + b.1 / b.2).sqrt(), a.0, b.0)
}

/// Class false gets `first(rng)`, class true `second(rng)`, interleaved at random.
fn probe<const N: usize>(
    name: &str,
    samples: usize,
    seed: u64,
    first: impl Fn(&mut Random) -> [u8; N],
    second: impl Fn(&mut Random) -> [u8; N],
    op: impl Fn(&[u8; N]),
) {
    let mut rng = Random(seed);
    let inputs: Vec<(bool, [u8; N])> = (0..samples)
        .map(|_| {
            let c = rng.next() & 1 == 1;
            (c, if c { second(&mut rng) } else { first(&mut rng) })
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
    let (t, a, b) = stats(&times);
    println!("PROBE {name} seed={seed}: t = {t:.2} mean0 = {a:.1} ns mean1 = {b:.1} ns");
}

fn key(seed: u64) -> [u8; 32] {
    Random(seed).bytes()
}

fn hmac(k: &[u8; 32]) {
    black_box(adkos_crypto::hmac(k, &[b"message"]));
}

#[test]
#[ignore = "probe"]
fn probe_hmac() {
    let k = key(0x9e37_79b9_7f4a_7c15);
    let k2 = key(0x1234_5678_9abc_def1);
    let n = 2_000_000;
    for round in 0..3u64 {
        probe("hmac K vs random", n, 10 + round, |_| k, |r| r.bytes(), hmac);
        probe("hmac K2 vs random", n, 20 + round, |_| k2, |r| r.bytes(), hmac);
        probe("hmac K vs K2", n, 30 + round, |_| k, |_| k2, hmac);
        probe("hmac random vs random", n, 40 + round, |r| r.bytes(), |r| r.bytes(), hmac);
        probe("hmac K vs K", n, 50 + round, |_| k, |_| k, hmac);
        let mut pk = [0u8; 128];
        pk[..32].copy_from_slice(&k);
        probe("sha512 padded K vs random", n, 60 + round, |_| pk, |r| { let mut b = [0u8; 128]; b[..32].copy_from_slice(&r.bytes::<32>()); b }, |b| { black_box(adkos_sign::sha512(b)); });
    }
}
