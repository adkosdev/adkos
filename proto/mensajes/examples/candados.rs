//! Measures the cost of a send and a receive on channels that share nothing,
//! with one lock for the whole kernel (today's `SYSTEM`) against one lock
//! per channel (MR-4), for 1 to 4 threads. Each case runs 10 times and
//! prints the fastest, the mean and the slowest, in ns per send+receive.
//! These are host threads and `std` locks: the shape, not the kernel's figure.

use std::collections::VecDeque;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Instant;

const OPS: usize = 200_000;
const REPEATS: usize = 10;

fn global(threads: usize) -> f64 {
    let state = Arc::new(Mutex::new(vec![VecDeque::<u64>::with_capacity(16); threads]));
    timed(threads, move |me| {
        let state = Arc::clone(&state);
        move || {
            for op in 0..OPS {
                state.lock().unwrap()[me].push_back(op as u64);
                let got = state.lock().unwrap()[me].pop_front();
                std::hint::black_box(got);
            }
        }
    })
}

fn per_channel(threads: usize) -> f64 {
    let channels: Arc<Vec<Mutex<VecDeque<u64>>>> =
        Arc::new((0..threads).map(|_| Mutex::new(VecDeque::with_capacity(16))).collect());
    timed(threads, move |me| {
        let channels = Arc::clone(&channels);
        move || {
            for op in 0..OPS {
                channels[me].lock().unwrap().push_back(op as u64);
                let got = channels[me].lock().unwrap().pop_front();
                std::hint::black_box(got);
            }
        }
    })
}

/// One channel per 128 bytes, so no two share a cache line (or the pair of
/// lines the prefetcher pulls together).
#[repr(align(128))]
struct Padded(Mutex<VecDeque<u64>>);

fn per_channel_padded(threads: usize) -> f64 {
    let channels: Arc<Vec<Padded>> = Arc::new(
        (0..threads)
            .map(|_| Padded(Mutex::new(VecDeque::with_capacity(16))))
            .collect(),
    );
    timed(threads, move |me| {
        let channels = Arc::clone(&channels);
        move || {
            for op in 0..OPS {
                channels[me].0.lock().unwrap().push_back(op as u64);
                let got = channels[me].0.lock().unwrap().pop_front();
                std::hint::black_box(got);
            }
        }
    })
}

fn timed<F, W>(threads: usize, work: W) -> f64
where
    W: Fn(usize) -> F,
    F: FnOnce() + Send + 'static,
{
    let barrier = Arc::new(Barrier::new(threads + 1));
    let handles: Vec<_> = (0..threads)
        .map(|me| {
            let job = work(me);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                job();
            })
        })
        .collect();
    barrier.wait();
    let start = Instant::now();
    for handle in handles {
        handle.join().unwrap();
    }
    start.elapsed().as_nanos() as f64 / OPS as f64
}

fn line(name: &str, threads: usize, run: fn(usize) -> f64) {
    let times: Vec<f64> = (0..REPEATS).map(|_| run(threads)).collect();
    let min = times.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = times.iter().cloned().fold(0.0, f64::max);
    let mean = times.iter().sum::<f64>() / REPEATS as f64;
    let near = times.iter().filter(|&&t| t >= max * 0.9).count();
    println!("{name:<12} {threads} hilos: {min:>7.1} / {mean:>7.1} / {max:>7.1} ns  (cerca del peor: {near}/10)");
}

fn main() {
    for threads in [1, 2, 4] {
        line("global", threads, global);
        line("por canal", threads, per_channel);
        line("por canal+", threads, per_channel_padded);
    }
}
