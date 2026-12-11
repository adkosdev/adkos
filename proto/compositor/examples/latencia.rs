//! Composition time of a 1920x1080 frame in software with 1, 4 and 16
//! windows, and of a 64x64 cursor move, 10 runs each (fastest / mean /
//! slowest), and what each gives as input-to-photon at 60 Hz in the worst
//! case: composing at the start of a refresh, composing late just before the
//! next one, and the cursor on its own hardware plane.

use std::time::Instant;

use adkos_proto_compositor::{Compositor, Policy, Rect};

const W: usize = 1920;
const H: usize = 1080;
const REFRESH_MS: f64 = 1000.0 / 60.0;
/// Time to scan the screen down to its middle.
const SCANOUT_MS: f64 = REFRESH_MS / 2.0;
const MARGIN_MS: f64 = 1.0;

fn stats(name: &str, mut run: impl FnMut()) -> f64 {
    let times: Vec<f64> = (0..10)
        .map(|_| {
            let start = Instant::now();
            run();
            start.elapsed().as_secs_f64() * 1e3
        })
        .collect();
    let min = times.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = times.iter().cloned().fold(0.0, f64::max);
    let mean = times.iter().sum::<f64>() / 10.0;
    println!("{name:<22} {min:>6.3} / {mean:>6.3} / {max:>6.3} ms");
    max
}

fn main() {
    let mut frame = vec![0u32; W * H];
    let mut worst_full = 0.0f64;
    for windows in [1usize, 4, 16] {
        let mut compositor = Compositor::new(W, H, Policy { settle_ms: 500, personal_mark: None });
        for index in 0..windows {
            let side = 1200 - index * 40;
            compositor.add(index as u32 + 1, Rect { x: index * 40, y: index * 10, w: side, h: side * 3 / 4 }, index as u32);
        }
        let worst = stats(&format!("full frame, {windows} windows"), || compositor.compose(&mut frame));
        worst_full = worst_full.max(worst);
        if windows == 16 {
            stats("cursor damage 64x64", || {
                compositor.compose_damage(&mut frame, Rect { x: 900, y: 500, w: 64, h: 64 })
            });
        }
    }
    let at_start = 2.0 * REFRESH_MS + SCANOUT_MS;
    let late = REFRESH_MS + worst_full + MARGIN_MS + SCANOUT_MS;
    let plane = REFRESH_MS + SCANOUT_MS;
    println!("input-to-photon at 60 Hz, worst case:");
    println!("  compose at refresh start  {at_start:>5.1} ms");
    println!("  compose late (worst+1 ms) {late:>5.1} ms");
    println!("  cursor on its own plane   {plane:>5.1} ms");
}
