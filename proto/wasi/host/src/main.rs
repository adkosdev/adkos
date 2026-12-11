//! A WASI host for a hostile capsule, AOT only: `precompile` turns a module
//! into native code once; `run` only loads that code, never compiles. The
//! capsule gets one directory, no network, no environment, 64 MiB of memory
//! and a CPU deadline.
//!
//! anfitrion-wasi precompile <in.wasm> <out.cwasm>
//! anfitrion-wasi run <in.cwasm> <sandbox dir> <attack>
//! anfitrion-wasi measure <in.cwasm> <sandbox dir>

use std::time::{Duration, Instant};
use std::{env, fs, thread};

use wasmtime::{Result, bail, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p1::WasiP1Ctx;
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;
use wasmtime_wasi::{FsPerms, WasiCtxBuilder};

const MEMORY: usize = 64 << 20;
const TICK: Duration = Duration::from_millis(10);
const DEADLINE_TICKS: u64 = 10;

struct Capsule {
    wasi: WasiP1Ctx,
    limits: StoreLimits,
}

/// The engine, with one thread that moves its epoch on every tick for the
/// life of the process, as the kernel's timer would.
fn engine() -> Result<Engine> {
    let mut config = Config::new();
    config.epoch_interruption(true);
    config.max_wasm_stack(512 << 10);
    let engine = Engine::new(&config)?;
    let ticking = engine.clone();
    thread::spawn(move || {
        loop {
            thread::sleep(TICK);
            ticking.increment_epoch();
        }
    });
    Ok(engine)
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("precompile") => {
            let wasm = fs::read(&args[2])?;
            fs::write(&args[3], engine()?.precompile_module(&wasm)?)?;
            Ok(())
        }
        Some("run") => {
            let engine = engine()?;
            let module = load(&engine, &args[2])?;
            let (outcome, output, took) = run(&engine, &module, &args[3], &args[4])?;
            println!("{output}outcome: {outcome} in {:.1} ms", took.as_secs_f64() * 1e3);
            Ok(())
        }
        Some("measure") => measure(&args[2], &args[3]),
        _ => bail!("usage: precompile | run | measure"),
    }
}

fn load(engine: &Engine, path: &str) -> Result<Module> {
    // SAFETY: the file is native code this host made with `precompile`;
    // `measure` and the tamper test show what happens when it is not.
    unsafe { Module::deserialize_file(engine, path) }
}

fn run(engine: &Engine, module: &Module, sandbox: &str, attack: &str) -> Result<(String, String, Duration)> {
    let start = Instant::now();
    let stdout = MemoryOutputPipe::new(1 << 16);
    let wasi = WasiCtxBuilder::new()
        .args(&["capsula", attack])
        .stdout(stdout.clone())
        .preopened_dir(sandbox, "/", FsPerms::ReadWrite)?
        .build_p1();
    let limits = StoreLimitsBuilder::new()
        .memory_size(MEMORY)
        .table_elements(10_000)
        .instances(1)
        .build();
    let mut store = Store::new(engine, Capsule { wasi, limits });
    store.limiter(|capsule| &mut capsule.limits);
    store.set_epoch_deadline(DEADLINE_TICKS);
    let mut linker: Linker<Capsule> = Linker::new(engine);
    wasmtime_wasi::p1::add_to_linker_sync(&mut linker, |capsule| &mut capsule.wasi)?;
    let result = linker
        .instantiate(&mut store, module)
        .and_then(|instance| instance.get_typed_func::<(), ()>(&mut store, "_start"))
        .and_then(|start| start.call(&mut store, ()));
    let took = start.elapsed();
    let outcome = match result {
        Ok(()) => "finished".to_owned(),
        Err(error) => match error.downcast_ref::<wasmtime_wasi::I32Exit>() {
            Some(exit) => format!("exit {}", exit.0),
            None => format!("trap: {}", error.root_cause()),
        },
    };
    let output = String::from_utf8_lossy(&stdout.contents()).into_owned();
    Ok((outcome, output, took))
}

/// Ten runs of each: the fastest, the mean and the slowest.
fn measure(path: &str, sandbox: &str) -> Result<()> {
    let engine = engine()?;
    let load_times: Vec<Duration> = (0..10)
        .map(|_| {
            let start = Instant::now();
            load(&engine, path).map(|_| start.elapsed())
        })
        .collect::<Result<_>>()?;
    report("load .cwasm", &load_times);
    let module = load(&engine, path)?;
    for attack in ["ok", "spin", "memory", "stack"] {
        let times: Vec<Duration> = (0..10)
            .map(|_| run(&engine, &module, sandbox, attack).map(|(_, _, took)| took))
            .collect::<Result<_>>()?;
        report(attack, &times);
    }
    Ok(())
}

fn report(name: &str, times: &[Duration]) {
    let ms: Vec<f64> = times.iter().map(|t| t.as_secs_f64() * 1e3).collect();
    let min = ms.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = ms.iter().cloned().fold(0.0, f64::max);
    let mean = ms.iter().sum::<f64>() / ms.len() as f64;
    let near = ms.iter().filter(|&&t| t >= max * 0.9).count();
    println!("{name:<12} {min:>8.2} / {mean:>8.2} / {max:>8.2} ms  (near worst {near}/10)");
}
