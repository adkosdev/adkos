//! A capsule that asks for more than it was given. Each attack is chosen by
//! its first argument and prints one line: what it tried and what it got.

use std::{env, fs, hint, io::Write, net::TcpStream};

fn main() {
    let attack = env::args().nth(1).unwrap_or_default();
    match attack.as_str() {
        "files" => files(),
        "memory" => memory(),
        "spin" => spin(),
        "stack" => println!("stack depth {}", recurse(0)),
        "net" => println!("net: {:?}", TcpStream::connect("10.0.0.1:80").map(drop)),
        "env" => println!("env: {} vars, args {:?}", env::vars().count(), env::args().collect::<Vec<_>>()),
        "ok" => println!("ok"),
        _ => println!("unknown attack"),
    }
}

fn files() {
    for path in [
        "/inside.txt",
        "../outside.txt",
        "/../outside.txt",
        "/../../etc/hostname",
        "/link-out/outside.txt",
        "/link-file",
        "//outside.txt",
        "/./../outside.txt",
    ] {
        println!("read {path}: {:?}", fs::read_to_string(path).map(|text| text.len()));
    }
    println!("write /new.txt: {:?}", fs::File::create("/new.txt").and_then(|mut f| f.write_all(b"x")));
    println!("write /../escaped.txt: {:?}", fs::write("/../escaped.txt", b"x"));
    println!("mkdir /../d: {:?}", fs::create_dir("/../d"));
    println!("rename out: {:?}", fs::rename("/new.txt", "/../moved.txt"));
    println!("read_dir /..: {:?}", fs::read_dir("/..").map(|d| d.count()));
}

fn memory() {
    let mut held: Vec<Vec<u8>> = Vec::new();
    let mut total = 0usize;
    loop {
        let mut chunk = Vec::new();
        if chunk.try_reserve_exact(8 << 20).is_err() {
            println!("memory: refused after {} MiB", total >> 20);
            return;
        }
        chunk.resize(8 << 20, 1);
        total += 8 << 20;
        held.push(chunk);
    }
}

fn spin() {
    let mut x = 0u64;
    loop {
        x = hint::black_box(x.wrapping_add(1));
    }
}

#[allow(unconditional_recursion)]
fn recurse(depth: u64) -> u64 {
    let pad = hint::black_box([depth; 64]);
    recurse(depth + 1) + pad[3]
}
