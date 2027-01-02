# Writing programs

A program is a `no_std` Rust binary on the `adkos` library, such as those in
`user/src/bin`, that names its entry
point with `adkos::entry!`. The shell starts it with two handles: `0`, the
console, and `1`, a channel back to the shell. It can touch nothing else until
the shell lends it something, and the person lends that by naming it in
`run <program> [number] with <path>|net|~/<file>`.

Launching is one call, `spawn` (a test program from the boot archive, only
in test mode) or `load` (a signed
image), with `Options`: text arguments, handles moved into the child and a
`Quota` of memory in bytes, handles, queued messages and programs lent out of the
caller's own (`0` lends a quarter of what is left, and never more than a
quarter of the free memory). `Options` reach the
kernel as `process::Launch`, little-endian words led by their own size, so a
program built since ABI level 23 for an older or newer list of fields
still launches; a newer field the kernel does not know must be zero. The child gets the moved
handles at `0..n` and its parent channel at `n`; `main` receives a `Start`
word with `n` and the length of the arguments, read with
`adkos::arguments` or `adkos::number`. The caller gets a `Child`: a
process handle, ready under `WAIT` when the child ends, read with `ended` and
stopped with `kill`, whose `pressure` handle wakes a waiter when the child's
memory pressure rises (read with `pressure_level`), and the parent channel. A
program can watch its own pressure with `adkos::pressure()`.

`adkos::app` wraps that model in a few calls:

| Call | What it does |
|---|---|
| `say!(...)` | writes a formatted line to the console |
| `file()` | the file lent with `with <path>` or `with ~/...`, open to read and write, as `adkos::files::File`; it is given once, and there is none if the line lends no file |
| `file.whole(most)`, `file.read(offset, &mut bytes)` | reads all of it, up to `most` bytes, or a piece of up to 4 KiB |
| `file.replace(bytes)` | puts other bytes in the place of all that it holds; whoever reads it finds the old ones or the new ones, also after the power is cut |
| `file.write_all(offset, bytes)` | writes at an offset, or at the end with `None`; not whole if it fails halfway |
| `file.copy()` | a copy of a file lent by its path (up to 1 MiB), in shared memory of the program's own that `read_bytes` reads, with the file's size |
| `dates()` | the dates by the time of day, reckoned from one answer: `dates()?.now()` is the date in nanoseconds since 1970, in UTC. It is for people, as nobody vouches for it ([time](time.md)) |
| `Network::ask()` | asks for the network lent with `with net`; refused otherwise |
| `network.resolve(name)` | the IPv4 address of a name, through DNS |
| `network.connect(address, port)`, `network.connect_name(name, port)` | opens a TCP stream, closed when dropped; if something was left to read, what was written may not arrive |
| `stream.write_all(bytes)`, `stream.read_to_end()` | sends and receives on that stream |
| `Handle` | owns a raw handle and closes it when dropped |

The shell opens the file before it starts the program, so a line that lends a
file that is not there starts nothing. An item of a person's account, lent with
`with ~/<name>`, is served by the shell as a file: it holds at most 256 bytes of
UTF-8 text without NUL bytes, tells no date and takes no `copy`.

Resolving, connecting, reading and writing block in the kernel until the network
service answers, with no polling, and give up with `TimedOut`: after 5 s, or 15
s for a connection to a name. `resolve` gives up 3 s after it asked a server
that does not answer, and after 10 s without a network; `write_all` waits until
`net` tells that there is send room, while the send buffer is full. The shell
lends each program 4 TCP connections and 4 ports out of its own, so one program
cannot starve the others.

```rust
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos::app::Network;
use adkos::{Error, say};

adkos::entry!(main);

fn fetch(port: u16) -> Result<(), Error> {
    let network = Network::ask()?;
    let stream = network.connect_name("adkos.test", port)?;
    stream.write_all(b"fetch\n")?;
    let reply = stream.read_to_end()?;
    say!("fetch got {}", core::str::from_utf8(&reply).unwrap_or("?"));
    Ok(())
}

fn main(port: u64) -> u64 {
    u64::from(u16::try_from(port).map_err(|_| Error::BadAddress).and_then(fetch).is_err())
}
```

To ship a program, add it to `user/Cargo.toml` and `USER_PROGRAMS` in
`xtask/src/build.rs`. Test programs the shell runs from the boot archive also
need a place in `RUNNABLE` in the kernel, and every program only the boot
scenarios use, such as `echo`, a place in `SCENARIO_PROGRAMS`, which keeps it
out of the image that ships. Any other program runs from the file system as
`run /bin/<name>` once it is signed with the programs key (see
[boot.md](boot/loader.md#signed-programs)).
