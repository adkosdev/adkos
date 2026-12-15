//! `cargo xtask bench net` measures the network path from the host against
//! an echo server on UDP and TCP. Without options that server is the system,
//! booted in test mode with its echo on port 7 behind QEMU's user network.
//! With `--peer <address>` it is any other echo server, so that the same
//! clients measure another system on the same machine and the numbers can
//! be set side by side. Each measure is printed as one `net-...=` line.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use crate::Result;
use crate::build::{self, Profile};
use crate::scenarios;

const DEFAULT_SECONDS: u64 = 5;
/// The size of each datagram, in bytes.
const DATAGRAM: usize = 64;
/// How long a client waits for an answer before it counts it as lost.
const PATIENCE: Duration = Duration::from_millis(500);
/// How many datagrams a server may leave unanswered while it wakes up.
const WARM_UP_TRIES: u32 = 20;
/// The size of each write of the stream that measures throughput.
const CHUNK: usize = 64 * 1024;

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    /// The echo server to measure, the booted system if none.
    peer: Option<SocketAddr>,
    /// How long each measure lasts.
    seconds: u64,
}

fn parse(options: &[String]) -> Result<Request> {
    let usage = || {
        format!(
            "usage: cargo xtask bench net [--peer <ip:port>] [--seconds <n>]\n\n{}",
            crate::USAGE
        )
    };
    let mut words = options.iter().map(String::as_str);
    if words.next() != Some("net") {
        return Err(usage().into());
    }
    let mut request = Request {
        peer: None,
        seconds: DEFAULT_SECONDS,
    };
    while let Some(word) = words.next() {
        let value = words.next().ok_or_else(usage)?;
        match word {
            "--peer" => request.peer = Some(value.parse().map_err(|_| usage())?),
            "--seconds" => request.seconds = value.parse().map_err(|_| usage())?,
            _ => return Err(usage().into()),
        }
    }
    Ok(request)
}

/// Measures the echo server the options name and prints each measure.
pub fn run(profile: Profile, options: &[String]) -> Result {
    let request = parse(&without_profile(options))?;
    let each = Duration::from_secs(request.seconds.max(1));
    if let Some(peer) = request.peer {
        return measure(peer, peer, each);
    }
    let esp = scenarios::prepare(&build::system(profile, true)?, "bench-net")?;
    let session = scenarios::boots_with_echo(&esp)?;
    let host = |port| SocketAddr::from(([127, 0, 0, 1], port));
    measure(
        host(session.echo_port()?),
        host(session.stream_port()?),
        each,
    )
}

/// The options without the ones that choose the build.
fn without_profile(options: &[String]) -> Vec<String> {
    options
        .iter()
        .filter(|option| !matches!(option.as_str(), "--release" | "--kasan"))
        .cloned()
        .collect()
}

/// Runs each measure for `each` long against the echo at `udp` and `tcp`.
/// The flood of datagrams comes last: it may leave the server behind for a
/// while, which would spoil a measure after it.
fn measure(udp: SocketAddr, tcp: SocketAddr, each: Duration) -> Result {
    warm_up(udp)?;
    println!("net-udp-rtt-ns={}", round_trips(udp, each)?);
    println!("net-tcp-rr-per-second={}", transactions(tcp, each)?);
    println!("net-tcp-kbit-per-second={}", kilobits(tcp, each)?);
    let loaded = thread::scope(|scope| {
        let load = scope.spawn(|| kilobits(tcp, each));
        let loaded = round_trips(udp, each);
        let _ = load.join();
        loaded
    })?;
    println!("net-udp-rtt-loaded-ns={loaded}");
    println!("net-udp-echoed-per-second={}", datagrams(udp, each)?);
    Ok(())
}

/// A UDP socket that talks to `server` only and waits `PATIENCE` for it.
fn datagram_socket(server: SocketAddr) -> Result<UdpSocket> {
    let socket = UdpSocket::bind(("0.0.0.0", 0))?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(PATIENCE))?;
    Ok(socket)
}

/// Waits for the first answer: a server may drop datagrams until it knows
/// its neighbour.
fn warm_up(server: SocketAddr) -> Result {
    let socket = datagram_socket(server)?;
    let mut answer = [0; DATAGRAM];
    for _ in 0..WARM_UP_TRIES {
        socket.send(&[0; DATAGRAM])?;
        if socket.recv(&mut answer).is_ok() {
            return Ok(());
        }
    }
    Err(format!("no udp echo from {server}").into())
}

/// R1 and R5: datagrams sent one at a time, each after the answer to the one
/// before, for `during`; how long the answers took and how many never came.
fn round_trips(server: SocketAddr, during: Duration) -> Result<String> {
    let socket = datagram_socket(server)?;
    let end = Instant::now() + during;
    let (mut times, mut lost) = (Vec::new(), 0_u64);
    let mut number = 0_u64;
    while Instant::now() < end {
        number += 1;
        match round_trip(&socket, number)? {
            Some(time) => times.push(time),
            None => lost += 1,
        }
    }
    Ok(format!("{},lost:{lost}", spread(&mut times)))
}

/// Sends datagram `number` and times its answer; `None` if it does not come.
/// An answer to an earlier datagram that came late is passed over.
fn round_trip(socket: &UdpSocket, number: u64) -> Result<Option<Duration>> {
    let mut datagram = [0; DATAGRAM];
    datagram[..8].copy_from_slice(&number.to_le_bytes());
    let mut answer = [0; DATAGRAM];
    let sent = Instant::now();
    socket.send(&datagram)?;
    while sent.elapsed() < PATIENCE {
        if socket.recv(&mut answer).is_err() {
            return Ok(None);
        }
        if answer == datagram {
            return Ok(Some(sent.elapsed()));
        }
    }
    Ok(None)
}

/// The median, the 99th and 99.9th percentiles and the longest of `times`,
/// in nanoseconds.
fn spread(times: &mut [Duration]) -> String {
    times.sort_unstable();
    let at = |per_thousand: usize| {
        let index = (times.len() * per_thousand / 1000).min(times.len().saturating_sub(1));
        times.get(index).map_or(0, Duration::as_nanos)
    };
    format!(
        "median:{},p99:{},p999:{},max:{}",
        at(500),
        at(990),
        at(999),
        at(1000)
    )
}

/// R2: one-byte requests on one connection, each after the answer to the one
/// before, for `during`; how many were answered each second.
fn transactions(server: SocketAddr, during: Duration) -> Result<u64> {
    let mut stream = TcpStream::connect(server)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    let end = Instant::now() + during;
    let mut answered = 0_u64;
    let mut byte = [0];
    while Instant::now() < end {
        stream.write_all(&[7])?;
        stream.read_exact(&mut byte)?;
        answered += 1;
    }
    Ok(answered / during.as_secs().max(1))
}

/// R3: one connection written as fast as it takes for `during`; the kilobits
/// that came back each second.
fn kilobits(server: SocketAddr, during: Duration) -> Result<u64> {
    let mut stream = TcpStream::connect(server)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    let mut writer = stream.try_clone()?;
    let end = Instant::now() + during;
    let echoed = thread::scope(|scope| {
        scope.spawn(move || {
            let chunk = vec![7; CHUNK];
            while Instant::now() < end && writer.write_all(&chunk).is_ok() {}
            let _ = writer.shutdown(Shutdown::Write);
        });
        let (mut echoed, mut chunk) = (0_u64, vec![0; CHUNK]);
        while Instant::now() < end {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(len) => echoed += len as u64,
            }
        }
        echoed
    });
    Ok(echoed * 8 / 1000 / during.as_secs().max(1))
}

/// R4: datagrams sent without waiting for `during`; how many came back each
/// second.
fn datagrams(server: SocketAddr, during: Duration) -> Result<u64> {
    let socket = datagram_socket(server)?;
    let sender = socket.try_clone()?;
    let end = Instant::now() + during;
    let echoed = thread::scope(|scope| {
        scope.spawn(move || {
            while Instant::now() < end {
                let _ = sender.send(&[0; DATAGRAM]);
            }
        });
        let (mut echoed, mut answer) = (0_u64, [0; DATAGRAM]);
        while Instant::now() < end {
            if socket.recv(&mut answer).is_ok() {
                echoed += 1;
            }
        }
        echoed
    });
    Ok(echoed / during.as_secs().max(1))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    fn options(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn reads_the_peer_and_the_seconds() {
        assert_eq!(
            parse(&options("net")).ok(),
            Some(Request {
                peer: None,
                seconds: DEFAULT_SECONDS
            })
        );
        let request = parse(&options("net --peer 127.0.0.1:7 --seconds 2")).ok();
        assert_eq!(
            request,
            Some(Request {
                peer: "127.0.0.1:7".parse().ok(),
                seconds: 2
            })
        );
        for wrong in ["", "disk", "net --peer", "net --peer here", "net --fast 1"] {
            assert!(parse(&options(wrong)).is_err(), "{wrong}");
        }
    }

    #[test]
    fn the_spread_names_the_median_the_tail_and_the_longest() {
        let mut times: Vec<Duration> = (1..=1000).rev().map(Duration::from_nanos).collect();
        assert_eq!(spread(&mut times), "median:501,p99:991,p999:1000,max:1000");
        assert_eq!(spread(&mut []), "median:0,p99:0,p999:0,max:0");
    }

    /// An echo server on one UDP and one TCP port of this machine, for as
    /// long as the test runs.
    fn local_echo() -> SocketAddr {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let datagrams = UdpSocket::bind(address).unwrap();
        thread::spawn(move || {
            let mut datagram = [0; DATAGRAM];
            while let Ok((len, from)) = datagrams.recv_from(&mut datagram) {
                let _ = datagrams.send_to(&datagram[..len], from);
            }
        });
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(move || {
                    let mut reader = stream.try_clone().unwrap();
                    let mut writer = stream;
                    let _ = std::io::copy(&mut reader, &mut writer);
                });
            }
        });
        address
    }

    #[test]
    fn measures_an_echo_server_on_this_machine() {
        let echo = local_echo();
        let during = Duration::from_millis(200);
        warm_up(echo).unwrap();
        let trips = round_trips(echo, during).unwrap();
        assert!(
            trips.starts_with("median:") && trips.ends_with(",lost:0"),
            "{trips}"
        );
        assert!(transactions(echo, during).unwrap() > 0);
        assert!(kilobits(echo, during).unwrap() > 0);
        assert!(datagrams(echo, during).unwrap() > 0);
    }
}
