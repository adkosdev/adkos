//! `cargo xtask bench net` measures the network path from the host against
//! an echo server on UDP and TCP. Without options that server is the system
//! built for the boot scenarios, booted in test mode with its echo on port 7
//! behind QEMU's user network.
//! With `--peer <address>` it is any other echo server, so that the same
//! clients measure another system on the same machine and the numbers can
//! be set side by side. Each measure is printed as one `net-...=` line.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use crate::Result;
use crate::build::{self, Profile};
use crate::qemu::Machine;
use crate::scenarios;

const DEFAULT_SECONDS: u64 = 5;
/// The seconds a measure may last.
const SECONDS: std::ops::RangeInclusive<u64> = 1..=3600;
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
    let mut words = options.iter().map(String::as_str);
    if words.next() != Some("net") {
        return Err(format!("bench takes what to measure: net\n\n{}", crate::USAGE).into());
    }
    let mut request = Request {
        peer: None,
        seconds: DEFAULT_SECONDS,
    };
    while let Some(word) = words.next() {
        let wrong = |takes: &str| format!("{word} takes {takes}\n\n{}", crate::USAGE);
        match word {
            "--peer" => {
                let peer = words.next().and_then(|text| text.parse().ok());
                request.peer = Some(peer.ok_or_else(|| wrong("an address as <ip:port>"))?);
            }
            "--seconds" => {
                let seconds = words.next().and_then(|text| text.parse().ok());
                request.seconds = seconds
                    .filter(|seconds| SECONDS.contains(seconds))
                    .ok_or_else(|| wrong("a number from 1 to 3600"))?;
            }
            "--release" | "--kasan" => {}
            _ => return Err(format!("unknown option {word}\n\n{}", crate::USAGE).into()),
        }
    }
    Ok(request)
}

/// Measures the echo server the options name and prints each measure.
pub fn run(profile: Profile, options: &[String]) -> Result {
    let request = parse(options)?;
    let each = Duration::from_secs(request.seconds);
    if let Some(peer) = request.peer {
        return measure(peer, peer, each);
    }
    let esp = scenarios::prepare(&build::system(profile, true)?, "bench-net")?;
    let session = scenarios::boots_with_echo(Machine::new(esp))?;
    let host = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let measured = measure(
        host(session.echo_port()?),
        host(session.stream_port()?),
        each,
    );
    session.reject("panic")?;
    measured
}

/// Runs each measure for `each` long against the echo at `udp` and `tcp`.
/// The flood of datagrams comes last: it may leave the server behind for a
/// while, which would spoil a measure after it.
fn measure(udp: SocketAddr, tcp: SocketAddr, each: Duration) -> Result {
    warm_up(udp)?;
    println!("net-udp-rtt-ns={}", round_trips(udp, each)?);
    println!("net-tcp-rr-per-second={}", transactions(tcp, each)?);
    println!("net-tcp-kbit-per-second={}", stream_kilobits(tcp, each)?);
    let (loaded, load) = thread::scope(|scope| {
        let load = scope.spawn(|| stream_kilobits(tcp, each));
        (round_trips(udp, each), load.join())
    });
    load.map_err(|_| "the stream that loads the network panicked")??;
    println!("net-udp-rtt-loaded-ns={}", loaded?);
    println!("net-udp-flood-per-second={}", flood(udp, each)?);
    Ok(())
}

/// A count in `during` as a rate per second.
fn per_second(count: u64, during: Duration) -> u64 {
    let milliseconds = u64::try_from(during.as_millis()).unwrap_or(u64::MAX).max(1);
    count.saturating_mul(1000) / milliseconds
}

/// Whether `error` is a read or a write that ran out of `PATIENCE`.
fn ran_out_of_patience(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// A UDP socket that talks to `server` only and waits `PATIENCE` for it.
fn datagram_socket(server: SocketAddr) -> Result<UdpSocket> {
    let socket = UdpSocket::bind(("0.0.0.0", 0))?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(PATIENCE))?;
    Ok(socket)
}

/// A TCP connection to `server` whose reads and writes wait `PATIENCE`.
fn stream_to(server: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect(server)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    Ok(stream)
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

/// Datagrams sent one at a time, each after the answer to the one before,
/// for `during`: how long the answers took, how many came (`count`) and how
/// many did not within `PATIENCE` (`lost`), which the times leave out.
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
        match socket.recv(&mut answer) {
            Ok(_) if answer == datagram => return Ok(Some(sent.elapsed())),
            Ok(_) => {}
            Err(error) if ran_out_of_patience(&error) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(None)
}

/// How many `times` there are, their median, their 99th and 99.9th
/// percentiles and the longest, in nanoseconds.
fn spread(times: &mut [Duration]) -> String {
    times.sort_unstable();
    let at = |per_thousand: usize| {
        let rank = (times.len() * per_thousand).div_ceil(1000);
        times
            .get(rank.saturating_sub(1))
            .map_or(0, Duration::as_nanos)
    };
    format!(
        "count:{},median:{},p99:{},p999:{},max:{}",
        times.len(),
        at(500),
        at(990),
        at(999),
        at(1000)
    )
}

/// One-byte requests on one connection, each after the answer to the one
/// before, for `during`: how many were answered each second.
fn transactions(server: SocketAddr, during: Duration) -> Result<u64> {
    let mut stream = stream_to(server)?;
    let end = Instant::now() + during;
    let mut answered = 0_u64;
    while Instant::now() < end {
        stream.write_all(&[7])?;
        if !answer_came(&mut stream, end)? {
            break;
        }
        answered += 1;
    }
    Ok(per_second(answered, during))
}

/// Waits for one byte from `stream`; false if `end` comes first.
fn answer_came(stream: &mut TcpStream, end: Instant) -> Result<bool> {
    let mut byte = [0];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => return Err("the echo closed the connection".into()),
            Ok(_) => return Ok(true),
            Err(error) if ran_out_of_patience(&error) && Instant::now() < end => {}
            Err(error) if ran_out_of_patience(&error) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
}

/// One connection written as fast as it takes for `during`: the kilobits
/// that came back each second. What is still on its way when the time ends
/// is read and not counted, so that the next measure starts on a quiet path.
fn stream_kilobits(server: SocketAddr, during: Duration) -> Result<u64> {
    let mut stream = stream_to(server)?;
    let mut writer = stream.try_clone()?;
    let end = Instant::now() + during;
    let echoed = thread::scope(|scope| {
        scope.spawn(move || {
            let chunk = vec![7; CHUNK];
            while Instant::now() < end {
                match writer.write(&chunk) {
                    Err(error) if !ran_out_of_patience(&error) => break,
                    _ => {}
                }
            }
            let _ = writer.shutdown(Shutdown::Write);
        });
        let (mut echoed, mut chunk) = (0_u64, vec![0; CHUNK]);
        loop {
            let in_time = Instant::now() < end;
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(len) if in_time => echoed += len as u64,
                Ok(_) => {}
                Err(error) if ran_out_of_patience(&error) && in_time => {}
                Err(_) => break,
            }
        }
        echoed
    });
    Ok(per_second(echoed.saturating_mul(8) / 1000, during))
}

/// Datagrams sent without waiting for `during`: how many came back and how
/// many were sent, each second.
fn flood(server: SocketAddr, during: Duration) -> Result<String> {
    let socket = datagram_socket(server)?;
    let sender = socket.try_clone()?;
    let end = Instant::now() + during;
    let (echoed, sent) = thread::scope(|scope| {
        let sending = scope.spawn(move || {
            let mut sent = 0_u64;
            while Instant::now() < end {
                sent += u64::from(sender.send(&[0; DATAGRAM]).is_ok());
            }
            sent
        });
        let (mut echoed, mut answer) = (0_u64, [0; DATAGRAM]);
        while Instant::now() < end {
            echoed += u64::from(socket.recv(&mut answer).is_ok());
        }
        (echoed, sending.join().unwrap_or_default())
    });
    Ok(format!(
        "echoed:{},sent:{}",
        per_second(echoed, during),
        per_second(sent, during)
    ))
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
        let request = |peer: Option<&str>, seconds| Request {
            peer: peer.and_then(|peer| peer.parse().ok()),
            seconds,
        };
        assert_eq!(
            parse(&options("net")).ok(),
            Some(request(None, DEFAULT_SECONDS))
        );
        assert_eq!(
            parse(&options("net --release --peer 127.0.0.1:7 --seconds 2")).ok(),
            Some(request(Some("127.0.0.1:7"), 2))
        );
        for wrong in [
            "",
            "disk",
            "--release net",
            "net --peer",
            "net --peer here",
            "net --seconds x",
            "net --seconds 0",
            "net --seconds 3601",
            "net --fast 1",
        ] {
            assert!(parse(&options(wrong)).is_err(), "{wrong}");
        }
    }

    #[test]
    fn the_spread_names_the_median_the_tail_and_the_longest() {
        let mut times: Vec<Duration> = (1..=1000).rev().map(Duration::from_nanos).collect();
        assert_eq!(
            spread(&mut times),
            "count:1000,median:500,p99:990,p999:999,max:1000"
        );
        assert_eq!(
            spread(&mut [Duration::from_nanos(7)]),
            "count:1,median:7,p99:7,p999:7,max:7"
        );
        assert_eq!(spread(&mut []), "count:0,median:0,p99:0,p999:0,max:0");
    }

    #[test]
    fn a_count_becomes_a_rate_per_second() {
        assert_eq!(per_second(10, Duration::from_secs(5)), 2);
        assert_eq!(per_second(10, Duration::from_millis(200)), 50);
    }

    /// An echo server on a UDP and a TCP port of this machine, for as long
    /// as the tests run.
    fn local_echo() -> (SocketAddr, SocketAddr) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let datagrams = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let addresses = (
            datagrams.local_addr().unwrap(),
            listener.local_addr().unwrap(),
        );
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
                    let _ = io::copy(&mut reader, &mut writer);
                });
            }
        });
        addresses
    }

    #[test]
    fn measures_an_echo_server_on_this_machine() {
        let (udp, tcp) = local_echo();
        let during = Duration::from_millis(200);
        let trips = round_trips(udp, during).unwrap();
        assert!(
            trips.starts_with("count:") && !trips.starts_with("count:0,"),
            "{trips}"
        );
        assert!(transactions(tcp, during).unwrap() > 0);
        assert!(stream_kilobits(tcp, during).unwrap() > 0);
        assert!(flood(udp, during).unwrap().starts_with("echoed:"));
        assert_eq!(
            measure(udp, tcp, during).map_err(|error| error.to_string()),
            Ok(())
        );
    }
}
