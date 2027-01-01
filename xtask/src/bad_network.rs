//! A network between the machine and QEMU's side of it that loses, doubles
//! and holds back packets, so that some arrive late and out of order, both
//! ways. QEMU hands each packet to a UNIX socket and takes back those that
//! arrive.
//!
//! Attack: `chaos bad-network`

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use std::{array, fs};

use crate::Result;
use crate::chaos::next;
use crate::qemu::{self, Machine, Session};
use crate::scenarios;

/// Of each hundred packets, how many are lost, arrive twice and arrive late.
const LOST: u64 = 10;
const DOUBLED: u64 = 10;
const LATE: u64 = 15;
/// The longest a late packet is held, in milliseconds: packets sent after it
/// arrive before.
const LATEST_MS: u64 = 100;
/// The longest frame QEMU hands over, with room for an offloaded one.
const LONGEST: usize = 128 << 10;
/// The bytes of the length before each packet.
const LENGTH: usize = 4;
/// What QEMU calls the packets to its side of the network.
const TO_QEMU: &str = "rx";
/// What QEMU calls the packets to the machine.
const TO_MACHINE: &str = "tx";

/// What becomes of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Arrives,
    Lost,
    Doubled,
    Late(Duration),
}

impl Fate {
    fn draw(state: &mut u64) -> Self {
        let drawn = next(state);
        let held = Duration::from_millis(1 + (drawn >> 32) % LATEST_MS);
        match drawn % 100 {
            part if part < LOST => Self::Lost,
            part if part < LOST + DOUBLED => Self::Doubled,
            part if part < LOST + DOUBLED + LATE => Self::Late(held),
            _ => Self::Arrives,
        }
    }
}

/// One way of the network: where QEMU hands its packets over and where it
/// takes them back.
#[derive(Debug)]
struct Way {
    name: &'static str,
    sockets: [PathBuf; 2],
    worker: Option<JoinHandle<()>>,
}

impl Way {
    fn open(esp: &Path, name: &'static str, draw: u64, is_calm: Arc<AtomicBool>) -> Result<Self> {
        let sockets = [
            qemu::socket(esp, &format!("{name}-out"))?,
            qemu::socket(esp, &format!("{name}-in"))?,
        ];
        let listen = |socket: &PathBuf| {
            let _ = fs::remove_file(socket);
            UnixListener::bind(socket)
        };
        let (out, back) = (listen(&sockets[0])?, listen(&sockets[1])?);
        let opened = (name == TO_QEMU).then(HashSet::new);
        let worker = thread::spawn(move || {
            let _ = out
                .accept()
                .and_then(|(from, _)| Ok((from, back.accept()?.0)))
                .and_then(|(from, to)| carry(from, Exit { to, opened }, draw, &is_calm));
        });
        Ok(Self {
            name,
            sockets,
            worker: Some(worker),
        })
    }
}

impl Drop for Way {
    /// Connects where QEMU may never have, so that the worker ends.
    fn drop(&mut self) {
        let is_woken = self
            .sockets
            .iter()
            .all(|socket| UnixStream::connect(socket).is_ok());
        if let Some(worker) = self.worker.take().filter(|_| is_woken) {
            let _ = worker.join();
        }
        for socket in &self.sockets {
            let _ = fs::remove_file(socket);
        }
    }
}

/// The network of a machine. It must outlive the machine's session.
#[derive(Debug)]
pub struct BadNetwork {
    ways: [Way; 2],
    is_calm: Arc<AtomicBool>,
}

impl BadNetwork {
    /// Opens the network of the machine that boots from `esp`, with the fate
    /// of each packet drawn from `draw`.
    pub fn open(esp: &Path, draw: u64) -> Result<Self> {
        let is_calm = Arc::new(AtomicBool::new(false));
        let way = |name, draw| Way::open(esp, name, draw, Arc::clone(&is_calm));
        let ways = [way(TO_QEMU, draw)?, way(TO_MACHINE, !draw)?];
        Ok(Self { ways, is_calm })
    }

    /// From now on every packet arrives once and in order, after those that
    /// were held.
    pub fn calm(&self) {
        self.is_calm.store(true, Ordering::Release);
    }

    /// QEMU's options that send the packets of its network `netdev` through
    /// this one.
    pub fn options(&self, netdev: &str) -> Vec<String> {
        let way = |way: &Way| {
            let name = way.name;
            let [out, back] = array::from_fn(|end| qemu::escape(&way.sockets[end]));
            [
                "-chardev".to_owned(),
                format!("socket,id={name}-out,path={out}"),
                "-chardev".to_owned(),
                format!("socket,id={name}-in,path={back}"),
                "-object".to_owned(),
                format!(
                    "filter-redirector,id={name},netdev={netdev},queue={name},\
                     outdev={name}-out,indev={name}-in"
                ),
            ]
        };
        self.ways.iter().flat_map(way).collect()
    }
}

/// Where packets go on to.
struct Exit {
    to: UnixStream,
    /// What [`syn_ack`] says of each SYN and ACK that went on already. QEMU's
    /// side forgets what it has yet to send once it gets a second one, which
    /// is no fault of the machine, so each goes on once; `None` when this end
    /// is the machine.
    opened: Option<HashSet<[u8; 12]>>,
}

impl Exit {
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if let (Some(opened), Some(opening)) = (&mut self.opened, syn_ack(packet))
            && !opened.insert(opening)
        {
            return Ok(());
        }
        self.to.write_all(packet)
    }
}

/// The frame of the `packet` if it carries TCP in IPv4 over Ethernet with no
/// IP options, as both ends send it.
fn tcp(packet: &[u8]) -> Option<&[u8]> {
    let frame = packet.get(LENGTH..)?;
    (frame.get(12..15)? == [8, 0, 0x45] && *frame.get(23)? == 6).then_some(frame)
}

/// The ports and the sequence and acknowledgement numbers of the `packet` if
/// it is the SYN and ACK of a TCP connection. The ports alone would not tell
/// it from an earlier connection, as the host uses them again.
fn syn_ack(packet: &[u8]) -> Option<[u8; 12]> {
    let frame = tcp(packet)?;
    let opens = frame.get(47)? & 0x12 == 0x12;
    opens.then(|| frame.get(34..46)?.try_into().ok())?
}

/// Whether the `packet` only acknowledges, with no data and no other flag.
fn is_bare_ack(packet: &[u8]) -> bool {
    let is_bare = |frame: &[u8]| {
        let size = adkos_bytes::be::u16(*frame.get(16..)?.first_chunk()?);
        let headers = 20 + u16::from(*frame.get(46)? >> 4) * 4;
        Some(*frame.get(47)? == 0x10 && size == headers)
    };
    tcp(packet).and_then(is_bare).unwrap_or(false)
}

/// Whether the `packet` of QEMU's side is never lost, as [`carry`] says.
fn is_kept(packet: &[u8]) -> bool {
    syn_ack(packet).is_some() || is_bare_ack(packet)
}

/// Carries the packets that arrive in `from` to `exit`. Two kinds from QEMU's
/// side are never lost. It takes some six seconds to send its SYN and ACK
/// again, longer than a program waits. And it never repeats the ACK that opens
/// a connection when it gets the SYN and ACK again, so the machine would give
/// the connection up; to the machine, losing any other bare ACK is the same as
/// losing what it acknowledges. Each other packet has the fate that `state`
/// draws for it, until one end closes.
fn carry(from: UnixStream, mut exit: Exit, mut state: u64, calm: &AtomicBool) -> io::Result<()> {
    let (sender, packets) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut from = from;
        while let Ok(packet) = packet(&mut from).inspect_err(tell) {
            if sender.send(packet).is_err() {
                return;
            }
        }
    });
    let mut held: Vec<(Instant, Vec<u8>)> = Vec::new();
    loop {
        held.sort_by_key(|(due, _)| *due);
        let wait = held.first().map_or(Duration::from_secs(1), |(due, _)| {
            due.saturating_duration_since(Instant::now())
        });
        match packets.recv_timeout(wait) {
            Ok(packet) => match Fate::draw(&mut state) {
                _ if calm.load(Ordering::Acquire) => exit.send(&packet)?,
                Fate::Arrives => exit.send(&packet)?,
                Fate::Lost if exit.opened.is_none() && is_kept(&packet) => exit.send(&packet)?,
                Fate::Lost => {}
                Fate::Doubled => {
                    exit.send(&packet)?;
                    exit.send(&packet)?;
                }
                Fate::Late(time) => held.push((Instant::now() + time, packet)),
            },
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        let now = Instant::now();
        let due = held.partition_point(|(due, _)| *due <= now);
        for (_, packet) in held.drain(..due) {
            exit.send(&packet)?;
        }
    }
    let _ = reader.join();
    Ok(())
}

/// Tells of a packet that the network refused; any other error is the end of
/// the machine.
fn tell(error: &io::Error) {
    if error.kind() == io::ErrorKind::InvalidData {
        println!("bad network: {error}");
    }
}

/// The next packet, with its length before it as QEMU sends and takes it.
fn packet(from: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut len = [0; LENGTH];
    from.read_exact(&mut len)?;
    let size = adkos_bytes::be::u32(len);
    let size = usize::try_from(size).map_err(io::Error::other)?;
    if size > LONGEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a packet too long",
        ));
    }
    let mut packet = vec![0; len.len() + size];
    packet[..len.len()].copy_from_slice(&len);
    from.read_exact(&mut packet[len.len()..])?;
    Ok(packet)
}

/// How many connections echo at once through the bad network.
const CONNECTIONS: u8 = 4;
/// What each of them sends.
const SENT: usize = 8 << 10;
/// How many names and connections the shell asks for.
const ASKED: usize = 3;
/// How long an answer to the shell, or its error, may take.
const ANSWER_TIME: Duration = Duration::from_secs(30);
/// How long one may stay silent before it echoed all of it.
const ECHO_TIME: Duration = Duration::from_secs(90);

/// Boots in test mode on a network that is bad from the start, as `draw`
/// says: the UDP echo answers, and connections at once each echo all they send.
/// The shell opens connections and resolves names. Once the network is good a connection streams and the shell reaches
/// a port and resolves one more. No process is killed or restarted, and nothing faults.
pub fn survives(machine: Machine, draw: u64) -> Result {
    let network = BadNetwork::open(machine.esp(), draw)?;
    let mut session = scenarios::boots_with_echo(machine.network_through(network.options("net")))?;
    let ended_before = scenarios::processes_ended(&session);
    scenarios::echoes_udp(&session)?;
    echoes_over_tcp(&mut session)?;
    asks_out(&mut session, &network)?;
    scenarios::stream_once(&mut session)?;
    scenarios::connects_out(&mut session)?;
    if scenarios::processes_ended(&session) != ended_before {
        return Err("a process was killed or restarted on the bad network".into());
    }
    session.reject("panic")?;
    session.reject("exception")
}

/// The shell resolves names and opens connections, [`ASKED`] of each, as
/// [`asks`] says, and the network is good from then on.
fn asks_out(session: &mut Session, network: &BadNetwork) -> Result {
    let dns = UdpSocket::bind("127.0.0.1:0")?;
    dns.set_read_timeout(Some(Duration::from_millis(200)))?;
    let server = dns.local_addr()?.port();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(Ordering::Acquire) {
                let _ = scenarios::answer_dns(&dns);
            }
        });
        let asked = asks(session, network, server, port);
        is_over.store(true, Ordering::Release);
        asked
    })
}

/// Asks the name server at `server` and the listening `port` of the host, and
/// then, on a good network, for a name it has yet to ask for. Every connection
/// opens; a name may have no answer when each of its few queries is lost.
fn asks(session: &mut Session, network: &BadNetwork, server: u16, port: u16) -> Result {
    session.type_serial(&format!("set net dns server=10.0.2.2:{server}\r"))?;
    let mut named = 0;
    for name in (0..ASKED).map(|round| format!("flood{round}")) {
        named += usize::from(is_resolved(session, &name)?);
        let ping = format!("ping 10.0.2.2:{port}");
        if !is_answered(session, &ping, &format!("says port {port} answered in "))? {
            return Err("the shell could not connect through the bad network".into());
        }
    }
    println!("bad network: {named} of {ASKED} names resolved");
    network.calm();
    if named == 0 || !is_resolved(session, "adkos.test")? {
        return Err("names were not resolved".into());
    }
    Ok(())
}

fn is_resolved(session: &mut Session, name: &str) -> Result<bool> {
    let command = format!("get net dns {name}");
    is_answered(session, &command, &format!("says {name} 10.0.2.2"))
}

/// Whether the shell answers `command` with `answer` and not with an error.
fn is_answered(session: &mut Session, command: &str, answer: &str) -> Result<bool> {
    session.allow(ANSWER_TIME);
    session.type_serial(&format!("{command}\r"))?;
    session.expect(&format!("says > {command}"))?;
    let line = scenarios::first_of(session, &[answer, "process 9 says error: "])?;
    Ok(line.contains(answer))
}

/// [`CONNECTIONS`] at once echo all they send. They open one by one: QEMU lets
/// a single one wait, and the host resets some of those that come together.
fn echoes_over_tcp(session: &mut Session) -> Result {
    session.allow(ECHO_TIME);
    let port = session.stream_port()?;
    let streams = (0..CONNECTIONS)
        .map(|_| TcpStream::connect(("127.0.0.1", port)))
        .collect::<io::Result<Vec<_>>>()?;
    let connections: Vec<_> = (0..)
        .zip(streams)
        .map(|(first, stream)| {
            thread::spawn(move || echoes_whole(stream, first).map_err(|e| e.to_string()))
        })
        .collect();
    for connection in connections {
        connection.join().map_err(|_| "a connection panicked")??;
    }
    Ok(())
}

/// The connection `stream` echoes all it sends, bytes that count from `first`.
fn echoes_whole(mut stream: TcpStream, first: u8) -> Result {
    let sent: Vec<u8> = (first..=u8::MAX).cycle().take(SENT).collect();
    stream.set_read_timeout(Some(ECHO_TIME))?;
    stream.write_all(&sent)?;
    stream.shutdown(Shutdown::Write)?;
    let mut echoed = Vec::new();
    let ended = stream.read_to_end(&mut echoed);
    if echoed == sent && ended.is_ok() {
        Ok(())
    } else {
        let (len, is_prefix) = (echoed.len(), sent.starts_with(&echoed));
        Err(format!("{len} of {SENT} bytes echoed, as sent={is_prefix}: {ended:?}").into())
    }
}

#[cfg(test)]
mod tests {
    use std::iter;

    use super::*;

    /// What of 500 numbered packets arrives, in order, through a network that
    /// is calm or not.
    fn arrived(is_calm: bool) -> Vec<u32> {
        let (mut sender, from) = UnixStream::pair().unwrap();
        let (to, mut receiver) = UnixStream::pair().unwrap();
        let exit = Exit { to, opened: None };
        let worker = thread::spawn(move || carry(from, exit, 7, &AtomicBool::new(is_calm)));
        let arrived = thread::spawn(move || {
            let mut numbers = Vec::new();
            while let Ok(packet) = packet(&mut receiver) {
                assert_eq!(packet.len(), 8);
                numbers.push(adkos_bytes::be::u32(*packet.last_chunk().unwrap()));
            }
            numbers
        });
        for number in 0..500_u32 {
            sender.write_all(&4_u32.to_be_bytes()).unwrap();
            sender.write_all(&number.to_be_bytes()).unwrap();
        }
        thread::sleep(Duration::from_millis(3 * LATEST_MS));
        drop(sender);
        worker.join().unwrap().unwrap();
        arrived.join().unwrap()
    }

    #[test]
    fn a_bad_network_loses_doubles_and_reorders() {
        let arrived = arrived(false);
        let times = |number| arrived.iter().filter(|seen| **seen == number).count();
        let count = |wanted| (0..500).filter(|number| times(*number) == wanted).count();
        assert!((25..=75).contains(&count(0)), "{} lost", count(0));
        assert!((25..=75).contains(&count(2)), "{} doubled", count(2));
        assert_eq!(count(0) + count(1) + count(2), 500);
        assert!(!arrived.is_sorted());
    }

    /// A TCP packet from `port` with the `flags` and `len` bytes of data.
    fn segment(port: u8, sequence: u8, flags: u8, len: u8) -> Vec<u8> {
        let mut packet = vec![0; LENGTH + 54 + usize::from(len)];
        packet[LENGTH - 1] = 54 + len;
        packet[LENGTH + 12..LENGTH + 15].copy_from_slice(&[8, 0, 0x45]);
        packet[LENGTH + 17] = 40 + len;
        packet[LENGTH + 23] = 6;
        packet[LENGTH + 35] = port;
        packet[LENGTH + 41] = sequence;
        packet[LENGTH + 46] = 5 << 4;
        packet[LENGTH + 47] = flags;
        packet
    }

    #[test]
    fn only_what_opens_a_connection_is_kept() {
        assert!(is_kept(&segment(7, 1, 0x12, 0)));
        assert!(is_kept(&segment(7, 1, 0x10, 0)));
        for (flags, len) in [(0x10, 1), (0x18, 0), (0x11, 0), (0x02, 0), (0x04, 0)] {
            assert!(!is_kept(&segment(7, 1, flags, len)), "{flags:#x} {len}");
        }
        assert!(!is_kept(&[0; LENGTH + 54]));
        assert!(!is_kept(&[]));
    }

    #[test]
    fn only_the_first_syn_and_ack_of_a_connection_reaches_qemu() {
        let syn_ack = |port, sequence| segment(port, sequence, 0x12, 0);
        let ack = || segment(7, 2, 0x10, 0);
        let used_again = syn_ack(7, 9);
        let first = syn_ack(7, 1);
        let sent = [
            first.clone(),
            first,
            ack(),
            ack(),
            syn_ack(8, 1),
            used_again,
        ];
        let reached = |opened| {
            let (to, mut receiver) = UnixStream::pair().unwrap();
            let mut exit = Exit { to, opened };
            for packet in &sent {
                exit.send(packet).unwrap();
            }
            drop(exit);
            iter::from_fn(|| packet(&mut receiver).ok()).count()
        };
        assert_eq!(reached(Some(HashSet::new())), 5);
        assert_eq!(reached(None), 6);
    }

    #[test]
    fn a_calm_network_changes_nothing() {
        assert_eq!(arrived(true), (0..500).collect::<Vec<_>>());
    }
}
