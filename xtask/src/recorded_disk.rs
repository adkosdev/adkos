//! A disk with a write cache, which QEMU reaches over NBD and which records
//! every write and every flush in order. The disk that a power cut leaves at
//! any point of a run is then made from the record, as many times as wanted,
//! without running the machine again: what was written before the last flush
//! is there, and each later write lands whole, in part or not at all.
//!
//! It takes one request at a time and holds each flush back a moment, so that
//! a system that answers before its flush is done is found out. It counts
//! every write that came before a flush as flushed, though a real disk owes
//! that only to those it had answered: a driver that flushes without waiting
//! for its writes would pass here.

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use std::{fs, mem};

use adkos_bytes::Fields;

use crate::Result;
use crate::chaos::next;

const SECTOR: usize = adkos_gpt::BLOCK;
/// How long a flush takes: longer than an answer of the shell takes to reach
/// the session.
const FLUSH_TIME: Duration = Duration::from_millis(50);
/// The longest read or write QEMU may ask for, as NBD has it by default.
const LONGEST: u32 = 32 << 20;

const HELLO: &[u8; 8] = b"NBDMAGIC";
const OPTION: &[u8; 8] = b"IHAVEOPT";
/// The fixed newstyle handshake, without zeros after it.
const HANDSHAKE_FLAGS: u16 = 0b11;
const OPTION_REPLY: u64 = 0x0003_e889_0455_65a9;
const OPTION_ABORT: u32 = 2;
const OPTION_GO: u32 = 7;
const REPLY_ACK: u32 = 1;
const REPLY_INFO: u32 = 3;
const REPLY_UNSUPPORTED: u32 = 0x8000_0001;
/// The export has flags and takes flushes. It offers no other command, so
/// QEMU turns the guest's writes through the cache into a write and a flush.
const EXPORT_FLAGS: u16 = 0b101;
const REQUEST: u32 = 0x2560_9513;
const REPLY: u32 = 0x6744_6698;
const READ: u16 = 0;
const WRITE: u16 = 1;
const DISCONNECT: u16 = 2;
const FLUSH: u16 = 3;
const INVALID: u32 = 22;

/// A longer write is recorded in parts of these bytes, as the power may go
/// between any two of its sectors and a block of the volume is this long.
const PART: usize = 4096;

/// What the machine asked of the disk that a power cut may undo.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Write { at: usize, bytes: Vec<u8> },
    Flush,
}

/// Every write and flush of a run, over the disk it started from.
#[derive(Debug, Clone, Default)]
pub struct Record {
    first: Vec<u8>,
    events: Vec<Event>,
}

/// Where the power goes and what the disk's cache does with what it held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    /// How many writes and flushes the disk had finished.
    pub after: usize,
    /// How many of the last flushes it confirmed without doing them.
    pub lies: usize,
    pub landing: Landing,
}

/// Which of the writes in the cache reach the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Landing {
    None,
    All,
    /// All but the one of this number.
    AllBut(usize),
    /// Each lands whole, not at all, or in some of its sectors, as this seed
    /// draws.
    Drawn(u64),
}

impl Record {
    fn new(first: Vec<u8>) -> Self {
        Self {
            first,
            events: Vec::new(),
        }
    }

    /// How many writes and flushes it holds.
    pub const fn len(&self) -> usize {
        self.events.len()
    }

    /// The flushes, each as how many writes and flushes came before it.
    pub fn flushes(&self) -> Vec<usize> {
        let numbered = self.events.iter().enumerate();
        numbered
            .filter(|(_, event)| **event == Event::Flush)
            .map(|(before, _)| before)
            .collect()
    }

    /// How many writes the cache holds after so many writes and flushes.
    pub fn cached(&self, after: usize) -> usize {
        writes(self.split(after, 0).1).count()
    }

    /// The first `after` writes and flushes, split into those that a disk
    /// which lied about the last `lies` flushes made safe, and the rest.
    fn split(&self, after: usize, lies: usize) -> (&[Event], &[Event]) {
        let done = &self.events[..after];
        let mut flushes = (0..done.len()).rev().filter(|&at| done[at] == Event::Flush);
        done.split_at(flushes.nth(lies).unwrap_or(0))
    }

    /// The disk after the power went as `cut` says.
    pub fn after(&self, cut: Cut) -> Vec<u8> {
        let (safe, cached) = self.split(cut.after, cut.lies);
        let mut disk = self.first.clone();
        for (at, bytes) in writes(safe) {
            disk[at..at + bytes.len()].copy_from_slice(bytes);
        }
        let mut state = match cut.landing {
            Landing::Drawn(seed) => seed,
            _ => 0,
        };
        for (number, (at, bytes)) in writes(cached).enumerate() {
            let place = &mut disk[at..at + bytes.len()];
            match cut.landing {
                Landing::None => {}
                Landing::AllBut(lost) if lost == number => {}
                Landing::All | Landing::AllBut(_) => place.copy_from_slice(bytes),
                Landing::Drawn(_) => land_drawn(place, bytes, &mut state),
            }
        }
        disk
    }
}

fn writes(events: &[Event]) -> impl Iterator<Item = (usize, &[u8])> {
    events.iter().filter_map(|event| match event {
        Event::Write { at, bytes } => Some((*at, bytes.as_slice())),
        Event::Flush => None,
    })
}

/// Puts the write of `bytes` on its place of the `disk` whole, not at all or
/// in some sectors, as `state` draws.
fn land_drawn(disk: &mut [u8], bytes: &[u8], state: &mut u64) {
    match next(state) % 3 {
        0 => {}
        1 => disk.copy_from_slice(bytes),
        _ => {
            for (old, new) in disk.chunks_mut(SECTOR).zip(bytes.chunks(SECTOR)) {
                if next(state) & 1 == 1 {
                    old.copy_from_slice(new);
                }
            }
        }
    }
}

/// The disk as the machine sees it, and its record.
#[derive(Debug, Default)]
struct Contents {
    seen: Vec<u8>,
    record: Record,
}

impl Contents {
    fn place(&self, at: u64, len: u32) -> Option<std::ops::Range<usize>> {
        let start = usize::try_from(at).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        let is_whole = start.is_multiple_of(SECTOR) && end.is_multiple_of(SECTOR);
        (is_whole && end <= self.seen.len()).then_some(start..end)
    }

    fn write(&mut self, at: u64, bytes: &[u8]) -> Option<()> {
        let place = self.place(at, u32::try_from(bytes.len()).ok()?)?;
        let at = place.start;
        self.seen[place].copy_from_slice(bytes);
        let parts = bytes.chunks(PART).enumerate();
        self.record
            .events
            .extend(parts.map(|(index, part)| Event::Write {
                at: at + index * PART,
                bytes: part.to_vec(),
            }));
        Some(())
    }
}

/// The disk while a machine uses it. It ends when dropped.
#[derive(Debug)]
pub struct RecordedDisk {
    socket: PathBuf,
    contents: Arc<Mutex<Contents>>,
    is_over: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl RecordedDisk {
    /// Serves a disk that holds `first` on the UNIX socket `socket`.
    pub fn serve(socket: PathBuf, first: Vec<u8>) -> Result<Self> {
        let _ = fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket)?;
        let contents = Arc::new(Mutex::new(Contents {
            seen: first.clone(),
            record: Record::new(first),
        }));
        let is_over = Arc::new(AtomicBool::new(false));
        let (served, over) = (Arc::clone(&contents), Arc::clone(&is_over));
        let worker = thread::spawn(move || {
            for stream in listener.incoming() {
                if over.load(Ordering::Acquire) {
                    return;
                }
                let _ = stream.and_then(|stream| converse(stream, &served));
            }
        });
        Ok(Self {
            socket,
            contents,
            is_over,
            worker: Some(worker),
        })
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// How many writes and flushes the disk has finished.
    pub fn finished(&self) -> usize {
        lock(&self.contents).record.len()
    }

    /// Counts the writes and flushes the disk has finished, from another
    /// thread too.
    pub fn counter(&self) -> impl Fn() -> usize + Send + 'static {
        let contents = Arc::clone(&self.contents);
        move || lock(&contents).record.len()
    }

    /// Ends the disk, whose machine is gone, and gives its record.
    pub fn into_record(self) -> Record {
        mem::take(&mut lock(&self.contents).record)
    }
}

impl Drop for RecordedDisk {
    fn drop(&mut self) {
        self.is_over.store(true, Ordering::Release);
        let is_woken = UnixStream::connect(&self.socket).is_ok();
        if let Some(worker) = self.worker.take().filter(|_| is_woken) {
            let _ = worker.join();
        }
        let _ = fs::remove_file(&self.socket);
    }
}

fn lock(contents: &Mutex<Contents>) -> MutexGuard<'_, Contents> {
    contents.lock().unwrap_or_else(PoisonError::into_inner)
}

fn malformed() -> io::Error {
    io::Error::other("a malformed NBD message")
}

fn header<const N: usize>(stream: &mut UnixStream) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn bytes(stream: &mut UnixStream, len: u32) -> io::Result<Vec<u8>> {
    if len > LONGEST {
        return Err(malformed());
    }
    let mut bytes = vec![0; usize::try_from(len).map_err(io::Error::other)?];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Serves one client from its handshake until it leaves.
fn converse(mut stream: UnixStream, contents: &Mutex<Contents>) -> io::Result<()> {
    let size = lock(contents).seen.len() as u64;
    if agree(&mut stream, size)? {
        while answer(&mut stream, contents)? {}
    }
    Ok(())
}

/// Goes through the options of the client until it takes the disk, of `size`
/// bytes, or leaves without it.
fn agree(stream: &mut UnixStream, size: u64) -> io::Result<bool> {
    stream.write_all(HELLO)?;
    stream.write_all(OPTION)?;
    stream.write_all(&HANDSHAKE_FLAGS.to_be_bytes())?;
    header::<4>(stream)?;
    loop {
        let asked = header::<16>(stream)?;
        let fields = Fields::new(&asked);
        let (Some(option), Some(len)) = (fields.u32_be(8), fields.u32_be(12)) else {
            return Err(malformed());
        };
        if !asked.starts_with(OPTION) {
            return Err(malformed());
        }
        bytes(stream, len)?;
        match option {
            OPTION_GO => {
                let export = [
                    &[0; 2][..],
                    &size.to_be_bytes(),
                    &EXPORT_FLAGS.to_be_bytes(),
                ]
                .concat();
                reply_to_option(stream, option, REPLY_INFO, &export)?;
                reply_to_option(stream, option, REPLY_ACK, &[])?;
                return Ok(true);
            }
            OPTION_ABORT => {
                reply_to_option(stream, option, REPLY_ACK, &[])?;
                return Ok(false);
            }
            _ => reply_to_option(stream, option, REPLY_UNSUPPORTED, &[])?,
        }
    }
}

fn reply_to_option(stream: &mut UnixStream, option: u32, kind: u32, data: &[u8]) -> io::Result<()> {
    let len = u32::try_from(data.len()).map_err(io::Error::other)?;
    stream.write_all(&OPTION_REPLY.to_be_bytes())?;
    for field in [option, kind, len] {
        stream.write_all(&field.to_be_bytes())?;
    }
    stream.write_all(data)
}

/// Answers one request, and says whether the client stays.
fn answer(stream: &mut UnixStream, contents: &Mutex<Contents>) -> io::Result<bool> {
    let asked = header::<28>(stream)?;
    let fields = Fields::new(&asked);
    let (Some(REQUEST), Some(kind), Some(at), Some(len)) = (
        fields.u32_be(0),
        fields.u16_be(6),
        fields.u64_be(16),
        fields.u32_be(24),
    ) else {
        return Err(malformed());
    };
    let done = match kind {
        READ => {
            let contents = lock(contents);
            contents.place(at, len).map(|at| contents.seen[at].to_vec())
        }
        WRITE => {
            let bytes = bytes(stream, len)?;
            lock(contents).write(at, &bytes).map(|()| Vec::new())
        }
        FLUSH => {
            thread::sleep(FLUSH_TIME);
            lock(contents).record.events.push(Event::Flush);
            Some(Vec::new())
        }
        DISCONNECT => return Ok(false),
        _ => None,
    };
    let error = if done.is_some() { 0 } else { INVALID };
    stream.write_all(&REPLY.to_be_bytes())?;
    stream.write_all(&error.to_be_bytes())?;
    stream.write_all(&asked[8..16])?;
    stream.write_all(&done.unwrap_or_default())?;
    Ok(true)
}

#[cfg(test)]
mod tests;
