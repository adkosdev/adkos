extern crate std;

use std::collections::HashMap;
use std::string::String;
use std::vec;
use std::vec::Vec;

use adkos_bytes::le;
use adkos_protocols::process::{Fault, MAX_FAULT};

use super::*;
use adkos_abi::{
    MAX_DMA, MAX_OPTIONS, PAGE, map,
    process::{Launch, Start},
    rights,
};
use handles::Table;
mod launch_limits;
mod many_handles;

/// The system as host tests build it, on standard mutexes.
type System = super::System<crate::lock::host::Host>;
mod entropy;
mod extreme;
mod interrupts;
mod message_slots;
mod quotas;
mod sealed;
mod unread_answers;
mod waits;
mod waits_random;

#[derive(Default)]
struct User {
    queue: CallQueue,
    console: Vec<u8>,
    audit: Vec<String>,
    memory: HashMap<u64, Vec<u8>>,
    ports: Vec<(u16, u32, u8)>,
    interrupts: Vec<u32>,
    now: u64,
    shared: Vec<(usize, bool)>,
    started: Vec<(u32, usize, u64)>,
    refuse: bool,
    free_kib: Option<u64>,
    tables: u64,
    unmapped: Vec<(u64, u64)>,
    released: Vec<(u64, u64)>,
    freed_heap: Vec<(u64, u64)>,
    held: u64,
    /// The last address the device of the last DMA mapping reaches.
    last: u64,
    frames: Vec<(u64, u64, Vec<u8>)>,
    stuck_clock: bool,
    /// Page tables that a mapping which fails partway leaves behind.
    stray: u64,
    blocked: Vec<(Pci, u64)>,
    no_iommu: bool,
    /// Those of `x86_64` when none.
    own_calls: Option<Range<u64>>,
    unreadable_from: Option<u64>,
    unwritable_from: Option<u64>,
    /// How far each reading of the clock moves it.
    clock_step: u64,
}

/// A CPU without generators when its counter is stuck, otherwise one with `RDRAND`.
struct Sources {
    stuck: bool,
}

impl crate::random::Sources for Sources {
    fn seed(&mut self) -> Option<u64> {
        None
    }

    fn random(&mut self) -> Option<u64> {
        (!self.stuck).then_some(0x1234)
    }

    fn jitter(&mut self) -> u64 {
        0
    }
}

impl UserAccess for User {
    /// Smaller than `x86_64`'s, so the tests show the kernel takes the end
    /// from here; every test mapping lies far below it.
    const USER_END: u64 = 1 << 38;

    fn own_calls(&self) -> Range<u64> {
        let ports = call::PORT_IN..call::PORT_OUT + 1;
        self.own_calls.clone().unwrap_or(ports)
    }
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        let end = address.checked_add(len as u64)?;
        if address < 0x1000 || self.unreadable_from.is_some_and(|from| end > from) {
            return None;
        }
        let written = self.memory.iter().find_map(|(&start, bytes)| {
            let offset = usize::try_from(address.checked_sub(start)?).ok()?;
            bytes.get(offset..offset.checked_add(len)?)
        });
        Some(written.map_or_else(|| std::vec![b'x'; len], <[u8]>::to_vec))
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        if address < 0x1000 || self.unwritable_from.is_some_and(|from| address >= from) {
            return false;
        }
        let place = address
            .checked_sub(QUEUE_AT)
            .and_then(|start| usize::try_from(start).ok())
            .and_then(|start| {
                let header = self.memory.get_mut(&QUEUE_AT)?;
                header.get_mut(start..start.checked_add(bytes.len())?)
            });
        if let Some(place) = place {
            place.copy_from_slice(bytes);
        } else {
            self.memory.insert(address, bytes.to_vec());
        }
        true
    }

    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64> {
        (size > 0).then_some(physical.saturating_add(0x1_0000_0000))
    }

    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64> {
        (size > 0).then_some(physical.saturating_add(0x2_0000_0000))
    }

    fn port_in(&mut self, port: GrantedPort) -> u32 {
        u32::from(port.port()) << 8 | u32::from(port.width())
    }

    fn port_out(&mut self, port: GrantedPort, value: u32) {
        self.ports.push((port.port(), value, port.width()));
    }

    fn map_heap(&mut self, pages: u64, place: Option<u64>) -> Option<u64> {
        if pages == 7 {
            self.tables = self.tables.saturating_add(self.stray);
            return None;
        }
        self.held = self.held.saturating_add(pages);
        Some(place.unwrap_or(0x9000_0000))
    }

    fn map_memory(&mut self, pages: u64, last: u64, _: Option<Pci>) -> Result<(u64, u64), bool> {
        self.last = last;
        let bytes = pages << 12;
        let mapped = match pages {
            _ if bytes.saturating_mul(2) > last.saturating_add(1) => Err(false),
            3 => Err(true),
            4 => Err(false),
            _ => Ok((0x7000_0000, bytes)),
        };
        if mapped == Err(false) {
            self.tables = self.tables.saturating_add(self.stray);
        } else {
            self.held = self.held.saturating_add(pages);
        }
        mapped
    }

    fn console(&mut self, _: u32, bytes: &[u8]) {
        self.console.extend_from_slice(bytes);
    }

    fn log(&mut self, offset: u64, len: usize) -> Vec<u8> {
        crate::window(BOOT_LOG, offset, len).to_vec()
    }

    fn audit(&mut self, event: fmt::Arguments<'_>) {
        self.audit.push(std::format!("{event}"));
    }

    fn stats(&mut self) -> Stats {
        Stats {
            free_kib: self.free_kib.unwrap_or(1 << 20),
            available: self.free_kib.unwrap_or(1 << 20) / 4,
            ticks: 9,
            usage: (3, 5),
            cpus: 2,
            wakes: 7,
        }
    }

    fn clock(&mut self) -> u64 {
        let now = self.now.saturating_add(90);
        self.now = self.now.saturating_add(self.clock_step);
        now
    }

    fn share(&mut self, pages: u64) -> Option<Vec<u64>> {
        (pages != 9).then(|| {
            (0..pages)
                .map(|page| page.saturating_mul(0x1000).saturating_add(0x10_0000))
                .collect()
        })
    }

    fn map_shared(&mut self, frames: &[u64], writable: bool) -> Option<u64> {
        self.shared.push((frames.len(), writable));
        Some(0x5000_0000)
    }

    fn unmap_heap(&mut self, address: u64, pages: u64) -> bool {
        self.freed_heap.push((address, pages));
        self.held = self
            .held
            .saturating_sub(if self.refuse { 0 } else { pages });
        !self.refuse
    }

    fn reserve_shared(&mut self, address: u64, pages: u64) -> bool {
        self.unmapped.push((address, pages));
        !self.refuse
    }

    fn release_shared(&mut self, address: u64, pages: u64) -> bool {
        self.released.push((address, pages));
        !self.refuse
    }

    fn held(&mut self) -> u64 {
        self.held
    }

    fn tables(&mut self) -> u64 {
        self.tables
    }

    fn blocked_dma(&mut self, device: Pci) -> Result<Option<u64>, Error> {
        if self.no_iommu {
            return Err(Error::NotFound);
        }
        let at = self.blocked.iter().position(|(from, _)| *from == device);
        Ok(at.map(|at| self.blocked.remove(at).1))
    }

    fn device_config(&mut self, device: Pci) -> [u8; CONFIG_BYTES] {
        core::array::from_fn(|at| at.to_le_bytes()[0] ^ device.device)
    }

    fn write_frame(&mut self, physical: u64, offset: u64, bytes: &[u8]) {
        self.frames.push((physical, offset, bytes.to_vec()));
    }

    fn start(&mut self, id: u32, image: Image, argument: u64) -> bool {
        self.started.push((id, image.bytes().len(), argument));
        !self.refuse
    }

    fn interrupted(&mut self, interrupt: u32) -> bool {
        let found = self
            .interrupts
            .iter()
            .position(|&pending| pending == interrupt);
        found.map(|index| self.interrupts.remove(index)).is_some()
    }

    fn entropy(&mut self, pool: &mut crate::random::Pool) {
        pool.harvest(&mut Sources {
            stuck: self.stuck_clock,
        });
    }
}

const QUOTA: Quota = Quota {
    pages: UNBOUNDED,
    handles: 256,
    messages: 64,
    programs: 16,
};
const A: u32 = 7;
const B: u32 = 8;
const BOOT_LOG: &[u8] = b"adkos: check memory ok\n";

fn system() -> (System, User) {
    let mut system = System::new();
    assert!(system.create(A, QUOTA));
    assert!(!system.create(A, QUOTA));
    assert_eq!(system.grant(A, Object::Console, Rights::ALL), Some(0));
    system.set_testing(true);
    (system, User::default())
}

const QUEUE_AT: u64 = 0x7e00_0000;

/// The address of word `word` of the call queue.
fn queue_address(word: u64) -> u64 {
    word.saturating_mul(8).saturating_add(QUEUE_AT)
}

fn words<const N: usize>(user: &User, address: u64) -> [u64; N] {
    let mut words = [0; N];
    if let Some(bytes) = user.memory.get(&address) {
        for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *word = le::u64(*chunk);
        }
    }
    words
}

fn store(user: &mut User, address: u64, words: &[u64]) {
    let bytes = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    user.memory.insert(address, bytes);
}

/// Writes the four indices of the call queue, and zero past them.
fn store_header(user: &mut User, indices: [u64; 4]) {
    let mut header = [0; queue::HEADER_WORDS];
    header[..4].copy_from_slice(&indices);
    store(user, QUEUE_AT, &header);
}

/// Enters the kernel as the program of `user`, process `id`.
fn enter(
    system: &mut System,
    user: &mut User,
    id: u32,
    number: u64,
    arguments: [u64; 4],
) -> Outcome {
    let mut queue = user.queue;
    let outcome = queue.enter(user, number, arguments, |user, number, arguments| {
        system.run(id, user, number, arguments)
    });
    user.queue = queue;
    outcome
}

fn submit(
    system: &mut System,
    user: &mut User,
    id: u32,
    number: u64,
    arguments: [u64; 4],
) -> Outcome {
    let _ = enter(system, user, id, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
    let mut header: [u64; 4] = words(user, QUEUE_AT);
    let slot = (header[0] % queue::SLOTS).saturating_mul(queue::ENTRY_WORDS as u64);
    let [first, second, third, fourth] = arguments;
    let entry = [header[0], number, first, second, third, fourth];
    store(
        user,
        queue_address(queue::SUBMISSIONS.saturating_add(slot)),
        &entry,
    );
    header[0] = header[0].wrapping_add(1);
    store_header(user, header);
    let outcome = enter(system, user, id, call::SUBMIT, [0; 4]);
    let mut header: [u64; 4] = words(user, QUEUE_AT);
    if header[1] != header[0] {
        header[0] = header[0].wrapping_sub(1);
        store_header(user, header);
        return outcome;
    }
    let slot = (header[3] % queue::SLOTS).saturating_mul(2);
    let completion = queue_address(queue::COMPLETIONS.saturating_add(slot));
    let [tag, value] = words(user, completion);
    assert_eq!(tag, entry[0]);
    header[3] = header[3].wrapping_add(1);
    store_header(user, header);
    match outcome {
        Outcome::Return(1) => Outcome::Return(value),
        outcome => outcome,
    }
}

/// The room word of a receiver with `bytes` bytes and a list for one handle.
fn one(bytes: usize) -> u64 {
    message::word(bytes, 1)
}

/// `id` sends `bytes` bytes at 0x2000 on `channel` with the handles `listed`.
fn send_listed(
    system: &mut System,
    user: &mut User,
    id: u32,
    (channel, bytes): (u64, usize),
    listed: &[u64],
) -> u64 {
    store(user, 0x7000, listed);
    let word = message::word(bytes, listed.len());
    let list = if listed.is_empty() { 0 } else { 0x7000 };
    call(system, user, id, call::SEND, [channel, 0x2000, word, list])
}

/// Submits a call that returns; of what `RECEIVE` returns, only the word of
/// what came.
fn call(system: &mut System, user: &mut User, id: u32, number: u64, arguments: [u64; 4]) -> u64 {
    match submit(system, user, id, number, arguments) {
        Outcome::Return(value) if number == call::RECEIVE && Error::decode(value).is_ok() => {
            value & !rights::PROTOCOL
        }
        Outcome::Return(value) => value,
        outcome => panic!("unexpected {outcome:?}"),
    }
}

#[test]
fn every_call_refuses_a_nonzero_argument_it_does_not_read() {
    for number in 0..CALLS {
        for spare in call::arguments(number)..4 {
            let (mut system, mut user) = system();
            let mut arguments = [0; 4];
            arguments[spare] = 1;
            let outcome = if matches!(number, call::QUEUE | call::SUBMIT) {
                enter(&mut system, &mut user, A, number, arguments)
            } else {
                submit(&mut system, &mut user, A, number, arguments)
            };
            assert_eq!(
                outcome,
                Outcome::Return(Error::BadCall.code()),
                "call {number}, argument {spare}"
            );
        }
    }
}

/// Every pair of first words among small numbers, process ids, addresses and
/// `NO_HANDLE`, with nothing or a byte count and an address after it.
fn arguments_without_a_handle() -> impl Iterator<Item = [u64; 4]> {
    let words = [0, 1, 8, u64::from(A), u64::from(B), 0x5000, NO_HANDLE];
    words.into_iter().flat_map(move |first| {
        words.into_iter().flat_map(move |second| {
            [[0, 0], [8, 0x6000]].map(|[third, fourth]| [first, second, third, fourth])
        })
    })
}

/// What call `number` answers `A`, which holds no handle, while `B` runs,
/// holds one and stays as it was.
fn answer_without_a_handle(number: u64, mut arguments: [u64; 4], direct: bool) -> Outcome {
    arguments[call::arguments(number)..].fill(0);
    let (mut system, mut user) = system();
    assert!(system.create(B, QUOTA));
    assert_eq!(system.grant(B, Object::Console, Rights::ALL), Some(0));
    call(&mut system, &mut user, A, call::CLOSE, [0; 4]);
    let other = |system: &System| format!("{:?} {}", system.processes[B], system.doomed(B));
    let before = other(&system);
    let answer = if direct {
        enter(&mut system, &mut user, A, number, arguments)
    } else {
        submit(&mut system, &mut user, A, number, arguments)
    };
    assert_eq!(before, other(&system), "call {number} {arguments:?}");
    answer
}

#[test]
#[cfg_attr(miri, ignore = "makes a system for each of thousands of calls")]
fn only_the_listed_calls_work_without_a_handle() {
    let refused = |answer: &Outcome| {
        [Error::BadHandle, Error::BadCall]
            .iter()
            .any(|error| *answer == Outcome::Return(error.code()))
    };
    let own = User::default().own_calls();
    for number in (0..CALLS.saturating_mul(2)).chain(own) {
        let listed = call::WITHOUT_HANDLE.contains(&number);
        let mut works = false;
        for arguments in arguments_without_a_handle() {
            for direct in [false, true] {
                let answer = answer_without_a_handle(number, arguments, direct);
                works |= !refused(&answer);
                let names_a_handle = number == call::PRESSURE && arguments[0] != NO_HANDLE;
                assert!(
                    refused(&answer) || listed && !names_a_handle,
                    "call {number} {arguments:?} direct={direct}: {answer:?}"
                );
            }
        }
        assert_eq!(works, listed, "call {number}");
    }
}

#[test]
fn map_and_read_refuse_a_nonzero_argument_the_object_does_not_use() {
    use adkos_abi::map;
    let (mut system, mut user) = system();
    let display = Object::Display(Display {
        base: 0x8000_0000,
        size: 0x30_0000,
        width: 1024,
        height: 768,
        stride: 1024,
        format: 2,
    });
    let display = system.grant(A, display, Rights::MAP).unwrap();
    let registers = Object::Registers {
        base: 0xfebf_0000,
        size: 0x4000,
    };
    let registers = system.grant(A, registers, Rights::MAP).unwrap();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let dma = system.grant(A, Object::Dma, Rights::READ).unwrap();
    for (number, arguments) in [
        (call::MAP, [display, 1, 0, map::DISPLAY]),
        (call::MAP, [display, 0, 0x6000, map::DISPLAY]),
        (call::MAP, [display, 0, 0x6000, map::ANY]),
        (call::MAP, [display, 0x6000, 0x6000, map::ANY]),
        (call::MAP, [display, 1 << 63, 0, map::ANY]),
        (call::MAP, [registers, 1, 0x6000, map::REGISTERS]),
        (call::MAP, [registers, 1 << 63, 0x6000, map::ANY]),
        (call::MAP, [memory, 1, 0x6000, map::MEMORY]),
        (call::MAP, [memory, 1 << 63, 0x6000, map::ANY]),
        (call::MAP, [memory, u64::MAX, 0x6000, map::LENT]),
        (call::READ, [dma, 1, 0x6000, 8]),
        (call::READ, [dma, 1 << 63, 0x6000, 8]),
    ] {
        assert_eq!(
            call(&mut system, &mut user, A, number, arguments),
            Error::BadCall.code(),
            "call {number}, {arguments:x?}"
        );
        assert!(user.shared.is_empty() && !user.memory.contains_key(&0x6000));
    }
}

#[test]
fn reads_the_boot_log_only_through_a_log_handle_with_the_read_right() {
    let (mut system, mut user) = system();
    let log = system
        .grant(A, Object::Record(Record::BootLog), Rights::READ)
        .unwrap();
    let blind = system
        .grant(A, Object::Record(Record::BootLog), Rights::WRITE)
        .unwrap();
    let mut read = |handle: u64, offset: u64, len: u64| {
        user.memory.remove(&0x3000);
        let result = call(
            &mut system,
            &mut user,
            A,
            call::READ,
            [handle, offset, 0x3000, len],
        );
        let bytes = user.memory.get(&0x3000).cloned().unwrap_or_default();
        (result, bytes)
    };
    assert_eq!(read(log, 0, 64), (BOOT_LOG.len() as u64, BOOT_LOG.to_vec()));
    assert_eq!(read(log, 7, 5), (5, b"check".to_vec()));
    assert_eq!(read(log, BOOT_LOG.len() as u64, 64), (0, Vec::new()));
    assert_eq!(read(log, u64::MAX, 64), (0, Vec::new()));
    let too_long = MAX_MESSAGE as u64 + 1;
    assert_eq!(read(log, 0, too_long).0, Error::BadAddress.code());
    assert_eq!(read(blind, 0, 64).0, Error::AccessDenied.code());
    assert_eq!(read(0, 0, 64).0, Error::WrongObject.code());
    assert_eq!(
        call(&mut system, &mut user, A, call::READ, [log, 0, 0, 8]),
        Error::BadAddress.code()
    );
}

#[test]
fn reads_the_event_log_and_the_loader_through_their_own_handles() {
    let (mut system, mut user) = system();
    system.keep_secure_boot(None, b"tcg events", b"MZ loader");
    let log = system
        .grant(A, Object::Record(Record::EventLog), Rights::READ)
        .unwrap();
    let loader = system
        .grant(A, Object::Record(Record::Loader), Rights::READ)
        .unwrap();
    let mut read = |handle: u64, offset: u64, len: u64| {
        user.memory.remove(&0x3000);
        let result = call(
            &mut system,
            &mut user,
            A,
            call::READ,
            [handle, offset, 0x3000, len],
        );
        let bytes = user.memory.get(&0x3000).cloned().unwrap_or_default();
        (result, bytes)
    };
    assert_eq!(read(log, 4, 64), (6, b"events".to_vec()));
    assert_eq!(read(loader, 0, 2), (2, b"MZ".to_vec()));
    assert_eq!(read(loader, 9, 64), (0, Vec::new()));
    assert_eq!(read(loader, u64::MAX, 64), (0, Vec::new()));
}

#[test]
fn a_closed_console_takes_writes_but_shows_nothing() {
    let mut system = System::new();
    assert!(system.create(A, QUOTA));
    assert_eq!(system.grant(A, Object::Console, Rights::ALL), Some(0));
    let mut user = User::default();
    assert_eq!(
        call(&mut system, &mut user, A, call::WRITE, [0, 0x2000, 3, 0]),
        3
    );
    assert!(user.console.is_empty());
}

#[test]
fn writes_through_a_handle_with_the_write_right() {
    let (mut system, mut user) = system();
    assert_eq!(
        call(&mut system, &mut user, A, call::WRITE, [0, 0x2000, 3, 0]),
        3
    );
    assert_eq!(user.console, b"xxx");
    assert_eq!(
        call(&mut system, &mut user, A, call::VERSION, [0; 4]),
        VERSION
    );
    assert_eq!(
        enter(&mut system, &mut user, A, call::EXIT, [5, 0, 0, 0]),
        Outcome::Exit(5)
    );
    assert_eq!(
        submit(&mut system, &mut user, A, call::EXIT, [6, 0, 0, 0]),
        Outcome::Exit(6)
    );
    assert_eq!(
        submit(&mut system, &mut user, A, call::YIELD, [0; 4]),
        Outcome::Yield
    );
}

/// Outside test mode an audit line names the process and the event, never
/// the handle the process named, and each process gets at most one line a
/// second, so the serial port cannot carry what a program chooses.
#[test]
fn outside_test_mode_audits_carry_no_chosen_number_and_are_rate_limited() {
    let (mut system, mut user) = system();
    assert!(system.create(B, QUOTA));
    assert!(system.testing());
    system.set_testing(false);
    assert!(!system.testing());
    let marked = 0x4141_4141;
    let refused = |system: &mut System, user: &mut User, id| {
        let answer = call(system, user, id, call::DUPLICATE, [marked, 1, FOREVER, 0]);
        assert_eq!(answer, Error::BadHandle.code());
    };
    refused(&mut system, &mut user, A);
    refused(&mut system, &mut user, A);
    refused(&mut system, &mut user, B);
    user.now += audit::QUIET_INTERVAL - 1;
    refused(&mut system, &mut user, A);
    user.now += 1;
    refused(&mut system, &mut user, A);
    assert_eq!(
        user.audit,
        [
            "process 7 used a bad handle",
            "process 8 used a bad handle",
            "process 7 used a bad handle"
        ]
    );
    assert!(user.audit.iter().all(|line| !line.contains("1094795585")));
}

#[test]
fn duplicates_only_narrow_rights_and_denials_are_audited() {
    let (mut system, mut user) = system();
    let narrowed = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 1, FOREVER, 0],
    );
    assert_eq!(narrowed, 1);
    let widened = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [1, 15, FOREVER, 0],
    );
    assert_eq!(widened, Error::AccessDenied.code());
    let duplicable = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 4, FOREVER, 0],
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [duplicable, 15, FOREVER, 0]
        ),
        Error::AccessDenied.code()
    );
    assert_eq!(
        user.audit,
        [
            "process 7 denied duplicate on handle 1",
            "process 7 denied widening handle 2"
        ]
    );
}

#[test]
fn bad_handles_addresses_calls_and_objects_are_errors() {
    let (mut system, mut user) = system();
    let cases = [
        (call::WRITE, [9, 0x2000, 1, 0], Error::BadHandle),
        (call::WRITE, [0, 0, 1, 0], Error::BadAddress),
        (
            call::WRITE,
            [0, 0x2000, MAX_MESSAGE as u64 + 1, 0],
            Error::BadAddress,
        ),
        (99, [0; 4], Error::BadCall),
        (call::SEND, [0, 0x2000, 1, 0], Error::WrongObject),
        (
            call::RECEIVE,
            [0, 0x2000, one(1), 0x3000],
            Error::WrongObject,
        ),
    ];
    for (number, arguments, error) in cases {
        assert_eq!(
            call(&mut system, &mut user, A, number, arguments),
            error.code()
        );
    }
    assert_eq!(call(&mut system, &mut user, A, call::CLOSE, [0; 4]), 0);
    assert_eq!(
        call(&mut system, &mut user, A, call::CLOSE, [0; 4]),
        Error::BadHandle.code()
    );
}

#[test]
fn only_the_queue_calls_and_exit_enter_directly() {
    let (mut system, mut user) = system();
    for number in [call::VERSION, call::YIELD, call::WRITE, 99] {
        assert_eq!(
            enter(&mut system, &mut user, A, number, [0; 4]),
            Outcome::Return(Error::BadCall.code())
        );
    }
    assert_eq!(
        enter(&mut system, &mut user, A, call::SUBMIT, [0; 4]),
        Outcome::Return(Error::BadCall.code())
    );
    for address in [0, 0x1001, User::USER_END, 1 << 40] {
        assert_eq!(
            enter(&mut system, &mut user, A, call::QUEUE, [address, 0, 0, 0]),
            Outcome::Return(Error::BadAddress.code())
        );
    }
    let last = User::USER_END - PAGE;
    assert_eq!(
        enter(&mut system, &mut user, A, call::QUEUE, [last, 0, 0, 0]),
        Outcome::Return(0)
    );
    for number in [call::QUEUE, call::SUBMIT] {
        assert_eq!(
            call(&mut system, &mut user, A, number, [QUEUE_AT, 0, 0, 0]),
            Error::BadCall.code()
        );
    }
}

#[test]
fn only_the_architecture_that_has_a_call_of_its_own_answers_it() {
    let (mut system, mut user) = system();
    let ports = Object::Ports {
        base: 0x60,
        count: 5,
    };
    let ports = system.grant(A, ports, Rights::READ).unwrap();
    let mut read = |number, own| {
        user.own_calls = own;
        call(&mut system, &mut user, A, number, [ports, 0, 1, 0])
    };
    let refused = Error::BadCall.code();
    assert_eq!(call::PORT_IN, 0x8001_0000);
    assert_eq!(read(call::PORT_IN, None), 0x6001);
    assert_eq!(read(call::PORT_IN, Some(0..0)), refused);
    for number in [
        10,
        11,
        CALLS,
        call::own(0),
        call::PORT_IN - 1,
        call::PORT_OUT + 1,
        call::own(adkos_abi::architecture::AARCH64),
        call::PORT_IN + (1 << 32),
        u64::MAX,
    ] {
        assert_eq!(read(number, None), refused, "{number:#x}");
    }
}

#[test]
fn only_calls_that_need_no_records_are_answered_alone() {
    let mut user = User::default();
    let now = user.clock();
    for number in 0..CALLS {
        let expected = match number {
            call::YIELD => Some(Outcome::Yield),
            call::VERSION => Some(Outcome::Return(VERSION)),
            call::CLOCK => Some(Outcome::Return(now)),
            _ => None,
        };
        assert_eq!(
            answer_alone(&mut user, number, &[0; 4]),
            expected,
            "call {number}"
        );
        assert_eq!(answer_alone(&mut user, number, &[0, 0, 0, 1]), None);
    }
}

#[test]
fn clock_gives_no_time_past_an_expiry_not_applied() {
    let (mut system, mut user) = system();
    call(&mut system, &mut user, A, call::DUPLICATE, [1, 1, 100, 0]);
    user.now = 9;
    user.clock_step = 1;
    let now = system.run(A, &mut user, call::CLOCK, [0; 4]);
    assert_eq!((now, system.expiry()), (Outcome::Return(99), FOREVER));
}

#[test]
fn a_queued_call_that_ends_the_program_does_so_when_its_queue_is_gone() {
    for end in [Outcome::Exit(3), Outcome::Killed] {
        let (mut system, mut user) = system();
        let _ = submit(&mut system, &mut user, A, call::VERSION, [0; 4]);
        let [head, _, completed, taken]: [u64; 4] = words(&user, QUEUE_AT);
        store_header(&mut user, [head + 1, head, completed, taken]);
        let mut queue = user.queue;
        let outcome = queue.enter(&mut user, call::SUBMIT, [0; 4], |user, _, _| {
            user.unwritable_from = Some(QUEUE_AT);
            end
        });
        assert_eq!(outcome, end);
    }
}

#[test]
fn a_batch_runs_in_order_and_stops_at_a_full_completion_queue() {
    let (mut system, mut user) = system();
    let _ = enter(&mut system, &mut user, A, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
    let total = queue::SLOTS + 3;
    for index in 0..queue::SLOTS {
        let entry = [index, call::VERSION, 0, 0, 0, 0];
        store(
            &mut user,
            QUEUE_AT + 8 * (queue::SUBMISSIONS + index * queue::ENTRY_WORDS as u64),
            &entry,
        );
    }
    store_header(&mut user, [total, 0, 0, 0]);
    assert_eq!(
        enter(&mut system, &mut user, A, call::SUBMIT, [0; 4]),
        Outcome::Return(queue::SLOTS)
    );
    assert_eq!(
        words::<4>(&user, QUEUE_AT),
        [total, queue::SLOTS, queue::SLOTS, 0]
    );
    for index in 0..queue::SLOTS {
        let completion = QUEUE_AT + 8 * (queue::COMPLETIONS + index * 2);
        assert_eq!(words::<2>(&user, completion), [index, VERSION]);
    }
    assert_eq!(
        enter(&mut system, &mut user, A, call::SUBMIT, [0; 4]),
        Outcome::Return(0)
    );
    store_header(&mut user, [total, queue::SLOTS, queue::SLOTS, 2]);
    assert_eq!(
        enter(&mut system, &mut user, A, call::SUBMIT, [0; 4]),
        Outcome::Return(2)
    );
}

/// A thread of the program may submit a call and read a result while the
/// kernel runs those submitted before.
#[test]
fn the_kernel_writes_only_its_own_indices_of_the_queue() {
    let mut user = User::default();
    let mut calls = CallQueue::default();
    let placed = calls.enter(&mut user, call::QUEUE, [QUEUE_AT, 0, 0, 0], |_, _, _| {
        Outcome::Killed
    });
    assert_eq!(placed, Outcome::Return(0));
    store_header(&mut user, [6, 5, 5, 4]);
    let outcome = calls.enter(&mut user, call::SUBMIT, [0; 4], |user, _, _| {
        store_header(user, [7, 5, 5, 5]);
        Outcome::Return(0)
    });
    assert_eq!(outcome, Outcome::Return(1));
    assert_eq!(words(&user, QUEUE_AT), [7, 6, 6, 5]);
}

/// A queue of three calls numbered 0, 1 and 2, and what the kernel answers
/// and leaves in its indices when `run` serves them.
fn submit_three(
    user: &mut User,
    run: impl FnMut(&mut User, u64, [u64; 4]) -> Outcome,
) -> (Outcome, [u64; 4]) {
    let mut calls = CallQueue::default();
    calls.enter(user, call::QUEUE, [QUEUE_AT, 0, 0, 0], |_, _, _| {
        Outcome::Killed
    });
    let entries = (queue::SUBMISSIONS..).step_by(queue::ENTRY_WORDS);
    for (number, entry) in (0..3).zip(entries) {
        store(user, queue_address(entry), &[0, number, 0, 0, 0, 0]);
    }
    store_header(user, [3, 0, 0, 0]);
    let outcome = calls.enter(user, call::SUBMIT, [0; 4], run);
    (outcome, words(user, QUEUE_AT))
}

#[test]
fn a_batch_cut_short_never_repeats_the_calls_it_ran() {
    let mut user = User::default();
    let blocked = submit_three(&mut user, |_, number, _| match number {
        1 => Outcome::Block(9),
        _ => Outcome::Return(0),
    });
    assert_eq!(blocked, (Outcome::Block(9), [3, 1, 1, 0]));
    let yielded = submit_three(&mut user, |_, number, _| match number {
        1 => Outcome::Yield,
        _ => Outcome::Return(0),
    });
    assert_eq!(yielded, (Outcome::Yield, [3, 2, 2, 0]));
    user.unreadable_from = Some(queue_address(
        queue::SUBMISSIONS + queue::ENTRY_WORDS as u64,
    ));
    let bad = Outcome::Return(Error::BadAddress.code());
    let unread = submit_three(&mut user, |_, _, _| Outcome::Return(0));
    assert_eq!(unread, (bad, [3, 1, 1, 0]));
}

#[test]
fn a_queue_that_takes_no_results_is_an_error() {
    let bad = Outcome::Return(Error::BadAddress.code());
    for (from, left) in [
        (queue_address(queue::COMPLETIONS), [3, 0, 0, 0]),
        (QUEUE_AT, [3, 0, 0, 0]),
    ] {
        let mut user = User::default();
        let mut ran = 0;
        let answer = submit_three(&mut user, |user, _, _| {
            ran += 1;
            user.unwritable_from = Some(from);
            Outcome::Return(0)
        });
        assert_eq!((answer, ran), ((bad, left), 1));
    }
    let mut user = User::default();
    let answer = submit_three(&mut user, |user, _, _| {
        user.unwritable_from = Some(QUEUE_AT);
        Outcome::Block(9)
    });
    assert_eq!(answer.0, bad);
}

#[test]
fn a_queue_whose_reserved_words_are_not_zero_runs_nothing() {
    for reserved in 4..queue::HEADER_WORDS {
        let mut user = User::default();
        let mut calls = CallQueue::default();
        let mut submit = |user: &mut User, number, arguments| {
            calls.enter(user, number, arguments, |_, _, _| Outcome::Killed)
        };
        submit(&mut user, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
        let mut header = [0; queue::HEADER_WORDS];
        (header[0], header[reserved]) = (1, 1);
        store(&mut user, QUEUE_AT, &header);
        assert_eq!(
            submit(&mut user, call::SUBMIT, [0; 4]),
            Outcome::Return(Error::BadCall.code())
        );
        assert_eq!(words(&user, QUEUE_AT), header);
    }
}

fn connected() -> (System, User) {
    let (mut system, user) = system();
    assert!(system.create(B, QUOTA));
    let [a, b] = system.channel();
    let both = Rights::READ.with(Rights::WRITE);
    assert_eq!(system.grant(A, a, both), Some(1));
    assert_eq!(system.grant(B, b, both), Some(0));
    (system, user)
}

#[test]
fn each_message_brings_the_protocol_rights_its_handle_had() {
    const APPEND: u64 = 1 << 32;
    const RENAME: u64 = 1 << 63;
    let (mut system, mut user) = connected();
    user.memory.insert(0x2000, b"note".to_vec());
    let both = rights::READ | rights::WRITE;
    let wide = both | APPEND | RENAME;
    let steps = [rights::PROTOCOL | both, wide, both | APPEND, both];
    for rights in steps {
        let narrow = [1, rights, FOREVER, 0];
        assert_eq!(call(&mut system, &mut user, A, call::NARROW, narrow), 0);
        let sent = [1, 0x2000, 4, 0];
        assert_eq!(call(&mut system, &mut user, A, call::SEND, sent), 4);
        let wider = [1, rights | rights::TRANSFER | APPEND << 1, FOREVER, 0];
        assert_eq!(
            call(&mut system, &mut user, A, call::NARROW, wider),
            Error::AccessDenied.code()
        );
    }
    let regain = [1, wide, FOREVER, 0];
    assert_eq!(
        call(&mut system, &mut user, A, call::NARROW, regain),
        Error::AccessDenied.code()
    );
    for rights in steps {
        let received = [0, 0x5000, one(64), 0x6000];
        let result = submit(&mut system, &mut user, B, call::RECEIVE, received);
        assert_eq!(result, Outcome::Return(rights & rights::PROTOCOL | 4));
    }
}

#[test]
fn a_narrowed_handle_keeps_its_rights_when_it_moves_and_never_outlives_its_end() {
    const APPEND: u64 = 1 << 32;
    let (mut system, mut user) = connected();
    let pair = call(&mut system, &mut user, A, call::CHANNEL, [0; 4]);
    let (near, far) = (pair & 0xffff_ffff, pair >> 32);
    user.memory.insert(0x2000, b"note".to_vec());
    let rights = rights::WRITE | rights::TRANSFER | APPEND;
    for (expires, until) in [(100, 100), (FOREVER, 100)] {
        let narrow = [near, rights, expires, 0];
        assert_eq!(call(&mut system, &mut user, A, call::NARROW, narrow), 0);
        let entry = system.processes[A]
            .handles
            .with(|handles| handles.entry(near));
        assert_eq!(
            entry.map(|(_, rights, end)| (rights.0, end)),
            Some((rights, until))
        );
    }
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 4), &[near]), 4);
    let received = [0, 0x5000, one(64), 0x6000];
    assert_eq!(
        call(&mut system, &mut user, B, call::RECEIVE, received),
        one(4)
    );
    let [moved] = words(&user, 0x6000);
    let sent = [moved, 0x2000, 4, 0];
    assert_eq!(call(&mut system, &mut user, B, call::SEND, sent), 4);
    let received = [far, 0x5000, one(64), 0x6000];
    let result = submit(&mut system, &mut user, A, call::RECEIVE, received);
    assert_eq!(result, Outcome::Return(APPEND | 4));
    user.now = 100;
    assert_eq!(
        call(&mut system, &mut user, B, call::SEND, sent),
        Error::BadHandle.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::RECEIVE, received),
        Error::PeerClosed.code()
    );
}

#[test]
fn a_narrowed_handle_launches_with_its_rights_and_end_or_stays_with_its_owner() {
    let (mut system, mut user, launcher) = launcher();
    let [end, _] = system.channel();
    let first = system.grant(A, end, Rights::ALL).unwrap();
    call(&mut system, &mut user, A, call::CLOSE, [first, 0, 0, 0]);
    let [end, _] = system.channel();
    let given = system.grant(A, end, Rights::ALL).unwrap();
    assert_ne!(given, first);
    let narrow = [given, rights::TRANSFER | 1 << 40, 500, 0];
    assert_eq!(call(&mut system, &mut user, A, call::NARROW, narrow), 0);
    let entry = |system: &System, id, handle| {
        let handles = &system.processes[id].handles;
        handles.with(|handles| handles.entry(handle))
    };
    let narrowed = Some((end, Rights(narrow[1]), 500));
    assert_eq!(entry(&system, A, given), narrowed);
    let options = Launch {
        handles: (0x2800, 1),
        arguments: (0x2600, 1),
        ..Launch::default()
    };
    user.memory.insert(0x2400, options.encode().to_vec());
    user.memory.insert(0x2600, b"3".to_vec());
    store(&mut user, 0x2800, &[given]);
    for refuse in [true, false] {
        user.refuse = refuse;
        let spawn = [launcher, 0x2000, 5, 0x2400];
        let started = call(&mut system, &mut user, A, call::SPAWN, spawn);
        assert_eq!(Error::decode(started).is_err(), refuse);
        let (owner, handle) = if refuse {
            (A, given)
        } else {
            (FIRST_LAUNCHED, 0)
        };
        assert_eq!(entry(&system, owner, handle), narrowed);
    }
    let received = [1, 0x5000, one(4096), 0x6000];
    let arguments = submit(
        &mut system,
        &mut user,
        FIRST_LAUNCHED,
        call::RECEIVE,
        received,
    );
    assert!(matches!(arguments, Outcome::Return(result)
        if result & rights::PROTOCOL == rights::PROTOCOL && Error::decode(result).is_ok()));
}

#[test]
fn a_channel_end_is_never_copied_whatever_its_rights() {
    let (mut system, mut user) = system();
    let [end, _] = system.channel();
    let handle = system.grant(A, end, Rights::ALL).unwrap();
    let copy = [handle, rights::WRITE, FOREVER, 0];
    assert_eq!(
        call(&mut system, &mut user, A, call::DUPLICATE, copy),
        Error::AccessDenied.code()
    );
}

#[test]
fn a_right_to_debug_a_process_is_neither_asked_for_nor_passed_on() {
    let (mut system, mut user, launcher) = launcher();
    let pair = call(&mut system, &mut user, A, call::CHANNEL, [0; 4]);
    let (near, far) = (pair & 0xffff_ffff, pair >> 32);
    let denied = Error::AccessDenied.code();
    for number in [call::DUPLICATE, call::NARROW] {
        let asked = [far, rights::DEBUG, FOREVER, 0];
        assert_eq!(call(&mut system, &mut user, A, number, asked), denied);
    }

    let everything = Rights::ALL.with(Rights::DEBUG);
    let debugs = system
        .grant(A, Object::Process { id: 1 }, everything)
        .unwrap();
    let copied = [debugs, rights::DEBUG, FOREVER, 0];
    assert_eq!(
        call(&mut system, &mut user, A, call::DUPLICATE, copied),
        denied
    );
    store(&mut user, 0x2800, &[debugs]);
    let sent = [near, 0x2000, one(4), 0x2800];
    assert_eq!(call(&mut system, &mut user, A, call::SEND, sent), denied);
    let options = Launch {
        handles: (0x2800, 1),
        ..Launch::default()
    };
    user.memory.insert(0x2400, options.encode().to_vec());
    let spawn = [launcher, 0x2000, 5, 0x2400];
    assert_eq!(call(&mut system, &mut user, A, call::SPAWN, spawn), denied);
    let narrow = [debugs, rights::DEBUG, FOREVER, 0];
    assert_eq!(call(&mut system, &mut user, A, call::NARROW, narrow), 0);
}

#[test]
fn any_handle_narrows_without_a_right_and_kernel_objects_bring_no_protocol_rights() {
    let (mut system, mut user) = system();
    let own = [NO_HANDLE, 0, 0, 0];
    let level = call(&mut system, &mut user, A, call::PRESSURE, own);
    let wide = Rights::ALL.with(Rights::PROTOCOL);
    let object = system.processes[A]
        .handles
        .with(|handles| handles.get(level))
        .unwrap()
        .0;
    let handle = system.grant(A, object, wide).unwrap();
    let received = [handle, 0x5000, one(64), 0x6000];
    let result = submit(&mut system, &mut user, A, call::RECEIVE, received);
    assert_eq!(result, Outcome::Return(8));
    for _ in 0..2 {
        let none = [handle, 0, FOREVER, 0];
        assert_eq!(call(&mut system, &mut user, A, call::NARROW, none), 0);
    }
    let closed = call(&mut system, &mut user, A, call::CLOSE, [handle, 0, 0, 0]);
    assert_eq!(closed, 0);
}

#[test]
fn channels_carry_messages_and_move_handles() {
    let (mut system, mut user) = connected();
    let empty = call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, one(16), 0x3000],
    );
    assert_eq!(empty, Error::WouldBlock.code());
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 9, FOREVER, 0],
    );
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 4), &[lent]), 4);
    assert_eq!(
        send_listed(&mut system, &mut user, A, (1, 4), &[lent]),
        Error::BadHandle.code()
    );
    assert_eq!(
        send_listed(&mut system, &mut user, A, (1, 4), &[1]),
        Error::AccessDenied.code()
    );
    let small = call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, one(3), 0x3000],
    );
    assert_eq!(small, Error::NoMemory.code());
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::RECEIVE,
            [0, 0x2000, one(16), 0x3000]
        ),
        one(4)
    );
    assert_eq!(user.memory[&0x2000], b"xxxx");
    assert_eq!(user.memory[&0x3000], 1_u64.to_le_bytes());
    assert_eq!(
        call(&mut system, &mut user, B, call::WRITE, [1, 0x2000, 2, 0]),
        2
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::DUPLICATE,
            [1, 1, FOREVER, 0]
        ),
        Error::AccessDenied.code()
    );
    assert_eq!(
        user.audit,
        [
            "process 7 used bad handle 2 to transfer",
            "process 8 denied duplicate on handle 1"
        ]
    );
}

/// Fills two slots of process `id` and empties them again, so that the next
/// handles it gets are not their slots' first.
fn use_two_slots(system: &mut System, user: &mut User, id: u32) {
    let taken = [(); 2].map(|()| system.grant(id, Object::Console, Rights::NONE).unwrap());
    for handle in taken {
        assert_eq!(call(system, user, id, call::CLOSE, [handle, 0, 0, 0]), 0);
    }
}

#[test]
fn handles_given_in_used_slots_work_under_the_numbers_returned() {
    let (mut system, mut user) = connected();
    use_two_slots(&mut system, &mut user, A);
    use_two_slots(&mut system, &mut user, B);
    let (near, far) = split(call(&mut system, &mut user, A, call::CHANNEL, [0; 4]));
    user.memory.insert(0x2000, b"ping".to_vec());
    for (from, sent) in [(1, &[far][..]), (near, &[])] {
        assert_eq!(send_listed(&mut system, &mut user, A, (from, 4), sent), 4);
    }
    let arguments = [0, 0x2000, one(16), 0x3000];
    let received = call(&mut system, &mut user, B, call::RECEIVE, arguments);
    assert_eq!(received, one(4));
    let moved = le::u64(user.memory[&0x3000][..8].try_into().unwrap());
    let arguments = [moved, 0x2000, one(16), 0x3000];
    assert_eq!(call(&mut system, &mut user, B, call::RECEIVE, arguments), 4);
}

#[test]
fn a_process_creates_a_channel_and_hands_one_end_away() {
    let (mut system, mut user) = connected();
    let pair = call(&mut system, &mut user, A, call::CHANNEL, [0; 4]);
    let (near, far) = (pair & 0xffff_ffff, pair >> 32);
    assert_eq!((near, far), (2, 3));
    assert_eq!(system.live(), (2, 2));
    user.memory.insert(0x2000, b"ping".to_vec());
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 4), &[far]), 4);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::RECEIVE,
            [0, 0x2000, one(16), 0x3000]
        ),
        one(4)
    );
    let moved = le::u64(user.memory[&0x3000][..8].try_into().unwrap());
    assert_eq!(
        call(&mut system, &mut user, B, call::SEND, [moved, 0x2000, 4, 0]),
        4
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [near, 0x2000, one(16), 0x3000]
        ),
        4
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::CLOSE, [near, 0, 0, 0]),
        0
    );
    assert_eq!(
        call(&mut system, &mut user, B, call::CLOSE, [moved, 0, 0, 0]),
        0
    );
    assert_eq!(system.live(), (2, 1));
}

#[test]
fn a_channel_sent_into_itself_is_freed_once_unreachable() {
    let (mut system, mut user) = connected();
    let pair = call(&mut system, &mut user, A, call::CHANNEL, [0; 4]);
    let (near, far) = (pair & 0xffff_ffff, pair >> 32);
    assert_eq!(send_listed(&mut system, &mut user, A, (near, 1), &[far]), 1);
    assert_eq!(system.live(), (2, 2));
    assert_eq!(
        call(&mut system, &mut user, A, call::CLOSE, [near, 0, 0, 0]),
        0
    );
    assert_eq!(system.live(), (2, 1));
}

#[test]
fn closing_a_side_wakes_the_peer_and_frees_the_channel() {
    let (mut system, mut user) = connected();
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 9, FOREVER, 0],
    );
    let [c, _] = system.channel();
    let stray = system.grant(A, c, Rights::ALL).unwrap();
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 1), &[stray]), 1);
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 1), &[lent]), 1);
    assert_eq!(system.live(), (2, 2));
    system.remove(B);
    assert_eq!(system.live(), (1, 1));
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, 0]),
        Error::PeerClosed.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [1, 0x2000, one(1), 0x3000]
        ),
        Error::PeerClosed.code()
    );
    system.remove(A);
    assert_eq!(system.live(), (0, 0));
}

#[test]
fn messages_over_one_page_are_refused() {
    let (mut system, mut user) = connected();
    let len = MAX_MESSAGE as u64 + 1;
    user.memory
        .insert(0x2000, vec![7; usize::try_from(len).unwrap()]);
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, len, 0]),
        Error::BadAddress.code()
    );
    assert_eq!(system.processes[A].messages, QUOTA.messages);
}

/// Connects `A` to `B` on one more channel and returns `A`'s handle.
fn connect_again(system: &mut System) -> u64 {
    let [a, b] = system.channel();
    let both = Rights::READ.with(Rights::WRITE);
    system.grant(B, b, both).unwrap();
    system.grant(A, a, both).unwrap()
}

fn send_byte(system: &mut System, user: &mut User, handle: u64) -> u64 {
    call(system, user, A, call::SEND, [handle, 0x2000, 1, 0])
}

#[test]
fn a_full_channel_pushes_back_and_leaves_the_senders_quota_to_its_other_channels() {
    let (mut system, mut user) = connected();
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(send_byte(&mut system, &mut user, 1), 1);
    }
    assert_eq!(
        send_byte(&mut system, &mut user, 1),
        Error::WouldBlock.code()
    );
    assert_eq!(
        system.processes[A].messages,
        QUOTA.messages - CHANNEL_DEPTH as u64
    );
    let other = connect_again(&mut system);
    assert_eq!(send_byte(&mut system, &mut user, other), 1);
    let received = call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x3000, one(16), 0x4000],
    );
    assert_eq!(received, 1);
    assert_eq!(send_byte(&mut system, &mut user, 1), 1);
}

#[test]
fn a_sender_flooding_a_shared_end_leaves_the_other_senders_their_room() {
    const C: u32 = 9;
    let (mut system, mut user) = connected();
    assert!(system.create(C, QUOTA));
    let Some((object, _)) = system.processes[A].handles.with(|handles| handles.get(1)) else {
        panic!("A holds its end");
    };
    let flooder = system.grant(C, object, Rights::WRITE).unwrap();
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                C,
                call::SEND,
                [flooder, 0x2000, 1, 0]
            ),
            1
        );
    }
    assert_eq!(
        call(
            &mut system,
            &mut user,
            C,
            call::SEND,
            [flooder, 0x2000, 1, 0]
        ),
        Error::WouldBlock.code()
    );
    assert_eq!(send_byte(&mut system, &mut user, 1), 1);
}

#[test]
fn a_sender_out_of_quota_is_pushed_back_on_every_channel() {
    let (mut system, mut user) = connected();
    let mut handles = vec![1];
    let mut sent = 0;
    while sent < QUOTA.messages {
        let handle = *handles.last().unwrap();
        if send_byte(&mut system, &mut user, handle) == 1 {
            sent += 1;
        } else {
            handles.push(connect_again(&mut system));
        }
    }
    let fresh = connect_again(&mut system);
    assert_eq!(
        send_byte(&mut system, &mut user, fresh),
        Error::WouldBlock.code()
    );
}

#[test]
fn devices_are_reached_only_through_their_rights() {
    let (mut system, mut user) = system();
    let display = Display {
        base: 0x8000_0000,
        size: 0x30_0000,
        width: 1024,
        height: 768,
        stride: 1024,
        format: 2,
    };
    let screen = system
        .grant(A, Object::Display(display), Rights::MAP.with(Rights::READ))
        .unwrap();
    let keys = system
        .grant(
            A,
            Object::Ports {
                base: 0x60,
                count: 5,
            },
            Rights::READ,
        )
        .unwrap();
    let registers = Object::Registers {
        base: 0xfebf_0000,
        size: 0x4000,
    };
    let mapped = system.grant(A, registers, Rights::MAP).unwrap();
    let unmappable = system.grant(A, registers, Rights::READ).unwrap();
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [screen, 0, 0, 0]),
        0x1_8000_0000
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [mapped, 0, 0x3000, 0]),
        0x2_febf_0000
    );
    assert_eq!(user.memory[&0x3000][..], 0x4000_u64.to_le_bytes());
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [unmappable, 0, 0, 0]),
        Error::AccessDenied.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::DESCRIBE,
            [screen, 0x2000, 0, 0]
        ),
        0
    );
    assert_eq!(user.memory[&0x2000][..8], 1024_u64.to_le_bytes());
    assert_eq!(user.memory[&0x2000][24..], 2_u64.to_le_bytes());
    assert_eq!(
        call(&mut system, &mut user, A, call::PORT_IN, [keys, 4, 1, 0]),
        0x6401
    );
    let cases = [
        (call::PORT_IN, [keys, 5, 1, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 4, 2, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 1, 2, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 0, 3, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 0xfffc, 4, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 0xfffe, 2, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 0xffff, 1, 0], Error::BadAddress),
        (call::PORT_OUT, [keys, 4, 0xff, 1], Error::AccessDenied),
        (call::MAP, [keys, 0, 0, 0], Error::AccessDenied),
        (call::MAP, [0, 0, 0, 0], Error::WrongObject),
        (call::PORT_IN, [screen, 0, 0, 0], Error::WrongObject),
        (call::DESCRIBE, [0, 0x2000, 0, 0], Error::WrongObject),
    ];
    for (number, arguments, error) in cases {
        assert_eq!(
            call(&mut system, &mut user, A, number, arguments),
            error.code()
        );
    }
    assert!(user.ports.is_empty());
    let narrowed = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 1, FOREVER, 0],
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [narrowed, 0, 0, 0]),
        Error::AccessDenied.code()
    );
}

/// What the loader hands over on a machine with Secure Boot on.
const fn boot() -> crate::Boot<'static> {
    crate::Boot {
        memory: &[],
        command_line: "",
        initrd: &[],
        program_keys: &[],
        base_slot: 0,
        display: None,
        hardware: None,
        machine: &[],
        clock: Some(adkos_bootinfo::Clock {
            year: 2026,
            month: 12,
            day: 6,
            hour: 9,
            minute: 5,
            second: 7,
        }),
        release: Some(adkos_bootinfo::Release { keys: 3, floor: 5 }),
        secure_boot: Some(adkos_bootinfo::SecureBoot {
            enabled: 1,
            setup_mode: 0,
        }),
        event_log: b"log",
        loader: b"",
        install_image: false,
        install_mode: Some(adkos_bootinfo::STRICT),
        serial: None,
    }
}

#[test]
fn the_namespace_answers_records_by_path() {
    let (mut system, mut user) = system();
    system.register(
        "keyboard",
        Object::Ports {
            base: 0x60,
            count: 1,
        },
    );
    crate::keep_boot(
        &mut system,
        &boot(),
        Machine::new(true, (true, false), Some(2)),
    );
    system.keep_tpm(Err(crate::tpm::Missing::NoTable));
    let space = system.grant(A, Object::Namespace, Rights::READ).unwrap();
    let mut query = |path: &str| {
        user.memory.insert(0x2000, path.as_bytes().to_vec());
        user.memory.remove(&0x3000);
        let len = path.len() as u64;
        let result = call(
            &mut system,
            &mut user,
            A,
            call::QUERY,
            [space, 0x2000, len, 0x3000],
        );
        let reply = user.memory.get(&0x3000).cloned().unwrap_or_default();
        (result, String::from_utf8(reply).unwrap())
    };
    let answer = |text: &str| (text.len() as u64, String::from(text));
    assert_eq!(
        query("/"),
        answer("name=file\nname=proc\nname=sys\nname=dev\n")
    );
    assert_eq!(query("/proc"), answer("id=7 handles=2\n"));
    assert_eq!(query("proc/7/"), answer("id=7 handles=2"));
    assert_eq!(query("/sys/mem"), answer("name=mem free=1048576"));
    assert_eq!(
        query("/sys"),
        answer(concat!(
            "name=mem free=1048576\nname=time ticks=9 boot=20261206090507\nname=cpu busy=3 idle=5 cpus=2 wakes=7\n",
            "name=release keys=3 floor=5\n",
            "name=machine tpm=yes iommu=yes remapping=no mode=2\n",
            "name=secureboot enabled=1 setup=0 log=3\n",
            "name=tpm interface=none table=no\n"
        ))
    );
    assert_eq!(query("/sys/release"), answer("name=release keys=3 floor=5"));
    assert_eq!(
        query("/sys/machine"),
        answer("name=machine tpm=yes iommu=yes remapping=no mode=2")
    );
    assert_eq!(
        query("/sys/secureboot"),
        answer("name=secureboot enabled=1 setup=0 log=3")
    );
    assert_eq!(
        query("/sys/tpm"),
        answer("name=tpm interface=none table=no")
    );
    assert_eq!(
        query("/dev"),
        answer("name=keyboard kind=ports base=0x60 count=1\n")
    );
    for path in ["/proc/8", "/net", "/sys/mem/free"] {
        assert_eq!(query(path), (Error::NotFound.code(), String::new()));
    }
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::QUERY,
            [0, 0x2000, 1, 0x3000]
        ),
        Error::WrongObject.code()
    );
}

#[test]
fn a_full_handle_table_is_out_of_memory() {
    let (mut system, mut user) = system();
    for _ in 0..=QUOTA.handles {
        system.grant(A, Object::Console, Rights::ALL);
    }
    assert_eq!(system.grant(A, Object::Console, Rights::ALL), None);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [0, 1, FOREVER, 0]
        ),
        Error::NoMemory.code()
    );
}

/// Maps DMA memory for the driver `A` as `words` ask, and returns the answer.
fn map_within(system: &mut System, user: &mut User, dma: u64, words: &[u64]) -> u64 {
    user.memory.insert(
        0x5000,
        words.iter().flat_map(|word| word.to_le_bytes()).collect(),
    );
    let arguments = [dma, 0x5000, 0x2000, map::DMA_WITHIN];
    call(system, user, A, call::MAP, arguments)
}

/// Maps `pages` of DMA memory for the driver `A`, and returns the answer.
fn map_dma(system: &mut System, user: &mut User, dma: u64, pages: u64) -> u64 {
    map_within(system, user, dma, &[32, pages.saturating_mul(PAGE), 0, 0])
}

/// `quota` as a launch asks for it, its memory cut to what a word holds.
fn lending(quota: Quota) -> adkos_abi::Quota {
    adkos_abi::Quota {
        memory: quota.pages.min(u64::MAX / PAGE).saturating_mul(PAGE),
        handles: quota.handles,
        messages: quota.messages,
        programs: quota.programs,
    }
}

#[test]
fn a_dma_buffer_the_iommu_cannot_map_stays_charged() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    for (pages, charged) in [(3, 3), (4, 3)] {
        assert_eq!(
            map_dma(&mut system, &mut user, dma, pages),
            Error::NoMemory.code()
        );
        assert_eq!(system.processes[A].used, charged);
    }
}

#[test]
fn dma_memory_is_mapped_in_bounded_runs_and_ports_take_widths() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    let ports = system
        .grant(
            A,
            Object::Ports {
                base: 0xc000,
                count: 0x20,
            },
            Rights::ALL,
        )
        .unwrap();
    assert_eq!(map_dma(&mut system, &mut user, dma, 2), 0x7000_0000);
    assert_eq!(user.memory[&0x2000], 0x2000_u64.to_le_bytes());
    for bytes in [0, MAX_DMA + 1] {
        assert_eq!(
            map_within(&mut system, &mut user, dma, &[32, bytes, 0, 0]),
            Error::BadCall.code()
        );
    }
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PORT_OUT,
            [ports, 0x10, 0x1_0000, 4]
        ),
        0
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PORT_OUT,
            [ports, 0x12, 0x1_0000, 2]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PORT_IN,
            [ports, 0x1c, 4, 0]
        ),
        0x00c0_1c04
    );
    assert_eq!(user.ports, [(0xc010, 0x1_0000, 4)]);
    let top = Object::Ports {
        base: 0xfffc,
        count: 8,
    };
    let top = system.grant(A, top, Rights::READ).unwrap();
    assert_eq!(
        call(&mut system, &mut user, A, call::PORT_IN, [top, 4, 1, 0]),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::PORT_IN, [top, 0, 4, 0]),
        0xfffc << 8 | 4
    );
    let unaligned = Object::Ports {
        base: 0xfffe,
        count: 8,
    };
    let unaligned = system.grant(A, unaligned, Rights::READ).unwrap();
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PORT_IN,
            [unaligned, 0, 4, 0]
        ),
        Error::BadAddress.code()
    );
}

#[test]
fn clock_and_entropy_need_no_handle() {
    let (mut system, mut user) = system();
    assert_eq!(call(&mut system, &mut user, A, call::CLOCK, [0; 4]), 90);
    assert_eq!(
        call(&mut system, &mut user, A, call::ENTROPY, [0x3000, 40, 0, 0]),
        40
    );
    let first = user.memory[&0x3000].clone();
    call(&mut system, &mut user, A, call::ENTROPY, [0x3000, 40, 0, 0]);
    assert_ne!(first, user.memory[&0x3000]);
    for len in [0, 257] {
        let error = call(
            &mut system,
            &mut user,
            A,
            call::ENTROPY,
            [0x3000, len, 0, 0],
        );
        assert_eq!(error, Error::BadAddress.code());
    }
    let error = call(&mut system, &mut user, A, call::ENTROPY, [0, 8, 0, 0]);
    assert_eq!(error, Error::BadAddress.code());
}

#[test]
fn entropy_blocks_without_a_strong_source() {
    let (mut system, mut user) = system();
    user.stuck_clock = true;
    let outcome = submit(&mut system, &mut user, A, call::ENTROPY, [0x3000, 8, 0, 0]);
    assert_eq!(outcome, Outcome::Block(91));
    assert!(!user.memory.contains_key(&0x3000));
    user.stuck_clock = false;
    assert_eq!(
        call(&mut system, &mut user, A, call::ENTROPY, [0x3000, 8, 0, 0]),
        8
    );
}

#[test]
fn heap_allocations_are_bounded_by_the_free_memory_reserve() {
    let (mut system, mut user) = system();
    let allocate = |system: &mut System, user: &mut User, pages| {
        call(system, user, A, call::ALLOCATE, [pages * PAGE, 0, 0, 0])
    };
    for pages in [0, MAX_ALLOCATION / PAGE + 1] {
        assert_eq!(
            allocate(&mut system, &mut user, pages),
            Error::BadAddress.code()
        );
    }
    assert_eq!(allocate(&mut system, &mut user, 7), Error::NoMemory.code());
    assert_eq!(
        allocate(&mut system, &mut user, MAX_ALLOCATION / PAGE),
        0x9000_0000
    );
    user.free_kib = Some((RESERVE_PAGES + 10) * 4);
    assert_eq!(allocate(&mut system, &mut user, 10), 0x9000_0000);
    assert_eq!(allocate(&mut system, &mut user, 11), Error::NoMemory.code());
    assert_eq!(user.audit, ["process 7 exceeded its memory budget"]);
}

#[test]
fn heap_memory_grows_only_at_the_end_of_the_callers_own() {
    let (mut system, mut user) = connected();
    let start = 0x9000_0000;
    let mut allocate = |id, pages, end| {
        let words = [pages * PAGE, end, 0, 0];
        call(&mut system, &mut user, id, call::ALLOCATE, words)
    };
    assert_eq!(allocate(A, 1, start), Error::BadAddress.code());
    assert_eq!(allocate(A, 2, 0), start);
    let end = start + 2 * PAGE;
    for wrong in [1, start, end - PAGE, end + PAGE, u64::MAX] {
        assert_eq!(
            allocate(A, 1, wrong),
            Error::BadAddress.code(),
            "{wrong:#x}"
        );
    }
    assert_eq!(allocate(B, 1, end), Error::BadAddress.code());
    let over = MAX_ALLOCATION / PAGE + 1;
    assert_eq!(allocate(A, over, end), Error::BadAddress.code());
    assert_eq!(allocate(A, 7, end), Error::NoMemory.code());
    assert_eq!(allocate(A, 3, end), end);
    assert_eq!(allocate(A, 1, end + 3 * PAGE), end + 3 * PAGE);
    let free = |system: &mut System, user: &mut User, at, pages| {
        call(system, user, A, call::FREE, [at, pages * PAGE, 0, 0])
    };
    assert_eq!(free(&mut system, &mut user, end, 3), 0);
    assert_eq!(system.processes[A].used, 3);
}

#[test]
fn a_parent_grants_its_child_a_budget_out_of_its_own() {
    let (mut system, mut user, launcher) = launcher();
    if let Some(parent) = system.processes.get_mut(A) {
        parent.budget = 100;
    }
    let name = (0x2000, 5);
    assert_eq!(
        launch(&mut system, &mut user, launcher, name, 101),
        Error::NoMemory.code()
    );
    launch(&mut system, &mut user, launcher, name, 60);
    assert_eq!(
        launch(&mut system, &mut user, launcher, name, 60),
        Error::NoMemory.code()
    );
    let child = FIRST_LAUNCHED;
    assert_eq!(
        call(
            &mut system,
            &mut user,
            child,
            call::ALLOCATE,
            [60 * PAGE, 0, 0, 0]
        ),
        0x9000_0000
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            child,
            call::ALLOCATE,
            [PAGE, 0, 0, 0]
        ),
        Error::NoMemory.code()
    );
    system.finish(child, crate::UserRun::default());
    assert_ne!(
        launch(&mut system, &mut user, launcher, name, 60),
        Error::NoMemory.code()
    );
}

#[test]
fn launched_programs_spend_a_share_of_free_memory() {
    let (mut system, mut user, launcher) = launcher();
    spawn(&mut system, &mut user, launcher, (0x2000, 5));
    let budget = (1 << 20) / 4 / LAUNCH_SHARE;
    let child = FIRST_LAUNCHED;
    for _ in 0..budget / (MAX_ALLOCATION / PAGE) {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                child,
                call::ALLOCATE,
                [MAX_ALLOCATION, 0, 0, 0]
            ),
            0x9000_0000
        );
    }
    assert_eq!(
        call(
            &mut system,
            &mut user,
            child,
            call::ALLOCATE,
            [PAGE, 0, 0, 0]
        ),
        Error::NoMemory.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::ALLOCATE, [PAGE, 0, 0, 0]),
        0x9000_0000
    );
}

#[test]
fn input_gives_up_writing_to_the_keyboard_controller_for_good() {
    let (mut system, mut user) = system();
    let input = crate::INPUT;
    assert!(system.create(input, crate::SERVICE));
    assert!(system.create(crate::SHELL, crate::SERVICE));
    let [keys, reader] = system.channel();
    crate::terminal::grant(&mut system, keys, reader, true, None);
    let mut port = |number, handle| {
        let arguments = match number {
            call::PORT_OUT => [handle, 0, 0xfe, 1],
            _ => [handle, 0, 1, 0],
        };
        call(&mut system, &mut user, input, number, arguments)
    };
    let denied = Error::AccessDenied.code();
    assert_eq!(
        [0, 1].map(|reads| port(call::PORT_IN, reads)),
        [0x6001, 0x6401]
    );
    assert_eq!([0, 1].map(|reads| port(call::PORT_OUT, reads)), [denied; 2]);
    assert_eq!(
        [2, 3].map(|writes| port(call::PORT_IN, writes)),
        [denied; 2]
    );
    assert_eq!([2, 3].map(|writes| port(call::PORT_OUT, writes)), [0; 2]);
    assert_eq!(user.ports, [(0x60, 0xfe, 1), (0x64, 0xfe, 1)]);
    system.supervise(input, None, 1);
    for writes in [2, 3] {
        let closed = call(
            &mut system,
            &mut user,
            input,
            call::CLOSE,
            [writes, 0, 0, 0],
        );
        assert_eq!(closed, 0);
    }
    assert!(system.restart(input, true).is_some());
    let mut port = |number, arguments| call(&mut system, &mut user, input, number, arguments);
    for writes in [2, 3] {
        assert_eq!(
            port(call::PORT_OUT, [writes, 0, 0xfe, 1]),
            Error::BadHandle.code()
        );
    }
    assert_eq!(port(call::PORT_IN, [1, 0, 1, 0]), 0x6401);
}

#[test]
fn supervised_processes_keep_their_handles_across_restarts() {
    let (mut system, mut user) = system();
    let pci = Pci {
        bus: 0,
        device: 3,
        function: 0,
        vendor: 0x1af4,
        id: 0x1000,
        class: 0x200,
    };
    system.supervise(A, Some(pci), 2);
    assert_eq!(system.device(A), Some(pci));
    assert_eq!(system.restart(A, false), None);
    assert_eq!(system.restart(A, true), Some((1, 2)));
    assert_eq!(
        call(&mut system, &mut user, A, call::WRITE, [0, 0x2000, 3, 0]),
        3
    );
    assert_eq!(system.restart(A, true), Some((2, 2)));
    assert_eq!(system.restart(A, true), None);
    system.finish(A, crate::UserRun::default());
    assert_eq!((system.device(A), system.restart(A, true)), (None, None));
}

fn wait(system: &mut System, user: &mut User, id: u32, handles: &[u64], deadline: u64) -> Outcome {
    let bytes = handles
        .iter()
        .flat_map(|handle| handle.to_le_bytes())
        .collect();
    user.memory.insert(0x4000, bytes);
    submit(
        system,
        user,
        id,
        call::WAIT,
        [0x4000, handles.len() as u64, deadline, 0],
    )
}

#[test]
fn waits_block_until_a_message_arrives_or_the_deadline_passes() {
    let (mut system, mut user) = connected();
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert!(system.wakes().is_empty());
    call(&mut system, &mut user, B, call::SEND, [0, 0x2000, 1, 0]);
    assert_eq!(system.wakes(), [A]);
    call(&mut system, &mut user, B, call::SEND, [0, 0x2000, 1, 0]);
    assert!(system.wakes().is_empty());
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Return(0)
    );
    assert_eq!(
        wait(&mut system, &mut user, B, &[0], 100),
        Outcome::Block(100)
    );
    user.now = 10;
    assert_eq!(
        wait(&mut system, &mut user, B, &[0], 100),
        Outcome::Return(Error::TimedOut.code())
    );
    assert_eq!(
        wait(&mut system, &mut user, B, &[], 0),
        Outcome::Return(Error::TimedOut.code())
    );
    assert_eq!(
        wait(&mut system, &mut user, B, &[], 200),
        Outcome::Block(200)
    );
    call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, 0]);
    assert!(system.wakes().is_empty());
}

#[test]
fn waits_check_every_handle_and_their_rights() {
    let (mut system, mut user) = connected();
    let handles = [0; 257];
    let cases: [(&[u64], Error); 4] = [
        (&handles, Error::BadAddress),
        (&[0], Error::WrongObject),
        (&[1, 9], Error::BadHandle),
        (&[2], Error::BadHandle),
    ];
    for (handles, error) in cases {
        assert_eq!(
            wait(&mut system, &mut user, A, handles, FOREVER),
            Outcome::Return(error.code())
        );
    }
    let [end, _] = system.channel();
    let write_only = system.grant(A, end, Rights::WRITE).unwrap();
    assert_eq!(
        wait(&mut system, &mut user, A, &[write_only], FOREVER),
        Outcome::Return(Error::AccessDenied.code())
    );
    assert_eq!(user.audit.len(), 3);
}

#[test]
fn a_closing_peer_wakes_its_waiter() {
    let (mut system, mut user) = connected();
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    system.remove(B);
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Return(0)
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Return(0)
    );
    system.remove(A);
    assert!(system.wakes().is_empty());
}

#[test]
fn shared_memory_maps_with_its_rights_and_lives_until_its_last_reference() {
    let (mut system, mut user) = connected();
    let memory = call(&mut system, &mut user, A, call::SHARE, [2 * PAGE, 0, 0, 0]);
    assert_eq!(memory, 2);
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]),
        0x5000_0000
    );
    assert_eq!(user.memory[&0x6000], (2 * PAGE).to_le_bytes());
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [memory, 0, 0, 0]),
        Error::BadAddress.code()
    );
    let reading = adkos_abi::rights::MAP | adkos_abi::rights::READ | adkos_abi::rights::TRANSFER;
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, reading, FOREVER, 0],
    );
    send_listed(&mut system, &mut user, A, (1, 1), &[lent]);
    call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, one(8), 0x3000],
    );
    let received = le::u64(user.memory[&0x3000][..8].try_into().unwrap());
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::MAP,
            [received, 0, 0x6000, 0]
        ),
        0x5000_0000
    );
    assert_eq!(user.shared, [(2, true), (2, false)]);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    system.remove(A);
    call(&mut system, &mut user, B, call::CLOSE, [received, 0, 0, 0]);
    assert!(system.freed().is_empty());
    system.remove(B);
    assert_eq!(system.freed(), [0x10_0000, 0x10_1000]);
}

#[test]
fn shared_memory_is_bounded_and_counts_against_the_budget() {
    let (mut system, mut user) = system();
    for pages in [0, MAX_SHARED / PAGE + 1] {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                A,
                call::SHARE,
                [pages * PAGE, 0, 0, 0]
            ),
            Error::BadAddress.code()
        );
    }
    assert_eq!(
        call(&mut system, &mut user, A, call::SHARE, [9 * PAGE, 0, 0, 0]),
        Error::NoMemory.code()
    );
    let first = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    for _ in 0..MAX_MAPPINGS {
        call(&mut system, &mut user, A, call::MAP, [first, 0, 0x6000, 0]);
    }
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [first, 0, 0x6000, 0]),
        Error::NoMemory.code()
    );
    user.free_kib = Some((RESERVE_PAGES + 1) * 4);
    assert_eq!(
        call(&mut system, &mut user, A, call::SHARE, [2 * PAGE, 0, 0, 0]),
        Error::NoMemory.code()
    );
    assert_eq!(user.audit, ["process 7 exceeded its memory budget"]);
    system.remove(A);
    assert_eq!(system.freed().len(), 1);
}

#[test]
fn a_restart_drops_the_mappings_and_the_memory_of_the_killed_run() {
    let (mut system, mut user) = system();
    system.supervise(A, None, 1);
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]);
    assert_eq!(system.restart(A, true), Some((1, 1)));
    assert_eq!(system.freed(), [0x10_0000]);
    let closed = call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    assert_eq!(closed, Error::BadHandle.code());
}

#[test]
fn a_process_maps_and_unmaps_shared_memory_without_end() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    for _ in 0..1000 {
        let address = call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]);
        assert_eq!(
            call(&mut system, &mut user, A, call::UNMAP, [address, 0, 0, 0]),
            0
        );
    }
    assert_eq!(user.released.len(), 1000);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    assert_eq!(system.freed(), [0x10_0000]);
}

#[test]
fn unmap_takes_only_a_shared_mapping_at_its_address() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let address = call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]);
    for at in [address + 0x1000, 0x9000_0000] {
        assert_eq!(
            call(&mut system, &mut user, A, call::UNMAP, [at, 0, 0, 0]),
            Error::BadAddress.code()
        );
    }
    user.refuse = true;
    assert_eq!(
        call(&mut system, &mut user, A, call::UNMAP, [address, 0, 0, 0]),
        Error::BadAddress.code()
    );
    user.refuse = false;
    assert_eq!(
        call(&mut system, &mut user, A, call::UNMAP, [address, 0, 0, 0]),
        0
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::UNMAP, [address, 0, 0, 0]),
        Error::BadAddress.code()
    );
    assert_eq!(user.released, [(address, 1), (address, 1)]);
}

#[test]
fn closing_the_handle_of_an_unmapped_memory_frees_its_frames() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let address = call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    assert!(system.freed().is_empty());
    call(&mut system, &mut user, A, call::UNMAP, [address, 0, 0, 0]);
    assert_eq!(system.freed(), [0x10_0000]);
}

fn launcher() -> (System, User, u64) {
    let (mut system, mut user) = system();
    let launcher = system.grant(A, Object::Launcher, Rights::WRITE).unwrap();
    let keys = adkos_keys::List::parse(program_keys()).map(|(keys, _)| keys);
    system.programs(
        crate::tests::keep(adkos_initrd::archive(&[("hello", b"xyz"), ("net", b"n")]).unwrap()),
        keys,
    );
    user.memory.insert(0x2000, b"hello".to_vec());
    user.memory.insert(0x2100, b"net".to_vec());
    (system, user, launcher)
}

#[test]
fn hello_may_launch_one_test_program_in_the_user_mode_check() {
    let (mut system, mut user) = system();
    let free = crate::FreeFrames {
        program: 1 << 20,
        guard: 0,
        tables: 1 << 12,
    };
    let hello = crate::shares::HELLO;
    crate::shares::create(&mut system, free, &[hello], hello);
    let archive = adkos_initrd::archive(&[("hello", b"xyz")]).unwrap();
    crate::shares::let_hello_launch(&mut system, crate::tests::keep(archive));
    system.set_testing(true);
    user.memory.insert(0x2000, b"hello".to_vec());
    let options = Launch::default().encode().to_vec();
    user.memory.insert(0x2400, options);
    let spawn = [0, 0x2000, 5, 0x2400];
    let mut launch = || call(&mut system, &mut user, hello, call::SPAWN, spawn);
    assert!(Error::decode(launch()).is_ok());
    assert_eq!(launch(), Error::NoMemory.code());
}

/// The key list every launcher trusts, built once. Deriving a hybrid key takes
/// minutes under Miri, where no test that runs checks a signature, so there the
/// keys are stand-in bytes (as in `adkos-keys`' own tests).
fn program_keys() -> &'static [u8] {
    static LIST: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let key = |seed| {
        if cfg!(miri) {
            [seed; adkos_sign::PUBLIC_KEY]
        } else {
            adkos_sign::public_key(&[seed; adkos_sign::SEED])
        }
    };
    LIST.get_or_init(|| {
        let (key, revoked) = (key(SEED[0]), key(9));
        let mut list = vec![0; 1 << 14];
        let len = adkos_keys::encode(
            1,
            &[
                (adkos_keys::PROGRAMS, &key),
                (adkos_keys::PROGRAMS, &revoked),
            ],
            &[&revoked],
            &mut list,
        )
        .unwrap();
        list.truncate(len);
        list
    })
}

fn spawn(system: &mut System, user: &mut User, launcher: u64, name: (u64, u64)) -> u64 {
    launch(system, user, launcher, name, 0)
}

fn launch(
    system: &mut System,
    user: &mut User,
    launcher: u64,
    name: (u64, u64),
    pages: u64,
) -> u64 {
    let options = Launch {
        arguments: (0x2600, 1),
        quota: lending(Quota {
            pages,
            ..Quota::default()
        }),
        ..Launch::default()
    };
    user.memory.insert(0x2600, b"3".to_vec());
    let bytes = options.encode().to_vec();
    user.memory.insert(0x2400, bytes);
    call(
        system,
        user,
        A,
        call::SPAWN,
        [launcher, name.0, name.1, 0x2400],
    )
}

fn outcome(system: &mut System, user: &mut User, process: u64) -> Vec<u8> {
    let len = call(
        system,
        user,
        A,
        call::RECEIVE,
        [process, 0x3000, one(MAX_MESSAGE), 0x3100],
    );
    let bytes = user.memory[&0x3000].clone();
    assert_eq!(len, bytes.len() as u64);
    bytes
}

fn event(bytes: &[u8]) -> Event<'_> {
    let (header, body) = adkos_wire::Header::decode(bytes).unwrap();
    Event::decode(&header, body, &[], adkos_protocols::process::SINCE).unwrap()
}

fn killed(fault: Fault<'_>) -> Event<'_> {
    Event::Killed(KilledEvent::default().with_fault(fault))
}

/// A run of a program of two pages at `0x40_0000` that touched 0x4242.
fn faulted(fault: &'static str, at: Option<u64>) -> crate::UserRun {
    crate::UserRun {
        code: 0x40_0000,
        size: 0x2000,
        outcome: Some(crate::UserOutcome::Killed(crate::Killed {
            cause: crate::Cause::Memory,
            fault,
            code: 5,
            at,
            address: Some(0x4242),
        })),
        ..crate::UserRun::default()
    }
}

fn told(name: &str) -> Fault<'_> {
    Fault::default()
        .with_cause(crate::Cause::Memory)
        .with_name(adkos_wire::Text(name))
        .with_code(5)
        .with_address(Some(0x4242))
}

fn split(launched: u64) -> (u64, u64) {
    (launched & 0xffff_ffff, launched >> 32)
}

#[test]
fn outside_test_mode_no_test_program_is_launched() {
    let (mut system, mut user, launcher) = launcher();
    system.set_testing(false);
    assert_eq!(
        spawn(&mut system, &mut user, launcher, (0x2000, 5)),
        Error::NotFound.code()
    );
    assert_eq!(system.live(), (1, 0));
}

/// Outside test mode the end of a launched program is told to its parent
/// alone, so a parent that launches and ends children cannot write a
/// serial line for each.
#[test]
fn outside_test_mode_a_childs_end_is_told_only_to_its_parent() {
    let (mut system, mut user, launcher) = launcher();
    let (process, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    system.set_testing(false);
    let run = crate::UserRun {
        outcome: Some(crate::UserOutcome::Exited(0x4141_4141)),
        ..crate::UserRun::default()
    };
    assert!(system.finish(user.started[0].0, run));
    assert_eq!(
        event(&outcome(&mut system, &mut user, process)),
        Event::Exited(ExitedEvent::default().with_code(0x4141_4141))
    );
    assert!(!system.finish(A, crate::UserRun::default()));
}

#[test]
fn allowed_programs_are_launched_and_their_end_is_reported() {
    let (mut system, mut user, launcher) = launcher();
    let (process, parent) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    assert_eq!((process, parent), (2, 3));
    let start = Start {
        parent: 0,
        arguments: 1,
    };
    assert_eq!(user.started, [(100, 3, start.word())]);
    assert_eq!(system.live(), (2, 1));
    let len = call(
        &mut system,
        &mut user,
        100,
        call::RECEIVE,
        [0, 0x3000, one(64), 0x3100],
    );
    let bytes = user.memory[&0x3000].clone();
    assert_eq!(len, bytes.len() as u64);
    assert_eq!(
        event(&bytes),
        Event::Arguments(ArgumentsEvent::default().with_text(adkos_wire::Text("3")))
    );
    let sent = call(&mut system, &mut user, 100, call::SEND, [0, 0x2000, 5, 0]);
    assert_eq!(sent, 5);
    let len = call(
        &mut system,
        &mut user,
        A,
        call::RECEIVE,
        [parent, 0x3000, one(64), 0x3100],
    );
    assert_eq!((len, user.memory[&0x3000].as_slice()), (5, &b"hello"[..]));
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [process, 0x3000, one(64), 0x3100]
        ),
        Error::WouldBlock.code()
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[process], FOREVER),
        Outcome::Block(FOREVER)
    );
    let run = crate::UserRun {
        outcome: Some(crate::UserOutcome::Exited(7)),
        ..crate::UserRun::default()
    };
    assert!(!system.finish(100, run));
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        event(&outcome(&mut system, &mut user, process)),
        Event::Exited(ExitedEvent::default().with_code(7))
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [parent, 0x3000, one(64), 0x3100]
        ),
        Error::PeerClosed.code()
    );
    call(&mut system, &mut user, A, call::CLOSE, [process, 0, 0, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [parent, 0, 0, 0]);
    let (again, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    assert_eq!(user.started[1].0, 100);
    system.finish(100, faulted("page-fault", Some(0x40_0010)));
    assert_eq!(
        event(&outcome(&mut system, &mut user, again)),
        killed(told("page-fault").with_at(Some(0x10)))
    );
}

/// The place of a fault is counted from the start of the program, and one
/// outside the program has none.
#[test]
fn a_fault_is_told_from_the_start_of_the_program() {
    for (at, from_start) in [
        (Some(0x40_0000), Some(0)),
        (Some(0x40_1fff), Some(0x1fff)),
        (Some(0x40_2000), None),
        (Some(0x3f_ffff), None),
        (Some(u64::MAX), None),
        (None, None),
    ] {
        let (mut system, mut user, launcher) = launcher();
        let (process, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
        system.finish(user.started[0].0, faulted("page-fault", at));
        assert_eq!(
            event(&outcome(&mut system, &mut user, process)),
            killed(told("page-fault").with_at(from_start))
        );
    }
}

#[test]
fn a_program_that_never_ran_is_told_apart() {
    let (mut system, mut user, launcher) = launcher();
    let (process, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    system.finish(user.started[0].0, crate::UserRun::default());
    let fault = Fault::default()
        .with_cause(crate::Cause::NotStarted)
        .with_name(adkos_wire::Text("not-started"));
    assert_eq!(
        event(&outcome(&mut system, &mut user, process)),
        killed(fault)
    );
}

#[test]
fn a_fault_name_too_long_for_the_protocol_is_reported_empty() {
    const LONGEST: &str = "a-name-of-exactly-32-bytes-long.";
    assert_eq!(LONGEST.len(), MAX_FAULT);
    for (name, told_name) in [
        (LONGEST, LONGEST),
        ("a-name-of-exactly-33-bytes-long..", ""),
        ("a fault name much longer than what the protocol allows", ""),
    ] {
        let (mut system, mut user, launcher) = launcher();
        let (long, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
        system.finish(user.started[0].0, faulted(name, None));
        assert_eq!(
            event(&outcome(&mut system, &mut user, long)),
            killed(told(told_name))
        );
    }
}

#[test]
fn a_parent_kills_its_child_through_the_process_handle() {
    let (mut system, mut user, launcher) = launcher();
    let (process, parent) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    let child = FIRST_LAUNCHED;
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [parent, 0, 0, 0]),
        Error::WrongObject.code()
    );
    let watch_only = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [process, Rights::READ.0, FOREVER, 0],
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [watch_only, 0, 0, 0]),
        Error::AccessDenied.code()
    );
    assert_eq!(
        wait(&mut system, &mut user, child, &[0], FOREVER),
        Outcome::Return(0)
    );
    system.wakes();
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [process, 0, 0, 0]),
        0
    );
    assert!(system.doomed(child));
    assert_eq!(system.wakes(), [child]);
    assert_eq!(
        submit(&mut system, &mut user, child, call::YIELD, [0; 4]),
        Outcome::Killed
    );
    system.finish(child, crate::UserRun::default());
    assert!(!system.doomed(child));
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [process, 0, 0, 0]),
        0
    );
    assert!(matches!(
        event(&outcome(&mut system, &mut user, watch_only)),
        Event::Killed(_)
    ));
}

#[test]
fn launched_programs_receive_the_handles_they_are_given() {
    let (mut system, mut user, launcher) = launcher();
    let [end, other] = system.channel();
    let movable = Rights::READ
        .with(Rights::WRITE)
        .with(Rights::TRANSFER)
        .with(Rights::PROTOCOL);
    let given = system.grant(A, end, movable).unwrap();
    let fixed = system.grant(A, other, Rights::READ).unwrap();
    let send = |system: &mut System, user: &mut User, handles: &[u64]| {
        let options = Launch {
            handles: (0x2800, handles.len() as u64),
            ..Launch::default()
        };
        let words: Vec<u8> = handles
            .iter()
            .flat_map(|handle| handle.to_le_bytes())
            .collect();
        user.memory.insert(0x2800, words);
        let bytes = options.encode().to_vec();
        user.memory.insert(0x2400, bytes);
        call(system, user, A, call::SPAWN, [launcher, 0x2000, 5, 0x2400])
    };
    assert_eq!(
        send(&mut system, &mut user, &[fixed]),
        Error::AccessDenied.code()
    );
    assert_eq!(
        send(&mut system, &mut user, &[given, given]),
        Error::AccessDenied.code()
    );
    assert_eq!(
        send(&mut system, &mut user, &[given, 40]),
        Error::BadHandle.code()
    );
    let started = send(&mut system, &mut user, &[given]);
    assert!(Error::decode(started).is_ok());
    let process = split(started).0;
    let parent = &system.processes[A].handles;
    assert_eq!(parent.with(|handles| handles.get(given)), None);
    assert_eq!(
        parent.with(|handles| handles.get(process)),
        Some((Object::Process { id: 0 }, Rights::ALL.without(Rights::MAP)))
    );
    let child = &system.processes[FIRST_LAUNCHED].handles;
    assert_eq!(child.with(|handles| handles.get(0)), Some((end, movable)));
    assert!(matches!(
        child.with(|handles| handles.get(1)),
        Some((Object::Channel { .. }, _))
    ));
    assert_eq!(
        user.started[0].2,
        Start {
            parent: 1,
            arguments: 0
        }
        .word()
    );
    let [kept, _] = system.channel();
    let kept_handle = system.grant(A, kept, movable).unwrap();
    user.refuse = true;
    assert_eq!(
        send(&mut system, &mut user, &[kept_handle]),
        Error::NoMemory.code()
    );
    assert_eq!(
        system.processes[A]
            .handles
            .with(|handles| handles.get(kept_handle)),
        Some((kept, movable))
    );
}

#[test]
fn only_allowed_programs_start_and_failures_leave_nothing_behind() {
    let (mut system, mut user, launcher) = launcher();
    assert_eq!(
        spawn(&mut system, &mut user, launcher, (0x2100, 3)),
        Error::NotFound.code()
    );
    assert_eq!(
        spawn(&mut system, &mut user, launcher, (0x2000, 4)),
        Error::NotFound.code()
    );
    assert_eq!(
        spawn(&mut system, &mut user, 0, (0x2000, 5)),
        Error::WrongObject.code()
    );
    assert_eq!(
        spawn(&mut system, &mut user, launcher, (0x2000, 33)),
        Error::NotFound.code()
    );
    user.refuse = true;
    assert_eq!(
        spawn(&mut system, &mut user, launcher, (0x2000, 5)),
        Error::NoMemory.code()
    );
    assert_eq!(system.live(), (1, 0));
    assert_eq!(system.processes[A].programs, QUOTA.programs);
    assert_eq!(
        system.processes[A].handles.with(|handles| handles.limit()),
        usize::try_from(QUOTA.handles).unwrap()
    );
    user.refuse = false;
    let mut count: usize = 0;
    while Error::decode(spawn(&mut system, &mut user, launcher, (0x2000, 5))).is_ok() {
        count += 1;
    }
    assert!(count > 1 && (count as u64) < QUOTA.programs);
    assert_eq!(system.live(), (count + 1, count));
}

#[test]
fn quotas_lent_to_children_return_when_they_end() {
    let (mut system, mut user, launcher) = launcher();
    let before = (
        system.processes[A].handles.with(|handles| handles.limit()),
        system.processes[A].messages,
        system.processes[A].programs,
    );
    let (process, parent) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    let child = &system.processes[FIRST_LAUNCHED];
    assert_eq!(child.programs, (QUOTA.programs - 1) / LAUNCH_SHARE);
    assert_eq!(child.messages, QUOTA.messages / LAUNCH_SHARE);
    assert!(system.processes[A].programs < before.2);
    for _ in 0..child.messages / 2 {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                FIRST_LAUNCHED,
                call::SEND,
                [0, 0x2000, 1, 0]
            ),
            1
        );
    }
    assert_eq!(
        call(
            &mut system,
            &mut user,
            FIRST_LAUNCHED,
            call::SEND,
            [0, 0x2000, 1, 0]
        ),
        Error::WouldBlock.code()
    );
    call(
        &mut system,
        &mut user,
        A,
        call::RECEIVE,
        [parent, 0x3000, one(64), 0x3100],
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            FIRST_LAUNCHED,
            call::SEND,
            [0, 0x2000, 1, 0]
        ),
        1
    );
    system.finish(FIRST_LAUNCHED, crate::UserRun::default());
    call(&mut system, &mut user, A, call::CLOSE, [process, 0, 0, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [parent, 0, 0, 0]);
    let after = &system.processes[A];
    assert_eq!(
        (
            after.handles.with(|handles| handles.limit()),
            after.messages,
            after.programs
        ),
        before
    );
    assert_eq!(system.live(), (1, 0));
    assert!(system.exits.iter().all(Option::is_none));
}

const SEED: [u8; adkos_sign::SEED] = [7; adkos_sign::SEED];

fn signed(program: &[u8]) -> Vec<u8> {
    signed_by(&SEED, program)
}

fn signed_by(seed: &[u8; adkos_sign::SEED], program: &[u8]) -> Vec<u8> {
    let mut message = adkos_abi::PROGRAM_DOMAIN.to_vec();
    message.extend_from_slice(&adkos_sign::sha512(program));
    let mut bytes = program.to_vec();
    bytes.extend_from_slice(&adkos_sign::sign(seed, &message).unwrap());
    bytes
}

fn load(system: &mut System, user: &mut User, launcher: u64, bytes: Vec<u8>) -> u64 {
    let len = bytes.len() as u64;
    user.memory.insert(0x8000, bytes);
    user.memory
        .insert(0x2400, Launch::default().encode().to_vec());
    call(system, user, A, call::LOAD, [launcher, 0x8000, len, 0x2400])
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signs and verifies hybrid signatures, minutes each under Miri"
)]
fn signed_programs_load_and_others_are_refused_and_audited() {
    let (mut system, mut user, launcher) = launcher();
    let parent = load(&mut system, &mut user, launcher, signed(b"program"));
    assert_eq!(split(parent), (2, 3));
    assert_eq!(user.started, [(100, 7, 0)]);
    let mut tampered = signed(b"program");
    tampered[0] ^= 1;
    assert_eq!(
        load(&mut system, &mut user, launcher, tampered),
        Error::AccessDenied.code()
    );
    assert_eq!(
        user.audit.last().map(String::as_str),
        Some("process 7 loaded an unsigned program")
    );
    assert_eq!(
        load(
            &mut system,
            &mut user,
            launcher,
            vec![0; adkos_sign::SIGNATURE]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(
        load(&mut system, &mut user, 0, signed(b"program")),
        Error::WrongObject.code()
    );
    let revoked = signed_by(&[9; adkos_sign::SEED], b"program");
    assert_eq!(
        load(&mut system, &mut user, launcher, revoked),
        Error::AccessDenied.code()
    );
    system.programs(&[], None);
    assert_eq!(
        load(&mut system, &mut user, launcher, signed(b"program")),
        Error::AccessDenied.code()
    );
    assert_eq!(user.started.len(), 1);
}

#[test]
fn explicit_quotas_and_bad_launch_options_are_checked() {
    let (mut system, mut user, launcher) = launcher();
    let spawn_with = |system: &mut System, user: &mut User, options: Launch| {
        let bytes = options.encode().to_vec();
        user.memory.insert(0x2400, bytes);
        call(system, user, A, call::SPAWN, [launcher, 0x2000, 5, 0x2400])
    };
    let asked = Quota {
        pages: 3,
        handles: 5,
        messages: 6,
        programs: 2,
    };
    let too_many = Launch {
        handles: (0x2800, QUOTA.handles),
        ..Launch::default()
    };
    assert_eq!(
        spawn_with(&mut system, &mut user, too_many),
        Error::BadAddress.code()
    );
    let greedy = Launch {
        quota: lending(Quota {
            programs: QUOTA.programs,
            ..asked
        }),
        ..Launch::default()
    };
    assert_eq!(
        spawn_with(&mut system, &mut user, greedy),
        Error::NoMemory.code()
    );
    assert_eq!(
        user.audit.last().map(String::as_str),
        Some("process 7 exceeded its quota")
    );
    let long = Launch {
        arguments: (0x2600, MAX_MESSAGE as u64),
        ..Launch::default()
    };
    assert_eq!(
        spawn_with(&mut system, &mut user, long),
        Error::BadAddress.code()
    );
    let (process, _) = split(spawn_with(
        &mut system,
        &mut user,
        Launch {
            quota: lending(asked),
            ..Launch::default()
        },
    ));
    let child = &system.processes[FIRST_LAUNCHED];
    assert_eq!(
        (
            child.budget,
            child.handles.with(|handles| handles.limit()) as u64,
            child.messages,
            child.programs
        ),
        (3, 5, 6, 2)
    );
    system.finish(FIRST_LAUNCHED, crate::UserRun::default());
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [process, 0x3000, one(4), 0x3100]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [0, 0, 0, 0]),
        Error::WrongObject.code()
    );
}

#[test]
fn messages_from_unreadable_memory_or_with_bad_handles_are_refused() {
    let (mut system, mut user) = connected();
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x10, 8, 0]),
        Error::BadAddress.code()
    );
    assert_eq!(
        send_listed(&mut system, &mut user, A, (1, 1), &[7]),
        Error::BadHandle.code()
    );
    assert_eq!(system.processes[A].messages, QUOTA.messages);
}

#[test]
fn handles_are_only_placed_in_empty_slots() {
    let mut table = Table::new(2);
    assert_eq!(table.insert((1_u8, Rights::ALL, FOREVER)), Some(0));
    assert!(!table.place(0, (2, Rights::ALL, FOREVER)));
    assert!(!table.place(5, (2, Rights::ALL, FOREVER)));
    assert_eq!(table.take(0), Some((1, Rights::ALL, FOREVER)));
    assert!(table.place(0, (2, Rights::DUPLICATE, 50)));
    assert_eq!(table.held(), 1);
    assert_eq!(
        table.duplicate(0, Rights::READ, FOREVER),
        Err(Error::AccessDenied)
    );
    assert_eq!(table.duplicate(1, Rights::NONE, 9), Err(Error::BadHandle));
    assert_eq!(table.duplicate(0, Rights::NONE, FOREVER), Ok(1));
    assert_eq!(table.entry(1), Some((2, Rights::NONE, 50)));
    assert_eq!(table.insert((3, Rights::NONE, 50)), None);
    assert_eq!(table.objects().collect::<Vec<_>>(), [2, 2]);
    assert_eq!(table.next_expiry(), 50);
    assert_eq!(table.expire(49), []);
    assert_eq!(table.expire(50), [2, 2]);
    assert_eq!((table.held(), table.next_expiry()), (0, FOREVER));
    assert_eq!(table.insert((3, Rights::ALL, FOREVER)), Some(1 << 15));
    assert_eq!(table.expire(FOREVER), []);
}

#[test]
fn a_handle_without_the_duplicate_right_is_not_copied() {
    let mut table = Table::new(2);
    assert_eq!(table.insert((1_u8, Rights::READ, FOREVER)), Some(0));
    assert_eq!(
        table.duplicate(0, Rights::NONE, FOREVER),
        Err(Error::AccessDenied)
    );
    assert_eq!(table.held(), 1);
}

fn expiring() -> (System, User) {
    let (mut system, user) = system();
    assert!(system.create(B, QUOTA));
    let [a, b] = system.channel();
    assert_eq!(system.grant(A, a, Rights::ALL), Some(1));
    assert_eq!(
        system.grant(B, b, Rights::READ.with(Rights::WRITE)),
        Some(0)
    );
    (system, user)
}

#[test]
fn expired_handles_are_revoked_and_release_their_objects() {
    let (mut system, mut user) = expiring();
    let brief = [1, rights::WRITE, 100, 0];
    assert_eq!(call(&mut system, &mut user, A, call::NARROW, brief), 0);
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, 0]),
        1
    );
    user.now = 10;
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, 0]),
        Error::BadHandle.code()
    );
    let receive = [0, 0x2000, one(16), 0x3000];
    assert_eq!(call(&mut system, &mut user, B, call::RECEIVE, receive), 1);
    assert_eq!(
        call(&mut system, &mut user, B, call::RECEIVE, receive),
        Error::PeerClosed.code()
    );
    assert_eq!(
        system.processes[A].handles.with(|handles| handles.held()),
        1
    );
    assert_eq!(system.expiry, FOREVER);
    assert_eq!(
        user.audit,
        [
            "process 7 handles expired: 1",
            "process 7 used bad handle 1 to send"
        ]
    );
}

#[test]
fn duplicates_never_outlive_the_handle_they_come_from() {
    let (mut system, mut user) = system();
    let all = Rights::ALL.0;
    assert_eq!(
        call(&mut system, &mut user, A, call::DUPLICATE, [0, all, 100, 0]),
        1
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [1, 1, FOREVER, 0]
        ),
        2
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::DUPLICATE, [1, 1, 95, 0]),
        3
    );
    let expiry = |system: &System, slot| {
        system.processes[A]
            .handles
            .with(|handles| handles.entry(slot))
            .map(|h| h.2)
    };
    assert_eq!(expiry(&system, 2), Some(100));
    assert_eq!(expiry(&system, 3), Some(95));
    user.now = 5;
    let write = |handle| [handle, 0x2000, 1, 0];
    assert_eq!(
        call(&mut system, &mut user, A, call::WRITE, write(3)),
        Error::BadHandle.code()
    );
    assert_eq!(call(&mut system, &mut user, A, call::WRITE, write(2)), 1);
    assert_eq!(system.expiry, 100);
    user.now = 10;
    assert_eq!(
        call(&mut system, &mut user, A, call::WRITE, write(2)),
        Error::BadHandle.code()
    );
    assert_eq!(call(&mut system, &mut user, A, call::WRITE, write(0)), 1);
    assert_eq!(
        system.processes[A].handles.with(|handles| handles.held()),
        1
    );
}

#[test]
fn handles_expire_while_queued_in_a_message() {
    let (mut system, mut user) = connected();
    for expires in [100, 200] {
        let lent = call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [0, 9, expires, 0],
        );
        assert_eq!(send_listed(&mut system, &mut user, A, (1, 4), &[lent]), 4);
    }
    user.now = 10;
    let receive = [0, 0x2000, one(16), 0x3000];
    for handle in [NO_HANDLE, 1] {
        let received = call(&mut system, &mut user, B, call::RECEIVE, receive);
        assert_eq!((received, words(&user, 0x3000)), (one(4), [handle]));
    }
    assert_eq!(
        system.processes[B].handles.with(|handles| handles.held()),
        2
    );
    assert_eq!(system.expiry, 200);
    assert!(user.audit.is_empty());
}

#[test]
fn a_waiter_wakes_when_its_handle_expires() {
    let (mut system, mut user) = expiring();
    let brief = [1, rights::READ, 100, 0];
    assert_eq!(call(&mut system, &mut user, A, call::NARROW, brief), 0);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    user.now = 10;
    assert_eq!(
        call(&mut system, &mut user, B, call::VERSION, [0; 4]),
        VERSION
    );
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Return(Error::BadHandle.code())
    );
    assert_eq!(
        call(&mut system, &mut user, B, call::VERSION, [0; 4]),
        VERSION
    );
    assert!(system.wakes().is_empty());
}

#[test]
fn rights_add_and_remove_without_touching_the_rest() {
    let both = Rights::READ.with(Rights::WRITE);
    assert_eq!(Rights::READ.with(Rights::READ), Rights::READ);
    assert_eq!(both.without(Rights::WRITE), Rights::READ);
    assert_eq!(Rights::READ.without(Rights::WRITE), Rights::READ);
}

#[test]
fn every_process_gets_its_own_serial() {
    let (mut system, _) = system();
    assert!(system.create(B, QUOTA));
    assert_ne!(system.processes[A].serial, system.processes[B].serial);
}

#[test]
fn a_kill_is_pending_until_the_child_finishes() {
    let (mut system, mut user, launcher) = launcher();
    let (process, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    assert!(!system.killing());
    call(&mut system, &mut user, A, call::KILL, [process, 0, 0, 0]);
    assert!(system.killing());
    system.finish(FIRST_LAUNCHED, crate::UserRun::default());
    assert!(!system.killing());
    assert_eq!(
        wait(&mut system, &mut user, A, &[process], 0),
        Outcome::Return(0)
    );
}

#[test]
fn a_message_of_exactly_the_inline_size_is_not_charged() {
    let (mut system, mut user) = connected();
    user.memory.insert(0x2000, vec![7; MAX_MESSAGE]);
    let len = MAX_MESSAGE as u64;
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, len, 0]),
        len
    );
    assert_eq!(system.processes[A].used, 0);
}

#[test]
fn device_records_name_their_kind() {
    let (mut system, mut user) = system();
    let display = Display {
        base: 0x8000_0000,
        size: 0x1000,
        width: 640,
        height: 480,
        stride: 640,
        format: 1,
    };
    system.register("fb", Object::Display(display));
    system.register(
        "nic",
        Object::Registers {
            base: 0xfeb0_0000,
            size: 4096,
        },
    );
    system.register(
        "pci",
        Object::Pci(Pci {
            bus: 0,
            device: 3,
            function: 1,
            vendor: 0x8086,
            id: 0x100e,
            class: 0x0200,
        }),
    );
    let space = system.grant(A, Object::Namespace, Rights::READ).unwrap();
    user.memory.insert(0x2000, b"/dev".to_vec());
    call(
        &mut system,
        &mut user,
        A,
        call::QUERY,
        [space, 0x2000, 4, 0x3000],
    );
    let reply = String::from_utf8(user.memory[&0x3000].clone()).unwrap();
    for line in [
        "name=fb kind=display width=640 height=480",
        "name=nic kind=registers base=0xfeb00000 count=4096",
        "name=pci-00:03.1 kind=pci vendor=0x8086 id=0x100e class=0x0200",
    ] {
        assert!(reply.lines().any(|found| found == line), "{reply}");
    }
}

#[test]
fn a_reply_may_fill_a_message_but_not_more() {
    let line = "name=\n".len();
    for (extra, expected) in [(0, MAX_MESSAGE as u64), (1, Error::NoMemory.code())] {
        let (mut system, mut user) = system();
        let name = crate::tests::keep_str("d".repeat(MAX_MESSAGE - line + extra));
        system.register(name, Object::Console);
        let space = system.grant(A, Object::Namespace, Rights::READ).unwrap();
        user.memory.insert(0x2000, b"/dev".to_vec());
        assert_eq!(
            call(
                &mut system,
                &mut user,
                A,
                call::QUERY,
                [space, 0x2000, 4, 0x3000]
            ),
            expected
        );
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "hashes and checks a 1 MiB signed image, minutes under Miri"
)]
fn an_image_may_reach_the_limit_but_not_pass_it() {
    let (mut system, mut user, launcher) = launcher();
    let at_limit = usize::try_from(MAX_IMAGE).unwrap() + adkos_sign::SIGNATURE;
    let too_long = load(&mut system, &mut user, launcher, vec![0; at_limit + 1]);
    assert_eq!(too_long, Error::BadAddress.code());
    let full = load(&mut system, &mut user, launcher, vec![0; at_limit]);
    assert_eq!(full, Error::AccessDenied.code());
}

#[test]
fn launch_options_carry_their_size_and_zero_anything_newer() {
    let (mut system, mut user, launcher) = launcher();
    let mut spawn_sized = |size: usize, tail: u8| {
        let mut bytes = Launch::default().encode().to_vec();
        bytes.resize(size.max(8), tail);
        bytes.truncate(size.max(8));
        bytes[..8].copy_from_slice(&(size as u64).to_le_bytes());
        user.memory.insert(0x2400, bytes);
        call(
            &mut system,
            &mut user,
            A,
            call::SPAWN,
            [launcher, 0x2000, 5, 0x2400],
        )
    };
    assert_eq!(spawn_sized(Launch::SIZE + 8, 1), Error::BadCall.code());
    assert_eq!(spawn_sized(MAX_OPTIONS + 8, 0), Error::BadCall.code());
    assert_eq!(spawn_sized(0, 0), Error::BadCall.code());
    assert_ne!(Error::decode(spawn_sized(8, 0)), Err(Error::BadCall));
    assert_ne!(
        Error::decode(spawn_sized(MAX_OPTIONS, 0)),
        Err(Error::BadCall)
    );
    user.unreadable_from = Some(0x2400 + Launch::SIZE as u64);
    let mut bytes = Launch::default().encode().to_vec();
    bytes[..8].copy_from_slice(&(Launch::SIZE as u64 + 8).to_le_bytes());
    user.memory.insert(0x2400, bytes);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SPAWN,
            [launcher, 0x2000, 5, 0x2400]
        ),
        Error::BadAddress.code()
    );
}

fn launch_with(system: &mut System, user: &mut User, launcher: u64, options: Launch) -> u64 {
    let bytes = options.encode().to_vec();
    user.memory.insert(0x2400, bytes);
    call(system, user, A, call::SPAWN, [launcher, 0x2000, 5, 0x2400])
}

#[test]
fn arguments_are_text_that_fills_at_most_one_message() {
    let (mut system, mut user, launcher) = launcher();
    let len = adkos_protocols::process::MAX_ARGUMENTS as u64;
    let options = |len| Launch {
        arguments: (0x2600, len),
        ..Launch::default()
    };
    let result = launch_with(&mut system, &mut user, launcher, options(len + 1));
    assert_eq!(result, Error::BadAddress.code());
    let result = launch_with(&mut system, &mut user, launcher, options(len));
    assert!(Error::decode(result).is_ok());
    user.memory.insert(0x2600, alloc::vec![0xff]);
    let result = launch_with(&mut system, &mut user, launcher, options(1));
    assert_eq!(result, Error::BadAddress.code());
}

#[test]
fn a_launch_lends_exactly_what_the_parent_can_spare() {
    let quota = |pages, handles, messages| Launch {
        quota: lending(Quota {
            pages,
            handles,
            messages,
            programs: 0,
        }),
        ..Launch::default()
    };
    let (mut system, mut user, launcher) = launcher();
    system.processes.get_mut(A).unwrap().budget = 10;
    let spare = (system.processes[A].handles.with(|handles| handles.spare()) - 2) as u64;
    for (asked, fits) in [
        (quota(11, 0, 0), false),
        (quota(1, spare + 1, 0), false),
        (quota(1, 0, 65), false),
        (quota(10, spare, 64), true),
    ] {
        let result = launch_with(&mut system, &mut user, launcher, asked);
        assert_eq!(Error::decode(result).is_ok(), fits, "{asked:?}");
    }
}

#[test]
fn a_launch_charges_the_parent_for_what_it_lends() {
    let (mut system, mut user, launcher) = launcher();
    assert!(Error::decode(launch(&mut system, &mut user, launcher, (0x2000, 5), 5)).is_ok());
    let parent = &system.processes[A];
    assert_eq!((parent.used, parent.programs), (0, 12));
}

#[test]
fn moved_handles_count_toward_the_child_and_its_table() {
    let (mut system, mut user, handle) = launcher();
    user.memory.insert(0x2800, 0u64.to_le_bytes().to_vec());
    let spare = system.processes[A].handles.with(|handles| handles.spare());
    let moving = |handles| Launch {
        handles: (0x2800, 1),
        quota: lending(Quota {
            handles,
            ..Quota::default()
        }),
        ..Launch::default()
    };
    assert!(Error::decode(launch_with(&mut system, &mut user, handle, moving(1))).is_ok());
    assert_eq!(
        system.processes[FIRST_LAUNCHED]
            .handles
            .with(|handles| handles.limit()),
        2
    );
    let (mut system, mut user, handle) = launcher();
    user.memory.insert(0x2800, 0u64.to_le_bytes().to_vec());
    assert!(Error::decode(launch_with(&mut system, &mut user, handle, moving(0))).is_ok());
    let shared = ((spare + 1 - 2) as u64 / LAUNCH_SHARE) as usize;
    assert_eq!(
        system.processes[FIRST_LAUNCHED]
            .handles
            .with(|handles| handles.limit()),
        shared
    );
}

fn level(system: &mut System, user: &mut User, id: u32, handle: u64) -> u64 {
    match call(
        system,
        user,
        id,
        call::RECEIVE,
        [handle, 0x3000, one(8), 0x3100],
    ) {
        8 => words::<1>(user, 0x3000)[0],
        error => error,
    }
}

#[test]
fn pressure_rises_with_the_budget_used() {
    for (used, budget, expected) in [
        (0, 100, pressure::NONE),
        (74, 100, pressure::NONE),
        (75, 100, pressure::LOW),
        (93, 100, pressure::LOW),
        (94, 100, pressure::CRITICAL),
        (0, 0, pressure::CRITICAL),
        (1 << 40, UNBOUNDED, pressure::NONE),
    ] {
        assert_eq!(pressure_level(used, budget), expected, "{used} of {budget}");
    }
}

#[test]
fn a_parent_and_its_child_are_woken_when_the_child_nears_its_budget() {
    let (mut system, mut user, launcher) = launcher();
    let (process, _) = split(launch(&mut system, &mut user, launcher, (0x2000, 5), 101));
    let child = FIRST_LAUNCHED;
    let own = call(
        &mut system,
        &mut user,
        child,
        call::PRESSURE,
        [NO_HANDLE, 0, 0, 0],
    );
    let watched = call(
        &mut system,
        &mut user,
        A,
        call::PRESSURE,
        [process, 0, 0, 0],
    );
    assert_eq!(level(&mut system, &mut user, A, watched), pressure::NONE);
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], 5),
        Outcome::Return(Error::TimedOut.code())
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(
        wait(&mut system, &mut user, child, &[own], FOREVER),
        Outcome::Block(FOREVER)
    );
    call(
        &mut system,
        &mut user,
        child,
        call::ALLOCATE,
        [70 * PAGE, 0, 0, 0],
    );
    assert!(system.wakes().is_empty());
    call(
        &mut system,
        &mut user,
        child,
        call::ALLOCATE,
        [10 * PAGE, 0, 0, 0],
    );
    let mut woken = system.wakes();
    woken.sort_unstable();
    assert_eq!(woken, [A, child]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], FOREVER),
        Outcome::Return(0)
    );
    assert_eq!(level(&mut system, &mut user, A, watched), pressure::LOW);
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(level(&mut system, &mut user, child, own), pressure::LOW);
    call(
        &mut system,
        &mut user,
        child,
        call::ALLOCATE,
        [15 * PAGE, 0, 0, 0],
    );
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        level(&mut system, &mut user, A, watched),
        pressure::CRITICAL
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], FOREVER),
        Outcome::Block(FOREVER)
    );
    system.finish(child, crate::UserRun::default());
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        level(&mut system, &mut user, A, watched),
        Error::PeerClosed.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PRESSURE,
            [process, 0, 0, 0]
        ),
        Error::PeerClosed.code()
    );
    assert!(system.processes[A].seen.is_empty());
}

#[test]
fn pressure_never_tells_the_free_memory_of_the_system() {
    let (mut system, mut user, launcher) = launcher();
    launch(&mut system, &mut user, launcher, (0x2000, 5), 101);
    let child = FIRST_LAUNCHED;
    let own = call(
        &mut system,
        &mut user,
        child,
        call::PRESSURE,
        [NO_HANDLE, 0, 0, 0],
    );
    for free in [0, 2 * RESERVE_PAGES - 1, 1 << 30] {
        user.free_kib = Some(free * 4);
        assert_eq!(
            level(&mut system, &mut user, child, own),
            pressure::NONE,
            "{free} pages free"
        );
        assert_eq!(
            wait(&mut system, &mut user, child, &[own], FOREVER),
            Outcome::Block(FOREVER),
            "{free} pages free"
        );
    }
    user.free_kib = Some((RESERVE_PAGES + 1) * 4);
    let taken = call(&mut system, &mut user, A, call::ALLOCATE, [PAGE, 0, 0, 0]);
    assert!(Error::decode(taken).is_ok());
    assert!(system.wakes().is_empty());
}

#[test]
fn pressure_handles_need_a_process_handle_and_room_for_the_level() {
    let (mut system, mut user, launcher) = launcher();
    assert_eq!(
        call(&mut system, &mut user, A, call::PRESSURE, [0, 0, 0, 0]),
        Error::WrongObject.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PRESSURE,
            [launcher + 9, 0, 0, 0]
        ),
        Error::BadHandle.code()
    );
    let own = call(
        &mut system,
        &mut user,
        A,
        call::PRESSURE,
        [NO_HANDLE, 0, 0, 0],
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [own, 0x3000, one(7), 0x3100]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [own, 0x3000, 1, 0]),
        Error::AccessDenied.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [own, 0x10, one(8), 0x3100]
        ),
        Error::BadAddress.code()
    );
}

/// Every way to place the six ends of three channels: each held by process 1
/// (which exits) or 2 (which lives on), or in flight in the inbox of any end,
/// sent by process 2. This covers every cycle of channels sent over themselves
/// or each other; Kani cannot, as the `System` is too large for CBMC.
#[test]
fn an_exit_collects_exactly_the_channels_no_survivor_reaches() {
    const ENDS: usize = 6;
    const PLACES: usize = ENDS + 2;
    let object = |end: usize| Object::Channel {
        id: end / 2,
        end: end % 2,
    };
    let prime_stride_for_a_spread_sample = 1021;
    let stride = if cfg!(miri) {
        prime_stride_for_a_spread_sample
    } else {
        1
    };
    for code in (0..(0..ENDS).fold(1, |states, _| states * PLACES)).step_by(stride) {
        let mut rest = code;
        let places: [usize; ENDS] = core::array::from_fn(|_| {
            let place = rest % PLACES;
            rest /= PLACES;
            place
        });
        if !places.contains(&0) {
            continue;
        }
        let mut system = System::new();
        assert!(system.create(1, QUOTA) && system.create(2, QUOTA));
        let (serial, messages) = (system.processes[2].serial, system.processes[2].messages);
        for _ in 0..ENDS / 2 {
            system.channel();
        }
        for (end, place) in places.into_iter().enumerate() {
            if place < 2 {
                assert!(
                    system
                        .grant(if place == 0 { 1 } else { 2 }, object(end), Rights::ALL)
                        .is_some()
                );
                continue;
            }
            system.retain(object(end));
            let inbox = place - 2;
            system.channels[inbox / 2].as_mut().unwrap().get_mut().inbox[inbox % 2].push_back(
                Message {
                    bytes: Vec::new(),
                    handles: [Some((object(end), Rights::ALL, FOREVER))].into(),
                    sender: Some((2, serial)),
                    rights: Rights::NONE,
                },
            );
            system.processes.get_mut(2).unwrap().messages -= 1;
        }
        let mut reached = places.map(|place| place == 1);
        for _ in 0..ENDS {
            for (end, place) in places.into_iter().enumerate() {
                reached[end] |= place >= 2 && reached[place - 2];
            }
        }
        system.remove(1);
        let mut queued = 0;
        for end in 0..ENDS {
            let channel = system.channels[end / 2].as_ref();
            assert_eq!(
                channel.is_some(),
                reached[end] || reached[end ^ 1],
                "{places:?}"
            );
            let Some(channel) = channel else { continue };
            let sent = places.iter().filter(|place| **place == end + 2).count();
            let (inbox, references) =
                channel.with(|channel| (channel.inbox[end % 2].len(), channel.references[end % 2]));
            assert_eq!(inbox, if reached[end] { sent } else { 0 }, "{places:?}");
            assert_eq!(references, usize::from(reached[end]), "{places:?}");
            queued += inbox as u64;
        }
        assert_eq!(
            system.processes[2].messages,
            messages - queued,
            "{places:?}"
        );
        system.remove(2);
        assert!(system.channels.iter().all(Option::is_none), "{places:?}");
    }
}

#[test]
fn mappings_close_when_the_handle_they_came_from_expires() {
    let (mut system, mut user) = connected();
    let memory = call(&mut system, &mut user, A, call::SHARE, [2 * PAGE, 0, 0, 0]);
    let all = Rights::ALL.0;
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, all, 100, 0],
    );
    send_listed(&mut system, &mut user, A, (1, 1), &[lent]);
    call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, one(8), 0x3000],
    );
    let received = le::u64(user.memory[&0x3000][..8].try_into().unwrap());
    call(
        &mut system,
        &mut user,
        B,
        call::MAP,
        [received, 0, 0x6000, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]);
    assert_eq!(system.expiry, 100);
    user.now = 10;
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert!(user.unmapped.is_empty());
    assert!(system.revoking());
    system.tick(B, &mut user);
    assert_eq!(user.unmapped, [(0x5000_0000, 2)]);
    assert!(!system.revoking());
    assert_eq!(system.processes[A].mapped.len(), 1);
    assert_eq!(system.expiry, FOREVER);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    assert!(system.freed().is_empty());
    system.remove(A);
    assert_eq!(system.freed(), [0x10_0000, 0x10_1000]);
}

#[test]
fn an_expired_mapping_closes_at_the_next_call_of_its_process() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    user.now = 10;
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert!(user.unmapped.is_empty());
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert_eq!(user.unmapped, [(0x5000_0000, 1)]);
    assert_eq!(system.freed(), [0x10_0000]);
    assert!(system.processes[A].mapped.is_empty());
}

#[test]
fn a_process_whose_expired_mapping_cannot_close_is_killed() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    user.now = 10;
    user.refuse = true;
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert_eq!(
        submit(&mut system, &mut user, A, call::VERSION, [0; 4]),
        Outcome::Killed
    );
    assert!(system.doomed(A));
    assert_eq!(
        user.audit.last().unwrap(),
        "process 7 killed: 1 expired mappings could not be closed"
    );
    assert!(system.freed().is_empty());
    system.remove(A);
    assert_eq!(system.freed(), [0x10_0000]);
}

/// A system where a mapping of process B expired and is not yet closed.
fn revoked() -> (System, User) {
    let (mut system, mut user) = expiring();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    send_listed(&mut system, &mut user, A, (1, 1), &[lent]);
    call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, one(8), 0x3000],
    );
    let received = le::u64(user.memory[&0x3000][..8].try_into().unwrap());
    call(
        &mut system,
        &mut user,
        B,
        call::MAP,
        [received, 0, 0x6000, 0],
    );
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    user.now = 10;
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert!(system.revoking());
    (system, user)
}

#[test]
fn a_restart_drops_revoked_mappings_not_yet_closed() {
    let (mut system, user) = revoked();
    system.supervise(B, None, 1);
    assert!(system.restart(B, true).is_some());
    assert!(!system.revoking());
    assert_eq!(system.freed(), [0x10_0000]);
    assert!(user.unmapped.is_empty());
}

#[test]
fn a_process_that_ends_leaves_no_mapping_to_close() {
    let (mut system, _) = revoked();
    system.remove(B);
    assert!(!system.revoking());
    assert_eq!(system.freed(), [0x10_0000]);
}

#[test]
fn a_timer_tick_expires_and_closes_a_mapping_without_any_call() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    system.tick(A, &mut user);
    assert!(user.unmapped.is_empty());
    assert_eq!(system.expiry(), 100);
    user.now = 10;
    system.tick(A, &mut user);
    assert_eq!(user.unmapped, [(0x5000_0000, 1)]);
    assert_eq!(system.expiry(), FOREVER);
}

#[test]
fn expired_mappings_count_against_the_limit_until_unmapped() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    for _ in 0..MAX_MAPPINGS {
        call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    }
    user.now = 10;
    system.tick(A, &mut user);
    assert_eq!(user.unmapped.len(), MAX_MAPPINGS);
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]),
        Error::NoMemory.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::UNMAP,
            [0x5000_0000, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]),
        0x5000_0000
    );
}

#[test]
fn a_blocked_process_wakes_to_close_its_expired_mapping() {
    let (mut system, mut user) = expiring();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [lent, 0, 0, 0]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(100)
    );
    user.now = 10;
    call(&mut system, &mut user, B, call::VERSION, [0; 4]);
    assert_eq!(system.wakes(), [A]);
}

#[test]
fn a_wait_right_after_its_mapping_expires_wakes_at_once_to_close_it() {
    let (mut system, mut user) = expiring();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [lent, 0, 0, 0]);
    user.now = 10;
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(user.unmapped, [(0x5000_0000, 1)]);
    assert!(system.wakes().is_empty());
}

#[test]
fn a_wait_wakes_by_the_deadline_of_its_own_mappings() {
    let (mut system, mut user) = expiring();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(100)
    );
    user.now = 10;
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(system.wakes(), [A]);
    wait(&mut system, &mut user, A, &[1], FOREVER);
    assert_eq!(user.unmapped, [(0x5000_0000, 1)]);
}

#[test]
fn freed_heap_pages_return_to_the_budget_in_any_piece_of_an_allocation() {
    let (mut system, mut user) = system();
    let free = |system: &mut System, user: &mut User, address: u64, pages| {
        call(system, user, A, call::FREE, [address, pages * PAGE, 0, 0])
    };
    let start = call(
        &mut system,
        &mut user,
        A,
        call::ALLOCATE,
        [8 * PAGE, 0, 0, 0],
    );
    assert_eq!(start, 0x9000_0000);
    for (address, pages) in [
        (start, 0),
        (start, MAX_ALLOCATION / PAGE + 1),
        (start + 1, 1),
        (start - 0x1000, 1),
        (start + 0x7000, 2),
        (!0xfff, 1),
    ] {
        assert_eq!(
            free(&mut system, &mut user, address, pages),
            Error::BadAddress.code()
        );
    }
    assert!(user.freed_heap.is_empty());
    assert_eq!(free(&mut system, &mut user, start + 0x2000, 2), 0);
    assert_eq!(system.processes[A].used, 6);
    assert_eq!(
        free(&mut system, &mut user, start + 0x3000, 1),
        Error::BadAddress.code()
    );
    assert_eq!(free(&mut system, &mut user, start, 2), 0);
    assert_eq!(free(&mut system, &mut user, start + 0x4000, 4), 0);
    assert_eq!(
        user.freed_heap,
        [(start + 0x2000, 2), (start, 2), (start + 0x4000, 4)]
    );
    assert!(system.processes[A].heap.is_empty());
    assert_eq!(system.processes[A].used, 0);
}

#[test]
fn heap_pages_the_space_cannot_free_stay_allocated() {
    let (mut system, mut user) = system();
    let start = call(
        &mut system,
        &mut user,
        A,
        call::ALLOCATE,
        [2 * PAGE, 0, 0, 0],
    );
    user.refuse = true;
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::FREE,
            [start, 2 * PAGE, 0, 0]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(system.processes[A].used, 2);
    assert_eq!(system.processes[A].heap[&start], start + 0x2000);
}

#[test]
fn heap_pages_holding_the_system_call_queue_are_not_freed() {
    let (mut system, mut user) = system();
    let process = system.processes.get_mut(A).unwrap();
    process.heap.insert(QUEUE_AT, QUEUE_AT + 0x2000);
    process.used += 2;
    process.owned += 2;
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::FREE,
            [QUEUE_AT, 2 * PAGE, 1, 0]
        ),
        Error::BadCall.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::FREE,
            [QUEUE_AT, 2 * PAGE, 0, 0]
        ),
        Error::BadAddress.code()
    );
    let after = QUEUE_AT + 0x1000;
    assert_eq!(
        call(&mut system, &mut user, A, call::FREE, [after, PAGE, 0, 0]),
        0
    );
    assert_eq!(user.freed_heap, [(after, 1)]);
}

#[test]
fn a_restart_keeps_charging_the_messages_of_the_last_run() {
    let mut system = System::new();
    let bounded = Quota {
        pages: 100,
        ..QUOTA
    };
    assert!(system.create(A, bounded) && system.create(B, QUOTA));
    let [a, b] = system.channel();
    let both = Rights::READ.with(Rights::WRITE);
    system.grant(A, a, both);
    system.grant(B, b, both);
    system.supervise(A, None, 1);
    let mut user = User::default();
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [0, 0x2000, 8, 0]),
        8
    );
    call(&mut system, &mut user, A, call::SHARE, [2 * PAGE, 0, 0, 0]);
    call(
        &mut system,
        &mut user,
        A,
        call::ALLOCATE,
        [5 * PAGE, 0, 0, 0],
    );
    assert_eq!(system.processes[A].used, 7);
    assert!(system.restart(A, true).is_some());
    user.held = 0;
    assert_eq!(system.processes[A].used, 0, "no one holds the memory");
    assert_eq!(system.processes[A].messages, QUOTA.messages - 1);
    call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x3000, one(8), 0x4000],
    );
    assert_eq!(system.processes[A].messages, QUOTA.messages);
    assert_eq!(system.processes[A].lent, 0);
}

#[test]
fn shared_memory_another_holds_stays_charged_across_a_restart_until_it_is_freed() {
    let (mut system, mut user) = system();
    assert!(system.create(B, QUOTA));
    system.supervise(A, None, 1);
    let memory = call(&mut system, &mut user, A, call::SHARE, [2 * PAGE, 0, 0, 0]);
    let (object, _) = system.processes[A]
        .handles
        .with(|held| held.get(memory))
        .unwrap();
    let kept = system.grant(B, object, Rights::ALL).unwrap();
    assert_eq!(system.processes[A].used, 2);
    assert!(system.restart(A, true).is_some());
    assert_eq!(system.processes[A].used, 2);
    call(&mut system, &mut user, B, call::CLOSE, [kept, 0, 0, 0]);
    assert_eq!(system.processes[A].used, 0);
    assert_eq!(system.processes[A].lent, 0);
}

#[test]
fn a_restart_closes_what_was_got_since_boot_and_tells_the_other_end() {
    let (mut system, mut user) = system();
    assert!(system.create(B, QUOTA));
    let [near, far] = system.channel();
    let granted = system.grant(A, near, Rights::ALL).unwrap();
    let other = system.grant(B, far, Rights::ALL).unwrap();
    let [closed, _] = system.channel();
    let closed = system.grant(A, closed, Rights::ALL).unwrap();
    system.supervise(A, None, 2);
    assert_eq!(
        call(&mut system, &mut user, A, call::CLOSE, [closed, 0, 0, 0]),
        0
    );
    for attempt in 1..=2 {
        let [near, far] = system.channel();
        let later = system.grant(A, near, Rights::ALL).unwrap();
        let peer = system.grant(B, far, Rights::ALL).unwrap();
        assert_eq!(system.restart(A, true), Some((attempt, 2)));
        let send = |system: &mut System, user: &mut User, id, channel| {
            call(system, user, id, call::SEND, [channel, 0x2000, 8, 0])
        };
        assert_eq!(
            send(&mut system, &mut user, A, later),
            Error::BadHandle.code()
        );
        assert_eq!(
            send(&mut system, &mut user, B, peer),
            Error::PeerClosed.code()
        );
        assert_eq!(send(&mut system, &mut user, A, granted), 8);
        assert_eq!(send(&mut system, &mut user, B, other), 8);
    }
}

#[test]
fn a_message_left_by_an_ended_child_stays_counted_against_its_parent() {
    let (mut system, mut user, launcher) = launcher();
    if let Some(parent) = system.processes.get_mut(A) {
        parent.budget = 100;
    }
    let before = system.processes[A].used;
    let messages = system.processes[A].messages;
    let (_, talk) = split(launch(&mut system, &mut user, launcher, (0x2000, 5), 60));
    let child = FIRST_LAUNCHED;
    let sent = call(&mut system, &mut user, child, call::SEND, [0, 0x5000, 8, 0]);
    assert_eq!(sent, 8);
    system.finish(child, crate::UserRun::default());
    assert_eq!(system.processes[A].messages, messages - 1);
    call(
        &mut system,
        &mut user,
        A,
        call::RECEIVE,
        [talk, 0x3000, one(8), 0x4000],
    );
    assert_eq!(system.processes[A].used, before);
    assert_eq!(system.processes[A].lent, 0);
    assert_eq!(system.processes[A].messages, messages);
}

#[test]
fn shared_memory_left_by_an_ended_child_stays_charged_to_its_parent() {
    let (mut system, mut user, launcher) = launcher();
    if let Some(parent) = system.processes.get_mut(A) {
        parent.budget = 100;
    }
    let (_, talk) = split(launch(&mut system, &mut user, launcher, (0x2000, 5), 60));
    let child = FIRST_LAUNCHED;
    let memory = call(
        &mut system,
        &mut user,
        child,
        call::SHARE,
        [3 * PAGE, 0, 0, 0],
    );
    assert_eq!(
        send_listed(&mut system, &mut user, child, (0, 1), &[memory]),
        1
    );
    system.finish(child, crate::UserRun::default());
    assert_eq!(system.processes[A].used, 3);
    assert_eq!(system.processes[A].lent, 3);
    let received = call(
        &mut system,
        &mut user,
        A,
        call::RECEIVE,
        [talk, 0x3000, one(8), 0x4000],
    );
    assert_eq!(received, one(1));
    let handle = le::u64(user.memory[&0x4000][..8].try_into().unwrap());
    call(&mut system, &mut user, A, call::CLOSE, [handle, 0, 0, 0]);
    assert_eq!(system.processes[A].used, 0);
    assert_eq!(system.processes[A].lent, 0);
}

#[test]
fn an_expiry_wakes_only_waiting_processes_whose_handles_expired() {
    let (mut system, mut user) = expiring();
    let memory = call(&mut system, &mut user, B, call::SHARE, [PAGE, 0, 0, 0]);
    call(
        &mut system,
        &mut user,
        B,
        call::DUPLICATE,
        [memory, 2, 95, 0],
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    user.now = 10;
    call(&mut system, &mut user, B, call::VERSION, [0; 4]);
    assert!(system.wakes().is_empty());
}

#[test]
fn expired_mappings_not_yet_closed_count_against_the_limit() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    for _ in 0..MAX_MAPPINGS {
        call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    }
    user.now = 100;
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]),
        Error::NoMemory.code()
    );
}

#[test]
fn a_bounded_parent_is_charged_the_pages_it_lends() {
    let (mut system, mut user, launcher) = launcher();
    system.processes.get_mut(A).unwrap().budget = 10;
    let before = system.processes[A].used;
    let lend = Launch {
        quota: lending(Quota {
            pages: 4,
            ..Quota::default()
        }),
        ..Launch::default()
    };
    assert!(Error::decode(launch_with(&mut system, &mut user, launcher, lend)).is_ok());
    let parent = &system.processes[A];
    assert_eq!((parent.used, parent.lent), (before + 4, 4));
}

#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "used must be lent + owned + overhead")]
fn a_charge_that_breaks_the_sum_is_caught() {
    let (mut system, _) = system();
    system.processes.get_mut(A).unwrap().used += 1;
    system.admit(A, 0, 0);
}

#[test]
fn frames_the_kernel_holds_for_a_process_are_charged_to_it() {
    let (mut system, mut user) = system();
    if let Some(process) = system.processes.get_mut(A) {
        process.budget = 100;
    }
    assert!(!system.admit(A, 101, 0));
    assert!(system.admit(A, 40, 0));
    assert_eq!(system.processes[A].used, 40);
    user.held = 40 + 3;
    let allocate = |system: &mut System, user: &mut User, pages| {
        call(system, user, A, call::ALLOCATE, [pages * PAGE, 0, 0, 0])
    };
    assert_eq!(allocate(&mut system, &mut user, 10), 0x9000_0000);
    assert_eq!(system.processes[A].used, 53);
    let room = 100 - 53;
    assert_eq!(
        allocate(&mut system, &mut user, room + 1),
        Error::NoMemory.code()
    );
    assert_eq!(allocate(&mut system, &mut user, room), 0x9000_0000);
    assert_eq!(system.processes[A].used, 53 + room);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::FREE,
            [0x9000_0000, 10 * PAGE, 0, 0]
        ),
        0
    );
    assert_eq!(system.processes[A].used, 43 + room);
    system.supervise(A, None, 1);
    system.restart(A, true);
    assert_eq!(system.processes[A].used, 0);
}

#[test]
fn what_is_set_aside_for_quotas_covers_the_kernel_records() {
    let slot = size_of::<handles::Slot<Object>>();
    let waiting = size_of::<Object>() + size_of::<u32>();
    let shares = size_of::<Option<Channel>>() + size_of::<Option<Exit>>();
    let listed = size_of::<Option<Handle>>() + 2 * size_of::<usize>();
    let listed = listed.next_power_of_two();
    assert!((4 * (slot + waiting) + shares + listed) as u64 <= HANDLE_BYTES);
    let node = size_of::<Message>() + 2 * size_of::<usize>();
    assert!((MAX_MESSAGE + 2 * node) as u64 <= MESSAGE_BYTES);
    assert!(
        2 * size_of::<Process<crate::lock::host::Host>>() as u64 + MAX_MAPPINGS as u64 * 64
            <= 16 << 10
    );
    let quota = Quota {
        pages: 0,
        handles: 16,
        messages: 1,
        programs: 0,
    };
    assert_eq!(kernel_pages(quota), 33);
}

#[test]
fn a_dma_buffer_needs_room_for_its_page_tables_and_iommu_tables() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    let room = 2 * tables_for(16);
    for (tables, mapped) in [(room - 1, false), (room, true)] {
        system.limit_tables(A, tables);
        let address = map_dma(&mut system, &mut user, dma, 16);
        assert_eq!(address == 0x7000_0000, mapped);
    }
    assert_eq!(system.processes[A].used, 16);
}

#[test]
fn writes_into_shared_memory_land_in_its_frames() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [2 * PAGE, 0, 0, 0]);
    user.memory.insert(0x2000, vec![5; 10]);
    let write = |system: &mut System, user: &mut User, handle, offset| {
        call(system, user, A, call::FILL, [handle, 0x2000, 10, offset])
    };
    assert_eq!(write(&mut system, &mut user, memory, 4090), 10);
    assert_eq!(
        user.frames,
        [(0x10_0000, 4090, vec![5; 6]), (0x10_1000, 0, vec![5; 4])]
    );
    assert_eq!(
        write(&mut system, &mut user, memory, 8183),
        Error::BadAddress.code()
    );
    let empty = call(
        &mut system,
        &mut user,
        A,
        call::FILL,
        [memory, 0x2000, 0, 8192],
    );
    assert_eq!(empty, 0);
    let read_only = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::READ.0, FOREVER, 0],
    );
    assert_eq!(
        write(&mut system, &mut user, read_only, 0),
        Error::AccessDenied.code()
    );
    let console = system.grant(A, Object::Console, Rights::ALL).unwrap();
    assert_eq!(
        write(&mut system, &mut user, console, 0),
        Error::WrongObject.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::WRITE,
            [memory, 0x2000, 10, 0]
        ),
        Error::WrongObject.code()
    );
    assert_eq!(user.frames.len(), 2);
    assert!(user.console.is_empty());
}

#[test]
fn a_map_that_fails_after_taking_page_tables_costs_only_them() {
    for (pages, number, table_sets) in [(7, call::ALLOCATE, 1), (4, call::MAP, 2)] {
        let (mut system, mut user) = system();
        let tables = tables_for(pages);
        system.limit_tables(A, table_sets * tables);
        let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
        let ask = |system: &mut System, user: &mut User| match number {
            call::MAP => map_dma(system, user, dma, pages),
            _ => call(system, user, A, number, [pages * PAGE, 0, 0, 0]),
        };
        user.stray = tables;
        let failed = ask(&mut system, &mut user);
        assert_eq!(failed, Error::NoMemory.code());
        assert!(user.audit.is_empty());
        let again = ask(&mut system, &mut user);
        assert_eq!(again, Error::NoMemory.code());
        assert_eq!(user.audit, ["process 7 exceeded its memory budget"]);
        let process = &system.processes[A];
        assert_eq!((process.used, process.owned, process.overhead), (0, 0, 0));
        assert_eq!(user.tables, tables);
    }
}

/// A restart charges the next run only for its own address space.
#[test]
fn a_restart_charges_only_the_new_run() {
    let (mut system, mut user) = system();
    system.processes.get_mut(A).unwrap().budget = 100;
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    system.supervise(A, None, 1);
    user.held = 10;
    assert!(system.admit(A, user.held, 0));
    for (pages, mapped) in [(2, 0x7000_0000), (3, Error::NoMemory.code())] {
        assert_eq!(map_dma(&mut system, &mut user, dma, pages), mapped);
    }
    let heap = call(
        &mut system,
        &mut user,
        A,
        call::ALLOCATE,
        [79 * PAGE, 0, 0, 0],
    );
    assert_eq!(heap, 0x9000_0000);
    let process = &system.processes[A];
    assert_eq!(
        (process.used, process.owned, process.overhead),
        (94, 84, 10)
    );
    assert!(system.restart(A, true).is_some());
    let process = &system.processes[A];
    assert_eq!((process.used, process.owned, process.overhead), (0, 0, 0));
}

#[test]
fn kernel_pages_count_every_quota_and_round_up() {
    let pages = |handles, messages, programs| {
        kernel_pages(Quota {
            pages: 0,
            handles,
            messages,
            programs,
        })
    };
    assert_eq!(pages(0, 0, 0), 28);
    assert_eq!(pages(1, 0, 0), 29);
    assert_eq!(pages(0, 2, 0), 31);
    assert_eq!(pages(0, 0, 3), 112);
    assert_eq!(pages(5, 3, 2), 89);
}

#[test]
fn tables_for_counts_one_table_per_range_at_each_level() {
    let span = 512;
    for (pages, tables) in [
        (0, 0),
        (1, 6),
        (span, 6),
        (span + 1, 7),
        (span * span, 517),
        (span * span + 1, 519),
        (span * span * span, 262_660),
        (span * span * span + 1, 262_663),
    ] {
        assert_eq!(tables_for(pages), tables, "{pages} pages");
    }
}

#[test]
fn a_dma_handle_with_the_read_right_reads_its_own_devices_blocked_dma() {
    let (mut system, mut user) = system();
    let pci = Pci {
        bus: 0,
        device: 4,
        function: 0,
        vendor: 0x1b36,
        id: 0x000d,
        class: 0x0c03,
    };
    let other = Pci { device: 5, ..pci };
    user.blocked = vec![(other, 0x5000), (pci, 0xdead_0000)];
    let dma = system
        .grant(A, Object::Dma, Rights::MAP.with(Rights::READ))
        .unwrap();
    let map_only = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    let mut read = |system: &mut System, handle: u64| {
        user.memory.remove(&0x3000);
        let result = call(system, &mut user, A, call::READ, [handle, 0, 0x3000, 8]);
        (
            result,
            user.memory.get(&0x3000).cloned().unwrap_or_default(),
        )
    };
    assert_eq!(read(&mut system, dma).0, Error::WrongObject.code());
    system.supervise(A, Some(pci), 2);
    assert_eq!(read(&mut system, map_only).0, Error::AccessDenied.code());
    assert_eq!(
        read(&mut system, dma),
        (8, 0xdead_0000u64.to_le_bytes().to_vec())
    );
    assert_eq!(read(&mut system, dma), (0, Vec::new()));
}

#[test]
fn a_blocked_dma_read_into_fewer_than_8_bytes_is_refused_and_kept() {
    let (mut system, mut user) = system();
    let pci = Pci {
        bus: 0,
        device: 4,
        function: 0,
        vendor: 0x1b36,
        id: 0x000d,
        class: 0x0c03,
    };
    user.blocked = vec![(pci, 0x8_0000)];
    let dma = system
        .grant(A, Object::Dma, Rights::MAP.with(Rights::READ))
        .unwrap();
    system.supervise(A, Some(pci), 2);
    let short = call(&mut system, &mut user, A, call::READ, [dma, 0, 0x3000, 4]);
    assert_eq!(short, Error::BadAddress.code());
    assert_eq!(user.blocked, vec![(pci, 0x8_0000)]);
    user.no_iommu = true;
    let unserved = call(&mut system, &mut user, A, call::READ, [dma, 0, 0x3000, 8]);
    assert_eq!(unserved, Error::NotFound.code());
}

/// A DMA or register map whose result address the caller cannot write is
/// refused before anything is mapped or charged, however often it repeats.
#[test]
fn a_dma_map_refused_for_a_bad_result_address_charges_nothing() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    let registers = Object::Registers {
        base: 0xfe00_0000,
        size: 0x1000,
    };
    let registers = system.grant(A, registers, Rights::MAP).unwrap();
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [registers, 0, 0, 0]),
        Error::BadAddress.code()
    );
    let options = [32, MAX_DMA, 0, 0].map(u64::to_le_bytes).concat();
    user.memory.insert(0x5000, options);
    let unanswered = [dma, 0x5000, 0, map::DMA_WITHIN];
    for _ in 0..10 {
        assert_eq!(
            call(&mut system, &mut user, A, call::MAP, unanswered),
            Error::BadAddress.code()
        );
    }
    assert_eq!(system.processes[A].used, 0);
}

#[test]
fn a_driver_reads_only_its_own_devices_configuration_and_never_past_its_end() {
    let (mut system, mut user) = system();
    let pci = Pci {
        bus: 0,
        device: 4,
        function: 0,
        vendor: 0x1af4,
        id: 0x1042,
        class: 0x0100,
    };
    let config = system
        .grant(A, Object::Record(Record::Config), Rights::READ)
        .unwrap();
    let mut read = |system: &mut System, offset: u64, len: u64| {
        user.memory.remove(&0x3000);
        let result = call(
            system,
            &mut user,
            A,
            call::READ,
            [config, offset, 0x3000, len],
        );
        (
            result,
            user.memory.get(&0x3000).cloned().unwrap_or_default(),
        )
    };
    assert_eq!(read(&mut system, 0, 4).0, Error::WrongObject.code());
    system.supervise(A, Some(pci), 2);
    assert_eq!(
        read(&mut system, 0x40, 4),
        (4, vec![0x44, 0x45, 0x46, 0x47])
    );
    assert_eq!(read(&mut system, 0xfe, 8), (2, vec![0xfa, 0xfb]));
    assert_eq!(read(&mut system, 0x100, 8), (0, Vec::new()));
    assert_eq!(read(&mut system, u64::MAX, 8), (0, Vec::new()));
}

#[test]
fn moving_events_appends_them_and_leaves_none_behind() {
    let (mut system, mut user) = connected();
    let _ = wait(&mut system, &mut user, A, &[1], FOREVER);
    call(&mut system, &mut user, B, call::SEND, [0, 0x2000, 1, 0]);
    let mut wakes = std::vec![7];
    let mut freed = std::vec::Vec::new();
    system.move_events(&mut wakes, &mut freed);
    assert_eq!((wakes.as_slice(), freed.as_slice()), (&[7, A][..], &[][..]));
    let mut again = std::vec::Vec::new();
    system.move_events(&mut again, &mut freed);
    assert!(again.is_empty());
}

/// `connected`, and a second channel of A's, handle 2, that nothing sends on.
fn connected_with_a_quiet_channel() -> (System, User) {
    let (mut system, user) = connected();
    let [quiet, other] = system.channel();
    assert_eq!(system.grant(A, quiet, Rights::READ), Some(2));
    assert_eq!(system.grant(B, other, Rights::READ), Some(1));
    (system, user)
}

#[test]
fn a_wait_list_longer_than_a_read_finds_a_ready_handle_at_its_end() {
    let (mut system, mut user) = connected_with_a_quiet_channel();
    call(&mut system, &mut user, B, call::SEND, [0, 0x2000, 1, 0]);
    let mut handles = std::vec![2; 39];
    handles.push(1);
    assert_eq!(
        wait(&mut system, &mut user, A, &handles, FOREVER),
        Outcome::Return(39)
    );
}

#[test]
fn a_wait_list_crossing_an_unreadable_page_is_refused_before_any_handle_is_checked() {
    let (mut system, mut user) = connected_with_a_quiet_channel();
    let mut handles = std::vec![9];
    handles.extend([2; 39]);
    user.unreadable_from = Some(0x4000 + 300);
    assert_eq!(
        wait(&mut system, &mut user, A, &handles, FOREVER),
        Outcome::Return(Error::BadAddress.code())
    );
    assert!(user.audit.is_empty());
}

/// DELTA-1 (attack review): outside test mode a parent that launches a
/// child, has it cause one audit event and ends it gets one serial line per
/// child, with no wait: the one line a second is kept per incarnation of a
/// process, and every new child starts with a fresh allowance.
#[test]
fn delta_1_a_parent_cannot_write_one_audit_line_per_child_it_runs() {
    let (mut system, mut user, launcher) = launcher();
    let marked = 0x4141_4141;
    for _ in 0..5 {
        system.set_testing(true);
        let (_, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
        let child = user.started.last().unwrap().0;
        system.set_testing(false);
        let answer = call(
            &mut system,
            &mut user,
            child,
            call::DUPLICATE,
            [marked, 1, FOREVER, 0],
        );
        assert_eq!(answer, Error::BadHandle.code());
        assert!(system.finish(child, crate::UserRun::default()));
    }
    assert!(
        user.audit.len() == 1,
        "{} audit lines in the same millisecond: {:?}",
        user.audit.len(),
        user.audit
    );
}

#[test]
fn outside_test_mode_children_alive_together_share_their_parents_audit_line() {
    let (mut system, mut user, launcher) = launcher();
    let mut children = Vec::new();
    system.set_testing(true);
    for _ in 0..3 {
        let _ = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
        children.push(user.started.last().unwrap().0);
    }
    system.set_testing(false);
    for child in children {
        let answer = call(
            &mut system,
            &mut user,
            child,
            call::DUPLICATE,
            [0x4141_4141, 1, FOREVER, 0],
        );
        assert_eq!(answer, Error::BadHandle.code());
    }
    assert_eq!(user.audit.len(), 1, "{:?}", user.audit);
}

/// What holds after every system call, whatever it was.
pub(super) fn check_invariants(system: &System) {
    assert!(waiters_match(system));
    assert!(unread_match(system));
    assert!(sealed::no_seal_is_broken(system));
}

/// Whether each process counts as unread exactly the messages queued that
/// are charged to it.
fn unread_match(system: &System) -> bool {
    let queued = |owner: Owner| {
        let channels = system.channels.iter().flatten();
        let of_owner = |channel: &Channel| {
            let messages = channel.inbox.iter().flatten();
            messages
                .filter(|message| message.sender == Some(owner))
                .count()
        };
        channels
            .map(|channel| channel.with(|channel| of_owner(channel)))
            .sum::<usize>()
    };
    let mut processes = system.processes.keys();
    processes.all(|id| {
        let process = &system.processes[id];
        process.unread == queued((id, process.serial)) as u64
    })
}

/// Whether each channel end lists exactly the processes whose wait names
/// it, each once.
fn waiters_match(system: &System) -> bool {
    let listed_times = |id: usize, end: usize, waiter: u32| {
        system
            .channels
            .get(id)
            .and_then(Option::as_ref)
            .map_or(0, |channel| {
                channel.with(|channel| {
                    channel.waiters[end]
                        .iter()
                        .filter(|&&listed| listed == waiter)
                        .count()
                })
            })
    };
    let every_wait_is_listed_once = system.waiting.iter().all(|(&waiter, objects)| {
        objects.iter().all(|&object| match object {
            Object::Channel { id, end } => listed_times(id, end, waiter) == 1,
            _ => true,
        })
    });
    let waits_on = |waiter: &u32, id: usize, end: usize| {
        system
            .waiting
            .get(waiter)
            .is_some_and(|objects| objects.contains(&Object::Channel { id, end }))
    };
    let every_listed_waits = system.channels.iter().enumerate().all(|(id, channel)| {
        channel.iter().all(|channel| {
            channel.with(|channel| {
                (0..2).all(|end| {
                    channel.waiters[end]
                        .iter()
                        .all(|waiter| waits_on(waiter, id, end))
                })
            })
        })
    });
    every_wait_is_listed_once && every_listed_waits
}

#[test]
fn a_message_wakes_the_waiters_of_its_end_and_takes_them_off_every_other() {
    let (mut system, mut user) = connected();
    let [mine, theirs] = system.channel();
    let other = system.grant(A, mine, Rights::READ).unwrap();
    let sender = system.grant(B, theirs, Rights::WRITE).unwrap();
    assert_eq!(
        wait(&mut system, &mut user, A, &[1, other, 1], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(
        wait(&mut system, &mut user, B, &[0], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert!(waiters_match(&system));
    call(
        &mut system,
        &mut user,
        B,
        call::SEND,
        [sender, 0x2000, 1, 0],
    );
    assert_eq!(system.wakes(), [A]);
    assert!(waiters_match(&system));
    assert!(system.waiting.contains_key(&B));
    call(&mut system, &mut user, B, call::SEND, [0, 0x2000, 1, 0]);
    assert!(system.wakes().is_empty());
    assert!(waiters_match(&system));
}

#[test]
fn a_process_that_ends_while_waiting_is_listed_nowhere() {
    let (mut system, mut user) = connected();
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    system.finish(A, crate::UserRun::default());
    assert!(waiters_match(&system));
    call(&mut system, &mut user, B, call::SEND, [0, 0x2000, 1, 0]);
    assert!(system.wakes().is_empty());
}

#[test]
fn a_channel_end_keeps_no_room_for_waiters_that_left() {
    let (mut system, mut user) = connected();
    let waiters = 20..84;
    for id in waiters.clone() {
        assert!(system.create(id, QUOTA));
        let handle = system.grant(id, Object::Channel { id: 0, end: 0 }, Rights::READ);
        assert_eq!(handle, Some(0));
        assert_eq!(
            wait(&mut system, &mut user, id, &[0], 100),
            Outcome::Block(100)
        );
    }
    user.now = 100;
    for id in waiters.clone().skip(1) {
        assert_eq!(
            wait(&mut system, &mut user, id, &[0], 100),
            Outcome::Return(Error::TimedOut.code())
        );
    }
    let room = |system: &System| {
        system.channels[0]
            .as_ref()
            .unwrap()
            .with(|channel| channel.waiters[0].capacity())
    };
    assert!(room(&system) <= 4);
    for id in waiters.clone().skip(1) {
        assert_eq!(
            wait(&mut system, &mut user, id, &[0], FOREVER),
            Outcome::Block(FOREVER)
        );
    }
    call(&mut system, &mut user, B, call::SEND, [0, 0x2000, 1, 0]);
    assert_eq!(system.wakes().len(), waiters.len());
    assert_eq!(room(&system), 0);
    assert!(waiters_match(&system));
}

#[test]
fn a_waiter_list_keeps_four_times_its_waiters_and_no_more() {
    let leave = |room: usize, waiting: u32| {
        let mut waiters = Vec::with_capacity(room);
        waiters.extend(0..=waiting);
        super::ipc::leave(&mut waiters, waiting);
        waiters.capacity()
    };
    assert_eq!(leave(16, 4), 16);
    assert!(leave(30, 7) <= 14);
}

#[test]
fn a_process_starts_with_its_image_its_stack_their_tables_and_roots() {
    let stack = tables_for(USER_STACK_PAGES) + ROOT_PAGES;
    assert_eq!(start_pages(0), USER_STACK_PAGES);
    assert_eq!(start_pages(7), 7 + USER_STACK_PAGES);
    assert_eq!(start_pages(u64::MAX), u64::MAX);
    assert_eq!(start_tables(0), stack);
    assert_eq!(start_tables(7), tables_for(7) + stack);
    assert!(start_tables(u64::MAX) > MAX_ALLOCATION / PAGE);
}

#[test]
fn lent_memory_maps_only_writable_and_for_good() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let mut lend = |rights, until| {
        let lent = call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [memory, rights, until, 0],
        );
        let mut map = |kind| {
            let arguments = [lent, 0, 0x3000, kind];
            call(&mut system, &mut user, A, call::MAP, arguments)
        };
        let mapped = map(map::LENT);
        assert!(map(map::MEMORY) < User::USER_END);
        mapped
    };
    let write = rights::MAP | rights::WRITE;
    let denied = Error::AccessDenied.code();
    assert_eq!(lend(rights::MAP, FOREVER), denied);
    assert_eq!(lend(write, 1_000_000), denied);
    assert!(lend(write, FOREVER) < User::USER_END);
}

#[test]
fn a_map_that_names_a_kind_refuses_every_other_kind() {
    let (mut system, mut user) = system();
    let display = Display {
        base: 0x8000_0000,
        size: 0x30_0000,
        width: 1024,
        height: 768,
        stride: 1024,
        format: 2,
    };
    let registers = Object::Registers {
        base: 0xfebf_0000,
        size: 0x4000,
    };
    let memory = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let handles = [
        (
            system
                .grant(A, Object::Display(display), Rights::MAP)
                .unwrap(),
            map::DISPLAY,
        ),
        (
            system.grant(A, registers, Rights::MAP).unwrap(),
            map::REGISTERS,
        ),
        (
            system.grant(A, Object::Dma, Rights::MAP).unwrap(),
            map::DMA_WITHIN,
        ),
        (memory, map::MEMORY),
    ];
    let unnamed = [handles[2].0, 0x5000, 0x3000, map::ANY];
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, unnamed),
        Error::WrongObject.code()
    );
    let kinds = [
        map::DISPLAY,
        map::REGISTERS,
        3,
        map::MEMORY,
        map::LENT,
        map::SEALED,
        7,
        map::DMA_WITHIN,
        u64::MAX,
    ];
    let options = [32, PAGE, 0, 0].map(u64::to_le_bytes).concat();
    user.memory.insert(0x5000, options);
    for (handle, own) in handles {
        let also = |kind| matches!((own, kind), (map::MEMORY, map::LENT | map::SEALED));
        for kind in kinds.into_iter().filter(|&kind| kind != own && !also(kind)) {
            assert_eq!(
                call(
                    &mut system,
                    &mut user,
                    A,
                    call::MAP,
                    [handle, 0x5000, 0x3000, kind]
                ),
                Error::WrongObject.code(),
                "handle of kind {own} mapped as {kind}"
            );
        }
        let arguments = match own {
            map::DISPLAY => [handle, 0, 0, own],
            map::DMA_WITHIN => [handle, 0x5000, 0x3000, own],
            _ => [handle, 0, 0x3000, own],
        };
        let mapped = call(&mut system, &mut user, A, call::MAP, arguments);
        assert!(Error::decode(mapped).is_ok(), "handle of kind {own}");
    }
}
