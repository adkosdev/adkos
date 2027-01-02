extern crate std;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::vec;
use std::vec::Vec;

use adkos_bytes::le;

use super::tests::{unread_match, waiters_match};
use super::*;

/// The system as host tests build it, on standard mutexes.
type System = super::System<crate::lock::host::Host>;

const ROUNDS: usize = if cfg!(miri) { 300 } else { 200_000 };
const LARGEST_READ: usize = 1 << 20;

const QUEUE_AT: u64 = 0x6000_0000;
const QUEUE_BYTES: usize = queue::WORDS * 8;

/// The address of word `word` of the call queue.
fn queue_address(word: u64) -> u64 {
    word.saturating_mul(8).saturating_add(QUEUE_AT)
}

/// A CPU whose `RDSEED` delivers only on some calls and whose counter is
/// stuck, so `entropy` both blocks and returns.
struct Cpu {
    delivers: bool,
}

impl crate::random::Sources for Cpu {
    fn seed(&mut self) -> Option<u64> {
        self.delivers.then_some(7)
    }

    fn random(&mut self) -> Option<u64> {
        None
    }

    fn jitter(&mut self) -> u64 {
        0
    }
}

struct Machine {
    calls: CallQueue,
    queue: Vec<u8>,
    now: u64,
    /// The words at [`REGISTRATION_AT`].
    registration: [u64; 5],
}

impl Machine {
    /// Enters the kernel as process `id`.
    fn enter(&mut self, system: &mut System, id: u32, number: u64, arguments: [u64; 4]) -> Outcome {
        let mut calls = self.calls;
        let outcome = calls.enter(self, number, arguments, |machine, number, arguments| {
            system.run(id, machine, number, arguments)
        });
        self.calls = calls;
        outcome
    }

    fn page(&mut self, address: u64, len: usize) -> Option<&mut [u8]> {
        let start = usize::try_from(address.checked_sub(QUEUE_AT)?).ok()?;
        self.queue.get_mut(start..start.checked_add(len)?)
    }

    fn store(&mut self, word: u64, value: u64) {
        if let Some(bytes) = self.page(queue_address(word), 8) {
            bytes.copy_from_slice(&value.to_le_bytes());
        }
    }

    /// Submits with reserved word `word` of the header set, which must be
    /// refused.
    fn submit_reserved(&mut self, system: &mut System, caller: u32, word: u64) {
        self.store(word, 1);
        let refused = self.enter(system, caller, call::SUBMIT, [0; 4]);
        assert_eq!(refused, Outcome::Return(Error::BadCall.code()));
        self.store(word, 0);
    }

    /// Chooses what [`REGISTRATION_AT`] asks for, most often of a handle
    /// `caller` holds.
    fn watch_any(&mut self, random: &mut Random, system: &System, caller: u32) {
        let handle = random.pick(&VALUES);
        self.registration = [
            40,
            perhaps_held(random, system, caller, handle),
            random.next(),
            random.pick(&[1, 2, 3]),
            random.next() % 2,
        ];
    }

    fn load(&mut self, word: u64) -> u64 {
        self.page(queue_address(word), 8)
            .map_or(0, |bytes| le::u64(bytes.try_into().unwrap_or_default()))
    }
}

/// Where a caller's memory holds what the round asks a wait set to watch.
const REGISTRATION_AT: u64 = 0x4000;

/// Where a caller's memory holds valid `DmaOptions`.
const DMA_OPTIONS_AT: u64 = 0x3000;

impl UserAccess for Machine {
    const USER_END: u64 = (1 << 47) - 4096;
    fn own_calls(&self) -> Range<u64> {
        call::PORT_IN..call::PORT_OUT + 1
    }
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        if let Some(bytes) = self.page(address, len) {
            return Some(bytes.to_vec());
        }
        if address == DMA_OPTIONS_AT {
            let words = [32, 1, 32, 0].map(u64::to_le_bytes);
            return words.as_flattened().get(..len).map(<[u8]>::to_vec);
        }
        if address == REGISTRATION_AT {
            let words = self.registration.map(u64::to_le_bytes);
            return words.as_flattened().get(..len).map(<[u8]>::to_vec);
        }
        (address >= 0x1000 && len <= LARGEST_READ).then(|| vec![0x5a; len])
    }
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        if let Some(page) = self.page(address, bytes.len()) {
            page.copy_from_slice(bytes);
        }
        address >= 0x1000
    }
    fn console(&mut self, _: u32, _: &[u8]) {}
    fn log(&mut self, offset: u64, len: usize) -> Vec<u8> {
        crate::window(&[b'l'; 64], offset, len).to_vec()
    }
    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64> {
        (size > 0).then_some(physical)
    }
    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64> {
        (size > 0).then_some(physical)
    }
    fn port_in(&mut self, _: GrantedPort) -> u32 {
        0
    }
    fn port_out(&mut self, _: GrantedPort, _: u32) {}
    fn map_memory(&mut self, pages: u64, _: u64, _: Option<Pci>) -> Result<(u64, u64), bool> {
        Ok((0x7000_0000, pages << 12))
    }
    fn unmap_heap(&mut self, _: u64, _: u64) -> bool {
        true
    }
    fn reserve_shared(&mut self, _: u64, _: u64) -> bool {
        true
    }
    fn release_shared(&mut self, _: u64, _: u64) -> bool {
        true
    }
    fn held(&mut self) -> u64 {
        0
    }
    fn tables(&mut self) -> u64 {
        0
    }
    fn blocked_dma(&mut self, _: Pci) -> Result<Option<u64>, Error> {
        Ok(Some(0x8_0000))
    }
    fn device_config(&mut self, device: Pci) -> [u8; CONFIG_BYTES] {
        [device.device; CONFIG_BYTES]
    }
    fn write_frame(&mut self, _: u64, _: u64, _: &[u8]) {}
    fn map_heap(&mut self, _: u64, _: Option<u64>) -> Option<u64> {
        Some(0x9000_0000)
    }
    fn audit(&mut self, _: fmt::Arguments<'_>) {}
    fn stats(&mut self) -> Stats {
        Stats {
            free_kib: 1 << 20,
            available: 1 << 18,
            ticks: 1,
            usage: (1, 1),
            cpus: 1,
            wakes: 7,
        }
    }
    fn clock(&mut self) -> u64 {
        self.now = self.now.saturating_add(1);
        self.now
    }
    fn entropy(&mut self, pool: &mut crate::random::Pool) {
        pool.harvest(&mut Cpu {
            delivers: self.now.is_multiple_of(2),
        });
    }
    fn interrupted(&mut self, _: u32) -> bool {
        true
    }
    fn share(&mut self, pages: u64) -> Option<Vec<u64>> {
        Some((0..pages).map(|page| page << 12).collect())
    }
    fn map_shared(&mut self, _: &[u64], _: bool) -> Option<u64> {
        Some(0x5000_0000)
    }
    fn start(&mut self, _: u32, _: Image, _: u64) -> bool {
        true
    }
}

pub(super) struct Random(pub(super) u64);

impl Random {
    pub(super) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub(super) fn pick<T: Copy>(&mut self, values: &[T]) -> T {
        values[usize::try_from(self.next().checked_rem(values.len() as u64).unwrap()).unwrap()]
    }
}

/// The number of a call, or a retired one.
fn any_call(random: &mut Random) -> u64 {
    match random.next() % (CALLS + 2) {
        number @ 0..CALLS => number,
        number => call::PORT_IN | number & 1,
    }
}

/// Zeroes the argument words call `number` does not read, in seven rounds of
/// eight, so the calls are reached past the check that refuses them, and in
/// most of those the second of `MAP` and `READ`, which few objects read.
fn mostly_spare_zero(random: &mut Random, number: u64, mut arguments: [u64; 4]) -> [u64; 4] {
    if !random.next().is_multiple_of(8) {
        for word in arguments.iter_mut().skip(call::arguments(number)) {
            *word = 0;
        }
        if matches!(number, call::MAP | call::READ) && !random.next().is_multiple_of(4) {
            arguments[1] = 0;
        }
    }
    arguments
}

/// `value`, or in every other round the handle now in the slot it numbers,
/// if any: a slot used before gives handles that no fixed value names.
fn perhaps_held(random: &mut Random, system: &System, caller: u32, value: u64) -> u64 {
    if random.next().is_multiple_of(2) {
        return value;
    }
    system
        .processes
        .get(caller)
        .and_then(|process| process.handles.with(|handles| handles.in_slot(value)))
        .unwrap_or(value)
}

const VALUES: [u64; 24] = [
    0,
    1,
    2,
    3,
    4,
    5,
    6,
    NO_HANDLE,
    u64::MAX,
    0x1000,
    0x2000,
    DMA_OPTIONS_AT,
    REGISTRATION_AT,
    0xffff_8000_0000_0000,
    8,
    64,
    4096,
    4097,
    1 << 20,
    1 << 40,
    0x9000_0000,
    Machine::USER_END,
    message::word(8, 1),
    message::word(64, MAX_MESSAGE_HANDLES),
];

/// The rounds the fuzzer is timed over. A round is one random call and
/// takes microseconds, even under a sanitizer, so a step of rounds takes
/// well under a second.
const STEP_ROUNDS: usize = 1_000;

/// How many times its fastest step a step of rounds may take, and the time
/// it may take in any case. A change that drops a bound can turn one of the
/// fuzzer's huge counts into a loop that never ends, or let state pile up
/// until every round is slower than the last; this turns both into a failure
/// that names the fuzzer instead of a test that never returns. The limit is
/// on the pace, not on the whole run, so after the first step a slow build
/// (a sanitizer, coverage, a slow runner) never trips it.
const SLOWDOWN: u32 = 20;
const STEP_FLOOR: Duration = Duration::from_secs(2);

/// The time the first step may take: there is no fastest step to compare it
/// with yet, and the loop that never ends may be in the first rounds.
const FIRST_STEP: Duration = Duration::from_secs(30);

/// How long the step under way may take, given the fastest one so far.
fn step_limit(fastest: Option<Duration>, first_step: Duration) -> Duration {
    fastest.map_or(first_step, |fastest| {
        fastest.saturating_mul(SLOWDOWN).max(STEP_FLOOR)
    })
}

/// Runs `work` under [`paced`] with [`FIRST_STEP`] for its first step. Miri,
/// which runs the fuzzer shrunk and far slower, runs `work` directly.
fn finishes_rounds(work: fn(&AtomicUsize)) {
    if cfg!(miri) {
        return work(&AtomicUsize::new(0));
    }
    paced(work, FIRST_STEP);
}

/// Runs `work`, which counts each round it finishes in the counter it is
/// given, and fails if a step of [`STEP_ROUNDS`] takes longer than
/// [`step_limit`] allows; a thread left looping ends with the test process.
fn paced(work: fn(&AtomicUsize), first_step: Duration) {
    let rounds = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&rounds);
    let worker = std::thread::spawn(move || work(&counted));
    let (mut seen, mut since) = (0_usize, Instant::now());
    let mut fastest: Option<Duration> = None;
    while !worker.is_finished() {
        let now = rounds.load(Ordering::Relaxed);
        if now >= seen.saturating_add(STEP_ROUNDS) {
            let took = since.elapsed();
            fastest = Some(fastest.map_or(took, |fastest| fastest.min(took)));
            (seen, since) = (now, Instant::now());
        }
        let limit = step_limit(fastest, first_step);
        assert!(
            since.elapsed() < limit,
            "the fuzzer took over {limit:?} for {STEP_ROUNDS} rounds after round {seen}, its fastest took {fastest:?}: a loop that never ends or a state that keeps growing"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    if let Err(panic) = worker.join() {
        std::panic::resume_unwind(panic);
    }
}

#[test]
fn the_first_step_has_a_limit_of_its_own_and_later_ones_follow_the_fastest() {
    let second = Duration::from_secs(1);
    assert_eq!(step_limit(None, FIRST_STEP), FIRST_STEP);
    assert_eq!(step_limit(Some(second / 1000), FIRST_STEP), STEP_FLOOR);
    assert_eq!(step_limit(Some(second), FIRST_STEP), second * SLOWDOWN);
}

#[test]
#[cfg_attr(miri, ignore = "leaves a thread running, which Miri reports")]
#[should_panic(expected = "took over 200ms for 1000 rounds after round 0")]
fn a_loop_that_never_ends_in_the_first_rounds_is_cut() {
    let stuck_in_its_first_step = |_: &AtomicUsize| {
        loop {
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    paced(stuck_in_its_first_step, Duration::from_millis(200));
}

/// The objects the first fuzzed process holds besides its console and channel.
const GRANTED: [Object; 8] = [
    Object::Launcher,
    Object::Namespace,
    Object::Dma,
    Object::Record(Record::BootLog),
    Object::Record(Record::EventLog),
    Object::Record(Record::Loader),
    Object::Record(Record::Config),
    Object::Interrupt { number: 50 },
];

const QUOTA: Quota = Quota {
    pages: UNBOUNDED,
    handles: 256,
    messages: 64,
    programs: 16,
};

#[test]
fn random_system_calls_never_panic_or_leak() {
    finishes_rounds(|rounds| {
        let (a, b) = (7, 8);
        let mut system = System::new();
        system.programs(&[], None);
        for id in [a, b] {
            system.create(id, QUOTA);
            system.grant(id, Object::Console, Rights::ALL);
        }
        system.keep_secure_boot(None, b"tcg events", b"MZ loader");
        let [one, other] = system.channel();
        system.grant(a, one, Rights::ALL);
        system.grant(b, other, Rights::ALL);
        for object in GRANTED {
            system.grant(a, object, Rights::ALL);
        }
        let device = Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x1b36,
            id: 0x000d,
            class: 0x0c03,
        };
        system.supervise(a, Some(device), 0);
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        let mut machine = Machine {
            calls: CallQueue::default(),
            queue: vec![0; QUEUE_BYTES],
            now: 0,
            registration: [40, 0, 0, 1, 0],
        };
        for id in [a, b] {
            let placed = machine.enter(&mut system, id, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
            assert_eq!(placed, Outcome::Return(0));
        }
        for _ in 0..ROUNDS {
            rounds.fetch_add(1, Ordering::Relaxed);
            let caller = random.pick(&[a, b]);
            let mut argument = || {
                if random.next().is_multiple_of(4) {
                    random.next()
                } else {
                    random.pick(&VALUES)
                }
            };
            let arguments = [(); 4]
                .map(|()| argument())
                .map(|value| perhaps_held(&mut random, &system, caller, value));
            machine.watch_any(&mut random, &system, caller);
            match random.next() % 32 {
                0 => {
                    let number = any_call(&mut random);
                    let arguments = mostly_spare_zero(&mut random, number, arguments);
                    if let Outcome::Return(result) =
                        machine.enter(&mut system, caller, number, arguments)
                    {
                        assert_ne!(Error::decode(result), Err(Error::Unknown), "call {number}");
                    }
                    let _ = machine.enter(&mut system, caller, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
                }
                1 => machine.store(random.next() % 4, random.pick(&VALUES)),
                2 => machine.submit_reserved(&mut system, caller, 4 + random.next() % 4),
                _ => {
                    let head = machine.load(0);
                    for step in 0..=random.next() % 4 {
                        let at = head.wrapping_add(step) % queue::SLOTS;
                        let entry = queue::SUBMISSIONS + at * queue::ENTRY_WORDS as u64;
                        machine.store(entry, step);
                        let number = any_call(&mut random);
                        machine.store(entry + 1, number);
                        let arguments = [(); 4].map(|()| {
                            let value = random.pick(&VALUES);
                            perhaps_held(&mut random, &system, caller, value)
                        });
                        let arguments = mostly_spare_zero(&mut random, number, arguments);
                        for (offset, value) in (2..).zip(arguments) {
                            machine.store(entry + offset, value);
                        }
                        machine.store(0, head.wrapping_add(step + 1));
                    }
                    let _ = machine.enter(&mut system, caller, call::SUBMIT, [0; 4]);
                    let given = machine.load(2);
                    machine.store(3, given);
                }
            }
            assert!(waiters_match(&system) && unread_match(&system));
            assert!(system.wait_sets_agree());
        }
        let ids: Vec<u32> = system.processes.keys().collect();
        for id in ids {
            system.finish(id, crate::UserRun::default());
        }
        assert_eq!(system.live(), (0, 0));
        assert!(system.memories.iter().all(Option::is_none));
        assert!(system.wait_sets.iter().all(Option::is_none));
        assert!(system.interrupts.is_empty());
    });
}
