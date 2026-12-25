use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use core::cell::{Cell, RefCell};

use super::*;

const MINE: [u8; MODULUS] = [0xab; MODULUS];
const OTHER: [u8; MODULUS] = [0xcd; MODULUS];
const STAGING_KEY: &[u8] = &[7; 64];
/// Noon of the first of June 2027, and of the day after.
const TODAY: u64 = 20_270_601_120_000;
const TOMORROW: u64 = 20_270_602_120_000;
const LEN: usize = 1 << 20;
const PCR_4: [u8; 32] = [4; 32];
/// Each byte of the hash of the driver the firmware ran from a card, which
/// only `db` allows.
const CARD_ROM: u8 = 6;

/// What fails on the staging partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Broken {
    #[default]
    Nothing,
    Size,
    Read,
    /// The write with this many before it.
    Write(usize),
    /// The flush with this many before it.
    Flush(usize),
}

struct Machine {
    secure_boot: Option<u64>,
    time: Option<u64>,
    loader: Vec<u8>,
    log: Vec<u8>,
    staging: RefCell<Vec<u8>>,
    broken: Broken,
    writes: Cell<usize>,
    flushes: Cell<usize>,
    lines: RefCell<Vec<String>>,
}

impl Machine {
    /// A boot with Secure Boot off of the loader the log measured, and
    /// nothing staged.
    fn new() -> Self {
        let loader = loader();
        Self {
            secure_boot: Some(0),
            time: Some(TODAY),
            log: log_of(&adkos_secure_boot::authenticode_sha256(&loader).unwrap()),
            loader,
            staging: RefCell::new(alloc::vec![0; LEN]),
            broken: Broken::Nothing,
            writes: Cell::new(0),
            flushes: Cell::new(0),
            lines: RefCell::default(),
        }
    }

    /// The boot after [`Machine::new`]'s staged the key, which now runs
    /// under it.
    fn enrolled() -> (Self, Kept) {
        let (mut machine, files) = (Self::new(), Kept::default());
        machine.stage(&files, MINE);
        machine.said("staged generation=0");
        machine.secure_boot = Some(1);
        machine.lines.borrow_mut().clear();
        (machine, files)
    }

    fn stage(&self, files: &Kept, modulus: [u8; MODULUS]) {
        certify_and_stage(true, self, files, Ok(Key::new(modulus)), Some(STAGING_KEY));
    }

    /// Checks that the last line it said ends in `end`.
    fn said(&self, end: &str) {
        let lines = self.lines.borrow();
        let last = lines.last().unwrap();
        assert!(last.ends_with(end), "{last:?} does not end in {end:?}");
    }

    fn under_staged_keys(&self, tpm: &mut Pcrs, staging_key: Option<&[u8]>) -> bool {
        let recorded = adkos_tpm::boot_record(Hash::Sha256, &PCR_4, &[9; 32]);
        under_staged_keys(self, tpm, Some(&recorded), &name(&MINE), staging_key)
    }
}

impl System for Machine {
    fn clock(&self) -> u64 {
        unreachable!("no wait is measured")
    }

    fn channel(&self) -> Option<(u64, u64)> {
        unreachable!("no session is opened")
    }

    fn release(&self, _: u64) {}

    /// As short as the console's lines are.
    fn say(&self, line: core::fmt::Arguments<'_>) {
        let mut text = Text::<96>::new();
        text.add(line);
        self.report(core::str::from_utf8(text.as_bytes()).unwrap());
    }
}

impl Boot for Machine {
    fn secure_boot(&self) -> Option<u64> {
        self.secure_boot
    }

    fn time(&self) -> Option<u64> {
        self.time
    }

    fn loader(&self) -> Result<Vec<u8>, Failure> {
        Ok(self.loader.clone())
    }

    fn event_log(&self) -> Result<Vec<u8>, Failure> {
        Ok(self.log.clone())
    }

    fn sectors(&self) -> Option<u64> {
        let sectors = self.staging.borrow().len() / block::SECTOR;
        (self.broken != Broken::Size).then_some(sectors as u64)
    }

    fn read(&self, sector: u64, data: &mut [u8]) -> bool {
        let staging = self.staging.borrow();
        let Some(held) = staging[at(sector)..].get(..data.len()) else {
            return false;
        };
        data.copy_from_slice(held);
        self.broken != Broken::Read
    }

    fn write(&self, sector: u64, data: &[u8]) -> bool {
        if self.broken == Broken::Write(count(&self.writes)) {
            return false;
        }
        let from = at(sector);
        self.staging.borrow_mut()[from..][..data.len()].copy_from_slice(data);
        true
    }

    fn flush(&self) -> bool {
        self.broken != Broken::Flush(count(&self.flushes))
    }

    fn report(&self, text: &str) {
        self.lines.borrow_mut().push(text.to_string());
    }
}

/// Where `sector` starts in the staging partition.
fn at(sector: u64) -> usize {
    usize::try_from(sector)
        .unwrap()
        .saturating_mul(block::SECTOR)
}

/// How many `calls` came before this one.
fn count(calls: &Cell<usize>) -> usize {
    calls.replace(calls.get().saturating_add(1))
}

/// The files of the open volume.
#[derive(Default)]
struct Kept(RefCell<BTreeMap<String, Vec<u8>>>);

impl Kept {
    /// Whether the certificate kept is the one of the key with `modulus`.
    fn certifies(&self, modulus: [u8; MODULUS]) -> bool {
        self.read(SIGNING_CERTIFICATE).is_ok_and(|kept| {
            SecureBootKey::new(modulus)
                .certificate_signature(&kept)
                .is_some()
        })
    }
}

impl Store for Kept {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        self.0.borrow().get(path).cloned().ok_or("not found")
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        self.0.borrow_mut().insert(path.to_string(), data.to_vec());
        Ok(())
    }
}

struct Key {
    modulus: Result<[u8; MODULUS], Failure>,
    /// The signatures it still makes.
    signs: usize,
}

impl Key {
    const fn new(modulus: [u8; MODULUS]) -> Self {
        Self {
            modulus: Ok(modulus),
            signs: usize::MAX,
        }
    }
}

impl OwnKey for Key {
    fn modulus(&mut self) -> Result<[u8; MODULUS], Failure> {
        self.modulus
    }

    fn sign(&mut self, digest: &[u8; 32]) -> Result<[u8; MODULUS], Failure> {
        self.signs = self.signs.checked_sub(1).ok_or("refused")?;
        Ok([digest[0]; MODULUS])
    }
}

/// The PCRs of a boot under the key `enrolled`, and the `db` and `KEK` it was
/// asked about.
struct Pcrs {
    loader: Result<Vec<u8>, Failure>,
    enrolled: Result<&'static [u8; MODULUS], Failure>,
    asked: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Pcrs {
    fn under(enrolled: Result<&'static [u8; MODULUS], Failure>) -> Self {
        Self {
            loader: Ok(PCR_4.to_vec()),
            enrolled,
            asked: Vec::new(),
        }
    }
}

impl Measured for Pcrs {
    fn loader_pcr(&mut self, hash: Hash) -> Result<Vec<u8>, Failure> {
        assert_eq!(hash, Hash::Sha256);
        self.loader.clone()
    }

    fn enrolled_key(
        &mut self,
        staged: &measured::StagedKeys<'_>,
    ) -> Result<[u8; MODULUS], Failure> {
        let staged = (staged.database.to_vec(), staged.exchange_key.to_vec());
        self.asked.push(staged);
        self.enrolled.copied()
    }
}

/// The smallest PE32+ image a certificate table can go into.
fn loader() -> Vec<u8> {
    const OPTIONAL: usize = 0x58;
    let mut image = alloc::vec![0; 0x200];
    let mut put = |at: usize, bytes: &[u8]| image[at..][..bytes.len()].copy_from_slice(bytes);
    put(0, b"MZ");
    put(0x3c, &[0x40]);
    put(0x40, b"PE\0\0");
    put(0x46, &[1]);
    put(0x54, &[240]);
    put(OPTIONAL, &[0x0b, 2]);
    put(OPTIONAL + 60, &[0, 2]);
    put(OPTIONAL + 108, &[16]);
    put(OPTIONAL + 240 + 16, &[0x40]);
    put(OPTIONAL + 240 + 20, &[0, 2]);
    image.extend([0x55; 0x40]);
    image
}

/// An event log where the firmware ran a driver from a card and then the
/// image with this `hash`.
fn log_of(hash: &[u8; 32]) -> Vec<u8> {
    const DRIVER: [u32; 2] = [2, 0x8000_0004];
    const APPLICATION: [u32; 2] = [4, 0x8000_0003];
    let mut log = alloc::vec![0; 28];
    log.extend([2, 0, 0, 0, 7, 7]);
    let mut path = alloc::vec![0; 24];
    path.extend(16_u64.to_le_bytes());
    path.extend([1, 1, 6, 0, 0, 0, 4, 8, 6, 0, 0, 0, 0x7f, 0xff, 4, 0]);
    for (event, hash, data) in [
        (DRIVER, &[CARD_ROM; 32], &path[..]),
        (APPLICATION, hash, &[]),
    ] {
        for number in event.into_iter().chain([1]) {
            log.extend(number.to_le_bytes());
        }
        log.extend([0x0b, 0]);
        log.extend(hash);
        log.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
        log.extend(data);
    }
    log
}

/// The name a TPM gives the Secure Boot key with this `modulus`.
fn name(modulus: &[u8; MODULUS]) -> Vec<u8> {
    const TEMPLATE: [u8; 22] = [
        0, 1, 0, 0x0b, 0, 4, 4, 0x72, 0, 0, 0, 0x10, 0, 0x14, 0, 0x0b, 8, 0, 0, 0, 0, 0,
    ];
    let public = [&TEMPLATE[..], &[1, 0], modulus].concat();
    let name = [&[0, 0x0b][..], &adkos_crypto::sha256(&public)].concat();
    assert!(adkos_tpm::names_signing_key(&name, modulus));
    name
}

#[test]
fn the_key_is_certified_once_and_staged_for_the_day() {
    let (mut machine, files) = (Machine::new(), Kept::default());
    machine.stage(&files, MINE);
    let first = "users secure boot key ".len();
    let certified = machine.lines.borrow()[0].clone();
    assert!(certified.ends_with(" certified"));
    assert_eq!(certified[first..].find(' '), Some(16));
    machine.said("users secure boot staged generation=0");
    assert!(files.certifies(MINE));

    let (certificate, writes) = (files.read(SIGNING_CERTIFICATE), machine.writes.get());
    machine.time = Some(TODAY + 115_959);
    machine.stage(&files, MINE);
    machine.said("generation=0");
    assert_eq!(files.read(SIGNING_CERTIFICATE), certificate);
    assert_eq!(machine.writes.get(), writes);

    machine.time = Some(TOMORROW);
    machine.stage(&files, MINE);
    machine.said("generation=1");

    let writes = machine.writes.get();
    for earlier in [Some(TODAY), None] {
        machine.time = earlier;
        machine.stage(&files, MINE);
        machine.said("generation=1");
        assert_eq!(machine.writes.get(), writes);
    }
    machine.stage(&files, OTHER);
    machine.said("generation=2");
    assert!(files.certifies(OTHER));
}

#[test]
fn what_another_key_staged_is_passed_over() {
    let (mut machine, files) = (Machine::new(), Kept::default());
    let forged = Some(&[8; 64][..]);
    for time in [TODAY, TOMORROW] {
        machine.time = Some(time);
        certify_and_stage(true, &machine, &files, Ok(Key::new(MINE)), forged);
    }
    machine.said("generation=1");
    machine.time = Some(TODAY);
    machine.stage(&files, MINE);
    machine.said("generation=0");
    let (_, time) = staged_time(&machine, STAGING_KEY).unwrap();
    assert_eq!(time, Time::of_enrolment(Some(TODAY), None));
}

#[test]
fn a_boot_the_tpm_kept_the_secret_from_does_not_use_the_key() {
    let (machine, files) = (Machine::new(), Kept::default());
    let key = Ok(Key::new(MINE));
    certify_and_stage(false, &machine, &files, key, Some(STAGING_KEY));
    assert!(machine.lines.borrow().is_empty());
    assert!(!files.certifies(MINE));
    assert_eq!(machine.writes.get(), 0);
}

#[test]
fn what_is_staged_is_flushed_before_the_header_that_names_it() {
    let staged = Machine::new();
    staged.stage(&Kept::default(), MINE);
    assert_eq!((staged.writes.get(), staged.flushes.get()), (5, 2));
    for broken in [
        Broken::Write(0),
        Broken::Write(3),
        Broken::Flush(0),
        Broken::Write(4),
        Broken::Flush(1),
    ] {
        let mut machine = Machine::new();
        machine.broken = broken;
        machine.stage(&Kept::default(), MINE);
        machine.said("not staged reason=staging unwritable");
        let named = open_staging(&machine)
            .is_ok_and(|(len, [first, second])| staging::newest([&first, &second], len).is_some());
        assert_eq!(named, broken == Broken::Flush(1), "{broken:?}");
    }
}

#[test]
fn nothing_is_staged_without_all_it_takes() {
    let refused = |change: fn(&mut Machine), reason: &str| {
        let (mut machine, files) = (Machine::new(), Kept::default());
        change(&mut machine);
        machine.stage(&files, MINE);
        machine.said(reason);
        assert_eq!(machine.writes.get(), 0, "{reason}");
        assert!(files.certifies(MINE), "{reason}");
    };
    refused(
        |machine| machine.secure_boot = Some(1),
        "secure boot not off",
    );
    refused(|machine| machine.secure_boot = None, "secure boot not off");
    refused(
        |machine| machine.log = log_of(&[3; 32]),
        "not the one measured",
    );
    refused(|machine| machine.broken = Broken::Size, "no staging");
    refused(
        |machine| machine.broken = Broken::Read,
        "staging unreadable",
    );
    refused(
        |machine| machine.staging.borrow_mut().truncate(16 * block::SECTOR),
        "staging refused",
    );
    let (machine, files) = (Machine::new(), Kept::default());
    certify_and_stage(true, &machine, &files, Ok(Key::new(MINE)), None);
    machine.said("no staging key");
    assert_eq!(machine.writes.get(), 0);
}

#[test]
fn a_key_that_cannot_be_used_is_neither_certified_nor_staged() {
    let refusing = |signs| Key {
        signs,
        ..Key::new(MINE)
    };
    let gone = Key {
        modulus: Err("gone"),
        ..Key::new(MINE)
    };
    for (key, reason) in [
        (Err("no writer"), "key unavailable reason=no writer"),
        (Ok(gone), "key unavailable reason=gone"),
        (Ok(refusing(0)), "key unavailable reason=refused"),
        (Ok(refusing(1)), "not staged reason=refused"),
    ] {
        let machine = Machine::new();
        certify_and_stage(true, &machine, &Kept::default(), key, Some(STAGING_KEY));
        machine.said(reason);
        assert_eq!(machine.writes.get(), 0);
    }
}

#[test]
fn a_boot_is_told_whose_keys_it_runs_under() {
    let (mut machine, _) = Machine::enrolled();
    let mine = name(&MINE);
    let told = |machine: &Machine, enrolled, writer, staging_key, line: &str| {
        warn(
            machine,
            Some(&mut Pcrs::under(enrolled)),
            writer,
            staging_key,
        );
        machine.said(line);
    };
    let key = Some(STAGING_KEY);
    told(
        &machine,
        Ok(&MINE),
        Ok(&mine),
        key,
        "secure boot on own key",
    );
    told(
        &machine,
        Ok(&OTHER),
        Ok(&mine),
        key,
        "key of an earlier tpm",
    );
    told(
        &machine,
        Err(OTHER_KEYS),
        Ok(&mine),
        key,
        OTHER_KEYS_WARNING,
    );
    let unproven = Err("event log unproven");
    told(
        &machine,
        unproven,
        Ok(&mine),
        key,
        "secure boot unverified reason=event log unproven",
    );
    told(&machine, Ok(&MINE), Err("no writer"), key, "no writer");
    told(&machine, Ok(&MINE), Ok(&mine), None, "no staging key");
    let forged = Some(&[8; 64][..]);
    told(&machine, Ok(&MINE), Ok(&mine), forged, "staging forged");
    warn::<Pcrs>(&machine, None, Ok(&mine), key);
    machine.said("secure boot unverified reason=no tpm");
    for off in [Some(0), None] {
        machine.secure_boot = off;
        told(&machine, Ok(&MINE), Ok(&mine), key, SECURE_BOOT_OFF_WARNING);
    }
}

#[test]
fn a_boot_after_enrolment_runs_under_what_was_staged() {
    let (mut machine, _) = Machine::enrolled();
    let mut tpm = Pcrs::under(Ok(&MINE));
    assert!(machine.under_staged_keys(&mut tpm, Some(STAGING_KEY)));
    assert!(machine.under_staged_keys(&mut tpm, None));
    let rom = [CARD_ROM; 32];
    for (database, exchange_key) in &tpm.asked {
        assert!(database.ends_with(&rom));
        assert!(!exchange_key.ends_with(&rom));
        for list in [database, exchange_key] {
            assert!(list.windows(MODULUS).any(|bytes| bytes == MINE));
        }
    }

    assert!(!machine.under_staged_keys(&mut tpm, Some(&[8; 64])));
    for enrolled in [Ok(&OTHER), Err(OTHER_KEYS)] {
        assert!(!machine.under_staged_keys(&mut Pcrs::under(enrolled), None));
    }
    for loader in [Ok([5; 32].to_vec()), Err("pcr read")] {
        let mut tpm = Pcrs {
            loader,
            ..Pcrs::under(Ok(&MINE))
        };
        assert!(!machine.under_staged_keys(&mut tpm, None));
    }
    let writer = name(&MINE);
    assert!(!under_staged_keys(&machine, &mut tpm, None, &writer, None));
    for off in [Some(0), None] {
        machine.secure_boot = off;
        assert!(!machine.under_staged_keys(&mut tpm, None));
    }
}

#[test]
fn a_staged_payload_that_changed_enrols_nothing() {
    let (machine, _) = Machine::enrolled();
    let (_, [first, second]) = open_staging(&machine).unwrap();
    let header = staging::newest([&first, &second], LEN as u64).unwrap();
    let entry = header.entry(staging::Kind::KeyExchangeKey).unwrap();
    let largest = adkos_bootinfo::MAX_EVENT_LOG;
    for (len, reason) in [
        (largest, "staging unreadable"),
        (largest + 1, "staging too large"),
    ] {
        let len = u32::try_from(len).unwrap();
        let entry = staging::Entry {
            len,
            ..entry.clone()
        };
        assert_eq!(read_payload(&machine, &entry), Err(reason));
    }

    let last = usize::try_from(entry.offset).unwrap() + usize::try_from(entry.len).unwrap() - 1;
    machine.staging.borrow_mut()[last] ^= 1;
    assert_eq!(staged_keys(&machine, None), Err("staging damaged"));
    assert!(!machine.under_staged_keys(&mut Pcrs::under(Ok(&MINE)), None));
    let nothing = Machine::new();
    assert_eq!(staged_keys(&nothing, None), Err("nothing staged"));
}
