//! Programs a verifier vouches for: only from sealed memory, only with the
//! hash the kernel computes, and told from the project's for good.

use super::launch::MAX_ENDORSED_IMAGE;
use super::*;
use adkos_abi::endorsed;

const IMAGE: &[u8] = b"an image of a third party";
const OPTIONS: u64 = 0x2400;
const TOLD: u64 = 0x3000;
const LISTED: u64 = 0x2600;

struct Verifier {
    system: System,
    user: User,
    endorser: u64,
    memory: u64,
}

impl Verifier {
    /// `A` with the endorser and sealed memory of `pages` that holds `bytes`.
    fn with(pages: u64, bytes: &[u8]) -> Self {
        let (mut system, mut user) = connected();
        let endorser = system.grant(A, Object::Endorser, Rights::ALL).unwrap();
        let size = [pages.saturating_mul(PAGE), 0, 0, 0];
        let memory = call(&mut system, &mut user, A, call::SHARE, size);
        for (piece, at) in bytes.chunks(MAX_MESSAGE).zip((0..).step_by(MAX_MESSAGE)) {
            user.memory.insert(0x2000, piece.to_vec());
            let filled = [memory, 0x2000, piece.len() as u64, at];
            let written = call(&mut system, &mut user, A, call::FILL, filled);
            assert_eq!(written, piece.len() as u64);
        }
        let options = Launch::default().encode().to_vec();
        user.memory.insert(OPTIONS, options);
        let mut verifier = Self {
            system,
            user,
            endorser,
            memory,
        };
        assert_eq!(verifier.call(call::SEAL, [memory, 0, 0, 0]), 0);
        verifier
    }

    fn call(&mut self, number: u64, arguments: [u64; 4]) -> u64 {
        call(&mut self.system, &mut self.user, A, number, arguments)
    }

    fn endorse(&mut self, len: u64) -> u64 {
        let arguments = [self.endorser, self.memory, len, OPTIONS];
        let result = self.call(call::ENDORSE, arguments);
        assert!(self.system.processes[A].mapped.is_empty(), "nothing stays");
        result
    }

    /// What `DESCRIBE` tells of the process a launch `started`.
    fn told(&mut self, started: u64) -> Vec<u8> {
        let process = started & u64::from(u32::MAX);
        let describe = [process, TOLD, endorsed::BYTES as u64, 0];
        assert_eq!(self.call(call::DESCRIBE, describe), describe[2]);
        self.user.memory[&TOLD].clone()
    }
}

fn with_hash(image: &[u8]) -> Vec<u8> {
    [image, &adkos_sign::sha512(image)].concat()
}

#[test]
fn an_endorsed_program_starts_and_is_told_from_the_projects_while_it_runs() {
    let bytes = with_hash(IMAGE);
    let mut verifier = Verifier::with(1, &bytes);
    let started = verifier.endorse(bytes.len() as u64);
    assert!(Error::decode(started).is_ok());
    let id = verifier.user.started[0].0;
    assert_eq!(verifier.user.started, [(id, IMAGE.len(), 0)]);
    let expected = [&u64::from(A).to_le_bytes()[..], &bytes[IMAGE.len()..]].concat();
    assert_eq!((expected.len(), endorsed::BYTES), (72, 72));
    assert_eq!(verifier.told(started), expected);
    verifier.system.finish(id, crate::UserRun::default());
    let process = started & u64::from(u32::MAX);
    let ended = verifier.call(call::DESCRIBE, [process, TOLD, endorsed::BYTES as u64, 0]);
    assert_eq!(ended, Error::PeerClosed.code());
}

#[test]
fn who_endorsed_a_program_hands_it_on() {
    let bytes = with_hash(IMAGE);
    let mut verifier = Verifier::with(1, &bytes);
    let started = verifier.endorse(bytes.len() as u64);
    let (process, channel) = (started & u64::from(u32::MAX), started >> 32);
    let brief = [process, rights::READ | rights::TRANSFER, FOREVER, 0];
    let brief = verifier.call(call::DUPLICATE, brief);
    store(&mut verifier.user, LISTED, &[channel, brief]);
    let send = [1, 0x2000, message::word(0, 2), LISTED];
    assert_eq!(verifier.call(call::SEND, send), 0);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signs and verifies hybrid signatures, minutes each under Miri"
)]
fn a_program_of_the_project_is_described_with_zeros() {
    let (mut system, mut user, launcher) = launcher();
    let started = load(&mut system, &mut user, launcher, signed(IMAGE));
    let process = started & u64::from(u32::MAX);
    let describe = [process, TOLD, endorsed::BYTES as u64, 0];
    assert_eq!(
        call(&mut system, &mut user, A, call::DESCRIBE, describe),
        describe[2]
    );
    assert_eq!(user.memory[&TOLD], [0; endorsed::BYTES]);
}

#[test]
fn any_byte_changed_in_the_image_or_its_hash_is_refused() {
    let bytes = with_hash(IMAGE);
    let step = if cfg!(miri) { 4 } else { 1 };
    for changed in (0..bytes.len()).step_by(step) {
        let mut bytes = bytes.clone();
        bytes[changed] ^= 1;
        let mut verifier = Verifier::with(1, &bytes);
        let refused = verifier.endorse(bytes.len() as u64);
        assert_eq!(refused, Error::AccessDenied.code(), "byte {changed}");
        assert!(verifier.user.started.is_empty());
        let audited = verifier.user.audit.iter();
        assert_eq!(audited.filter(|line| line.contains("hash")).count(), 1);
    }
}

#[test]
fn memory_still_open_to_writes_is_refused() {
    let bytes = with_hash(IMAGE);
    let mut verifier = Verifier::with(1, &bytes);
    verifier.memory = verifier.call(call::SHARE, [PAGE, 0, 0, 0]);
    let filled = [verifier.memory, 0x2000, bytes.len() as u64, 0];
    assert_eq!(verifier.call(call::FILL, filled), bytes.len() as u64);
    let refused = verifier.endorse(bytes.len() as u64);
    assert_eq!(refused, Error::AccessDenied.code());
}

#[test]
fn a_length_without_an_image_or_past_the_memory_is_refused() {
    let mut verifier = Verifier::with(1, &with_hash(IMAGE));
    let hash = endorsed::HASH as u64;
    let over = [MAX_ENDORSED_IMAGE, MAX_ENDORSED_IMAGE.saturating_mul(10)];
    for len in [0, 1, hash, PAGE + 1, over[0], over[1], u64::MAX] {
        let refused = verifier.endorse(len);
        assert_eq!(refused, Error::BadAddress.code(), "length {len}");
    }
    assert_eq!(verifier.endorse(PAGE), Error::AccessDenied.code());
    assert!(verifier.user.started.is_empty());
}

#[test]
#[cfg_attr(miri, ignore = "hashes images of 1 MiB, minutes under Miri")]
fn an_image_of_max_image_bytes_starts_and_one_byte_more_does_not() {
    let largest = usize::try_from(MAX_IMAGE).unwrap();
    for (image, fits) in [(largest, true), (largest + 1, false)] {
        let bytes = with_hash(&vec![0x90; image]);
        let len = bytes.len() as u64;
        assert_eq!(len <= MAX_ENDORSED_IMAGE, fits);
        let mut verifier = Verifier::with(len.div_ceil(PAGE), &bytes);
        let started = verifier.endorse(len);
        assert_eq!(Error::decode(started).is_ok(), fits);
        if !fits {
            assert_eq!(started, Error::BadAddress.code());
        }
    }
}

#[test]
fn what_starts_programs_is_never_copied_or_handed_on() {
    for object in [Object::Endorser, Object::Launcher] {
        let (mut system, mut user) = connected();
        let handle = system.grant(A, object, Rights::ALL).unwrap();
        for (number, arguments) in [
            (call::DUPLICATE, [handle, rights::WRITE, FOREVER, 0]),
            (call::SEND, [1, 0x2000, message::word(0, 1), LISTED]),
        ] {
            store(&mut user, LISTED, &[handle]);
            let refused = call(&mut system, &mut user, A, number, arguments);
            assert_eq!(refused, Error::AccessDenied.code(), "{object:?} {number}");
        }
    }
}

#[test]
fn only_the_endorser_endorses_and_it_loads_nothing_else() {
    let bytes = with_hash(IMAGE);
    let len = bytes.len() as u64;
    let mut verifier = Verifier::with(1, &bytes);
    let endorser = verifier.endorser;
    let launcher = verifier.system.grant(A, Object::Launcher, Rights::WRITE);
    let launcher = launcher.unwrap();
    let wrong = Error::WrongObject.code();
    let loaded = [launcher, verifier.memory, len, OPTIONS];
    assert_eq!(verifier.call(call::ENDORSE, loaded), wrong);
    let channel = [endorser, 1, len, OPTIONS];
    assert_eq!(verifier.call(call::ENDORSE, channel), wrong);
    let load = [endorser, 0x2000, 5000, OPTIONS];
    assert_eq!(verifier.call(call::LOAD, load), wrong);
    assert!(verifier.user.started.is_empty());
}

#[test]
fn the_memory_must_be_readable_and_its_handle_alive() {
    let bytes = with_hash(IMAGE);
    let len = bytes.len() as u64;
    let mut verifier = Verifier::with(1, &bytes);
    let sealed = verifier.memory;
    for (given, until, now, expected) in [
        (rights::MAP, FOREVER, 0, Error::AccessDenied),
        (rights::READ, 100, 10, Error::BadHandle),
    ] {
        let copy = [sealed, given, until, 0];
        verifier.memory = verifier.call(call::DUPLICATE, copy);
        verifier.user.now = now;
        assert_eq!(verifier.endorse(len), expected.code());
    }
}

#[test]
fn a_verifier_without_room_for_a_mapping_endorses_once_it_has_some() {
    let bytes = with_hash(IMAGE);
    let len = bytes.len() as u64;
    let mut verifier = Verifier::with(1, &bytes);
    let arguments = [verifier.endorser, verifier.memory, len, OPTIONS];
    let places: Vec<u64> = (0..MAX_MAPPINGS)
        .map(|_| verifier.call(call::MAP, [verifier.memory, 0, 0x3000, 0]))
        .collect();
    let refused = verifier.call(call::ENDORSE, arguments);
    assert_eq!(refused, Error::NoMemory.code());
    assert_eq!(verifier.call(call::UNMAP, [places[0], 0, 0, 0]), 0);
    let started = verifier.call(call::ENDORSE, arguments);
    assert!(Error::decode(started).is_ok());
}

#[test]
fn a_description_longer_than_its_room_writes_nothing() {
    let bytes = with_hash(IMAGE);
    let mut verifier = Verifier::with(1, &bytes);
    let started = verifier.endorse(bytes.len() as u64);
    let process = started & u64::from(u32::MAX);
    for room in [0, 32, endorsed::BYTES as u64 - 1] {
        let told = verifier.call(call::DESCRIBE, [process, TOLD, room, 0]);
        assert_eq!(told, Error::NoMemory.code());
        assert!(!verifier.user.memory.contains_key(&TOLD));
    }
}
