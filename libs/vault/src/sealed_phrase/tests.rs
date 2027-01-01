extern crate std;

use std::vec;

use super::*;

const PHRASE_BYTES: [u8; PHRASE] = [1; PHRASE];
const NAMES_SAID: Names = Names {
    recipient: [2; ID],
    setup: [10; ID],
    volume: [3; 32],
    machine: [4; 32],
};
const SENT: Sent<'static> = Sent {
    share: &[5; SHARE],
    ciphertext: &[6; CIPHERTEXT],
};

const fn shared(x25519: u8, ml_kem: u8) -> Shared {
    Shared {
        x25519: Secret::new([x25519; 32]),
        ml_kem: Secret::new([ml_kem; 32]),
    }
}

fn file() -> Vec<u8> {
    close(&PHRASE_BYTES, &NAMES_SAID, SENT, &shared(7, 8), &[9; NONCE])
}

fn opened(file: &[u8], shared: &Shared) -> Option<[u8; PHRASE]> {
    read(file)?.open(shared).map(|phrase| *phrase.expose())
}

#[test]
fn only_both_exchanges_together_open_it() {
    let file = file();
    assert_eq!(file.len(), FILE);
    assert_eq!(FILE, 1407);
    let read = read(&file).unwrap();
    assert_eq!((read.names, read.sent), (NAMES_SAID, SENT));
    assert_eq!(opened(&file, &shared(7, 8)), Some(PHRASE_BYTES));
    for wrong in [shared(7, 0), shared(0, 8), shared(8, 7), shared(0, 0)] {
        assert_eq!(opened(&file, &wrong), None);
    }
}

#[test]
fn any_change_or_cut_is_refused() {
    let file = file();
    let step = if cfg!(miri) { 200 } else { 1 };
    for at in (0..file.len()).step_by(step) {
        let mut changed = file.clone();
        changed[at] ^= 1;
        assert_eq!(opened(&changed, &shared(7, 8)), None, "{at}");
        assert_eq!(read(&file[..at]), None, "{at}");
    }
    assert_eq!(read(&[&file[..], &[0]].concat()), None);
}

#[test]
fn the_file_is_what_the_document_says() {
    let secret = [&[7; 32][..], &[8; 32], &[5; 32], &[6; 1088]].concat();
    let names = [&[2; 64][..], &[10; 64], &[3; 32], &[4; 32]].concat();
    let info = [&b"adkos-crypt5 sealed phrase\0"[..], &names].concat();
    let mut kept = PHRASE_BYTES;
    let tag = seal(&derive(&secret, &[], &info), &[9; 16], &mut kept);
    let expected = [
        &b"adkos-phrase-1\0"[..],
        &names,
        &[5; 32],
        &[6; 1088],
        &[9; 16],
        &kept,
        &tag,
    ];
    assert_eq!(file(), expected.concat());
}

#[test]
fn an_administrators_key_has_one_suite_and_one_length() {
    assert_eq!(RECIPIENT, 1218);
    let mut key = vec![0; RECIPIENT];
    assert_eq!(recipient(&key), None);
    key[0] = 1;
    let id = recipient(&key).unwrap();
    let mut hash = Sha512::default();
    hash.update(&[&b"adkos-kem-key-1\0"[..], &key].concat());
    assert_eq!(id, hash.finish());
    assert_eq!(recipient(&key[..RECIPIENT - 1]), None);
    assert_eq!(recipient(&[&key[..], &[0]].concat()), None);
    key[1] = 1;
    assert_eq!(recipient(&key), None);
}

#[test]
fn the_secrets_are_never_printed() {
    assert_eq!(std::format!("{:?}", shared(7, 8)), "Shared { .. }");
}
