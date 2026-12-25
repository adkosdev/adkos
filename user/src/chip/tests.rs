use adkos_tpm::Format;

use super::*;

const SIGNING: [u8; 4] = [0, 4, 4, 0x72];

/// The name of the primary of the TPM `primary`.
fn primary(primary: u8) -> Vec<u8> {
    [&Hash::Sha256.id().to_be_bytes()[..], &[primary; 32]].concat()
}

/// The blob of the signing key `number` under the primary of TPM 1.
fn key(number: u8) -> Vec<u8> {
    let public = [&[0, 1, 0, 0x0b][..], &SIGNING, &[number]].concat();
    let object = [&[0, 1, 9, 0, 9][..], &public].concat();
    adkos_tpm::pin(profile(), &object, &primary(1), Format::Key)
}

const fn profile() -> Profile {
    Profile {
        hash: Hash::Sha256,
        aes: 128,
    }
}

fn name(blob: &[u8]) -> Vec<u8> {
    adkos_tpm::unpin(blob).unwrap().name
}

fn pinned(number: u8) -> Pinned {
    Pinned {
        profile: profile(),
        name: primary(number),
    }
}

#[test]
fn a_blob_pins_its_primary() {
    assert_eq!(Pinned::of(&key(5)), Some(pinned(1)));
    assert_eq!(Pinned::of(&key(5)[1..]), None);
    assert_eq!(Pinned::of(&[]), None);
}

#[test]
fn a_writer_is_salted_by_the_seal_or_else_by_its_own_blob() {
    let blob = key(5);
    let writer = WriterKey::new(&name(&blob), Some(&blob), Some(&pinned(2))).unwrap();
    assert_eq!(writer.name, name(&blob));
    assert_eq!(writer.salt, pinned(2));
    assert_eq!(writer.blob.as_deref(), Some(&blob[..]));
    let writer = WriterKey::new(&name(&blob), Some(&blob), None).unwrap();
    assert_eq!(writer.salt, pinned(1));
}

#[test]
fn the_blob_of_another_key_is_no_use_to_a_writer() {
    let other = key(6);
    let writer = WriterKey::new(&name(&key(5)), Some(&other), Some(&pinned(1))).unwrap();
    assert_eq!(writer.blob, None);
    assert!(WriterKey::new(&name(&key(5)), Some(&other), None).is_none());
    assert!(WriterKey::new(&name(&key(5)), None, None).is_none());
}
