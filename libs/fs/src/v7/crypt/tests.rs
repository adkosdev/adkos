use super::*;
use crate::v7::BLOCK;

fn keys() -> Keys {
    let secret = || Secret::new([5; KEY]);
    Keys {
        data: Xts::new(&core::array::from_fn(|at| u8::from(at == 0))),
        tag: secret(),
        superblock: secret(),
        digest: secret(),
        log: secret(),
    }
}

#[test]
fn a_block_opens_as_it_was() {
    let (keys, mut stored) = (keys(), [7; BLOCK]);
    keys.encrypt(5, &mut stored);
    assert_ne!(stored, [7; BLOCK]);
    keys.decrypt(5, &mut stored);
    assert_eq!(stored, [7; BLOCK]);
}

#[test]
fn a_block_does_not_open_at_another_number() {
    let (keys, mut stored) = (keys(), [7; BLOCK]);
    keys.encrypt(5, &mut stored);
    keys.decrypt(6, &mut stored);
    assert_ne!(stored, [7; BLOCK]);
}

#[test]
fn a_tag_is_of_one_block_at_one_number() {
    let keys = keys();
    let mut stored = [7; BLOCK];
    let tag = keys.tag(5, &stored);
    assert!(keys.is_genuine(5, &stored, &tag) && !keys.is_genuine(6, &stored, &tag));
    stored[0] ^= 1;
    assert!(!keys.is_genuine(5, &stored, &tag));
}
