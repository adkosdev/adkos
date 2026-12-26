use super::*;
use crate::v7::BLOCK;

#[test]
fn a_block_is_bound_to_its_number() {
    let secret = || Secret::new([5; KEY]);
    let keys = Keys {
        data: Xts::new(&core::array::from_fn(|at| u8::from(at == 0))),
        tag: secret(),
        superblock: secret(),
        digest: secret(),
    };
    let mut stored = [7; BLOCK];
    keys.encrypt(5, &mut stored);
    assert_ne!(stored, [7; BLOCK]);
    let tag = keys.tag(5, &stored);
    assert!(keys.is_genuine(5, &stored, &tag) && !keys.is_genuine(6, &stored, &tag));
    let mut other = stored;
    keys.decrypt(6, &mut other);
    assert_ne!(other, [7; BLOCK]);
    keys.decrypt(5, &mut stored);
    assert_eq!(stored, [7; BLOCK]);
}
