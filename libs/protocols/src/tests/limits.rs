//! Drives the limit of a list to its value on the wire, past it and to
//! absurd counts.

extern crate std;

use std::vec;
use std::vec::Vec;

use adkos_wire::{Error, MAX_BODY, Wire, decode};

pub type Decode = fn(&[u8]) -> Result<(), Error>;

pub fn decode_as<'a, T: Wire<'a>>(body: &'a [u8]) -> Result<(), Error> {
    decode::<T>(body, &[], 0).map(|_| ())
}

/// Where a list lies in the body of a message, in bytes: what comes before
/// its count, each item, and what comes after the last.
#[derive(Clone, Copy)]
pub struct Field {
    pub before: usize,
    pub item: usize,
    pub after: usize,
}

impl Field {
    /// The body of a message with `count` items, all zeros but the count, and
    /// with no more items than a message could hold.
    fn body(self, count: usize) -> Vec<u8> {
        let mut body = vec![0; self.before];
        body.extend_from_slice(&u32::try_from(count).unwrap().to_le_bytes());
        let items = count.saturating_mul(self.item).min(MAX_BODY);
        body.extend(vec![0; items]);
        body.extend(vec![0; self.after]);
        body
    }
}

/// Checks that a list takes `limit` items, which is the number `on_wire` that
/// other languages also hold to, in a body that fits in a message, and
/// refuses any more.
pub fn check(decode: Decode, limit: usize, on_wire: usize, field: Field) {
    assert_eq!(limit, on_wire);
    let full = field.body(limit);
    assert!(full.len() <= MAX_BODY);
    assert_eq!(decode(&field.body(0)), Ok(()));
    assert_eq!(decode(&full), Ok(()));
    for count in [
        limit.saturating_add(1),
        limit.saturating_mul(10),
        1_000_000,
        u32::MAX as usize,
    ] {
        assert_eq!(decode(&field.body(count)), Err(Error::Long));
    }
}
