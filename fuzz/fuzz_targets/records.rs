//! Every record type of every format, read from hostile bytes as a store,
//! mirror or file may hand them over, and built from the input by the code
//! the IDL generates: a record that decodes must encode back to the same
//! bytes, and a built one must decode back to itself.
#![no_main]

use adkos_proto::capsule;
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{MAX_BODY, Wire, decode, encode};
use libfuzzer_sys::fuzz_target;

/// The levels the formats have today.
const LEVEL: u32 = 0;

fn reads_back<'a, T: Wire<'a>>(bytes: &'a [u8]) {
    let Ok(record) = decode::<T>(bytes, &[], LEVEL) else {
        return;
    };
    let mut again = [0; MAX_BODY];
    let len = encode(&record, LEVEL, &mut again, &mut []).expect("a decoded record encodes");
    assert_eq!(&again[..len.0], bytes);
}

fn round_trips<'a, T: Wire<'a> + Arbitrary<'a> + PartialEq + core::fmt::Debug>(
    source: &mut Source<'a>,
    storage: &'a mut [u8; MAX_BODY],
) {
    let record = T::arbitrary(source, LEVEL);
    let (len, _) = encode(&record, LEVEL, storage, &mut []).expect("a built record encodes");
    assert_eq!(decode::<T>(&storage[..len], &[], LEVEL), Ok(record));
}

macro_rules! records {
    ($chosen:expr, $data:expr, $($record:ty),*) => {{
        let mut index = 0;
        $(
            if index == $chosen {
                reads_back::<$record>($data);
                let mut storage = [0; MAX_BODY];
                round_trips::<$record>(&mut Source::new($data), &mut storage);
            }
            index += 1;
        )*
        index
    }};
}

fuzz_target!(|data: &[u8]| {
    let Some((&chosen, data)) = data.split_first() else {
        return;
    };
    let _records = records!(
        usize::from(chosen),
        data,
        capsule::Capsule,
        capsule::NeedIndex,
        capsule::NeedPage,
        capsule::Offers
    );
});
