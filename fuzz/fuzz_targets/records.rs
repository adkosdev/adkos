//! Every record type of every format, read from hostile bytes as a store,
//! mirror or file may hand them over, and built from the input by the code
//! the IDL generates: a record that decodes must encode back to the same
//! bytes, and a built one must decode back to itself. The first byte picks
//! the type, and the checks of `adkos-capsule` run on what decodes.
#![no_main]

use adkos_capsule::{check, check_index, check_needs, check_offers, driver, profile};
use adkos_proto::capsule;
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{MAX_BODY, Wire, decode, encode};
use libfuzzer_sys::fuzz_target;

/// The only level the formats have until the first release.
const LEVEL: u32 = 0;
/// How many record types [`records!`] lists.
const RECORDS: usize = 22;

fn reads_back<'a, T: Wire<'a>>(bytes: &'a [u8], checks: impl FnOnce(&T)) {
    let Ok(record) = decode::<T>(bytes, &[], LEVEL) else {
        return;
    };
    let mut again = [0; MAX_BODY];
    let len = encode(&record, LEVEL, &mut again, &mut []).expect("a decoded record encodes");
    assert_eq!(&again[..len.0], bytes);
    checks(&record);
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
    ($chosen:expr, $data:expr, $($record:ty => $checks:expr),*) => {{
        let mut index = 0;
        $(
            if index == $chosen {
                reads_back::<$record>($data, $checks);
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
    let listed = records!(
        usize::from(chosen) % RECORDS,
        data,
        capsule::Capsule => |record| { let _ = check(record); },
        capsule::NeedIndex => |record| { let _ = check_index(record); },
        capsule::NeedPage => |record| { let _ = check_needs(core::slice::from_ref(record), LEVEL); },
        capsule::Offers => |record| { let _ = check_offers(record, LEVEL); },
        capsule::Driver => |record| { let _ = driver::check(record, LEVEL); },
        capsule::MatchPage => |record| { let _ = driver::check_matches(core::slice::from_ref(record), LEVEL); },
        capsule::FirmwareList => |record| { let _ = driver::check_firmware(record); },
        capsule::Profile => |record| { let _ = profile::check(record); },
        capsule::EntryIndex => |record| { let _ = profile::check_index(record.pages.as_slice()); },
        capsule::EntryPage => |record| { let _ = profile::check_entries(core::slice::from_ref(record)); },
        capsule::RoutePage => |record| { let _ = profile::check_routes(core::slice::from_ref(record), LEVEL); },
        capsule::QuotaPage => |record| { let _ = profile::check_quotas(core::slice::from_ref(record)); },
        capsule::DevicePage => |record| { let _ = profile::check_devices(core::slice::from_ref(record), LEVEL); },
        capsule::UserIndex => |record| { let _ = profile::check_present_index(record.users.as_slice()); },
        capsule::UserRules => |record| { let _ = profile::check_user(record); },
        capsule::IdList => |record| { let _ = profile::check_ids(record); },
        capsule::NarrowList => |record| { let _ = profile::check_narrow(record, LEVEL); },
        capsule::DestinationList => |record| { let _ = profile::check_destinations(record, LEVEL); },
        capsule::Stores => |record| { let _ = profile::check_stores(record); },
        capsule::RouteIndex => |record| { let _ = profile::check_index(record.pages.as_slice()); },
        capsule::QuotaIndex => |record| { let _ = profile::check_index(record.pages.as_slice()); },
        capsule::DeviceIndex => |record| { let _ = profile::check_present_index(record.pages.as_slice()); }
    );
    assert_eq!(listed, RECORDS);
});
