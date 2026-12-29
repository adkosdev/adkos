//! The limits of what the time service tells a program.

use super::limits::{Decode, Field, check};
use crate::time;

#[test]
fn the_version_of_the_zones_is_bounded() {
    let told: Decode =
        |body| adkos_wire::decode::<time::ZonesResponse<'_>>(body, &[1], 0).map(|_| ());
    let bytes = Field {
        before: 4,
        item: 1,
        after: 0,
    };
    check(told, time::MAX_VERSION, 16, bytes);
}
