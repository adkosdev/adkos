//! The limits of what the time service tells a program.

use super::limits::{Decode, Field, check, decode_as};
use crate::time;

#[test]
fn the_version_of_the_zones_is_bounded() {
    let told: Decode = |body| decode_as::<time::ZonesResponse<'_>>(body);
    let bytes = Field {
        before: 0,
        item: 1,
        after: 0,
    };
    check(told, time::MAX_VERSION, 16, bytes);
}
