//! Entropy requests far over the largest, as `docs/limits.md` asks.

use super::*;

#[test]
fn entropy_requests_far_over_the_largest_are_refused_and_the_largest_still_works() {
    let (mut system, mut user) = system();
    let largest = crate::random::MAX_REQUEST as u64;
    for len in [largest + 1, largest * 10, u64::from(u32::MAX), u64::MAX] {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                A,
                call::ENTROPY,
                [0x3000, len, 0, 0]
            ),
            Error::BadAddress.code(),
            "{len}"
        );
    }
    assert!(!user.memory.contains_key(&0x3000));
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::ENTROPY,
            [0x3000, largest, 0, 0]
        ),
        largest
    );
    assert_eq!(user.memory[&0x3000].len() as u64, largest);
}
