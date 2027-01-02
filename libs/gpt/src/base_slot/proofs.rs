use super::{HEADER, KERNEL_AT, MAGIC, Parts};
use crate::BLOCK;

/// The loader indexes the image by these ranges and asks the firmware for as
/// many pages as they take.
#[kani::proof]
fn whatever_the_header_says_the_parts_lie_in_order_inside_the_slot() {
    let mut header: [u8; HEADER] = kani::any();
    header[..MAGIC.len()].copy_from_slice(&MAGIC);
    let capacity: u64 = kani::any();
    let Some(Parts {
        kernel,
        initrd,
        loader,
    }) = Parts::read(&header, capacity)
    else {
        return;
    };
    assert!(kernel.start == KERNEL_AT && kernel.start <= kernel.end);
    assert!(kernel.end <= initrd.start && initrd.start <= initrd.end);
    assert!(initrd.end <= loader.start && loader.start < loader.end);
    assert!(initrd.start % BLOCK == 0 && loader.start % BLOCK == 0);
    assert!(loader.end as u64 <= capacity);
    kani::cover!(true);
}
