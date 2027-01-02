//! Where a base slot (`adkos-slot-2`, see
//! [the loader](../../../docs/boot/loader.md)) keeps what it holds. The loader
//! reads its header from a disk anyone may have written, before it checks the
//! signature.
//!
//! Attack: `libs/gpt/src/base_slot/proofs.rs::whatever_the_header_says_the_parts_lie_in_order_inside_the_slot`,
//! `fuzz base_slot`, `mutants libs/gpt/src/*.rs`

use core::ops::Range;

use adkos_bytes::Fields;

use crate::BLOCK;

/// How a slot's header starts.
pub const MAGIC: [u8; 16] = *b"adkos-slot-2\0\0\0\0";
/// The bytes of a slot's header.
pub const HEADER: usize = 56;
/// Where the boot signature starts.
pub const SIGNATURE_AT: usize = BLOCK;
/// Where the kernel starts.
pub const KERNEL_AT: usize = 4096;
/// Where the header keeps the lengths of the kernel, the initrd and the
/// loader, and the release record.
pub const KERNEL_LEN_AT: usize = 16;
pub const INITRD_LEN_AT: usize = 24;
pub const RELEASE_AT: usize = 32;
pub const LOADER_LEN_AT: usize = 48;

/// The bytes of a slot that hold each part, each from a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts {
    pub kernel: Range<usize>,
    pub initrd: Range<usize>,
    /// The last part: the slot's image ends with it.
    pub loader: Range<usize>,
}

impl Parts {
    /// The parts of the slot that starts with `header` and has room for
    /// `capacity` bytes; `None` if it is not a slot's header, has no loader or
    /// says that the image is larger.
    #[must_use]
    pub fn read(header: &[u8], capacity: u64) -> Option<Self> {
        if !header.starts_with(&MAGIC) {
            return None;
        }
        let fields = Fields::new(header);
        let length = |at| usize::try_from(fields.u64_le(at)?).ok();
        let kernel = part(KERNEL_AT, length(KERNEL_LEN_AT)?)?;
        let initrd = part(kernel.end, length(INITRD_LEN_AT)?)?;
        let loader = part(initrd.end, length(LOADER_LEN_AT)?)?;
        let fits = u64::try_from(loader.end).is_ok_and(|end| end <= capacity);
        (fits && !loader.is_empty()).then_some(Self {
            kernel,
            initrd,
            loader,
        })
    }
}

/// The part of `len` bytes in the first block that starts at `after` or later.
fn part(after: usize, len: usize) -> Option<Range<usize>> {
    let start = after.checked_next_multiple_of(BLOCK)?;
    Some(start..start.checked_add(len)?)
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
