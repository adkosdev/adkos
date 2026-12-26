//! The arrays the loader describes in the boot information, as slices.
//!
//! Attack: none, trusts the loader's description, which the loader checked

use adkos_bootinfo::Span;

/// The `span.len` values of `T` from `span.address`, or none when the span is empty, null,
/// misaligned or past the address space.
pub fn slice<T>(span: Span) -> &'static [T] {
    let (Ok(address), Ok(len)) = (usize::try_from(span.address), usize::try_from(span.len)) else {
        return &[];
    };
    let pointer = core::ptr::with_exposed_provenance::<T>(address);
    if len == 0 || pointer.is_null() || !pointer.is_aligned() {
        return &[];
    }
    // SAFETY: the loader describes a valid, aligned and non-null array that outlives the kernel.
    unsafe { core::slice::from_raw_parts(pointer, len) }
}
