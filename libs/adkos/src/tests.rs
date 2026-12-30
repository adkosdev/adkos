extern crate std;

use adkos_bytes::le;

use super::{Dma, Error, Framebuffer, Global, Patience, RUN, Registers, Shared, Text};
use core::alloc::{GlobalAlloc, Layout};
use core::fmt::Write;
use core::ptr::NonNull;
use core::sync::atomic::AtomicU32;
use std::vec::Vec;

#[repr(C, align(4096))]
struct Page([u8; 4096]);

fn page() -> std::boxed::Box<Page> {
    std::boxed::Box::new(Page([0; 4096]))
}

#[test]
fn dma_stays_inside_its_pages() {
    let mut memory = page();
    let mut dma = Dma {
        base: memory.0.as_mut_ptr(),
        len: 4096,
        address: 0,
    };
    assert!(dma.write(4092, &[1, 2, 3, 4]));
    assert_eq!(dma.read::<4>(4092), Some([1, 2, 3, 4]));
    assert_eq!(dma.word(4092), Some(le::u32([1, 2, 3, 4])));
    let mut out = [0; 2];
    assert!(dma.read_into(4093, &mut out));
    assert_eq!(out, [2, 3]);

    assert!(!dma.write(4093, &[0; 4]));
    assert!(!dma.write(usize::MAX, &[0]));
    assert_eq!(dma.read::<4>(4093), None);
    assert_eq!(dma.read::<1>(usize::MAX), None);
    assert_eq!(dma.word(4094), None);
    assert_eq!(dma.word(4096), None);
    assert_eq!(dma.word(usize::MAX - 3), None);
    assert!(!dma.read_into(4095, &mut out));
    assert!(!dma.read_into(usize::MAX, &mut out));
    assert_eq!(memory.0[4092..], [1, 2, 3, 4]);
}

#[test]
fn dma_stores_a_16_bit_value_only_where_it_is_aligned() {
    let mut memory = page();
    let mut dma = Dma {
        base: memory.0.as_mut_ptr(),
        len: 4096,
        address: 0,
    };
    assert!(dma.store_u16(4094, 0x0100));
    assert_eq!(dma.read(4094), Some([0, 1]));
    for refused in [1, 4095, 4096, usize::MAX, usize::MAX - 1] {
        assert!(!dma.store_u16(refused, u16::MAX));
    }
    assert_eq!(dma.read(0), Some([0; 4]));
    assert_eq!(dma.read(4094), Some([0, 1]));
}

#[test]
fn dma_stores_a_32_bit_value_only_where_it_is_aligned() {
    let mut memory = page();
    let mut dma = Dma {
        base: memory.0.as_mut_ptr(),
        len: 4096,
        address: 0,
    };
    assert!(dma.store_u32(4092, 0x0403_0201));
    assert_eq!(dma.read(4092), Some([1, 2, 3, 4]));
    for refused in [2, 4094, 4096, usize::MAX, usize::MAX - 3] {
        assert!(!dma.store_u32(refused, u32::MAX));
    }
    assert_eq!(dma.read(0), Some([0; 8]));
    assert_eq!(dma.read(4092), Some([1, 2, 3, 4]));
}

#[test]
fn dma_changes_hands_only_inside_its_pages() {
    let mut memory = page();
    let mut dma = Dma {
        base: memory.0.as_mut_ptr(),
        len: 4096,
        address: 0,
    };
    for inside in [0..0, 0..4096, 1..2, 4095..4096, 4096..4096] {
        assert_eq!(dma.hand_over(inside.clone()), Ok(()));
        assert_eq!(dma.take_back(inside), Ok(()));
    }
    let part = dma.part(&(1..3)).unwrap();
    assert_eq!(
        (part.cast(), part.len()),
        (dma.base.wrapping_add(1).cast_const(), 2)
    );
    #[expect(clippy::reversed_empty_ranges, reason = "a caller may compute one")]
    for outside in [0..4097, 4097..4097, 4096..usize::MAX, 2..1] {
        assert_eq!(dma.hand_over(outside.clone()), Err(Error::BadAddress));
        assert_eq!(dma.take_back(outside), Err(Error::BadAddress));
    }
}

#[test]
fn shared_moves_bytes_across_words() {
    let words: [AtomicU32; 4] = Default::default();
    let shared = core::mem::ManuallyDrop::new(Shared {
        base: words.as_ptr(),
        words: words.len(),
    });
    assert_eq!(shared.write_bytes(3, &[1, 2, 3, 4, 5]), 5);
    let mut out = [0; 6];
    assert_eq!(shared.read_bytes(2, &mut out), 6);
    assert_eq!(out, [0, 1, 2, 3, 4, 5]);
    assert_eq!(shared.write_bytes(14, &[6, 7, 8]), 2);
    assert_eq!(shared.read_bytes(14, &mut out), 2);
    assert_eq!(out[..2], [6, 7]);
    assert_eq!(shared.write_bytes(16, &[9]), 0);
    assert_eq!(shared.read_bytes(usize::MAX, &mut out), 0);
    assert_eq!(shared.words().len(), 4);
}

/// Every copy of up to 13 bytes at every offset of 16, and past their end,
/// moves the bytes that exist, leaves the ones around them and says how many
/// it moved.
#[test]
fn shared_moves_every_length_at_every_offset() {
    let before: Vec<u8> = (100..116).collect();
    let bytes: Vec<u8> = (1..=13).collect();
    for offset in 0..20 {
        for len in 0..=bytes.len() {
            let words: [AtomicU32; 4] = Default::default();
            let shared = core::mem::ManuallyDrop::new(Shared {
                base: words.as_ptr(),
                words: words.len(),
            });
            let fits = len.min(before.len().saturating_sub(offset));
            let start = offset.min(before.len());

            assert_eq!(shared.write_bytes(0, &before), before.len());
            assert_eq!(shared.write_bytes(offset, &bytes[..len]), fits);
            let mut expected = before.clone();
            expected[start..start + fits].copy_from_slice(&bytes[..fits]);
            let mut whole = [0; 16];
            assert_eq!(shared.read_bytes(0, &mut whole), whole.len());
            assert_eq!(whole[..], expected);

            let mut out = [0; 13];
            assert_eq!(shared.read_bytes(offset, &mut out[..len]), fits);
            assert_eq!(out[..fits], bytes[..fits]);
            assert!(out[fits..].iter().all(|&byte| byte == 0));
        }
    }
}

/// Copies shorter than a run, of a run and longer move every byte, from an
/// offset no word starts at, and leave those around them.
#[test]
fn dma_moves_whole_runs_and_the_bytes_after_them() {
    for len in [7, 8, RUN - 1, RUN, 2 * RUN + 9] {
        let mut memory = page();
        let mut dma = Dma {
            base: memory.0.as_mut_ptr(),
            len: 4096,
            address: 0,
        };
        let bytes: Vec<u8> = (1..=u8::MAX).cycle().take(len).collect();
        assert!(dma.write(3, &bytes));
        let mut out = std::vec![0; len];
        assert!(dma.read_into(3, &mut out));
        assert_eq!(out, bytes);
        assert_eq!(memory.0[2], 0);
        assert_eq!(memory.0[3..3 + len], bytes);
        assert_eq!(memory.0[3 + len], 0);
    }
}

#[test]
fn registers_refuse_misaligned_and_outside_offsets() {
    let mut memory = page();
    let mut registers = Registers {
        base: memory.0.as_mut_ptr().cast(),
        len: 8,
    };
    registers.write(4, 0x1234_5678);
    assert_eq!(registers.read(4), 0x1234_5678);
    assert_eq!(registers.read_byte(4), 0x78);
    registers.write_byte(7, 0xab);
    assert_eq!(registers.read(4), 0xab34_5678);

    registers.write(2, 1);
    registers.write(8, 1);
    registers.write(usize::MAX - 3, 1);
    registers.write_byte(8, 1);
    assert_eq!(registers.read(2), u32::MAX);
    assert_eq!(registers.read(8), u32::MAX);
    assert_eq!(registers.read(usize::MAX - 3), u32::MAX);
    assert_eq!(registers.read_byte(8), u8::MAX);
    assert!(memory.0[8..].iter().all(|byte| *byte == 0));
}

#[test]
fn framebuffer_draws_inside_its_rows() {
    let mut pixels = [7_u32; 4 * 3];
    let mut screen = Framebuffer {
        base: pixels.as_mut_ptr(),
        width: 3,
        height: 3,
        stride: 4,
        format: 0,
    };
    for y in 0..3 {
        for x in 0..3 {
            screen.set(x, y, u32::try_from(y * 10 + x).unwrap());
        }
    }
    screen.set(3, 0, 99);
    screen.set(0, 3, 99);
    assert_eq!(screen.get(3, 0), None);
    assert_eq!(screen.get(0, 3), None);
    assert_eq!(screen.get(1, 2), Some(21));
    screen.set_row(1, 1, &[40, 41, 42, 43]);
    assert_eq!((screen.get(1, 1), screen.get(2, 1)), (Some(40), Some(41)));
    screen.set_row(3, 0, &[50]);
    screen.set_row(0, 3, &[50]);
    screen.set_row(usize::MAX, usize::MAX, &[50]);
    screen.set_row(0, 2, &[]);
    assert_eq!(screen.get(0, 2), Some(20));
    assert!([3, 7, 11].iter().all(|&index| pixels[index] == 7));
}

#[test]
fn text_refuses_what_does_not_fit() {
    let mut text = Text::<4>::new();
    assert!(write!(text, "ab").is_ok());
    assert!(write!(text, "cde").is_err());
    assert_eq!(text.as_bytes(), b"ab");
    assert!(write!(text, "cd").is_ok());
    assert_eq!(text.as_bytes(), b"abcd");
}

#[derive(Debug, Default)]
struct Host(Vec<(NonNull<u8>, Layout)>);

// SAFETY: the pages belong to this value alone.
unsafe impl Send for Host {}

// SAFETY: each run is a fresh, page-aligned host allocation of its own.
unsafe impl adkos_heap::Source for Host {
    fn pages(&mut self, count: usize) -> Option<NonNull<u8>> {
        let size = count.checked_mul(4096).filter(|size| *size > 0)?;
        let layout = Layout::from_size_align(size, 4096).ok()?;
        // SAFETY: the layout is not empty.
        let pages = NonNull::new(unsafe { std::alloc::alloc(layout) })?;
        self.0.push((pages, layout));
        Some(pages)
    }

    fn release(&mut self, _: NonNull<u8>, _: usize) -> bool {
        false
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        for (pages, layout) in self.0.drain(..) {
            // SAFETY: each entry came from `alloc` with this layout and is freed once.
            unsafe { std::alloc::dealloc(pages.as_ptr(), layout) };
        }
    }
}

#[test]
fn allocator_gives_each_thread_its_own_blocks() {
    let heap = Global::new(Host::default());
    let rounds = if cfg!(miri) { 8 } else { 200 };
    std::thread::scope(|scope| {
        for thread in 0..4_u8 {
            let heap = &heap;
            scope.spawn(move || {
                for round in 0..rounds {
                    let layout = if round == 0 {
                        Layout::from_size_align(2 * 4096, 4096).unwrap()
                    } else {
                        Layout::from_size_align(8 + round % 5 * 24, 8).unwrap()
                    };
                    // SAFETY: the layout is not empty.
                    let Some(block) = NonNull::new(unsafe { heap.alloc(layout) }) else {
                        panic!("the heap ran out of host pages");
                    };
                    let block = block.as_ptr();
                    assert!(block.addr().is_multiple_of(8));
                    // SAFETY: the block holds `layout.size()` bytes that only this thread uses.
                    unsafe { block.write_bytes(thread, layout.size()) };
                    std::thread::yield_now();
                    // SAFETY: as above.
                    let bytes = unsafe { core::slice::from_raw_parts(block, layout.size()) };
                    assert!(bytes.iter().all(|byte| *byte == thread));
                    // SAFETY: the block came from `alloc` with this layout.
                    unsafe { heap.dealloc(block, layout) };
                }
            });
        }
    });
}

#[test]
fn dma_bus_addresses_stay_inside_the_memory() {
    let mut memory = page();
    let mut dma = Dma {
        base: memory.0.as_mut_ptr(),
        len: 4096,
        address: 0x1000,
    };
    assert_eq!(dma.bus(0), Ok(0x1000));
    assert_eq!(dma.bus(4096), Ok(0x2000));
    assert_eq!(dma.bus(4097), Err(crate::Error::BadAddress));
    dma.address = u64::MAX;
    assert_eq!(dma.bus(1), Err(crate::Error::BadAddress));
}

#[test]
fn every_file_failure_says_what_to_do() {
    use crate::file::{Failure, explain};
    let all = [
        Failure::Device,
        Failure::Corrupt,
        Failure::NotFound,
        Failure::Exists,
        Failure::NotEmpty,
        Failure::Full,
        Failure::BadName,
        Failure::NotDirectory,
        Failure::IsDirectory,
        Failure::TooLarge,
        Failure::Denied,
        Failure::OnlyRead,
    ];
    let texts: std::vec::Vec<&str> = all.iter().map(|&failure| explain(failure)).collect();
    for (index, text) in texts.iter().enumerate() {
        assert!(!texts[..index].contains(text), "{text} is said twice");
        assert!(text.is_ascii() && !text.contains('\n'), "{text}");
    }
    assert_eq!(
        explain(Failure::NotFound),
        "no such file or directory; ls shows what is there"
    );
    assert_eq!(
        explain(Failure::NotEmpty),
        "the directory is not empty; rm what it holds first"
    );
    assert_eq!(
        explain(Failure::Denied),
        "that place is kept by the users service; the shell cannot reach it"
    );
    assert_eq!(
        explain(Failure::Full),
        "no room is left on the volume or in that directory; rm what you no longer need"
    );
}

#[test]
fn every_refusal_of_the_files_says_what_to_do() {
    use crate::files::{Refusal, explain};
    use adkos_protocols::{directory, open_file};
    let newer = "the files service refused it for a reason newer than this shell";
    let of_directory = |code| directory::Failure::from_value(code).map(Refusal::Directory);
    let of_file = |code| open_file::Failure::from_value(code).map(Refusal::File);
    let not_typed = [
        Refusal::Directory(directory::Failure::BadValue),
        Refusal::File(open_file::Failure::BadValue),
    ];
    let all = (1..=14)
        .filter_map(of_directory)
        .chain((1..=9).filter_map(of_file));
    let mut told = 0;
    for refusal in all {
        let text = explain(refusal);
        assert!(text.is_ascii() && !text.contains('\n'), "{text}");
        assert_eq!(text == newer, not_typed.contains(&refusal), "{refusal:?}");
        told += 1;
    }
    assert_eq!(told, 14 + 9);
    for (refusal, text) in [
        (
            directory::Failure::NotFound,
            "no such file or directory; ls shows what is there",
        ),
        (
            directory::Failure::NotEmpty,
            "the directory is not empty; rm what it holds first",
        ),
        (
            directory::Failure::Refused,
            "that place is kept by the users service; the shell cannot reach it",
        ),
        (
            directory::Failure::NoRoom,
            "no room is left on the volume or in that directory; rm what you no longer need",
        ),
    ] {
        assert_eq!(explain(Refusal::Directory(refusal)), text);
    }
}

#[test]
fn a_directory_is_told_page_by_page_up_to_the_most() {
    use crate::Error;
    use crate::files::{Fault, Page, paged};
    use std::string::{String, ToString};
    let listed = |names: usize, most| {
        let mut asked = std::vec::Vec::new();
        let result = paged(most, |after| {
            asked.push(String::from(after));
            let before = after.parse().unwrap_or(0);
            let last = names.min(before + 2);
            Ok(Page {
                told: last - before,
                last: Some(last.to_string()),
                more: last < names,
            })
        });
        (result, asked)
    };
    let few = Err(Fault::Channel(Error::NoMemory));
    assert_eq!(
        listed(5, 5),
        (Ok(()), ["", "2", "4"].map(String::from).into())
    );
    assert_eq!(listed(5, 4), (few, ["", "2", "4"].map(String::from).into()));
    assert_eq!(listed(usize::MAX, 1), (few, [String::new()].into()));
    let endless = |_: &str| {
        Ok(Page {
            told: 0,
            last: None,
            more: true,
        })
    };
    let bad = Err(Fault::Channel(Error::BadCall));
    assert_eq!(paged(usize::MAX, endless), bad);
}

#[test]
fn a_directory_is_removed_only_once_it_is_known_to_be_one() {
    use crate::files::{Fault, Kind, Refusal, either};
    use adkos_protocols::directory::Failure;
    let failed = |failure| Err(Fault::Failed(Refusal::Directory(failure)));
    let both = [Kind::File, Kind::Directory];
    for (of_file, result, kinds) in [
        (Ok(()), Ok(()), &both[..1]),
        (failed(Failure::IsDirectory), Ok(()), &both),
        (
            failed(Failure::Refused),
            failed(Failure::Refused),
            &both[..1],
        ),
    ] {
        let asked = std::cell::RefCell::new(std::vec::Vec::new());
        let removed = either(|kind| {
            asked.borrow_mut().push(kind);
            if kind == Kind::File { of_file } else { Ok(()) }
        });
        assert_eq!(removed, result);
        assert_eq!(asked.into_inner(), kinds);
    }
}

/// Gives a file of `len` bytes, 1000 at a time.
fn holding(
    len: usize,
) -> impl Fn(u64, &mut std::vec::Vec<u8>) -> Result<usize, crate::files::Fault> {
    move |offset, into| {
        let left = len.saturating_sub(usize::try_from(offset).unwrap());
        let given = left.min(1000);
        into.extend(std::iter::repeat_n(7, given));
        Ok(given)
    }
}

#[test]
fn a_file_is_read_whole_up_to_the_most() {
    use crate::files::{Fault, whole};
    const MOST: usize = 5000;
    for len in [0, 1, 1000, 1001, MOST] {
        let whole = whole(MOST, || Ok(3), holding(len));
        assert_eq!(whole.map(|bytes| bytes.len()), Ok(len));
    }
    let large = Err(Fault::Channel(crate::Error::NoMemory));
    for len in [MOST + 1, 10 * MOST, usize::MAX] {
        assert_eq!(whole(MOST, || Ok(3), holding(len)), large, "{len}");
    }
    let fault = Fault::Channel(crate::Error::PeerClosed);
    assert_eq!(whole(MOST, || Ok(3), |_, _| Err(fault)), Err(fault));
    assert_eq!(whole(MOST, || Err(fault), holding(1)), Err(fault));
}

#[test]
fn a_file_with_other_bytes_put_in_its_place_is_read_again() {
    use crate::files::{Fault, Refusal, whole};
    use std::cell::Cell;
    let reads = Cell::new(0);
    let read_until = |last: u64| {
        let versions = Cell::new(0);
        reads.set(0);
        let version = || {
            versions.set(versions.get() + 1);
            Ok(versions.get().min(last))
        };
        let read = |offset, into: &mut std::vec::Vec<u8>| {
            reads.set(reads.get() + 1);
            holding(1)(offset, into)
        };
        whole(10, version, read)
    };
    assert_eq!(read_until(4), Ok([7].into()));
    assert_eq!(reads.get(), 3 * 2);
    let busy = Refusal::Directory(adkos_protocols::directory::Failure::Busy);
    assert_eq!(read_until(u64::MAX), Err(Fault::Failed(busy)));
    assert_eq!(reads.get(), 4 * 2);
}

#[test]
fn every_network_fault_says_what_happened() {
    use crate::protocol::Fault;
    use crate::socket::explain;
    use adkos_protocols::socket::Failure;
    let all = [
        Fault::Failed(Failure::Refused),
        Fault::Failed(Failure::Closed),
        Fault::Failed(Failure::Unreachable),
        Fault::Failed(Failure::NotFound),
        Fault::Failed(Failure::TimedOut),
        Fault::Status(u32::MAX),
        Fault::Channel(crate::Error::PeerClosed),
    ];
    let texts: std::vec::Vec<&str> = all.iter().map(|&fault| explain(fault)).collect();
    for (index, text) in texts.iter().enumerate() {
        assert!(!texts[..index].contains(text), "{text} is said twice");
        assert!(text.is_ascii() && !text.contains('\n'), "{text}");
    }
    assert!(explain(Fault::Failed(Failure::NotFound)).contains("set net dns server="));
}

#[test]
fn every_launch_failure_says_what_happened() {
    use crate::{Error, unstarted};
    let all = [
        Error::NotFound,
        Error::AccessDenied,
        Error::NoMemory,
        Error::BadCall,
        Error::PeerClosed,
    ];
    let texts: Vec<&str> = all.iter().map(|&error| unstarted(error)).collect();
    for (index, text) in texts.iter().enumerate() {
        assert!(!texts[..index].contains(text), "{text} is said twice");
        assert!(text.is_ascii() && !text.contains('\n'), "{text}");
    }
    assert_eq!(unstarted(Error::BadAddress), unstarted(Error::WrongObject));
}

#[test]
fn patience_counts_a_jump_of_the_clock_as_one_step() {
    let mut patience = Patience::starting(250, 1000);
    assert!(!patience.ran_out_at(1010));
    assert!(!patience.ran_out_at(6010));
    assert!(!patience.ran_out_at(6100));
    assert!(!patience.ran_out_at(6149));
    assert!(patience.ran_out_at(6150));
}

#[test]
fn patience_ignores_a_clock_that_runs_backwards_and_ends_a_zero_limit() {
    let mut patience = Patience::starting(10, 1000);
    assert!(!patience.ran_out_at(500));
    assert!(!patience.ran_out_at(509));
    assert!(patience.ran_out_at(510));
    assert!(Patience::starting(0, 7).ran_out_at(7));
}

/// What copying makes of a file whose size and whose bytes read are these, the
/// last of them again and again, and the pages it asked for.
fn copy_of(
    sizes: &[u64],
    reads: &[u64],
) -> (Result<usize, crate::files::Fault>, std::vec::Vec<u64>) {
    use core::cell::RefCell;
    let endless = |values: &[u64]| {
        let last = *values.last().unwrap();
        let values: std::vec::Vec<u64> = values.into();
        RefCell::new(values.into_iter().chain(core::iter::repeat(last)))
    };
    let (sizes, reads) = (endless(sizes), endless(reads));
    let pages = RefCell::new(std::vec::Vec::new());
    let size = || Ok(sizes.borrow_mut().next().unwrap());
    let fill = |most: u64| {
        pages.borrow_mut().push(most);
        let read = reads.borrow_mut().next().unwrap();
        Ok(((), read.min(most.saturating_mul(4096))))
    };
    let copied = crate::files::copied(size, fill).map(|((), read)| read);
    (copied, pages.into_inner())
}

#[test]
fn a_file_is_copied_whole_with_room_to_see_that_it_grew() {
    for (size, pages) in [
        (0, 1),
        (4095, 1),
        (4096, 2),
        (4097, 2),
        ((1 << 20) - 1, 256),
    ] {
        let read = usize::try_from(size).unwrap();
        assert_eq!(copy_of(&[size], &[size]), (Ok(read), std::vec![pages]));
    }
    assert_eq!(
        copy_of(&[10, 5000], &[4096, 5000]),
        (Ok(5000), std::vec![1, 2])
    );
    assert_eq!(copy_of(&[5000], &[10]), (Ok(10), std::vec![2]));
}

#[test]
fn a_copy_holds_at_most_max_copied_pages() {
    use crate::files::{Fault, MAX_COPIED};
    let most = MAX_COPIED * 4096;
    let all = usize::try_from(most).unwrap();
    assert_eq!(copy_of(&[most], &[most]), (Ok(all), std::vec![MAX_COPIED]));
    for size in [most + 1, most * 10, u64::MAX] {
        let too_large = Err(Fault::Channel(Error::NoMemory));
        assert_eq!(
            copy_of(&[size], &[size]),
            (too_large, std::vec![MAX_COPIED])
        );
    }
}

#[test]
fn a_file_that_grows_on_every_try_is_told_as_busy() {
    use crate::files::{Fault, Refusal};
    let busy = Refusal::Directory(adkos_protocols::directory::Failure::Busy);
    let (copied, pages) = copy_of(&[10], &[u64::MAX]);
    assert_eq!(copied, Err(Fault::Failed(busy)));
    assert_eq!(pages, [1; 4]);
}
