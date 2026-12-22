extern crate std;

use super::{Dma, Framebuffer, Global, Patience, Registers, Shared, Text};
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
        physical: 0,
    };
    assert!(dma.write(4092, &[1, 2, 3, 4]));
    assert_eq!(dma.read::<4>(4092), Some([1, 2, 3, 4]));
    assert_eq!(dma.word(4092), Some(u32::from_le_bytes([1, 2, 3, 4])));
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
        physical: 0x1000,
    };
    assert_eq!(dma.bus(0), Ok(0x1000));
    assert_eq!(dma.bus(4096), Ok(0x2000));
    assert_eq!(dma.bus(4097), Err(crate::Error::BadAddress));
    dma.physical = u64::MAX;
    assert_eq!(dma.bus(1), Err(crate::Error::BadAddress));
}

/// A configuration space that lists `caps` (type, BAR, offset, length) as
/// virtio capabilities from 0x40, the notify one 20 bytes long with
/// multiplier 4.
#[expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "a few capabilities from 0x40 stay inside 256 bytes"
)]
fn virtio_space(caps: &[(u8, u8, u32, u32)]) -> [u8; 256] {
    let mut space = [0; 256];
    space[0x06] = 1 << 4;
    space[0x34] = 0x40;
    for (index, &(kind, bar, offset, len)) in caps.iter().enumerate() {
        let at = 0x40 + 0x20 * index;
        let next = if index + 1 == caps.len() {
            0
        } else {
            at + 0x20
        };
        space[at..at + 5].copy_from_slice(&[0x09, next as u8, 20, kind, bar]);
        space[at + 8..at + 12].copy_from_slice(&offset.to_le_bytes());
        space[at + 12..at + 16].copy_from_slice(&len.to_le_bytes());
        space[at + 16..at + 20].copy_from_slice(&4_u32.to_le_bytes());
    }
    space
}

#[test]
fn a_virtio_layout_lies_in_the_common_configuration_s_bar_and_registers() {
    use super::virtio::{Layout, Region};
    let good = [
        (1, 4, 0, 0x38),
        (3, 4, 0x1000, 4),
        (4, 4, 0x2000, 8),
        (2, 4, 0x3000, 0x1000),
    ];
    let layout = Layout::find(&virtio_space(&good), 0x4000).unwrap();
    assert_eq!(
        layout.common,
        Region {
            bar: 4,
            offset: 0,
            len: 0x38
        }
    );
    assert_eq!(
        layout.notify,
        (
            Region {
                bar: 4,
                offset: 0x3000,
                len: 0x1000
            },
            4
        )
    );
    assert_eq!(layout.device.offset, 0x2000);
    assert!(
        Layout::find(&virtio_space(&good), 0x3fff).is_none(),
        "past the registers"
    );
    let mut other_bar = good;
    other_bar[2].1 = 1;
    assert!(Layout::find(&virtio_space(&other_bar), 0x4000).is_none());
    let mut short = good;
    short[0].3 = 0x30;
    assert!(Layout::find(&virtio_space(&short), 0x4000).is_none());
    let mut huge = good;
    huge[2].2 = u32::MAX;
    assert!(Layout::find(&virtio_space(&huge), 0x4000).is_none());
    assert!(
        Layout::find(&virtio_space(&good[..2]), 0x4000).is_none(),
        "no notify area"
    );
    let mut looping = virtio_space(&good[..1]);
    looping[0x41] = 0x40;
    assert!(Layout::find(&looping, 0x4000).is_none());
    assert!(Layout::find(&[0xff; 256], usize::MAX).is_none());
}

#[test]
fn an_average_count_shows_two_decimals() {
    assert_eq!(crate::measure::average(2003, 1000), "2.00");
    assert_eq!(crate::measure::average(2015, 1000), "2.01");
    assert_eq!(crate::measure::average(7, 0), "0.00");
    assert_eq!(
        crate::measure::average(u64::MAX, 1),
        "184467440737095516.15"
    );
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
    assert!(explain(Fault::Failed(Failure::NotFound)).contains("/net/dns"));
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
