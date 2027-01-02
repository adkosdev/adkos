//! A run of `network_queue` requests built by the IDL's generated code,
//! answered by the drivers' shared code over memory lent and taken back, and
//! packets that come among them. The client is told whole packets, in order,
//! in memory it posted, and no other byte of it changes.
#![no_main]

use std::cell::RefCell;
use std::collections::VecDeque;

use adkos_protocols::network_queue::{Piece, Request, SINCE};
use adkos_serve::block::Page;
use adkos_serve::network_queue::{MAX_DEPTH, PACKET, REGIONS, Receiver, Sender};
use adkos_serve::regions::Region;
use adkos_wire::List;
use adkos_wire::arbitrary::{Arbitrary, Source};
use libfuzzer_sys::fuzz_target;

const LENT: usize = 8192;

struct Lent<'a>(&'a RefCell<Vec<u8>>);

impl Page for Lent<'_> {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        out.copy_from_slice(&self.0.borrow()[offset..offset + out.len()]);
        out.len()
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        self.0.borrow_mut()[offset..offset + bytes.len()].copy_from_slice(bytes);
        bytes.len()
    }
}

impl Region for Lent<'_> {
    fn bytes(&self) -> u64 {
        self.0.borrow().len() as u64
    }
}

/// A piece of memory in the queue.
#[derive(Clone, Copy)]
struct Posted {
    number: u32,
    region: usize,
    at: usize,
}

/// What the client gave the queue and what came.
#[derive(Default)]
struct Model {
    posted: VecDeque<Posted>,
    /// Each part of a packet, where it went and whether the packet goes on.
    filled: VecDeque<(Posted, Vec<u8>, bool)>,
    dropped: u32,
    waiting: bool,
}

impl Model {
    fn holds(&self, number: u32) -> bool {
        let filled = self.filled.iter().map(|(posted, ..)| posted);
        filled
            .chain(&self.posted)
            .any(|posted| posted.number == number)
    }

    fn deliver(&mut self, packet: &[u8], size: usize) {
        let parts: Vec<&[u8]> = packet.chunks(size).collect();
        if parts.len() > self.posted.len() {
            self.dropped += 1;
            return;
        }
        for (index, part) in parts.iter().enumerate() {
            let posted = self.posted.pop_front().expect("as many as parts");
            let more = index + 1 < parts.len();
            self.filled.push_back((posted, part.to_vec(), more));
        }
    }
}

/// A request near what fits, which one drawn whole almost never is.
fn near(request: Request, size: usize, source: &mut Source<'_>) -> Request {
    if source.below(4) == 0 {
        return request;
    }
    let region = source.below(REGIONS + 1) as u32;
    match request {
        Request::Send(send) => {
            let mut pieces = List::default();
            for _ in 0..source.below(5) {
                let piece = Piece::default()
                    .with_region(source.below(REGIONS + 1) as u32)
                    .with_offset(source.below(LENT + 64) as u64)
                    .with_length(source.below(1600) as u32);
                let _ = pieces.push(piece);
            }
            Request::Send(
                send.with_pieces(pieces)
                    .with_offload(None)
                    .with_vlan(None)
                    .with_stamp(false)
                    .with_launch(None),
            )
        }
        Request::Post(post) => Request::Post(
            post.with_posted(source.below(40) as u32)
                .with_count(source.below(9) as u16)
                .with_region(region)
                .with_offset((source.below(LENT / size + 1) * size) as u64)
                .with_headers(None),
        ),
        Request::Receive(receive) => Request::Receive(
            receive
                .with_most(source.below(40) as u16)
                .with_wait(source.below(4000) as u32),
        ),
        Request::TakeBack(back) => Request::TakeBack(back.with_region(region)),
        other => other,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let (depth, size) = (source.below(40), 64 * source.below(40));
    let receiver = Receiver::new(depth as u32, size as u32);
    let right = size > 0 && depth <= MAX_DEPTH as usize && PACKET.div_ceil(size) <= depth;
    assert_eq!(receiver.is_some(), right);
    let Some(mut receiver) = receiver else {
        return;
    };
    let regions: Vec<_> = (0..REGIONS as u8 + 1)
        .map(|index| RefCell::new(vec![index; LENT]))
        .collect();
    let mut sender = Sender::default();
    let mut kept = [None; REGIONS];
    let (mut model, mut clock) = (Model::default(), 0);
    while !source.is_empty() {
        clock += source.below(5) as u64;
        let drawn = Request::arbitrary(&mut source, SINCE);
        match near(drawn, size, &mut source) {
            Request::Lend(_) => {
                let region = source.below(regions.len());
                let number = receiver.regions.lend(Lent(&regions[region]));
                assert_eq!(number, sender.regions.lend(Lent(&regions[region])));
                let free = kept.iter().position(Option::is_none);
                assert_eq!(number, free.map(|free| free as u32));
                if let Some(free) = free {
                    kept[free] = Some(region);
                }
            }
            Request::TakeBack(back) => {
                let number = back.region as usize;
                let held = kept.get(number).copied().flatten();
                let used = model.filled.iter().map(|(posted, ..)| posted);
                let free = held.is_some()
                    && !used
                        .chain(&model.posted)
                        .any(|posted| posted.region == number);
                assert_eq!(receiver.take_back(back.region).is_ok(), free);
                if free {
                    assert!(sender.regions.take_back(back.region).is_some());
                    kept[number] = None;
                }
            }
            Request::Send(send) => {
                let mut whole = Some(Vec::new());
                for piece in send.pieces.as_slice() {
                    let region = kept.get(piece.region as usize).copied().flatten();
                    let end = piece.offset.checked_add(piece.length.into());
                    let fits = region.filter(|_| end.is_some_and(|end| end <= LENT as u64));
                    whole = whole.zip(fits).map(|(mut whole, region)| {
                        let from = piece.offset as usize;
                        let to = from + piece.length as usize;
                        whole.extend_from_slice(&regions[region].borrow()[from..to]);
                        whole
                    });
                }
                let plain = send.offload.is_none()
                    && send.vlan.is_none()
                    && !send.stamp
                    && send.launch.is_none();
                let expected = whole.filter(|whole| plain && (14..=PACKET).contains(&whole.len()));
                let mut packet = [0; PACKET];
                let sent = sender.packet(&send, &mut packet).ok();
                assert_eq!(sent.map(|len| packet[..len].to_vec()), expected);
            }
            Request::Post(post) => {
                let count = usize::from(post.count);
                let region = kept.get(post.region as usize).copied().flatten();
                let end = post.offset.checked_add((count * size) as u64);
                let numbers = u64::from(post.posted)..u64::from(post.posted) + count as u64;
                let held = model.filled.len() + model.posted.len();
                let fits = region.is_some()
                    && count > 0
                    && post.headers.is_none()
                    && post.offset.is_multiple_of(64)
                    && end.is_some_and(|end| end <= LENT as u64)
                    && numbers.end <= u64::from(u32::MAX)
                    && numbers.clone().all(|number| !model.holds(number as u32))
                    && held + count <= depth;
                assert_eq!(receiver.post(&post).is_ok(), fits, "{post:?}");
                if fits {
                    model.posted.extend((0..count).map(|index| Posted {
                        number: post.posted + index as u32,
                        region: post.region as usize,
                        at: post.offset as usize + index * size,
                    }));
                }
            }
            Request::Receive(receive) => {
                let most = usize::from(receive.most);
                let fits = !model.waiting && (PACKET.div_ceil(size)..=64).contains(&most);
                assert_eq!(receiver.receive(receive).is_ok(), fits);
                model.waiting |= fits;
            }
            Request::Cancel(_) => {
                assert_eq!(receiver.cancel(), model.waiting);
                model.waiting = false;
                model.filled.clear();
                model.posted.clear();
            }
            _ => {}
        }
        for fill in 0..source.below(3) {
            let packet = vec![fill as u8 + 9; 14 + source.below(PACKET - 13)];
            let mut before: Vec<Vec<u8>> = regions
                .iter()
                .map(|region| region.borrow().clone())
                .collect();
            let old = model.filled.len();
            receiver.deliver(&packet, clock);
            model.deliver(&packet, size);
            for (posted, part, _) in model.filled.iter().skip(old) {
                let region = kept[posted.region].expect("posted memory stays lent");
                before[region][posted.at..posted.at + part.len()].copy_from_slice(part);
            }
            assert!(
                regions
                    .iter()
                    .zip(&before)
                    .all(|(now, was)| *now.borrow() == *was)
            );
        }
        let Some(answer) = receiver.answer(clock) else {
            continue;
        };
        assert!(core::mem::take(&mut model.waiting));
        assert_eq!(answer.dropped, core::mem::take(&mut model.dropped));
        let mut whole = true;
        for received in answer.packets.as_slice() {
            let (posted, part, more) = model.filled.pop_front().expect("a packet that came");
            assert_eq!(
                (received.posted, received.length as usize, received.more),
                (posted.number, part.len(), more)
            );
            whole = !more;
        }
        assert!(whole, "a packet cut short");
    }
});
