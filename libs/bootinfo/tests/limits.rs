//! The boot information's limits, [`MAX_EVENT_LOG`], [`MAX_LOADER`] and
//! [`MAX_DEVICETREE`],
//! driven to the limit, ten times over it and to absurd values. The event
//! log comes from firmware memory and the spans from the loader, so their
//! sizes are whatever those wrote.

use std::cell::Cell;

use adkos_bootinfo::{
    BootInfo, Description, Display, MAX_DEVICETREE, MAX_EVENT_LOG, MAX_LOADER, Span,
    devicetree_size, digest_size, event_size,
};

/// Where an event log entry's data size lies when it has no digests: after
/// its PCR index, its event type and its digest count, each a `u32`.
const NO_DIGESTS_DATA_AT: usize = 3 * size_of::<u32>();
/// The TPM algorithm ID of SHA-1, the digest of the log's first entry.
const SHA1: u16 = 0x0004;

/// Where the first entry's data size lies: after its PCR index, event type
/// and SHA-1 digest (TCG PC Client Platform Firmware Profile, 10.2).
fn first_data_at() -> usize {
    let sha1 = digest_size(SHA1).unwrap_or_default();
    size_of::<[u32; 2]>().saturating_add(sha1)
}

fn info() -> BootInfo {
    BootInfo::new(
        Span::default(),
        Span::default(),
        Span::default(),
        Span::default(),
        Display::NONE,
        0,
        0,
    )
}

/// The size `event_size` gives the entry whose start is `head`, followed in
/// memory by `whole` bytes in all, and the furthest byte it asked to read.
fn sized(head: &[u8], whole: usize, first: bool) -> (Option<usize>, usize) {
    let mut memory = vec![0; whole.max(head.len())];
    memory
        .iter_mut()
        .zip(head)
        .for_each(|(to, from)| *to = *from);
    let furthest = Cell::new(0);
    let read = |at: usize, len: usize| {
        let end = at.checked_add(len)?;
        furthest.set(furthest.get().max(end));
        memory.get(at..end)
    };
    let size = event_size(read, first);
    (size, furthest.get())
}

/// The start of an entry without digests that claims `data` bytes of data.
fn claiming(data: u32, data_at: usize) -> Vec<u8> {
    let mut head = vec![0; data_at];
    head.extend_from_slice(&data.to_le_bytes());
    head
}

/// The data size that makes an entry without digests `size` bytes long.
fn data_for(size: usize) -> u32 {
    let header = NO_DIGESTS_DATA_AT.saturating_add(size_of::<u32>());
    u32::try_from(size.saturating_sub(header)).unwrap_or(u32::MAX)
}

#[test]
fn an_event_log_entry_of_max_event_log_bytes_is_sized() {
    let head = claiming(data_for(MAX_EVENT_LOG), NO_DIGESTS_DATA_AT);
    let (size, furthest) = sized(&head, MAX_EVENT_LOG, false);
    assert_eq!(size, Some(MAX_EVENT_LOG));
    assert_eq!(furthest, MAX_EVENT_LOG);
}

#[test]
fn entries_claiming_ten_times_max_event_log_or_u32_max_bytes_are_refused_unread() {
    let header = NO_DIGESTS_DATA_AT.saturating_add(size_of::<u32>());
    let ten_times = data_for(MAX_EVENT_LOG.saturating_mul(10));
    let just_over = data_for(MAX_EVENT_LOG).saturating_add(1);
    for data in [just_over, ten_times, u32::MAX] {
        let head = claiming(data, NO_DIGESTS_DATA_AT);
        let (size, furthest) = sized(&head, header, false);
        assert_eq!(size, None, "data {data}");
        assert_eq!(furthest, header, "data {data}");
        let head = claiming(data, first_data_at());
        let first_header = first_data_at().saturating_add(size_of::<u32>());
        assert_eq!(sized(&head, first_header, true), (None, first_header));
    }
    let head = claiming(data_for(MAX_EVENT_LOG), NO_DIGESTS_DATA_AT);
    assert_eq!(sized(&head, MAX_EVENT_LOG, false).0, Some(MAX_EVENT_LOG));
}

#[test]
fn an_event_log_span_beyond_max_event_log_is_not_handed_over() {
    let mut info = info();
    let limit = u64::try_from(MAX_EVENT_LOG).unwrap();
    let at_limit = Span {
        address: 0x1000,
        len: limit,
    };
    info.event_log = at_limit;
    assert_eq!(info.event_log(), Some(at_limit));
    for len in [limit.saturating_add(1), limit.saturating_mul(10), u64::MAX] {
        info.event_log = Span { len, ..at_limit };
        assert_eq!(info.event_log(), None, "length {len}");
    }
    info.event_log = at_limit;
    assert_eq!(info.event_log(), Some(at_limit));
}

#[test]
fn a_loader_span_beyond_max_loader_is_not_handed_over() {
    let mut info = info();
    let limit = u64::try_from(MAX_LOADER).unwrap();
    let at_limit = Span {
        address: 0x1000,
        len: limit,
    };
    info.loader = at_limit;
    assert_eq!(info.loader(), Some(at_limit));
    for len in [limit.saturating_add(1), limit.saturating_mul(10), u64::MAX] {
        info.loader = Span { len, ..at_limit };
        assert_eq!(info.loader(), None, "length {len}");
    }
    info.loader = at_limit;
    assert_eq!(info.loader(), Some(at_limit));
}

#[test]
fn a_devicetree_beyond_max_devicetree_is_neither_copied_nor_handed_over() {
    let header = |size: u64| {
        let size = u32::try_from(size).unwrap_or(u32::MAX).to_be_bytes();
        let [m0, m1, m2, m3] = 0xd00d_feed_u32.to_be_bytes();
        [m0, m1, m2, m3, size[0], size[1], size[2], size[3]]
    };
    let mut info = info();
    let limit = u64::try_from(MAX_DEVICETREE).unwrap();
    let at_limit = Span {
        address: 0x1000,
        len: limit,
    };
    assert_eq!(devicetree_size(header(limit)), Some(MAX_DEVICETREE));
    info.devicetree = at_limit;
    assert_eq!(info.description(), Some(Description::Devicetree(at_limit)));
    for len in [limit.saturating_add(1), limit.saturating_mul(10), u64::MAX] {
        assert_eq!(devicetree_size(header(len)), None, "length {len}");
        info.devicetree = Span { len, ..at_limit };
        assert_eq!(info.description(), None, "length {len}");
    }
    info.devicetree = at_limit;
    assert_eq!(info.description(), Some(Description::Devicetree(at_limit)));
}
