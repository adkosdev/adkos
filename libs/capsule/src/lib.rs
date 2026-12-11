//! The rules of a capsule manifest (`idl/capsule.adl`) that its encoding
//! cannot express: the identifier's spelling, which runtime goes with which
//! kind, the order of levels and waits, the publisher's text, and one
//! encoding for each list of needs and offers, so one manifest has one hash,
//! and the same for what a driver declares ([`driver`]).
#![no_std]
#![forbid(unsafe_code)]

use adkos_proto::capsule::{
    Capsule, HealthPolicy, Kind, Lifecycle, NEEDS_PER_PAGE, Need, NeedIndex, NeedPage, Offers,
    Runtime, Start,
};
use adkos_wire::{MAX_BODY, Wire, encode};

pub mod driver;
pub mod profile;

/// The first rule a manifest breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The identifier is not a reverse domain name of 3 to 5 parts.
    Id,
    /// The runtime does not suit the kind, or names no blob.
    Runtime,
    /// `min_level` is above `target_level`.
    Levels,
    /// The waits and limits of the lifecycle contradict each other.
    Lifecycle,
    /// A health policy that would check in a loop.
    Health,
    /// The publisher's text holds a control or bidirectional character.
    Text,
    /// A page of a list is empty, a page before the last is not full, or an
    /// index a profile names only when it has something is empty.
    Pages,
    /// Items of a list out of order or repeated.
    Order,
    /// A driver record on a capsule that is no driver, or none on a driver.
    Driver,
    /// A match that no device can meet.
    Match,
    /// A resource whose name is not visible ASCII, or a selector that does
    /// not suit its kind.
    Resource,
    /// A firmware list that is empty, or a file with no bytes or a name that
    /// is not visible ASCII.
    Firmware,
    /// DMA limits that contradict each other.
    Dma,
    /// A profile for no machine, with a version of 0, or with a policy no
    /// clock or update can follow.
    Profile,
    /// Not exactly one session root among a profile's capsules.
    Root,
    /// A rule that names the same capsule on both sides, narrows a list to
    /// nothing, names a host that is not a lowercase host name, or a user's
    /// record that narrows nothing.
    Rule,
}

const MIN_PARTS: usize = 3;
const MAX_PARTS: usize = 5;

/// Checks the manifest's own record.
pub fn check(capsule: &Capsule<'_>) -> Result<(), Error> {
    if !is_identifier(capsule.id.0) {
        return Err(Error::Id);
    }
    if !runtime_suits(capsule.kind, &capsule.runtime) {
        return Err(Error::Runtime);
    }
    if capsule.min_level > capsule.target_level {
        return Err(Error::Levels);
    }
    if !lifecycle_holds(&capsule.lifecycle) {
        return Err(Error::Lifecycle);
    }
    if capsule.health.is_some_and(|health| !health_holds(&health)) {
        return Err(Error::Health);
    }
    if (capsule.kind == Kind::Driver) != capsule.driver.is_some() {
        return Err(Error::Driver);
    }
    Ok(())
}

/// Checks the index of needs: no page named twice.
pub fn check_index(index: &NeedIndex) -> Result<(), Error> {
    distinct(index.pages.as_slice())
}

/// Checks the pages an index names, in its order, encoded at `level`: every
/// page but the last full, none empty, and the needs across them in
/// ascending order of their encoded bytes with no two alike.
pub fn check_needs(pages: &[NeedPage<'_>], level: u32) -> Result<(), Error> {
    let needs = pages.iter().map(|page| page.needs.as_slice());
    check_pages(needs, NEEDS_PER_PAGE, level, |need| {
        need_text_holds(need).then_some(()).ok_or(Error::Text)
    })
}

/// Checks pages of one list: every page but the last holds `per_page`
/// items, none is empty, and each item passes `item` and comes strictly
/// after the one before in the order of their encoded bytes at `level`.
fn check_pages<'p, 'a: 'p, T: Wire<'a> + 'p>(
    pages: impl ExactSizeIterator<Item = &'p [T]> + Clone,
    per_page: usize,
    level: u32,
    item: impl Fn(&T) -> Result<(), Error>,
) -> Result<(), Error> {
    page_shape(pages.clone().map(<[T]>::len), per_page)?;
    let mut order = Ascending::new();
    for each in pages.flatten() {
        item(each)?;
        order.push(each, level)?;
    }
    Ok(())
}

/// Every page but the last holds `per_page` items and none is empty, so a
/// list is split into pages one way only.
fn page_shape(lens: impl ExactSizeIterator<Item = usize>, per_page: usize) -> Result<(), Error> {
    let count = lens.len();
    for (at, len) in lens.enumerate() {
        let last = at.saturating_add(1) == count;
        if len == 0 || (!last && len != per_page) {
            return Err(Error::Pages);
        }
    }
    Ok(())
}

/// Keys in strictly ascending order: sorted, none twice.
fn strictly_ascending<K: PartialOrd>(mut keys: impl Iterator<Item = K>) -> Result<(), Error> {
    let Some(mut previous) = keys.next() else {
        return Ok(());
    };
    for key in keys {
        if previous >= key {
            return Err(Error::Order);
        }
        previous = key;
    }
    Ok(())
}

/// No item twice.
fn distinct<T: PartialEq>(items: &[T]) -> Result<(), Error> {
    for (at, each) in items.iter().enumerate() {
        if items.get(..at).unwrap_or_default().contains(each) {
            return Err(Error::Order);
        }
    }
    Ok(())
}

/// Checks the offers, encoded at `level`: in ascending order of their
/// encoded bytes, with no two alike.
pub fn check_offers(offers: &Offers<'_>, level: u32) -> Result<(), Error> {
    ascending(offers.protocols.as_slice(), level)
}

/// Items in ascending order of their encoded bytes at `level`, none twice.
fn ascending<'a, T: Wire<'a>>(items: &[T], level: u32) -> Result<(), Error> {
    let mut order = Ascending::new();
    for each in items {
        order.push(each, level)?;
    }
    Ok(())
}

/// Lowercase ASCII letters, digits and `_`, in 3 to 5 parts that are not
/// empty, separated by `.`.
pub(crate) fn is_identifier(id: &str) -> bool {
    let parts = id.split('.');
    let count = parts.clone().count();
    (MIN_PARTS..=MAX_PARTS).contains(&count)
        && parts.into_iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
}

fn runtime_suits(kind: Kind, runtime: &Runtime<'_>) -> bool {
    match runtime {
        Runtime::Vm(guest) => kind == Kind::Vm && !guest.image.0.is_empty(),
        Runtime::Native(native) => kind != Kind::Vm && !native.entry.0.is_empty(),
        Runtime::Wasm(wasm) => !matches!(kind, Kind::Vm | Kind::Driver) && !wasm.entry.0.is_empty(),
        _ => false,
    }
}

fn lifecycle_holds(lifecycle: &Lifecycle) -> bool {
    let restart = &lifecycle.restart;
    let idle_ok = (lifecycle.start == Start::OnDemand) == (lifecycle.idle_stop_ms > 0);
    let window_ok = (restart.max == 0) == (restart.window_ms == 0);
    idle_ok && window_ok && restart.backoff_ms <= restart.backoff_max_ms
}

fn health_holds(health: &HealthPolicy) -> bool {
    health.start_grace_ms > 0
        && health.failures_to_restart > 0
        && health.timeout_ms > 0
        && health.timeout_ms < health.check_every_ms
}

fn need_text_holds(need: &Need<'_>) -> bool {
    need.purpose
        .is_none_or(|purpose| purpose.0.chars().all(is_plain))
}

/// Not a control character, nor one that changes the direction of the text
/// around it, so the publisher's words cannot reorder the base's.
fn is_plain(c: char) -> bool {
    const BIDI: [char; 12] = [
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ];
    !c.is_control() && !BIDI.contains(&c)
}

/// Items of one list, each strictly after the one before in the order of
/// their encoded bytes. The two buffers take turns holding the item before
/// and the current one, so nothing else of a body's size sits on the stack.
struct Ascending {
    buffers: [[u8; MAX_BODY]; 2],
    previous_len: Option<usize>,
    current_first: bool,
}

impl Ascending {
    const fn new() -> Self {
        Self {
            buffers: [[0; MAX_BODY]; 2],
            previous_len: None,
            current_first: true,
        }
    }

    fn push<'a, T: Wire<'a>>(&mut self, item: &T, level: u32) -> Result<(), Error> {
        let [first, second] = &mut self.buffers;
        let (current, previous) = if self.current_first {
            (first, &*second)
        } else {
            (second, &*first)
        };
        let (len, _) = encode(item, level, current, &mut []).map_err(|_| Error::Order)?;
        let current = current.get(..len).ok_or(Error::Order)?;
        if let Some(previous_len) = self.previous_len
            && previous.get(..previous_len) >= Some(current)
        {
            return Err(Error::Order);
        }
        self.previous_len = Some(len);
        self.current_first = !self.current_first;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
