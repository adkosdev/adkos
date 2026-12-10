//! The rules of a capsule manifest (`idl/capsule.adl`) that its encoding
//! cannot express: the identifier's spelling, which runtime goes with which
//! kind, the order of levels and waits, the publisher's text, and one
//! encoding for each list of needs and offers, so one manifest has one hash.
#![no_std]
#![forbid(unsafe_code)]

use adkos_proto::capsule::{
    Capsule, HealthPolicy, Kind, Lifecycle, NEEDS_PER_PAGE, Need, NeedIndex, NeedPage, Offers,
    Runtime, Start,
};
use adkos_wire::{MAX_BODY, Wire, encode};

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
    /// A page of needs is empty, or a page before the last is not full.
    Pages,
    /// Needs or offers out of order or repeated.
    Order,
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
    Ok(())
}

/// Checks the index of needs: no page named twice.
pub fn check_index(index: &NeedIndex) -> Result<(), Error> {
    let pages = index.pages.as_slice();
    for (at, page) in pages.iter().enumerate() {
        if pages.get(..at).unwrap_or_default().contains(page) {
            return Err(Error::Order);
        }
    }
    Ok(())
}

/// Checks the pages an index names, in its order, encoded at `level`: every
/// page but the last full, none empty, and the needs across them in
/// ascending order of their encoded bytes with no two alike.
pub fn check_needs(pages: &[NeedPage<'_>], level: u32) -> Result<(), Error> {
    let mut order = Ascending::new();
    for (at, page) in pages.iter().enumerate() {
        let needs = page.needs.as_slice();
        let last = at.saturating_add(1) == pages.len();
        if needs.is_empty() || (!last && needs.len() != NEEDS_PER_PAGE) {
            return Err(Error::Pages);
        }
        for need in needs {
            if !need_text_holds(need) {
                return Err(Error::Text);
            }
            order.push(need, level)?;
        }
    }
    Ok(())
}

/// Checks the offers, encoded at `level`: in ascending order of their
/// encoded bytes, with no two alike.
pub fn check_offers(offers: &Offers<'_>, level: u32) -> Result<(), Error> {
    let mut order = Ascending::new();
    for protocol in offers.protocols.as_slice() {
        order.push(protocol, level)?;
    }
    Ok(())
}

/// Lowercase ASCII letters, digits and `_`, in 3 to 5 parts that are not
/// empty, separated by `.`.
fn is_identifier(id: &str) -> bool {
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
/// their encoded bytes.
struct Ascending {
    previous: [u8; MAX_BODY],
    len: Option<usize>,
}

impl Ascending {
    const fn new() -> Self {
        Self {
            previous: [0; MAX_BODY],
            len: None,
        }
    }

    fn push<'a, T: Wire<'a>>(&mut self, item: &T, level: u32) -> Result<(), Error> {
        let mut bytes = [0; MAX_BODY];
        let (len, _) = encode(item, level, &mut bytes, &mut []).map_err(|_| Error::Order)?;
        let current = bytes.get(..len).ok_or(Error::Order)?;
        if let Some(previous) = self.len
            && self.previous.get(..previous) >= Some(current)
        {
            return Err(Error::Order);
        }
        self.previous = bytes;
        self.len = Some(len);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
