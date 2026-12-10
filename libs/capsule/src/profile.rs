//! The rules of a profile that its encoding cannot express: the machine it
//! is for, one session root, identifiers spelled as capsules are, and one
//! encoding for each list, so one profile has one hash. Whether a route or
//! a quota names a capsule the profile installs is checked when the
//! profile is applied, with all its records at hand.

use adkos_proto::capsule::{
    CapsuleChoice, Destination, DestinationList, DevicePage, ENTRIES_PER_PAGE, Entry, EntryPage,
    Grants, INSTALL_ID, IdList, Narrow, NarrowList, Network, Policy, Profile, QUOTAS_PER_PAGE,
    QuotaPage, ROUTES_PER_PAGE, RULES_PER_PAGE, RoutePage, Sources, Stores, Target, UserRules,
};
use adkos_wire::Ref;

use crate::driver::can_match;
use crate::{Ascending, Error, ascending, distinct, is_identifier, page_shape, strictly_ascending};

/// Minutes in a day.
const DAY_MINUTES: u16 = 24 * 60;

/// Checks the profile's own record: a machine to apply to (an install id
/// that is not all zero), a version above
/// 0, publishers sorted with none twice and only with a fixed list of
/// stores, and a policy a clock can follow.
pub fn check(profile: &Profile<'_>) -> Result<(), Error> {
    let Target::Machine(machine) = &profile.target else {
        return Err(Error::Profile);
    };
    let id = machine.install_id.0;
    if profile.version == 0 || id.len() != INSTALL_ID || id.iter().all(|byte| *byte == 0) {
        return Err(Error::Profile);
    }
    let publishers = profile.publishers.as_slice();
    if matches!(profile.sources, Sources::Whole(_)) && !publishers.is_empty() {
        return Err(Error::Profile);
    }
    strictly_ascending(publishers.iter().map(|key| key.0))?;
    policy_holds(&profile.policy)
        .then_some(())
        .ok_or(Error::Profile)
}

/// Checks a fixed list of stores: some, sorted, none twice.
pub fn check_stores(stores: &Stores) -> Result<(), Error> {
    let files = stores.files.as_slice();
    if files.is_empty() {
        return Err(Error::Profile);
    }
    strictly_ascending(files.iter().map(|file| file.0))
}

/// Checks an index: no page or record named twice.
pub fn check_index<T>(pages: &[Ref<T>]) -> Result<(), Error> {
    distinct(pages)
}

/// Checks an index the profile names only when it has something, those of
/// devices and users: not empty, since an empty one means what its absence
/// does, and no page or record named twice.
pub fn check_present_index<T>(pages: &[Ref<T>]) -> Result<(), Error> {
    if pages.is_empty() {
        return Err(Error::Pages);
    }
    distinct(pages)
}

/// Checks the pages of capsules, in their index's order: pages full but the
/// last, identifiers spelled right and ascending, devices handed to guests
/// only by a capsule that may make them, and one session root.
pub fn check_entries(pages: &[EntryPage<'_>]) -> Result<(), Error> {
    page_shape(
        pages.iter().map(|page| page.entries.as_slice().len()),
        ENTRIES_PER_PAGE,
    )?;
    let entries = || pages.iter().flat_map(|page| page.entries.as_slice().iter());
    if !entries().all(|entry| is_identifier(entry.id.0)) {
        return Err(Error::Id);
    }
    strictly_ascending(entries().map(|entry| entry.id.0))?;
    let lone_device_grant = |entry: &&Entry<'_>| {
        entry.grants.contains(Grants::GUEST_DEVICES)
            && !entry.grants.contains(Grants::VIRTUAL_MACHINES)
    };
    if entries().any(|entry| lone_device_grant(&entry)) {
        return Err(Error::Rule);
    }
    let mut roots = entries().filter(|entry| entry.root);
    match (roots.next(), roots.next()) {
        (Some(_), None) => Ok(()),
        _ => Err(Error::Root),
    }
}

/// Checks the pages of routes, encoded at `level`: pages full but the last,
/// a client and a server that differ, the routes ascending by their encoded
/// bytes, and no protocol routed twice to one client.
pub fn check_routes(pages: &[RoutePage<'_>], level: u32) -> Result<(), Error> {
    page_shape(
        pages.iter().map(|page| page.routes.as_slice().len()),
        ROUTES_PER_PAGE,
    )?;
    let mut order = Ascending::new();
    let mut previous = None;
    for route in pages.iter().flat_map(|page| page.routes.as_slice().iter()) {
        if !is_identifier(route.client.0) || !is_identifier(route.server.0) {
            return Err(Error::Id);
        }
        if route.client == route.server {
            return Err(Error::Rule);
        }
        order.push(route, level)?;
        let key = (route.protocol, route.client);
        if previous == Some(key) {
            return Err(Error::Order);
        }
        previous = Some(key);
    }
    Ok(())
}

/// Checks the pages of quotas: pages full but the last, identifiers spelled
/// right and ascending.
pub fn check_quotas(pages: &[QuotaPage<'_>]) -> Result<(), Error> {
    page_shape(
        pages.iter().map(|page| page.quotas.as_slice().len()),
        QUOTAS_PER_PAGE,
    )?;
    let ids = || {
        pages
            .iter()
            .flat_map(|page| page.quotas.as_slice().iter().map(|quota| quota.id.0))
    };
    if !ids().all(is_identifier) {
        return Err(Error::Id);
    }
    strictly_ascending(ids())
}

/// Checks the pages of device rules, encoded at `level`: pages full but the
/// last, drivers spelled right and ascending, and each rule keeping some
/// matches that can be met, ascending by their encoded bytes.
pub fn check_devices(pages: &[DevicePage<'_>], level: u32) -> Result<(), Error> {
    page_shape(
        pages.iter().map(|page| page.rules.as_slice().len()),
        RULES_PER_PAGE,
    )?;
    let rules = || pages.iter().flat_map(|page| page.rules.as_slice().iter());
    for rule in rules() {
        if !is_identifier(rule.driver.0) {
            return Err(Error::Id);
        }
        let only = rule.only.as_slice();
        if only.is_empty() {
            return Err(Error::Rule);
        }
        if !only.iter().all(can_match) {
            return Err(Error::Match);
        }
        ascending(only, level)?;
    }
    strictly_ascending(rules().map(|rule| rule.driver.0))
}

/// Checks the users' records, in their index's order: accounts ascending.
pub fn check_users(users: &[UserRules<'_>]) -> Result<(), Error> {
    strictly_ascending(users.iter().map(|rules| rules.account))
}

/// Checks one user's record: some rule, since a record that narrows
/// nothing means what its absence does, a filter spelled as a capsule, and
/// extensions of kinds spelled as capsules, ascending, none twice.
pub fn check_user(rules: &UserRules<'_>) -> Result<(), Error> {
    if narrows_nothing(rules) {
        return Err(Error::Rule);
    }
    if let Network::Through(filter) = &rules.network
        && !is_identifier(filter.0)
    {
        return Err(Error::Id);
    }
    let kinds = || {
        rules
            .extensions
            .as_slice()
            .iter()
            .map(|extension| extension.kind.0)
    };
    if !kinds().all(is_identifier) {
        return Err(Error::Id);
    }
    strictly_ascending(kinds())
}

fn narrows_nothing(rules: &UserRules<'_>) -> bool {
    matches!(rules.capsules, CapsuleChoice::Whole(_))
        && rules.narrow.is_none()
        && matches!(rules.network, Network::Whole(_))
        && rules.may_install
        && rules.extensions.as_slice().is_empty()
}

/// Checks the capsules a user may run: some, spelled right, ascending.
pub fn check_ids(list: &IdList<'_>) -> Result<(), Error> {
    let ids = list.ids.as_slice();
    if ids.is_empty() {
        return Err(Error::Rule);
    }
    if !ids.iter().all(|id| is_identifier(id.0)) {
        return Err(Error::Id);
    }
    strictly_ascending(ids.iter().map(|id| id.0))
}

/// Checks a user's narrowing, encoded at `level`: some, capsules spelled
/// right, ascending by encoded bytes, and no protocol of one capsule twice.
pub fn check_narrow(list: &NarrowList<'_>, level: u32) -> Result<(), Error> {
    let narrow = list.narrow.as_slice();
    if narrow.is_empty() {
        return Err(Error::Rule);
    }
    if !narrow.iter().all(|each| is_identifier(each.id.0)) {
        return Err(Error::Id);
    }
    ascending(narrow, level)?;
    let same = |pair: &[_]| matches!(pair, [first, second] if same_target(first, second));
    if narrow.windows(2).any(same) {
        return Err(Error::Order);
    }
    Ok(())
}

fn same_target(first: &Narrow<'_>, second: &Narrow<'_>) -> bool {
    first.id == second.id && first.protocol == second.protocol
}

/// Checks the destinations a user may reach, encoded at `level`: some, host
/// names in lowercase, ascending by encoded bytes, none twice, and a host
/// with any port (0) not listed again with one port, which it already
/// covers.
pub fn check_destinations(list: &DestinationList<'_>, level: u32) -> Result<(), Error> {
    let destinations = list.destinations.as_slice();
    if destinations.is_empty() {
        return Err(Error::Rule);
    }
    if !destinations.iter().all(|each| is_host(each.host.0)) {
        return Err(Error::Rule);
    }
    ascending(destinations, level)?;
    let covered = |pair: &[_]| matches!(pair, [first, second] if one_covers_other(first, second));
    if destinations.windows(2).any(covered) {
        return Err(Error::Order);
    }
    Ok(())
}

/// The same host, once with any port. The host is encoded before the port,
/// so in ascending order a host's destinations sit next to each other.
fn one_covers_other(first: &Destination<'_>, second: &Destination<'_>) -> bool {
    first.host == second.host && (first.port == 0 || second.port == 0)
}

/// A host name: labels of lowercase ASCII letters, digits and `-`, none
/// empty, separated by `.`.
fn is_host(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

/// A zone name of the IANA database, a channel of lowercase words, and a
/// restart minute within the day.
fn policy_holds(policy: &Policy<'_>) -> bool {
    let zone = policy.zone.0;
    let zone_ok = !zone.is_empty()
        && zone
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_+-".contains(&byte));
    let channel_ok = policy.channel.is_none_or(|channel| {
        !channel.0.is_empty()
            && channel
                .0
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    });
    let minute_ok = policy
        .restart_minute
        .is_none_or(|minute| minute < DAY_MINUTES);
    zone_ok && channel_ok && minute_ok
}

#[cfg(test)]
mod tests;
