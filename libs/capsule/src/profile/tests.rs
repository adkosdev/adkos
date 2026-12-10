use adkos_proto::capsule::{
    Destination, DeviceRule, Entry, Extension, Grants, Machine, Match, Narrow, Powerbox,
    ProtocolRef, Quota, Route, Stores, Virtio, Whole,
};
use adkos_wire::{Blob, Bytes, List, Ref, Text};

use super::*;

const MACHINE: [u8; INSTALL_ID] = [7; INSTALL_ID];

fn list<T: Copy + Default, const N: usize>(items: &[T]) -> List<T, N> {
    List::from_slice(items).unwrap()
}

fn policy() -> Policy<'static> {
    Policy::default()
        .with_powerbox(Powerbox::Open)
        .with_zone(Text("Europe/Madrid"))
}

fn profile() -> Profile<'static> {
    Profile::default()
        .with_version(1)
        .with_target(Target::Machine(
            Machine::default().with_install_id(Bytes(&MACHINE)),
        ))
        .with_sources(Sources::Whole(Whole::default()))
        .with_policy(policy())
}

fn entry(id: &'static str, root: bool) -> Entry<'static> {
    Entry::default().with_id(Text(id)).with_root(root)
}

fn route(client: &'static str, server: &'static str, protocol: u32) -> Route<'static> {
    Route::default()
        .with_protocol(ProtocolRef::System(protocol))
        .with_client(Text(client))
        .with_server(Text(server))
}

#[test]
fn a_plain_profile_holds() {
    assert_eq!(check(&profile()), Ok(()));
}

#[test]
fn a_profile_names_its_machine_and_a_version() {
    assert_eq!(check(&profile().with_version(0)), Err(Error::Profile));
    let short = Target::Machine(Machine::default().with_install_id(Bytes(&[7; 31])));
    assert_eq!(check(&profile().with_target(short)), Err(Error::Profile));
}

#[test]
fn publishers_come_only_with_a_sorted_fixed_list_of_stores() {
    let (a, b) = (Blob([1; 64]), Blob([2; 64]));
    let fixed = Sources::Fixed(Ref::new([3; 64]));
    let with = |sources, keys: &[Blob]| profile().with_sources(sources).with_publishers(list(keys));
    assert_eq!(check(&with(fixed, &[a, b])), Ok(()));
    assert_eq!(
        check(&with(Sources::Whole(Whole::default()), &[a])),
        Err(Error::Profile)
    );
    assert_eq!(check(&with(fixed, &[b, a])), Err(Error::Order));
    let stores = |files: &[Blob]| Stores::default().with_files(list(files));
    assert_eq!(check_stores(&stores(&[a, b])), Ok(()));
    assert_eq!(check_stores(&stores(&[])), Err(Error::Profile));
    assert_eq!(check_stores(&stores(&[b, a])), Err(Error::Order));
}

#[test]
fn the_policy_follows_a_clock() {
    let with = |policy| check(&profile().with_policy(policy));
    assert_eq!(with(policy().with_restart_minute(Some(1439))), Ok(()));
    assert_eq!(with(policy().with_channel(Some(Text("beta-2")))), Ok(()));
    for broken in [
        policy().with_restart_minute(Some(1440)),
        policy().with_zone(Text("")),
        policy().with_zone(Text("Europe/Mad rid")),
        policy().with_channel(Some(Text("Beta"))),
    ] {
        assert_eq!(with(broken), Err(Error::Profile), "{broken:?}");
    }
}

#[test]
fn capsules_are_sorted_with_one_root() {
    let page = |entries: &[Entry<'static>]| EntryPage::default().with_entries(list(entries));
    let (a, b) = (entry("org.example.a", true), entry("org.example.b", false));
    assert_eq!(check_entries(&[page(&[a, b])]), Ok(()));
    assert_eq!(check_entries(&[page(&[b, a])]), Err(Error::Order));
    assert_eq!(
        check_entries(&[page(&[a, a.with_root(false)])]),
        Err(Error::Order)
    );
    assert_eq!(check_entries(&[page(&[b])]), Err(Error::Root));
    assert_eq!(
        check_entries(&[page(&[a, b.with_root(true)])]),
        Err(Error::Root)
    );
    assert_eq!(
        check_entries(&[page(&[entry("calc", true)])]),
        Err(Error::Id)
    );
    assert_eq!(check_entries(&[page(&[a]), page(&[b])]), Err(Error::Pages));
}

#[test]
fn routes_are_sorted_and_route_a_protocol_once_per_client() {
    let page = |routes: &[Route<'static>]| [RoutePage::default().with_routes(list(routes))];
    let one = route("org.example.a", "org.example.b", 1);
    let two = route("org.example.a", "org.example.b", 2);
    assert_eq!(check_routes(&page(&[one, two]), 0), Ok(()));
    assert_eq!(check_routes(&page(&[two, one]), 0), Err(Error::Order));
    let elsewhere = route("org.example.a", "org.example.c", 1);
    assert_eq!(check_routes(&page(&[one, elsewhere]), 0), Err(Error::Order));
    let itself = route("org.example.a", "org.example.a", 1);
    assert_eq!(check_routes(&page(&[itself]), 0), Err(Error::Rule));
}

#[test]
fn quotas_are_sorted_by_capsule() {
    let page = |ids: &[&'static str]| {
        let mut quotas = List::default();
        for id in ids {
            quotas.push(Quota::default().with_id(Text(id))).unwrap();
        }
        [QuotaPage::default().with_quotas(quotas)]
    };
    assert_eq!(
        check_quotas(&page(&["org.example.a", "org.example.b"])),
        Ok(())
    );
    assert_eq!(
        check_quotas(&page(&["org.example.b", "org.example.a"])),
        Err(Error::Order)
    );
    assert_eq!(check_quotas(&page(&["a"])), Err(Error::Id));
}

#[test]
fn device_rules_keep_some_matches_that_can_be_met() {
    let virtio = |device| Match::Virtio(Virtio::default().with_device(device));
    let rule = |only: &[Match<'static>]| {
        let rule = DeviceRule::default()
            .with_driver(Text("org.example.net"))
            .with_only(list(only));
        [DevicePage::default().with_rules(list(&[rule]))]
    };
    assert_eq!(check_devices(&rule(&[virtio(1), virtio(2)]), 0), Ok(()));
    assert_eq!(check_devices(&rule(&[]), 0), Err(Error::Rule));
    assert_eq!(check_devices(&rule(&[virtio(0)]), 0), Err(Error::Match));
    assert_eq!(
        check_devices(&rule(&[virtio(2), virtio(1)]), 0),
        Err(Error::Order)
    );
}

#[test]
fn user_rules_are_sorted_and_spelled() {
    let user = |account| UserRules::default().with_account(account);
    assert_eq!(check_users(&[user(1), user(2)]), Ok(()));
    assert_eq!(check_users(&[user(2), user(2)]), Err(Error::Order));
    let filtered = user(1).with_network(Network::Through(Text("filter")));
    assert_eq!(check_user(&filtered), Err(Error::Id));
    let extension = |kind| {
        Extension::default()
            .with_kind(Text(kind))
            .with_critical(true)
    };
    let hours = extension("org.example.hours");
    let both = [hours, extension("org.example.minutes")];
    assert_eq!(check_user(&user(1).with_extensions(list(&both))), Ok(()));
    assert_eq!(
        check_user(&user(1).with_extensions(list(&[hours, hours]))),
        Err(Error::Order)
    );
}

#[test]
fn user_lists_hold_something_in_one_order() {
    let ids = |ids: &[Text<'static, 96>]| IdList::default().with_ids(list(ids));
    let (a, b) = (Text("org.example.a"), Text("org.example.b"));
    assert_eq!(check_ids(&ids(&[a, b])), Ok(()));
    assert_eq!(check_ids(&ids(&[])), Err(Error::Rule));
    assert_eq!(check_ids(&ids(&[b, a])), Err(Error::Order));

    let narrow = |rights| {
        Narrow::default()
            .with_id(a)
            .with_protocol(ProtocolRef::System(3))
            .with_rights_kept(rights)
    };
    let narrowing = |items: &[Narrow<'static>]| NarrowList::default().with_narrow(list(items));
    assert_eq!(check_narrow(&narrowing(&[narrow(1)]), 0), Ok(()));
    assert_eq!(
        check_narrow(&narrowing(&[narrow(1), narrow(2)]), 0),
        Err(Error::Order)
    );
    assert_eq!(check_narrow(&narrowing(&[]), 0), Err(Error::Rule));

    let host = |name| Destination::default().with_host(Text(name)).with_port(443);
    let reach =
        |items: &[Destination<'static>]| DestinationList::default().with_destinations(list(items));
    assert_eq!(
        check_destinations(&reach(&[host("example.org")]), 0),
        Ok(())
    );
    assert_eq!(
        check_destinations(&reach(&[host("Example.org")]), 0),
        Err(Error::Rule)
    );
    assert_eq!(
        check_destinations(&reach(&[host("a..org")]), 0),
        Err(Error::Rule)
    );
    let twice = [host("example.org"), host("example.org")];
    assert_eq!(check_destinations(&reach(&twice), 0), Err(Error::Order));
    let any_port = host("example.org").with_port(0);
    assert_eq!(
        check_destinations(&reach(&[any_port, host("example.org")]), 0),
        Err(Error::Order)
    );
    assert_eq!(
        check_destinations(&reach(&[any_port, host("example.net")]), 0),
        Err(Error::Order)
    );
    assert_eq!(
        check_destinations(&reach(&[host("example.net"), any_port]), 0),
        Ok(())
    );
}

#[test]
fn a_user_record_narrows_something() {
    let free = UserRules::default()
        .with_account(1)
        .with_capsules(CapsuleChoice::Whole(Whole::default()))
        .with_network(Network::Whole(Whole::default()))
        .with_may_install(true);
    assert_eq!(check_user(&free), Err(Error::Rule));
    assert_eq!(check_user(&free.with_may_install(false)), Ok(()));
    let offline = free.with_network(Network::None(Whole::default()));
    assert_eq!(check_user(&offline), Ok(()));
}

#[test]
fn an_optional_index_is_absent_rather_than_empty() {
    let (a, b) = (Ref::<UserRules<'_>>::new([1; 64]), Ref::new([2; 64]));
    assert_eq!(check_index::<UserRules<'_>>(&[]), Ok(()));
    assert_eq!(check_present_index::<UserRules<'_>>(&[]), Err(Error::Pages));
    assert_eq!(check_present_index(&[a, b]), Ok(()));
    assert_eq!(check_present_index(&[a, a]), Err(Error::Order));
}

#[test]
fn guests_get_devices_only_from_capsules_that_make_them() {
    let page = |grants| {
        let root = entry("org.example.a", true).with_grants(grants);
        [EntryPage::default().with_entries(list(&[root]))]
    };
    let both = Grants::VIRTUAL_MACHINES.union(Grants::GUEST_DEVICES);
    assert_eq!(check_entries(&page(both)), Ok(()));
    assert_eq!(
        check_entries(&page(Grants::GUEST_DEVICES)),
        Err(Error::Rule)
    );
}

#[test]
fn an_install_id_of_zeros_names_no_machine() {
    let zeros = Target::Machine(Machine::default().with_install_id(Bytes(&[0; INSTALL_ID])));
    assert_eq!(check(&profile().with_target(zeros)), Err(Error::Profile));
}
