use adkos_proto::capsule::{
    Guest, HealthPolicy, Lifecycle, Native, Need, ProtocolRef, Restart, Wasm,
};
use adkos_wire::{List, Ref, Text};

use super::*;

fn native(entry: &str) -> Runtime<'_> {
    Runtime::Native(Native::default().with_entry(Text(entry)))
}

fn lifecycle() -> Lifecycle {
    Lifecycle::default()
        .with_start(Start::Persistent)
        .with_restart(
            Restart::default()
                .with_max(3)
                .with_window_ms(60_000)
                .with_backoff_ms(100)
                .with_backoff_max_ms(5_000),
        )
}

fn capsule() -> Capsule<'static> {
    Capsule::default()
        .with_id(Text("org.example.calc"))
        .with_kind(Kind::App)
        .with_runtime(native("bin/calc"))
        .with_min_level(1)
        .with_target_level(2)
        .with_lifecycle(lifecycle())
}

fn need(system: u32) -> Need<'static> {
    Need::default().with_protocol(ProtocolRef::System(system))
}

fn page(first: u32, count: u32) -> NeedPage<'static> {
    let mut needs = List::default();
    for protocol in first..first.saturating_add(count) {
        needs.push(need(protocol)).unwrap();
    }
    NeedPage::default().with_needs(needs)
}

#[test]
fn a_plain_manifest_holds() {
    assert_eq!(check(&capsule()), Ok(()));
}

#[test]
fn identifiers_are_reverse_domain_names_of_three_to_five_parts() {
    for id in [
        "org.example.calc",
        "io.github.some_user.app",
        "a.b.c.d.e",
        "x1.y2.z3",
    ] {
        assert_eq!(check(&capsule().with_id(Text(id))), Ok(()), "{id}");
    }
    for id in [
        "org.example",
        "a.b.c.d.e.f",
        "org..calc",
        "Org.example.calc",
        "org.ex-ample.calc",
        "org.example.calc.",
        "",
        "org.example.cálc",
    ] {
        assert_eq!(check(&capsule().with_id(Text(id))), Err(Error::Id), "{id}");
    }
}

#[test]
fn each_kind_takes_only_its_runtimes() {
    let wasm = Runtime::Wasm(Wasm::default().with_entry(Text("calc.wasm")));
    let guest = Runtime::Vm(Guest::default().with_image(Text("disk.img")));
    let cases = [
        (Kind::App, wasm, true),
        (Kind::Service, native("bin/s"), true),
        (Kind::Driver, native("bin/d"), true),
        (Kind::Driver, wasm, false),
        (Kind::Vm, guest, true),
        (Kind::Vm, native("bin/v"), false),
        (Kind::Launcher, guest, false),
        (Kind::App, native(""), false),
        (Kind::Vm, Runtime::Vm(Guest::default()), false),
    ];
    for (kind, runtime, holds) in cases {
        let driver = (kind == Kind::Driver).then_some(Ref::new([1; 64]));
        let result = check(
            &capsule()
                .with_kind(kind)
                .with_runtime(runtime)
                .with_driver(driver),
        );
        assert_eq!(result.is_ok(), holds, "{kind:?} {runtime:?}");
    }
}

#[test]
fn levels_waits_and_checks_must_agree() {
    assert_eq!(check(&capsule().with_min_level(3)), Err(Error::Levels));
    let on_demand = lifecycle().with_start(Start::OnDemand);
    assert_eq!(
        check(&capsule().with_lifecycle(on_demand)),
        Err(Error::Lifecycle)
    );
    assert_eq!(
        check(&capsule().with_lifecycle(on_demand.with_idle_stop_ms(30_000))),
        Ok(())
    );
    let never = lifecycle().with_restart(Restart::default());
    assert_eq!(check(&capsule().with_lifecycle(never)), Ok(()));
    let windowless = lifecycle().with_restart(lifecycle().restart.with_window_ms(0));
    assert_eq!(
        check(&capsule().with_lifecycle(windowless)),
        Err(Error::Lifecycle)
    );
    let shrinking = lifecycle().with_restart(lifecycle().restart.with_backoff_max_ms(10));
    assert_eq!(
        check(&capsule().with_lifecycle(shrinking)),
        Err(Error::Lifecycle)
    );
    let health = HealthPolicy::default()
        .with_start_grace_ms(1_000)
        .with_check_every_ms(10_000)
        .with_timeout_ms(2_000)
        .with_failures_to_restart(3);
    assert_eq!(check(&capsule().with_health(Some(health))), Ok(()));
    for broken in [
        health.with_check_every_ms(2_000),
        health.with_timeout_ms(0),
        health.with_start_grace_ms(0),
        health.with_failures_to_restart(0),
    ] {
        assert_eq!(
            check(&capsule().with_health(Some(broken))),
            Err(Error::Health)
        );
    }
}

#[test]
fn needs_have_one_encoding() {
    assert_eq!(check_needs(&[], 0), Ok(()));
    assert_eq!(check_needs(&[page(1, 16), page(17, 1)], 0), Ok(()));
    assert_eq!(check_needs(&[page(1, 8), page(9, 9)], 0), Err(Error::Pages));
    assert_eq!(check_needs(&[page(1, 3), page(4, 0)], 0), Err(Error::Pages));
    assert_eq!(check_needs(&[page(2, 1), page(1, 1)], 0), Err(Error::Pages));
    assert_eq!(check_needs(&[page(2, 1)], 0), Ok(()));
    let mut repeated = page(1, 2);
    repeated.needs.push(need(2)).unwrap();
    assert_eq!(check_needs(&[repeated], 0), Err(Error::Order));
    let mut backwards = List::default();
    backwards.push(need(2)).unwrap();
    backwards.push(need(1)).unwrap();
    let backwards = NeedPage::default().with_needs(backwards);
    assert_eq!(check_needs(&[backwards], 0), Err(Error::Order));
    assert_eq!(
        check_needs(&[page(5, 16), page(1, 1)], 0),
        Err(Error::Order)
    );
    let index = |refs: &[u8]| {
        let mut pages = List::default();
        for byte in refs {
            pages.push(Ref::new([*byte; 64])).unwrap();
        }
        NeedIndex::default().with_pages(pages)
    };
    assert_eq!(check_index(&index(&[1, 2])), Ok(()));
    assert_eq!(check_index(&index(&[1, 2, 1])), Err(Error::Order));
}

#[test]
fn the_publisher_s_words_cannot_reorder_the_base_s() {
    let with = |purpose: &'static str| {
        let mut needs = List::default();
        needs
            .push(need(1).with_purpose(Some(Text(purpose))))
            .unwrap();
        [NeedPage::default().with_needs(needs)]
    };
    assert_eq!(check_needs(&with("To save your drawings"), 0), Ok(()));
    for text in ["evil\u{202E}txt", "two\nlines", "\u{2066}x", "bell\u{7}"] {
        assert_eq!(check_needs(&with(text), 0), Err(Error::Text), "{text:?}");
    }
}

#[test]
fn offers_are_sorted_and_unique() {
    let offers = |protocols: &[ProtocolRef<'static>]| {
        Offers::default().with_protocols(List::from_slice(protocols).unwrap())
    };
    let (one, two, named) = (
        ProtocolRef::System(1),
        ProtocolRef::System(2),
        ProtocolRef::Named(Text("org.example.thing")),
    );
    assert_eq!(check_offers(&offers(&[one, two, named]), 0), Ok(()));
    assert_eq!(check_offers(&offers(&[]), 0), Ok(()));
    assert_eq!(check_offers(&offers(&[two, one]), 0), Err(Error::Order));
    assert_eq!(check_offers(&offers(&[one, one]), 0), Err(Error::Order));
}

#[test]
fn only_a_driver_carries_a_driver_record() {
    let record = Some(Ref::new([1; 64]));
    assert_eq!(check(&capsule().with_driver(record)), Err(Error::Driver));
    let driver = capsule().with_kind(Kind::Driver);
    assert_eq!(check(&driver), Err(Error::Driver));
    assert_eq!(check(&driver.with_driver(record)), Ok(()));
}
