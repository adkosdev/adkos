//! Memory requests and quotas pushed far over their limits, as
//! `docs/limits.md` asks: the caller is refused with an error and charged
//! nothing, the kernel's reserve stays intact, other processes keep
//! allocating, and the caller works again within its limits.

use super::*;
use crate::process::launch::MOST_SMALL_TABLES;
use adkos_abi::{LARGE_DMA, MAX_DMA, map};

#[test]
fn allocations_over_the_largest_are_refused_whatever_the_free_memory() {
    let (mut system, mut user) = connected();
    user.free_kib = Some(u64::MAX);
    for pages in [
        MAX_ALLOCATION_PAGES + 1,
        MAX_ALLOCATION_PAGES * 10,
        u64::from(u32::MAX),
        u64::MAX,
    ] {
        assert_eq!(
            call(&mut system, &mut user, A, call::ALLOCATE, [pages, 0, 0, 0]),
            Error::BadAddress.code(),
            "{pages}"
        );
    }
    assert_eq!(system.processes[A].used, 0);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::ALLOCATE,
            [MAX_ALLOCATION_PAGES, 0, 0, 0]
        ),
        0x9000_0000
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::ALLOCATE,
            [MAX_ALLOCATION_PAGES, 0, 0, 0]
        ),
        0x9000_0000
    );
}

#[test]
fn shared_memory_over_the_largest_is_refused_whatever_the_free_memory() {
    let (mut system, mut user) = connected();
    user.free_kib = Some(u64::MAX);
    for pages in [
        MAX_SHARED_PAGES + 1,
        MAX_SHARED_PAGES * 10,
        u64::from(u32::MAX),
        u64::MAX,
    ] {
        assert_eq!(
            call(&mut system, &mut user, A, call::SHARE, [pages, 0, 0, 0]),
            Error::BadAddress.code(),
            "{pages}"
        );
    }
    assert_eq!(system.processes[A].used, 0);
    assert!(is_handle(call(
        &mut system,
        &mut user,
        B,
        call::SHARE,
        [MAX_SHARED_PAGES, 0, 0, 0]
    )));
}

#[test]
fn dma_buffers_over_the_largest_are_refused() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    for pages in [
        MAX_DMA_PAGES + 1,
        LARGE_DMA_PAGES - 1,
        LARGE_DMA_PAGES + 1,
        MAX_DMA_PAGES * 10,
        u64::from(u32::MAX),
        u64::MAX,
    ] {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                A,
                call::MAP,
                [dma, pages, 0x2000, 0]
            ),
            Error::BadAddress.code(),
            "{pages}"
        );
    }
    assert_eq!(system.processes[A].used, 0);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::MAP,
            [dma, MAX_DMA_PAGES, 0x2000, 0]
        ),
        0x7000_0000
    );
    let before = system.processes[A].used;
    let large = [dma, LARGE_DMA_PAGES, 0x2000, 0];
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, large),
        0x7000_0000
    );
    assert_eq!(system.processes[A].used, before + LARGE_DMA_PAGES);
}

/// Maps DMA memory for the driver `A` as `words` ask, and returns the answer.
fn map_within(system: &mut System, user: &mut User, dma: u64, words: &[u64]) -> u64 {
    user.memory.insert(
        0x5000,
        words.iter().flat_map(|word| word.to_le_bytes()).collect(),
    );
    let arguments = [dma, 0x5000, 0x2000, map::DMA_WITHIN];
    call(system, user, A, call::MAP, arguments)
}

#[test]
fn dma_options_size_a_buffer_in_bytes_and_charge_whole_pages() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    for (bytes, pages) in [
        (1, 1),
        (PAGE_BYTES + 1, 2),
        (MAX_DMA, MAX_DMA_PAGES),
        (LARGE_DMA, LARGE_DMA_PAGES),
    ] {
        let before = system.processes[A].used;
        let answer = map_within(&mut system, &mut user, dma, &[32, bytes, 0, 0]);
        assert_eq!(answer, 0x7000_0000, "{bytes}");
        assert_eq!(system.processes[A].used, before + pages, "{bytes}");
        assert_eq!(words::<1>(&user, 0x2000), [pages * PAGE_BYTES]);
    }
}

#[test]
fn dma_options_refused_charge_nothing() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    for words in [
        [0, 1, 0, 0],
        [40, 1, 0, 0],
        [32, 0, 0, 0],
        [32, MAX_DMA * 10, 0, 0],
        [32, LARGE_DMA * 10, 0, 0],
        [32, u64::MAX, 0, 0],
        [32, 1, 65, 0],
        [32, 1, u64::MAX, 0],
        [32, 1, 0, 1],
    ] {
        let answer = map_within(&mut system, &mut user, dma, &words);
        assert_eq!(answer, Error::BadCall.code(), "{words:?}");
    }
    let unread = [dma, 0, 0x2000, map::DMA_WITHIN];
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, unread),
        Error::BadAddress.code()
    );
    user.memory
        .insert(0x5000, [32_u64, 1, 0, 0].map(u64::to_le_bytes).concat());
    let unanswered = [dma, 0x5000, 0, map::DMA_WITHIN];
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, unanswered),
        Error::BadAddress.code()
    );
    assert_eq!(system.processes[A].used, 0);
    assert_eq!(user.held, 0);
}

#[test]
fn a_dma_buffer_whose_last_byte_a_device_cannot_reach_is_refused_and_charges_nothing() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    for bits in [1, 12] {
        let answer = map_within(&mut system, &mut user, dma, &[32, 1, bits, 0]);
        assert_eq!(answer, Error::NoMemory.code(), "{bits} bits");
    }
    assert_eq!((system.processes[A].used, user.held), (0, 0));
    for kind in [map::ANY, map::DMA] {
        let mapped = call(&mut system, &mut user, A, call::MAP, [dma, 1, 0x2000, kind]);
        assert_eq!(mapped, 0x7000_0000, "kind {kind}");
        assert_eq!(user.last, u64::MAX, "kind {kind}");
    }
    for bits in [13, 32, 63, 64] {
        let answer = map_within(&mut system, &mut user, dma, &[32, 1, bits, 0]);
        assert_eq!(answer, 0x7000_0000, "{bits} bits");
    }
}

/// Maps `memory` `attempts` times and returns the addresses of the
/// mappings made.
fn map_many(system: &mut System, user: &mut User, memory: u64, attempts: usize) -> Vec<u64> {
    (0..attempts)
        .map(|_| call(system, user, A, call::MAP, [memory, 0, 0x6000, 0]))
        .filter(|&result| result != Error::NoMemory.code())
        .collect()
}

#[test]
fn ten_times_the_mappings_leave_the_limit_and_one_unmapped_makes_room() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let mapped = map_many(&mut system, &mut user, memory, MAX_MAPPINGS * 10);
    assert_eq!(mapped.len(), MAX_MAPPINGS);
    assert_eq!(system.processes[A].mapped.len(), MAX_MAPPINGS);
    assert_eq!(
        call(&mut system, &mut user, A, call::UNMAP, [mapped[0], 0, 0, 0]),
        0
    );
    assert_eq!(
        map_many(&mut system, &mut user, memory, MAX_MAPPINGS).len(),
        1
    );
}

#[test]
#[ignore = "long: a million calls; run in release with `--ignored`"]
fn extreme_a_million_mappings_never_pass_the_limit() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let mapped = map_many(&mut system, &mut user, memory, 1_000_000);
    assert_eq!(mapped.len(), MAX_MAPPINGS);
    for address in mapped {
        assert_eq!(
            call(&mut system, &mut user, A, call::UNMAP, [address, 0, 0, 0]),
            0
        );
    }
    assert!(system.processes[A].mapped.is_empty());
    assert_eq!(
        map_many(&mut system, &mut user, memory, MAX_MAPPINGS * 10).len(),
        MAX_MAPPINGS
    );
}

#[test]
fn the_free_memory_reserve_holds_against_every_charge_ten_times_over() {
    let (mut system, mut user) = connected();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    user.free_kib = Some((RESERVE_PAGES + 1) * 4);
    assert_eq!(
        call(&mut system, &mut user, A, call::ALLOCATE, [1, 0, 0, 0]),
        0x9000_0000
    );
    let charged = system.processes[A].used;
    for pages in [2, 10, MAX_ALLOCATION_PAGES].repeat(10) {
        for (number, arguments) in [
            (call::ALLOCATE, [pages, 0, 0, 0]),
            (call::SHARE, [pages.min(MAX_SHARED_PAGES), 0, 0, 0]),
            (call::MAP, [dma, pages.min(MAX_DMA_PAGES), 0x2000, 0]),
        ] {
            assert_eq!(
                call(&mut system, &mut user, A, number, arguments),
                Error::NoMemory.code(),
                "{number} {pages}"
            );
        }
    }
    assert_eq!(system.processes[A].used, charged);
    user.free_kib = Some((RESERVE_PAGES + MAX_ALLOCATION_PAGES) * 4);
    for id in [A, B] {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                id,
                call::ALLOCATE,
                [MAX_ALLOCATION_PAGES, 0, 0, 0]
            ),
            0x9000_0000
        );
    }
}

#[test]
#[ignore = "long: a million calls; run in release with `--ignored`"]
fn extreme_a_million_requests_at_the_reserve_take_nothing() {
    let (mut system, mut user) = connected();
    user.free_kib = Some(RESERVE_PAGES * 4);
    for _ in 0..1_000_000 {
        assert_eq!(
            call(&mut system, &mut user, A, call::ALLOCATE, [1, 0, 0, 0]),
            Error::NoMemory.code()
        );
    }
    assert_eq!(system.processes[A].used, 0);
    user.free_kib = Some(u64::MAX);
    assert_eq!(
        call(&mut system, &mut user, A, call::ALLOCATE, [1, 0, 0, 0]),
        0x9000_0000
    );
}

#[test]
fn an_absurd_quota_saturates_its_kernel_cost() {
    let absurd = Quota {
        pages: u64::MAX,
        handles: u64::MAX,
        messages: u64::MAX,
        programs: u64::MAX,
    };
    assert_eq!(kernel_pages(absurd), u64::MAX.div_ceil(PAGE_BYTES));
    let (mut system, _) = system();
    assert!(system.create(B, absurd));
    assert_eq!(system.processes[B].messages, u64::MAX);
}

#[test]
fn a_program_at_its_table_share_is_refused_and_the_others_are_not() {
    let (mut system, mut user) = connected();
    assert_eq!(LEAST_TABLES, 20);
    let share = LEAST_TABLES + 10;
    system.limit_tables(A, share);
    let allocate = |system: &mut System, user: &mut User, id| {
        call(system, user, id, call::ALLOCATE, [1, 0, 0, 0])
    };
    user.tables = share - tables_for(1);
    assert_eq!(allocate(&mut system, &mut user, A), 0x9000_0000);
    let charged = system.processes[A].used;
    for tables in [user.tables + 1, share, share * 10, 1_000_000, u64::MAX] {
        user.tables = tables;
        let refused = allocate(&mut system, &mut user, A);
        assert_eq!(refused, Error::NoMemory.code(), "{tables}");
        user.tables = 0;
        assert_eq!(allocate(&mut system, &mut user, B), 0x9000_0000);
        assert_eq!(system.admit(A, user.held, tables), tables <= share);
    }
    assert_eq!(system.processes[A].used, charged + 5);
    user.tables = 0;
    assert_eq!(allocate(&mut system, &mut user, A), 0x9000_0000);
}

/// A parent with `share` page tables, none in use, and a budget of `pages`.
fn parent_with(share: u64, pages: u64) -> (System, User, u64) {
    let (mut system, user, launcher) = launcher();
    system.processes.get_mut(A).unwrap().budget = pages;
    system.limit_tables(A, share);
    (system, user, launcher)
}

/// Launches a program with `pages`; whether it started, and `NoMemory` if not.
fn launched(system: &mut System, user: &mut User, launcher: u64, pages: u64) -> bool {
    let result = Error::decode(launch(system, user, launcher, (0x2000, 5), pages));
    assert!(matches!(result, Ok(_) | Err(Error::NoMemory)));
    result.is_ok()
}

#[test]
fn equal_launches_get_equal_parts_of_the_table_share_which_come_back() {
    let (mut system, mut user, launcher) = parent_with(1000, 1000);
    for child in 0..4 {
        assert!(launched(&mut system, &mut user, launcher, 200));
        let lent = &system.processes[FIRST_LAUNCHED + child];
        assert_eq!(lent.table_budget, 200);
        let parent = system.processes[A].spare_tables();
        assert_eq!(parent, 1000 - 200 * u64::from(child + 1));
    }
    for child in 0..4 {
        system.finish(FIRST_LAUNCHED + child, crate::UserRun::default());
    }
    assert_eq!(system.processes[A].spare_tables(), 1000);
}

#[test]
fn a_small_program_is_lent_more_than_its_part_of_the_tables() {
    for (pages, tables) in [
        (1, LEAST_TABLES),
        (400, 100),
        (1024, MOST_SMALL_TABLES),
        (1_000_000, MOST_SMALL_TABLES),
        (u64::MAX - 1, 512),
    ] {
        let (mut system, mut user, launcher) = parent_with(512, u64::MAX - 1);
        assert!(launched(&mut system, &mut user, launcher, pages));
        let lent = system.processes[FIRST_LAUNCHED].table_budget;
        assert_eq!(lent, tables, "{pages}");
    }
    let (mut system, mut user, launcher) = parent_with(100, u64::MAX - 1);
    assert!(launched(&mut system, &mut user, launcher, 1024));
    assert_eq!(system.processes[FIRST_LAUNCHED].table_budget, 50);
    let (mut system, mut user, launcher) = parent_with(2048, u64::MAX - 1);
    assert!(launched(&mut system, &mut user, launcher, 1_000_000));
    let lent = system.processes[FIRST_LAUNCHED].table_budget;
    assert_eq!(lent, MOST_SMALL_TABLES);
}

#[test]
fn memory_pressure_rises_before_the_tables_run_out() {
    let (mut system, _) = connected();
    system.limit_tables(A, 160);
    let serial = system.processes[A].serial;
    for (tables, level) in [
        (119, pressure::NONE),
        (120, pressure::LOW),
        (150, pressure::CRITICAL),
        (u64::MAX, pressure::CRITICAL),
        (0, pressure::NONE),
    ] {
        system.admit(A, 0, tables);
        assert_eq!(system.level((A, serial)), Some(level), "{tables}");
    }
    system.supervise(A, None, 1);
    system.admit(A, 0, 160);
    system.restart(A, true).unwrap();
    assert_eq!(system.level((A, serial)), Some(pressure::NONE));
}

#[test]
fn a_launch_needs_the_least_tables_whatever_the_share() {
    for share in [0, 1, LEAST_TABLES - 1] {
        let (mut system, mut user, launcher) = parent_with(share, 1000);
        for _ in 0..10 {
            assert!(!launched(&mut system, &mut user, launcher, 100), "{share}");
        }
        assert_eq!(system.processes[A].spare_tables(), share);
        assert_eq!(system.processes[A].lent, 0);
        system.limit_tables(A, LEAST_TABLES);
        assert!(launched(&mut system, &mut user, launcher, 100));
        assert_eq!(system.processes[A].spare_tables(), 0);
    }
    for (tables, pages) in [
        (1_000_000, 1000),
        (u64::MAX - 1, 1000),
        (u64::MAX - 1, u64::MAX - 1),
    ] {
        let (mut system, mut user, launcher) = parent_with(tables, pages);
        assert!(launched(&mut system, &mut user, launcher, 100));
        let lent = system.processes[FIRST_LAUNCHED].table_budget;
        assert!((LEAST_TABLES..=tables).contains(&lent));
        assert_eq!(system.processes[A].spare_tables(), tables - lent);
    }
}

fn is_handle(result: u64) -> bool {
    result < 1 << 32
}
