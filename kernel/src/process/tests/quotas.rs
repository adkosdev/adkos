//! Memory requests and quotas pushed far over their limits, as
//! `docs/limits.md` asks: the caller is refused with an error and charged
//! nothing, the kernel's reserve stays intact, other processes keep
//! allocating, and the caller works again within its limits.

use super::*;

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
    assert_eq!(system.processes[&A].used, 0);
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
    assert_eq!(system.processes[&A].used, 0);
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
    assert_eq!(system.processes[&A].used, 0);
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
}

/// A DMA or register map whose result address the caller cannot write is
/// refused before anything is mapped or charged, however often it repeats.
#[test]
fn a_dma_map_refused_for_a_bad_result_address_charges_nothing() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    let registers = Object::Registers {
        base: 0xfe00_0000,
        size: 0x1000,
    };
    let registers = system.grant(A, registers, Rights::MAP).unwrap();
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [registers, 0, 0, 0]),
        Error::BadAddress.code()
    );
    for _ in 0..10 {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                A,
                call::MAP,
                [dma, MAX_DMA_PAGES, 0, 0]
            ),
            Error::BadAddress.code()
        );
    }
    assert_eq!(system.processes[&A].used, 0);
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
    assert_eq!(system.processes[&A].mapped.len(), MAX_MAPPINGS);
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
    assert!(system.processes[&A].mapped.is_empty());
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
    let charged = system.processes[&A].used;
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
    assert_eq!(system.processes[&A].used, charged);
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
    assert_eq!(system.processes[&A].used, 0);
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
    assert_eq!(system.processes[&B].messages, u64::MAX);
}

fn is_handle(result: u64) -> bool {
    result < 1 << 32
}
