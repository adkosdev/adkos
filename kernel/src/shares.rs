//! How the kernel splits the memory free at boot between the services it
//! starts, and whether each share can start its service at all.
//!
//! Attack: none, page counts the kernel computes from the frames free at
//! boot and the sizes of the signed initrd's images

use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU64;

use adkos_bootinfo::PAGE_SIZE;

use crate::lock::Locks;
use crate::process;
use crate::{
    CARD, FILES, FreeFrames, Platform, SELFTEST, SERVICE, SHELL, TIME, USERS, UserCheckError,
};

/// The process of the user-mode check that launches a copy of itself.
pub(crate) const HELLO: u32 = 1;

/// Spare pages are shared so that one in every `RECORDS_PER_PAGE + 1` holds
/// the records of the others.
const RECORD_PAGE_SHARE: u64 = process::RECORDS_PER_PAGE + 1;

/// Page tables every service gets before the rest are split by weight: small
/// services map as many separate ranges as large ones.
const SERVICE_TABLES: u64 = 64;

/// Pages one page table maps.
const PAGES_PER_TABLE: u64 = 512;

/// Pages the service that stretches a disk password gets before the rest are
/// split by weight: what that takes at the least cost a volume may have, 64 MiB.
const PASSWORD_PAGES: u64 = (64 << 20) / PAGE_SIZE;

/// What a service holds at once that has three clients and lends nothing: a
/// machine with little memory needs the rest to open its disk.
const FEW: process::Quota = process::Quota {
    handles: 16,
    messages: 3 * adkos_abi::CHANNEL_DEPTH as u64,
    ..SERVICE
};

/// What the driver of the network card holds at once: what it was given and two
/// queues, which it opens again after each time it is started again. What the
/// network service left unread when it ended counts against its messages.
const CARD_DRIVER: process::Quota = process::Quota {
    handles: 32,
    ..SERVICE
};

/// Whether service `id` stretches a disk password: `users` to open the disk,
/// and in test mode, which starts no `users`, `selftest` to time it.
const fn stretches(id: u32) -> bool {
    matches!(id, USERS | SELFTEST)
}

/// The part of the `spare` pages kept for the service that [`stretches`]: [`PASSWORD_PAGES`], or
/// none where that is over four fifths of them. Such a machine is too small to open its disk,
/// whatever that service gets, so the pages go to starting the services that say so.
fn for_passwords(spare: u64, ids: &[u32]) -> u64 {
    if spare >= PASSWORD_PAGES / 4 * 5 && ids.iter().any(|&id| stretches(id)) {
        PASSWORD_PAGES
    } else {
        0
    }
}

/// Splits the pages free at boot, less the kernel's reserve and the kernel
/// heap their quotas and records can take, between the services in `ids`:
/// first what stretching a disk password takes, then the rest by weight, so their
/// budgets never add up to more than was free.
///
/// The second answer is its share of the table zone, less the kernel's own
/// reserve there and the tables of that heap, split the same way.
pub(crate) fn service(free: FreeFrames, ids: &[u32], id: u32) -> (process::Quota, u64) {
    let weight = |id| match id {
        SHELL => 8,
        FILES | USERS => 4,
        _ => 1,
    };
    let quota = |id| process::Quota {
        programs: match id {
            SHELL => SERVICE.programs,
            HELLO => 1,
            _ => 0,
        },
        ..match id {
            TIME => FEW,
            CARD => CARD_DRIVER,
            _ => SERVICE,
        }
    };
    let weights =
        NonZeroU64::new(ids.iter().map(|&id| weight(id)).sum()).unwrap_or(NonZeroU64::MIN);
    let services = NonZeroU64::new(ids.len() as u64).unwrap_or(NonZeroU64::MIN);
    let kernel = ids
        .iter()
        .map(|&id| process::kernel_pages(quota(id)))
        .sum::<u64>();
    let spare = free.spare(kernel.saturating_add(process::RESERVE_PAGES));
    let records = spare.div_ceil(RECORD_PAGE_SHARE);
    let spare = spare.saturating_sub(records);
    let passwords = for_passwords(spare, ids);
    let own = if stretches(id) { passwords } else { 0 };
    let heap = kernel.saturating_add(records) / PAGES_PER_TABLE;
    let tables = free
        .tables
        .saturating_sub(process::RESERVE_TABLES.saturating_add(heap));
    let each = SERVICE_TABLES.min(tables / services);
    let left = tables.saturating_sub(each.saturating_mul(services.get()));
    let weighed = |frames: u64| (frames / weights).saturating_mul(weight(id));
    let quota = process::Quota {
        pages: own.saturating_add(weighed(spare.saturating_sub(passwords))),
        ..quota(id)
    };
    (quota, each.saturating_add(weighed(left)))
}

/// Creates service `id` with its share of the `free` frames.
pub(crate) fn create<L: Locks>(
    system: &mut process::System<L>,
    free: FreeFrames,
    ids: &[u32],
    id: u32,
) {
    let (quota, tables) = service(free, ids, id);
    system.create(id, quota);
    system.limit_tables(id, tables);
}

/// Lets [`HELLO`] launch the test programs of `initrd`, so that it can kill
/// one, and endorse one.
pub(crate) fn let_hello_launch<L: Locks>(system: &mut process::System<L>, initrd: &'static [u8]) {
    system.programs(initrd, None);
    system.grant(HELLO, process::Object::Launcher, process::Rights::WRITE);
    system.grant(HELLO, process::Object::Endorser, process::Rights::WRITE);
}

/// A service whose share of the free memory may not hold its image, stack
/// and page tables, so it may never start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shortfall {
    name: &'static str,
    what: &'static str,
    needed: u64,
    share: u64,
    free: u64,
}

impl fmt::Display for Shortfall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kib = |pages: u64| pages.saturating_mul(PAGE_SIZE / 1024);
        write!(
            formatter,
            "not enough memory: {} needs {} KiB{} to start, its share of the {} KiB free is {} KiB",
            self.name,
            kib(self.needed),
            self.what,
            kib(self.free),
            kib(self.share)
        )
    }
}

/// The pages free on `platform`, if each service in `drivers` is sure to
/// start its image in `images` with its share of them.
pub(crate) fn room(
    platform: &impl Platform,
    drivers: &[(u32, &'static str)],
    images: &[&[u8]],
) -> Result<FreeFrames, UserCheckError> {
    let free = platform.free_frames();
    let pages: Vec<u64> = images
        .iter()
        .map(|image| platform.image_pages(image))
        .collect();
    shortfall(drivers, &pages, free).map_or(Ok(free), |short| Err(UserCheckError::NoMemory(short)))
}

/// The first service in `drivers` whose share of the `free` frames may not
/// start its image of `images` pages, if any.
fn shortfall(
    drivers: &[(u32, &'static str)],
    images: &[u64],
    free: FreeFrames,
) -> Option<Shortfall> {
    let ids: Vec<u32> = drivers.iter().map(|&(id, _)| id).collect();
    drivers
        .iter()
        .zip(images)
        .flat_map(|(&(id, name), &image)| {
            let (quota, tables) = service(free, &ids, id);
            let short = |what, needed, share, free| Shortfall {
                name,
                what,
                needed,
                share,
                free,
            };
            let needed = process::start_tables(image);
            [
                short("", process::start_pages(image), quota.pages, free.total()),
                short(" of page tables", needed, tables, free.tables),
            ]
        })
        .find(|shortfall| shortfall.share < shortfall.needed)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::{INPUT, NET};

    /// `program` free frames, no guard, and more tables than the services need.
    const fn frames(program: u64) -> FreeFrames {
        FreeFrames {
            program,
            guard: 0,
            tables: 4096,
        }
    }

    #[test]
    fn boot_services_split_the_free_memory_past_the_reserve() {
        let ids = [SHELL, FILES, USERS, NET, INPUT];
        let alone = process::Quota {
            programs: 0,
            ..SERVICE
        };
        let kernel = process::RESERVE_PAGES
            + process::kernel_pages(SERVICE)
            + 4 * process::kernel_pages(alone);
        let records = 2304 / process::RECORDS_PER_PAGE;
        let free = frames(kernel + 2304 + records);
        let quota = |free, id| service(free, &ids, id).0;
        let pages = ids.map(|id| quota(free, id).pages);
        assert_eq!(pages, [1024, 512, 512, 128, 128]);
        assert_eq!(pages.iter().sum::<u64>(), 2304);
        assert_eq!(quota(free, SHELL).handles, SERVICE.handles);
        assert_eq!(quota(free, SHELL).programs, SERVICE.programs);
        assert_eq!(quota(free, FILES).programs, 0);
        assert_eq!(quota(frames(kernel), SHELL).pages, 0);
        let guarded = FreeFrames {
            program: free.program - 1000,
            guard: 1000,
            ..free
        };
        assert_eq!(ids.map(|id| quota(guarded, id).pages), pages);
        let wide = FreeFrames {
            guard: 2 * kernel,
            ..frames(2304 + records)
        };
        assert_eq!(ids.map(|id| quota(wide, id).pages), pages);
    }

    #[test]
    fn the_time_service_holds_few_handles_and_messages() {
        let (quota, _) = service(frames(1 << 20), &[SHELL, FILES, TIME], TIME);
        assert_eq!((quota.handles, quota.messages), (16, 48));
        assert!(quota.handles < SERVICE.handles && quota.messages < SERVICE.messages);
        assert!(quota.pages > 0);
    }

    #[test]
    fn the_driver_of_the_card_holds_what_it_is_given_again() {
        let (quota, _) = service(frames(1 << 20), &[SHELL, NET, CARD], CARD);
        assert_eq!((quota.handles, quota.messages), (32, SERVICE.messages));
    }

    #[test]
    fn a_password_can_be_stretched_before_the_rest_is_split() {
        let ids = [SHELL, FILES, USERS, INPUT];
        let pages = |free: u64| ids.map(|id| service(frames(free), &ids, id).0.pages);
        let plenty = pages(1 << 20);
        let shared = plenty[2] - PASSWORD_PAGES;
        assert_eq!([shared, plenty[0]], [plenty[1], 2 * plenty[1]]);
        let mut last = [0; 4];
        let mut openings = 0;
        let step = if cfg!(miri) { 997 } else { 97 };
        for free in (0..200_000).step_by(step) {
            let now = pages(free);
            assert!(now.iter().sum::<u64>() <= free);
            if now[2] >= PASSWORD_PAGES && last[2] < PASSWORD_PAGES {
                let rest = now.iter().sum::<u64>() - PASSWORD_PAGES;
                assert!(
                    rest.abs_diff(PASSWORD_PAGES / 4) < step as u64 + 17,
                    "{now:?}"
                );
                openings += 1;
            } else {
                assert!(now.iter().zip(last).all(|(now, last)| *now >= last));
            }
            last = now;
        }
        assert_eq!(openings, 1);
        let ids = [SHELL, INPUT, SELFTEST];
        let quota = |id| service(frames(1 << 16), &ids, id).0.pages;
        assert_eq!(quota(SELFTEST), quota(INPUT) + PASSWORD_PAGES);
    }

    #[test]
    fn boot_services_split_the_table_zone_past_the_reserve() {
        let ids = [SHELL, FILES, USERS, NET, INPUT];
        let tables = |tables| {
            let free = FreeFrames {
                tables,
                ..frames(0)
            };
            ids.map(|id| service(free, &ids, id).1)
        };
        let each = SERVICE_TABLES;
        let alone = process::Quota {
            programs: 0,
            ..SERVICE
        };
        let heap = process::kernel_pages(SERVICE) + 4 * process::kernel_pages(alone);
        let reserve = process::RESERVE_TABLES + heap / PAGES_PER_TABLE;
        let past = reserve + 5 * each;
        assert_eq!(tables(past), [each; 5]);
        assert_eq!(
            tables(past + 18),
            [each + 8, each + 4, each + 4, each + 1, each + 1]
        );
        assert_eq!(tables(reserve + 5), [1; 5]);
        assert_eq!(tables(reserve), [0; 5]);
        for zone in [0, 1, past, past + 17, 1 << 20, u64::MAX] {
            let sum = tables(zone)
                .iter()
                .map(|&share| u128::from(share))
                .sum::<u128>();
            assert!(sum <= u128::from(zone.saturating_sub(reserve)));
        }
    }

    /// The fewest frames, under 2^20, that are `enough`, as any more must be.
    fn fewest(enough: impl Fn(u64) -> bool) -> u64 {
        let (mut short, mut found) = (0, 1 << 20);
        assert!(!enough(short) && enough(found));
        while found.abs_diff(short) > 1 {
            let middle = u64::midpoint(short, found);
            if enough(middle) {
                found = middle;
            } else {
                short = middle;
            }
        }
        found
    }

    #[test]
    fn a_service_is_short_only_when_its_share_may_not_start_its_image() {
        let drivers = [(SHELL, "shell"), (FILES, "files")];
        let images = [1, 8192];
        let pages = |program| shortfall(&drivers, &images, frames(program));
        let short = pages(8000).unwrap();
        assert_eq!(short.name, "files");
        assert_eq!(short.needed, process::start_pages(8192));
        assert!(short.share < short.needed);
        assert!(pages(0).is_some_and(|short| short.name == "shell"));
        let enough = fewest(|free| pages(free).is_none());
        let alone = [(INPUT, "input")];
        let start = process::start_pages(1);
        let exact = fewest(|free| service(frames(free), &[INPUT], INPUT).0.pages >= start);
        assert_eq!(shortfall(&alone, &[1], frames(exact)), None);
        assert!(shortfall(&alone, &[1], frames(exact - 1)).is_some());
        let files = service(frames(enough), &[SHELL, FILES], FILES).0.pages;
        assert!(files >= process::start_pages(8192));
        assert!(files < process::start_pages(8192) + 4);
    }

    #[test]
    fn a_service_whose_tables_do_not_fit_its_share_is_short() {
        let alone = [(INPUT, "input")];
        let needed = process::start_tables(1);
        let with = |tables| {
            let free = FreeFrames {
                tables,
                ..frames(1 << 20)
            };
            shortfall(&alone, &[1], free)
        };
        let enough = fewest(|tables| with(tables).is_none());
        assert!(enough >= process::RESERVE_TABLES + needed);
        let short = with(enough - 1).unwrap();
        assert_eq!((short.needed, short.share), (needed, needed - 1));
        assert_eq!(
            std::format!("{short}"),
            std::format!(
                "not enough memory: input needs 56 KiB of page tables to start, \
                 its share of the {} KiB free is 52 KiB",
                (enough - 1) * 4
            )
        );
    }
}
