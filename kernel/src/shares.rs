//! How the kernel splits the memory free at boot between the services it
//! starts, and whether each share can start its service at all.
//!
//! Attack: none, page counts the kernel computes from the frames free at
//! boot and the sizes of the signed initrd's images

use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU64;

use adkos_bootinfo::PAGE_SIZE;

use crate::process;
use crate::{FILES, Platform, SERVICE, SHELL, USERS, UserCheckError};

/// Spare pages are shared so that one in every `RECORDS_PER_PAGE + 1` holds
/// the records of the others.
const RECORD_PAGE_SHARE: u64 = process::RECORDS_PER_PAGE + 1;

/// Splits the pages free at boot, less the kernel's reserve and the kernel
/// heap their quotas and records can take, between the services in `ids` by
/// weight, so their budgets never add up to more than was free.
pub(crate) fn service(free: u64, ids: &[u32], id: u32) -> process::Quota {
    let weight = |id| match id {
        SHELL => 8,
        FILES | USERS => 4,
        _ => 1,
    };
    let quota = |id| process::Quota {
        programs: if id == SHELL { SERVICE.programs } else { 0 },
        ..SERVICE
    };
    let weights =
        NonZeroU64::new(ids.iter().map(|&id| weight(id)).sum()).unwrap_or(NonZeroU64::MIN);
    let kernel = ids
        .iter()
        .map(|&id| process::kernel_pages(quota(id)))
        .sum::<u64>();
    let spare = free.saturating_sub(kernel.saturating_add(process::RESERVE_PAGES));
    let spare = spare.saturating_sub(spare.div_ceil(RECORD_PAGE_SHARE));
    process::Quota {
        pages: (spare / weights).saturating_mul(weight(id)),
        ..quota(id)
    }
}

/// A service whose share of the free memory may not hold its image, stack
/// and page tables, so it may never start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shortfall {
    name: &'static str,
    needed: u64,
    share: u64,
    free: u64,
}

impl fmt::Display for Shortfall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kib = |pages: u64| pages.saturating_mul(PAGE_SIZE / 1024);
        write!(
            formatter,
            "not enough memory: {} needs {} KiB to start, its share of the {} KiB free is {} KiB",
            self.name,
            kib(self.needed),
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
) -> Result<u64, UserCheckError> {
    let free = platform.free_frames() as u64;
    let pages: Vec<u64> = images
        .iter()
        .map(|image| platform.image_pages(image))
        .collect();
    shortfall(drivers, &pages, free).map_or(Ok(free), |short| Err(UserCheckError::NoMemory(short)))
}

/// The first service in `drivers` whose share of `free` pages may not
/// start its image of `images` pages, if any.
fn shortfall(drivers: &[(u32, &'static str)], images: &[u64], free: u64) -> Option<Shortfall> {
    let ids: Vec<u32> = drivers.iter().map(|&(id, _)| id).collect();
    drivers
        .iter()
        .zip(images)
        .map(|(&(id, name), &image)| Shortfall {
            name,
            needed: process::start_pages(image),
            share: service(free, &ids, id).pages,
            free,
        })
        .find(|shortfall| shortfall.share < shortfall.needed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{INPUT, NET};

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
        let free = kernel + 2304 + records;
        let pages = ids.map(|id| service(free, &ids, id).pages);
        assert_eq!(pages, [1024, 512, 512, 128, 128]);
        assert_eq!(pages.iter().sum::<u64>(), 2304);
        assert_eq!(service(free, &ids, SHELL).handles, SERVICE.handles);
        assert_eq!(service(free, &ids, SHELL).programs, SERVICE.programs);
        assert_eq!(service(free, &ids, FILES).programs, 0);
        assert_eq!(service(kernel, &ids, SHELL).pages, 0);
    }

    #[test]
    fn a_service_is_short_only_when_its_share_may_not_start_its_image() {
        let drivers = [(SHELL, "shell"), (USERS, "users")];
        let images = [1, 256];
        let short = shortfall(&drivers, &images, 5000).unwrap();
        assert_eq!(short.name, "users");
        assert_eq!(short.needed, process::start_pages(256));
        assert!(short.share < short.needed);
        assert!(shortfall(&drivers, &images, 0).is_some_and(|short| short.name == "shell"));
        let enough = (5000..1 << 20)
            .find(|&free| shortfall(&drivers, &images, free).is_none())
            .unwrap();
        let alone = [(INPUT, "input")];
        let exact = (0..1 << 20)
            .find(|&free| service(free, &[INPUT], INPUT).pages == process::start_pages(1))
            .unwrap();
        assert_eq!(shortfall(&alone, &[1], exact), None);
        assert!(shortfall(&alone, &[1], exact - 1).is_some());
        let users = service(enough, &[SHELL, USERS], USERS).pages;
        assert!(users >= process::start_pages(256));
        assert!(users < process::start_pages(256) + 4);
    }
}
