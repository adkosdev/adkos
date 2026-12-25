use core::cell::RefCell;

use alloc::string::String;
use alloc::vec::Vec;

use crate::account::{MAX_PAGES, remove_all};

pub mod firmware;
pub mod machine;

#[test]
fn an_average_count_shows_two_decimals() {
    assert_eq!(crate::measure::average(2003, 1000), "2.00");
    assert_eq!(crate::measure::average(2015, 1000), "2.01");
    assert_eq!(crate::measure::average(7, 0), "0.00");
    assert_eq!(
        crate::measure::average(u64::MAX, 1),
        "184467440737095516.15"
    );
}

/// Removes all of `names`, listed `page` at a time, and says how it ended and
/// what is left.
fn emptied(names: &[&str], page: usize) -> (Result<bool, ()>, Vec<String>) {
    let left = RefCell::new(
        names
            .iter()
            .map(|&name| name.into())
            .collect::<Vec<String>>(),
    );
    let ended = remove_all(
        || {
            let left = left.borrow();
            let shown = left.iter().take(page).cloned().collect();
            Ok((shown, left.len() > page))
        },
        |name| {
            left.borrow_mut().retain(|other| other != name);
            Ok(())
        },
    );
    (ended, left.into_inner())
}

#[test]
fn a_directory_is_emptied_page_by_page() {
    for page in 1..5 {
        assert_eq!(emptied(&["a", "b", "c"], page), (Ok(true), Vec::new()));
    }
    assert_eq!(emptied(&[], 1), (Ok(true), Vec::new()));
}

#[test]
fn a_service_that_always_lists_more_is_not_asked_for_ever() {
    assert_eq!(emptied(&["a"], 0), (Ok(false), ["a".into()].into()));
    let mut left = u32::MAX;
    let first = || {
        left -= 1;
        Ok::<_, ()>((Vec::from(["a".into()]), left > 0))
    };
    assert_eq!(remove_all(first, |_| Ok(())), Ok(false));
    assert_eq!(u32::MAX - left, MAX_PAGES);
}

#[test]
fn a_file_that_cannot_be_removed_ends_the_removal() {
    let first = || Ok((Vec::from(["a".into()]), true));
    assert_eq!(remove_all(first, |_| Err("storage")), Err("storage"));
}
