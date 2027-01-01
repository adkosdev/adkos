//! Files on a disk that refuses for a while and goes on: a flush it refuses may
//! lose any of the writes it had in its cache. Miri would take hours over them.
#![cfg(not(miri))]

extern crate std;

use proptest::prelude::*;

use super::super::volume::tests::{Disk, mounted};
use super::tree_props::{
    BLOCKS, Model, Operation, check_whole, expected, fresh, is_written_in_part, operation,
    read_all, run,
};
use super::*;

proptest! {
    #[test]
    fn a_refused_flush_that_loses_the_cache_keeps_whole_operations(
        operations in prop::collection::vec(
            (operation(), prop::option::of(0..25_usize), any::<u64>()),
            1..12,
        ),
    ) {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, BLOCKS);
        files.volume.device().forgets = true;
        let mut model = Model::default();
        for (operation, left, lands) in &operations {
            (files.volume.device().left, files.volume.device().lands) = (*left, *lands);
            let (answer, after) = expected(&model, operation);
            let done = run(&mut files, operation);
            files.volume.device().left = None;
            if done == Err(Error::Device) {
                prop_assert!(left.is_some());
                let found = read_all(&mut files);
                let is_part = matches!(operation, Operation::Write(path, ..)
                    if is_written_in_part(&found, &model, &after, path));
                prop_assert!(found == model || found == after || is_part, "{:?}", operation);
                model = found;
            } else {
                prop_assert_eq!(done, answer, "{:?}", operation);
                model = after;
            }
        }
        files.create_with("last", &[1], 1).unwrap();
        model.insert("/last".into(), Some([1].into()));
        check_whole(&mut files);
        prop_assert!(read_all(&mut files) == model);
        drop(files);
        disk.lose_power();
        let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
        check_whole(&mut files);
        prop_assert!(read_all(&mut files) == model);
    }
}
