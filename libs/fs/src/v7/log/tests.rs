#![expect(clippy::cast_possible_truncation, reason = "lengths of a test block")]

extern crate std;

use std::vec;

use adkos_crypto::{Secret, Xts};

use super::super::groups::Journal;
use super::*;

const STEP: usize = if cfg!(miri) { 40 } else { 1 };
const PLACE: Place = Place {
    sequence: 3,
    generation: 9,
};
const BEFORE: Tag = [8; TAG];
const OWNER: Owner = Owner {
    inode: 5,
    generation: 6,
};

fn keys() -> Keys {
    Keys {
        data: Xts::new(&[7; 64]),
        tag: Secret::new([1; 32]),
        superblock: Secret::new([2; 32]),
        digest: Secret::new([3; 32]),
        log: Secret::new([4; 32]),
    }
}

fn space() -> Space {
    Space::new(1 << 20, Journal::for_volume(1 << 20)).unwrap()
}

fn name(bytes: &[u8]) -> Named {
    Named {
        inode: 7,
        name: bytes.into(),
    }
}

fn extent(len: u32, unwritten: bool) -> Entry {
    let tag = if unwritten { NO_TAG } else { [9; TAG] };
    Entry::AddExtent {
        inode: 5,
        extent: Extent {
            logical: 11,
            physical: 5000,
            len,
            unwritten,
        },
        tags: vec![tag; len as usize],
    }
}

fn make(kind: Kind) -> Entry {
    let mut key = [0; FILE_KEY];
    (key[0], key[87]) = (1, 2);
    Entry::Make {
        owner: OWNER,
        created: 12,
        kind,
        key,
    }
}

fn one_of_each() -> Vec<Entry> {
    vec![
        make(Kind::File),
        make(Kind::Directory),
        make(Kind::GuestLink),
        Entry::Set {
            owner: OWNER,
            size: MAX_FILE,
            created: 1,
            content_changed: 2,
            inode_changed: 3,
        },
        extent(2, false),
        extent(3, true),
        Entry::FreeRange {
            inode: 5,
            logical: 1,
            blocks: MAX_FILE_BLOCKS - 1,
        },
        Entry::AddName {
            directory: 1,
            name: name(b"a"),
        },
        Entry::RemoveName {
            directory: 1,
            name: name(&[b'x'; 254]),
        },
        Entry::Free(OWNER),
    ]
}

fn bytes(entries: &[Entry]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for entry in entries {
        entry.encode(&mut bytes);
    }
    bytes
}

/// A block of `entries` without its tag, which `decode` leaves to `check` and
/// takes 12 s under Miri.
fn block(entries: &[u8]) -> Block {
    let mut raw = [0; BLOCK];
    put::<0, 8, _>(&mut raw, MAGIC);
    put::<8, 1, _>(&mut raw, [LOGICAL_COMMIT]);
    put::<10, 2, _>(&mut raw, (entries.len() as u16).to_le_bytes());
    raw[ENTRIES..][..entries.len()].copy_from_slice(entries);
    raw
}

fn decoded(raw: &Block) -> Result<Vec<Entry>, Refused> {
    decode(raw, space(), Reserved::Zero)
}

#[test]
fn the_entries_come_back_as_they_were() {
    let entries = one_of_each();
    let (raw, _) = encode(PLACE, &bytes(&entries), &BEFORE, &keys()).unwrap();
    assert_eq!(decoded(&raw), Ok(entries));
    assert_eq!(decoded(&block(&[])), Ok(Vec::new()));
}

#[test]
fn an_entry_is_as_the_document_says() {
    let set = bytes(&one_of_each()[3..4]);
    assert_eq!(set[..8], [1, 0, 48, 0, 0, 0, 0, 0]);
    assert_eq!((set[8], set[16], set[32]), (5, 6, 1));
    let made = bytes(&[make(Kind::Directory)]);
    assert_eq!(made[..4], [4, 0, 120, 0]);
    assert_eq!((made[24], made[32], made[40], made[127]), (12, 2, 1, 2));
    let (raw, _) = encode(PLACE, &set, &BEFORE, &keys()).unwrap();
    assert_eq!(raw[..8], *b"adkjrnl\x03");
    assert_eq!((raw[8], raw[10], raw[12], raw[16]), (2, 56, 3, 9));
    assert_eq!(raw[64..120], set[..]);
}

#[test]
fn every_entry_has_its_fields_in_the_order_of_the_document() {
    let longs = |numbers: &[u64]| -> Vec<u8> {
        numbers
            .iter()
            .flat_map(|number| number.to_le_bytes())
            .collect()
    };
    let owner = [OWNER.inode, OWNER.generation];
    let extent_bytes = [&longs(&[5, 11, 5000])[..], &[2, 0, 0, 0, 2, 0, 0, 0]].concat();
    let free = Entry::FreeRange {
        inode: 5,
        logical: 6,
        blocks: 7,
    };
    let set = [&owner[..], &[MAX_FILE, 1, 2, 3]].concat();
    let made = [&owner[..], &[12, 2]].concat();
    let entries = one_of_each();
    for (entry, kind, fields) in [
        (&entries[3], 1, longs(&set)),
        (&entries[4], 2, extent_bytes),
        (&free, 3, longs(&[5, 6, 7])),
        (&entries[1], 4, longs(&made)),
        (&entries[7], 5, [&longs(&[1, 7])[..], b"a"].concat()),
        (&entries[8], 6, [&longs(&[1, 7])[..], &[b'x'; 254]].concat()),
        (&entries[9], 7, longs(&owner)),
    ] {
        let stored = bytes(core::slice::from_ref(entry));
        assert_eq!(
            (stored[0], &stored[8..][..fields.len()]),
            (kind, &fields[..])
        );
    }
}

/// The tag covers the whole block, the one before it and its place.
#[test]
fn only_the_next_block_of_the_log_is_taken() {
    let (raw, tag) = encode(PLACE, &[7, 7], &BEFORE, &keys()).unwrap();
    assert_eq!(check(&raw, PLACE, &BEFORE, &keys()), Some(tag));
    assert_eq!(check(&raw, PLACE, &[9; TAG], &keys()), None);
    let (sequence, generation) = (PLACE.sequence + 1, PLACE.generation + 1);
    for place in [
        Place { sequence, ..PLACE },
        Place {
            generation,
            ..PLACE
        },
    ] {
        assert_eq!(check(&raw, place, &BEFORE, &keys()), None);
    }
    for at in (0..80).step_by(STEP).chain([BLOCK - 1]) {
        let mut changed = *raw;
        changed[at] ^= 1;
        assert_eq!(check(&changed, PLACE, &BEFORE, &keys()), None, "{at}");
    }
    let mut resealed = *raw;
    resealed[8] = 1;
    put::<OWN_TAG, TAG, _>(&mut resealed, NO_TAG);
    let tag = keys().log_tag(&BEFORE, &resealed);
    put::<OWN_TAG, TAG, _>(&mut resealed, tag);
    assert_eq!(check(&resealed, PLACE, &BEFORE, &keys()), None);
}

#[test]
fn extreme_entries_past_log_bytes_do_not_fit() {
    for len in [LOG_BYTES + 1, 10 * LOG_BYTES, usize::from(u16::MAX) + 1] {
        assert_eq!(encode(PLACE, &vec![0; len], &BEFORE, &keys()), None);
    }
    assert!(encode(PLACE, &[0; LOG_BYTES], &BEFORE, &keys()).is_some());
    let mut raw = block(&[]);
    for used in [LOG_BYTES as u16 + 1, u16::MAX] {
        put::<10, 2, _>(&mut raw, used.to_le_bytes());
        assert_eq!(decoded(&raw), Err(Refused::Corrupt));
    }
}

#[test]
fn a_block_cut_or_with_anything_left_over_is_refused() {
    for entry in one_of_each() {
        let whole = bytes(&[entry]);
        for end in (1..whole.len()).step_by(STEP) {
            assert_eq!(decoded(&block(&whole[..end])), Err(Refused::Corrupt));
        }
        for len in [0, whole.len() - 9, whole.len() - 7] {
            let mut other = whole.clone();
            other.push(0);
            other[2..4].copy_from_slice(&(len as u16).to_le_bytes());
            assert_eq!(decoded(&block(&other)), Err(Refused::Corrupt), "{len}");
        }
    }
    let of_a_new_inode = [97, 103, 106, 111];
    let of_any_entry = [9, 24, 31, BLOCK - 1, 65, 68, 71];
    for at in of_any_entry.into_iter().chain(of_a_new_inode) {
        let mut raw = block(&bytes(&[make(Kind::File)]));
        raw[at] = 1;
        assert_eq!(decoded(&raw), Err(Refused::Corrupt), "{at}");
        assert!(decode(&raw, space(), Reserved::Any).is_ok(), "{at}");
    }
}

#[test]
fn an_entry_takes_a_name_of_either_kind() {
    let read = |name: &[u8]| {
        let entry = Entry::AddName {
            directory: 1,
            name: Named {
                inode: 7,
                name: name.into(),
            },
        };
        decoded(&block(&bytes(&[entry]))).map(drop)
    };
    for name in [&[b'x'; 255][..], &[0xff; 64], &[0; 96], &[0xff; 288]] {
        assert_eq!(read(name), Ok(()), "{}", name.len());
    }
    for name in [&[b'x'; 257][..], &[0xff; 32], &[0xff; 65], &[0; 320]] {
        assert_eq!(read(name), Err(Refused::Corrupt), "{}", name.len());
    }
}

#[test]
fn an_entry_that_breaks_a_rule_is_refused() {
    let free = |logical, blocks| Entry::FreeRange {
        inode: 5,
        logical,
        blocks,
    };
    let set = Entry::Set {
        owner: OWNER,
        size: MAX_FILE + 1,
        created: 0,
        content_changed: 0,
        inode_changed: 0,
    };
    let mut refused = vec![
        set,
        free(1, 0),
        free(1, MAX_FILE_BLOCKS),
        free(u64::MAX, 2),
        make(Kind::Free),
        make(Kind::Orphan),
    ];
    for (named, bytes) in [(7, &b"a/b"[..]), (7, b"")] {
        let name = Named {
            inode: named,
            name: bytes.into(),
        };
        let directory = 1;
        refused.push(Entry::AddName {
            directory,
            name: name.clone(),
        });
        refused.push(Entry::RemoveName { directory, name });
    }
    let Entry::AddExtent {
        inode,
        extent,
        tags,
    } = extent(2, false)
    else {
        return;
    };
    let wrong = [
        (extent, vec![[9; TAG], NO_TAG]),
        (extent, vec![[9; TAG]; 3]),
        (extent, vec![[9; TAG]; 1]),
        (
            Extent {
                unwritten: true,
                ..extent
            },
            tags.clone(),
        ),
        (
            Extent {
                physical: 1 << 20,
                ..extent
            },
            tags,
        ),
    ];
    refused.extend(wrong.map(|(extent, tags)| Entry::AddExtent {
        inode,
        extent,
        tags,
    }));
    refused.push(Entry::Make {
        owner: Owner {
            generation: 0,
            ..OWNER
        },
        created: 0,
        kind: Kind::File,
        key: [0; FILE_KEY],
    });
    let mut key = [0; FILE_KEY];
    key[1] = 1;
    refused.push(Entry::Make {
        owner: OWNER,
        created: 0,
        kind: Kind::File,
        key,
    });
    for entry in refused {
        let raw = block(&bytes(core::slice::from_ref(&entry)));
        assert_eq!(decoded(&raw), Err(Refused::Corrupt), "{entry:?}");
    }
    let mut unknown = bytes(&[Entry::Free(OWNER)]);
    for kind in [0, 8, 255] {
        unknown[0] = kind;
        assert_eq!(decoded(&block(&unknown)), Err(Refused::Corrupt));
    }
}

#[test]
fn extreme_a_number_from_max_inodes_on_is_refused() {
    let owner = |inode| Entry::Free(Owner { inode, ..OWNER });
    let name = |directory, inode| Entry::RemoveName {
        directory,
        name: Named {
            inode,
            name: b"a"[..].into(),
        },
    };
    let decoded = |entry: Entry| decoded(&block(&bytes(&[entry]))).map(|_| ());
    for number in [1, MAX_INODES - 1] {
        for entry in [owner(number), name(number, 7), name(7, number)] {
            assert_eq!(decoded(entry), Ok(()));
        }
    }
    for number in [0, MAX_INODES, 10 * MAX_INODES, u64::MAX] {
        for entry in [owner(number), name(number, 7), name(7, number)] {
            assert_eq!(decoded(entry), Err(Refused::Corrupt), "{number}");
        }
    }
}
