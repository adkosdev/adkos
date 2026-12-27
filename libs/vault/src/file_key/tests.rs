use alloc::format;
use alloc::string::String;

use adkos_crypto::sha256;
use proptest::prelude::*;

use super::*;

const PLACE: Place = Place {
    suite: Suite::AesXts,
    volume: [1; 32],
    kind: Kind::File,
    inode: 0x1122_3344_5566_7788,
    generation: 9,
};

/// Made apart from this code, with Python's `hmac` and `cryptography`: the
/// account's key is the bytes 0 to 63, the file's own 100 to 131, the nonce
/// sixteen 7s and the class "after first unlock".
const RECORD: &str = "0201000000000000070707070707070707070707070707077975bb8361dc88f6a8c90812c5721c9cb2177c9011e8ddbfeeec23105f717e1571805722c29ec2e0f1eada0089478e8e5e4df5a4da85462b905a0e6af673ea15";
/// Under that key, `notas de julio.txt`.
const NAME: &str = "91eb935a21015025f41d82e14fdd71f038d0aeddeba1491d31ec0bd0bc1ac5eaeeb01586629e4d35b5d13f799a75cba431ce8e54863141a7dc5c9883fa9e2272";
/// `nota-35136-de-la-reunion`, whose counter starts with its last two bytes
/// at their largest, so the second block carries into a third byte.
const CARRY: &str = "c65a811b627488810f89bda429e2ffff186437acd77b761979afceb21c9147be01ea0f5dde1bcada41903e760394dc6ac621fd5b707afdebf6321ba46d6a8b4e";

fn hex<const N: usize>(text: &str) -> [u8; N] {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    assert!(rest.is_empty());
    let byte = |pair: &[u8; 2]| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap();
    pairs
        .iter()
        .map(byte)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

fn account_key() -> Key {
    core::array::from_fn(|at| u8::try_from(at).unwrap())
}

fn class_key() -> ClassKey {
    ClassKey::new(&account_key(), Class::AfterFirstUnlock)
}

fn file_key() -> FileKey {
    let key = (100..132).collect::<Vec<u8>>().try_into().unwrap();
    FileKey::new(PLACE, Secret::new(key))
}

/// The name that `stored` opens to in the directory of `key`.
fn opened(key: &FileKey, stored: &[u8]) -> Option<String> {
    let name = key.names().open(stored)?;
    Some(String::from_utf8(name.expose().clone()).unwrap())
}

fn other_key() -> FileKey {
    FileKey::new(PLACE, Secret::new([3; OWN_KEY]))
}

#[test]
fn a_wrapped_key_matches_one_made_apart_and_opens() {
    let record = file_key().wrapped(&class_key(), &[7; NONCE]);
    assert_eq!(record, hex(RECORD));
    assert_eq!(class_of(&record), Ok(Some(Class::AfterFirstUnlock)));
    let key = FileKey::open(&class_key(), PLACE, &record).unwrap();
    assert_eq!(key.names().seal("a"), file_key().names().seal("a"));
}

#[test]
fn a_wrapped_key_opens_in_no_other_place_class_or_release() {
    let record: [u8; FILE_KEY] = hex(RECORD);
    let refused = |key: &ClassKey, place, record: &[u8; FILE_KEY]| {
        assert!(FileKey::open(key, place, record).is_none());
    };
    let mut other = account_key();
    other[0] ^= 1;
    refused(
        &ClassKey::new(&other, Class::AfterFirstUnlock),
        PLACE,
        &record,
    );
    let unlocked = ClassKey::new(&account_key(), Class::Unlocked);
    refused(&unlocked, PLACE, &record);
    let mut renamed = record;
    renamed[0] = 1;
    refused(&unlocked, PLACE, &renamed);
    let kind = Kind::GuestLink;
    refused(&class_key(), Place { kind, ..PLACE }, &record);
    let inode = PLACE.inode + 1;
    refused(&class_key(), Place { inode, ..PLACE }, &record);
    let generation = PLACE.generation + 1;
    refused(
        &class_key(),
        Place {
            generation,
            ..PLACE
        },
        &record,
    );
    let volume = [2; 32];
    refused(&class_key(), Place { volume, ..PLACE }, &record);
    for at in 0..FILE_KEY {
        let mut changed = record;
        changed[at] ^= 1;
        refused(&class_key(), PLACE, &changed);
    }
}

#[test]
fn only_an_inode_of_zeros_has_no_key() {
    let mut record = [0; FILE_KEY];
    assert_eq!(class_of(&record), Ok(None));
    for at in 0..FILE_KEY {
        let mut changed = record;
        changed[at] = 1;
        assert_eq!(class_of(&changed), Err(Unknown), "{at}");
    }
    record[1] = VERSION;
    for (number, class) in [
        (0, Err(Unknown)),
        (1, Ok(Some(Class::Unlocked))),
        (2, Ok(Some(Class::AfterFirstUnlock))),
        (3, Err(Unknown)),
        (u8::MAX, Err(Unknown)),
    ] {
        record[0] = number;
        assert_eq!(class_of(&record), class);
    }
    record[..2].copy_from_slice(&[1, VERSION + 1]);
    assert_eq!(class_of(&record), Err(Unknown));
}

#[test]
fn a_key_changes_class_and_keeps_its_content() {
    let unlocked = ClassKey::new(&account_key(), Class::Unlocked);
    let strict = file_key().wrapped(&unlocked, &[8; NONCE]);
    assert_eq!(class_of(&strict), Ok(Some(Class::Unlocked)));
    let key = FileKey::open(&unlocked, PLACE, &strict).unwrap();
    let record = key.wrapped(&class_key(), &[7; NONCE]);
    assert_eq!(record, hex(RECORD));
    let key = FileKey::open(&class_key(), PLACE, &record).unwrap();
    let (mut one, mut two) = ([4; BLOCK], [4; BLOCK]);
    file_key().content().encrypt(3, &mut one);
    key.content().encrypt(3, &mut two);
    assert_eq!(one, two);
}

#[test]
fn a_name_matches_one_made_apart_and_opens() {
    let names = file_key().names();
    for (name, stored) in [
        ("notas de julio.txt", NAME),
        ("nota-35136-de-la-reunion", CARRY),
    ] {
        let stored: [u8; 64] = hex(stored);
        assert_eq!(names.seal(name).unwrap(), stored);
        assert_eq!(opened(&file_key(), &stored).unwrap(), name);
    }
}

#[test]
fn a_changed_name_or_that_of_another_directory_does_not_open() {
    let stored: [u8; 64] = hex(NAME);
    assert_eq!(opened(&other_key(), &stored), None);
    for at in 0..stored.len() {
        let mut changed = stored;
        changed[at] ^= 1;
        assert_eq!(opened(&file_key(), &changed), None);
    }
    for len in 0..stored.len() {
        assert_eq!(opened(&file_key(), &stored[..len]), None);
    }
}

#[test]
fn a_stored_name_takes_64_to_288_bytes() {
    let names = file_key().names();
    let sizes = [
        (1, 64),
        (32, 64),
        (33, 96),
        (224, 256),
        (225, 288),
        (255, 288),
    ];
    for (len, size) in sizes {
        let name = "a".repeat(len);
        let stored = names.seal(&name).unwrap();
        assert_eq!(stored.len(), size);
        assert_eq!(opened(&file_key(), &stored).unwrap(), name);
    }
    for len in [0, 256, 1_000_000] {
        assert_eq!(names.seal(&"a".repeat(len)), None);
    }
}

/// `clear` sealed as [`Names::seal`] would, but whatever it is.
fn sealed_anyway(clear: &[u8]) -> Vec<u8> {
    let mut name = Vec::from(clear);
    let tag = seal_alike(file_key().names().0.expose(), &mut name);
    [&tag[..], &name].concat()
}

#[test]
fn what_seal_never_makes_does_not_open_though_genuine() {
    let filled = |name: &[u8], len: usize| {
        let mut name = Vec::from(name);
        name.resize(len, 0);
        sealed_anyway(&name)
    };
    let names = file_key().names();
    assert_eq!(opened(&file_key(), &filled(b"a", 32)).unwrap(), "a");
    assert_eq!(names.seal("a"), Some(filled(b"a", 32)));
    for (name, len) in [
        (&b"a"[..], 1),
        (b"a", 31),
        (b"a", 64),
        (b"", 0),
        (b"", 32),
        (b".", 32),
        (b"..", 32),
        (b"a/b", 32),
        (b"a\0b", 32),
        (b"\xff", 32),
        (&[b'a'; 256], 256),
    ] {
        assert_eq!(
            opened(&file_key(), &filled(name, len)),
            None,
            "{name:?} {len}"
        );
    }
    for name in ["", ".", "..", "a/b", "a\0", "a\n"] {
        assert_eq!(names.seal(name), None);
    }
}

#[test]
fn a_block_matches_one_made_apart_and_opens() {
    let vectors = [
        (
            file_key().content(),
            "5072e59476eb008c9e0b0a193560b7871555d9a896071d8e41eae2e0980d6287",
        ),
        (
            file_key().attributes(),
            "257f574bd0d650c73a9441005bf3f628bf87871157df6473efc21853876bb11c",
        ),
    ];
    for (blocks, digest) in vectors {
        let mut block = [0x5a; BLOCK];
        blocks.encrypt(0x01_0203_0405, &mut block);
        assert_eq!(sha256(&block), hex(digest));
        blocks.decrypt(0x01_0203_0405, &mut block);
        assert_eq!(block, [0x5a; BLOCK]);
    }
}

#[test]
fn a_block_opens_only_in_its_place_of_its_file() {
    let mut stored = [0x5a; BLOCK];
    file_key().content().encrypt(4, &mut stored);
    for (key, index) in [(file_key(), 5), (other_key(), 4)] {
        let mut block = stored;
        key.content().decrypt(index, &mut block);
        assert_ne!(block, [0x5a; BLOCK]);
    }
}

#[test]
fn a_key_is_not_printed() {
    let key = file_key();
    assert_eq!(
        format!("{key:?} {:?}", key.names()),
        "FileKey { .. } Names { .. }"
    );
    let class = format!("{:?}", class_key());
    assert_eq!(class, "ClassKey { class: AfterFirstUnlock, .. }");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 2 } else { 256 }))]

    #[test]
    fn any_name_comes_back_and_no_other_bytes_open(name in "[^/\\p{Cc}]{1,60}", bytes: Vec<u8>) {
        let names = file_key().names();
        if let Some(stored) = names.seal(&name) {
            prop_assert_eq!(stored.len() % NAME_STEP, 0);
            prop_assert_eq!(opened(&file_key(), &stored), Some(name));
        }
        prop_assert_eq!(opened(&file_key(), &bytes), None);
    }
}
