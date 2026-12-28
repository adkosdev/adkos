//! What a hostile disk, or a compromised `files`, gives as an inode's wrapped
//! key and as the encrypted names of a directory. Nothing may panic, only the
//! key that was wrapped opens, and only a name that sealing gives back opens.
#![no_main]

use adkos_fs::v7::inode::Kind;
use adkos_vault::file_key::{Class, ClassKey, FileKey, OWN_KEY, Place, class_of};
use adkos_vault::header::Suite;
use adkos_vault::{KEY, NONCE, Secret};
use libfuzzer_sys::fuzz_target;

const PLACE: Place = Place {
    suite: Suite::AesXts,
    volume: [1; 32],
    kind: Kind::File,
    inode: 5,
    generation: 2,
};

fuzz_target!(|data: &[u8]| {
    let key = FileKey::new(PLACE, Secret::new([4; OWN_KEY]));
    let class_key = ClassKey::new(&[6; KEY], Class::Unlocked);
    let genuine = key.wrapped(&class_key, &[8; NONCE]);
    let mut record = genuine;
    for (byte, change) in record.iter_mut().zip(data) {
        *byte ^= change;
    }
    let _ = class_of(&record);
    let opened = FileKey::open(&class_key, PLACE, &record);
    assert_eq!(opened.is_some(), record == genuine);

    let names = key.names();
    assert!(names.open(data).is_none());
    let Some(name) = str::from_utf8(data).ok() else {
        return;
    };
    if let Some(mut stored) = names.seal(name) {
        assert!((64..=288).contains(&stored.len()));
        let opened = names.open(&stored).unwrap();
        assert_eq!(opened.expose(), name.as_bytes());
        let at = usize::from(data[0]) % stored.len();
        stored[at] ^= 1;
        assert!(names.open(&stored).is_none());
    }
});
