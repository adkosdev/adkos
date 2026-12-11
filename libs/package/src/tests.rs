extern crate std;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use adkos_proto::capsule::{
    Capsule, Kind as CapsuleKind, Lifecycle, Native, Need, ProtocolRef, Restart, Runtime, Start,
};
use adkos_proto::package::{Arch, Package, Version};
use adkos_wire::Text;

use super::build::{self, File, Pieces};
use super::*;

const SEED: [u8; adkos_sign::SEED] = [7; adkos_sign::SEED];
const OTHER: [u8; adkos_sign::SEED] = [9; adkos_sign::SEED];
const ID: &str = "dev.adkos.example.hello";

fn capsule() -> Capsule<'static> {
    Capsule::default()
        .with_id(Text(ID))
        .with_kind(CapsuleKind::App)
        .with_runtime(Runtime::Native(
            Native::default().with_entry(Text("bin/hello")),
        ))
        .with_min_level(0)
        .with_target_level(0)
        .with_lifecycle(
            Lifecycle::default()
                .with_start(Start::Persistent)
                .with_restart(
                    Restart::default()
                        .with_max(3)
                        .with_window_ms(60_000)
                        .with_backoff_ms(100)
                        .with_backoff_max_ms(5_000),
                ),
        )
}

fn template() -> Package<'static> {
    Package::default()
        .with_id(Text(ID))
        .with_version(Version::default().with_minor(1))
        .with_build(1)
        .with_arch(Arch::X8664)
}

fn sealed(files: &mut [File<'_>], needs: &[Need<'_>]) -> (Vec<u8>, Pieces) {
    let mut pieces = Pieces::default();
    let root = build::package(template(), capsule(), needs, files, &mut pieces).unwrap();
    (envelope::seal(Kind::Package, &root, &SEED).unwrap(), pieces)
}

fn hello() -> Vec<File<'static>> {
    vec![
        File {
            path: "bin/hello",
            bytes: b"\x7fELF hello",
            exec: true,
        },
        File {
            path: "share/greeting.txt",
            bytes: b"hola",
            exec: false,
        },
    ]
}

#[test]
fn a_sealed_package_checks_and_lists_its_files_and_needs() {
    let need = Need::default()
        .with_protocol(ProtocolRef::System(5))
        .with_rights(2);
    let (signed, pieces) = sealed(&mut hello(), &[need]);
    let publisher = adkos_sign::public_key(&SEED);
    let checked = check(&signed, &publisher, &pieces).unwrap();
    assert_eq!(checked.package.id.0, ID);
    assert_eq!(checked.capsule.id.0, ID);
    assert_eq!(checked.needs, [need]);
    let paths: Vec<_> = checked.blobs.iter().map(|blob| blob.path.0).collect();
    assert_eq!(paths, ["bin/hello", "share/greeting.txt"]);
}

#[test]
fn another_key_a_flipped_byte_or_a_missing_file_is_refused() {
    let (signed, pieces) = sealed(&mut hello(), &[]);
    let publisher = adkos_sign::public_key(&SEED);
    assert_eq!(
        check(&signed, &adkos_sign::public_key(&OTHER), &pieces).err(),
        Some(Error::Envelope)
    );
    for at in [20, signed.len() / 2, signed.len() - 1] {
        let mut flipped = signed.clone();
        flipped[at] ^= 1;
        assert_eq!(
            check(&flipped, &publisher, &pieces).err(),
            Some(Error::Envelope),
            "byte {at}"
        );
    }
    let mut longer = signed.clone();
    longer.push(0);
    assert_eq!(
        check(&longer, &publisher, &pieces).err(),
        Some(Error::Envelope)
    );
    let elf = adkos_sign::sha512(b"\x7fELF hello");
    let mut tampered = Pieces(pieces.0.clone());
    tampered.0.insert(elf, b"\x7fELF evil!".to_vec());
    assert_eq!(
        check(&signed, &publisher, &tampered).err(),
        Some(Error::Missing)
    );
    tampered.0.remove(&elf);
    assert_eq!(
        check(&signed, &publisher, &tampered).err(),
        Some(Error::Missing)
    );
}

#[test]
fn a_package_signature_never_passes_as_a_profile() {
    let (signed, _) = sealed(&mut hello(), &[]);
    let publisher = adkos_sign::public_key(&SEED);
    let mut profile = signed.clone();
    profile[14] = Kind::Profile as u8;
    assert_eq!(envelope::open(&profile, Kind::Profile, &publisher), None);
    assert_eq!(envelope::open(&signed, Kind::Profile, &publisher), None);
}

#[test]
fn paths_stay_inside_the_package() {
    for path in [
        "../etc",
        "a/../b",
        "/abs",
        "a//b",
        "./a",
        "a/",
        "",
        "dir/cálc",
        "a b",
    ] {
        assert!(!safe_path(path), "{path}");
        let mut files = [File {
            path,
            bytes: b"x",
            exec: false,
        }];
        let mut pieces = Pieces::default();
        let built = build::package(template(), capsule(), &[], &mut files, &mut pieces);
        assert_eq!(built.err(), Some(Error::Path), "{path}");
    }
}

#[test]
fn a_package_for_another_capsule_is_refused() {
    let mut pieces = Pieces::default();
    let other = template().with_id(Text("dev.adkos.example.other"));
    let root = build::package(other, capsule(), &[], &mut hello(), &mut pieces).unwrap();
    let signed = envelope::seal(Kind::Package, &root, &SEED).unwrap();
    let publisher = adkos_sign::public_key(&SEED);
    assert_eq!(check(&signed, &publisher, &pieces).err(), Some(Error::Id));
}

#[test]
fn a_case_collision_between_distant_paths_is_refused() {
    let mut files = vec![
        File {
            path: "A",
            bytes: b"one",
            exec: false,
        },
        File {
            path: "B",
            bytes: b"two",
            exec: false,
        },
        File {
            path: "a",
            bytes: b"three",
            exec: true,
        },
    ];
    let (signed, pieces) = sealed(&mut files, &[]);
    let publisher = adkos_sign::public_key(&SEED);
    let checked = check(&signed, &publisher, &pieces);
    assert_eq!(
        checked.as_ref().err(),
        Some(&Error::Path),
        "{:?}",
        checked
            .as_ref()
            .map(|c| c.blobs.iter().map(|b| b.path.0).collect::<Vec<_>>())
    );
}

#[test]
fn a_file_and_folder_clash_between_distant_paths_is_refused() {
    let mut files = vec![
        File {
            path: "bin",
            bytes: b"file",
            exec: false,
        },
        File {
            path: "bin-x",
            bytes: b"between",
            exec: false,
        },
        File {
            path: "bin/hello",
            bytes: b"\x7fELF hello",
            exec: true,
        },
    ];
    let (signed, pieces) = sealed(&mut files, &[]);
    let publisher = adkos_sign::public_key(&SEED);
    let checked = check(&signed, &publisher, &pieces);
    assert_eq!(
        checked.as_ref().err(),
        Some(&Error::Path),
        "{:?}",
        checked
            .as_ref()
            .map(|c| c.blobs.iter().map(|b| b.path.0).collect::<Vec<_>>())
    );
}

#[test]
fn a_file_and_folder_clash_differing_in_case_is_refused() {
    let mut files = vec![
        File {
            path: "BIN",
            bytes: b"file",
            exec: false,
        },
        File {
            path: "bin/hello",
            bytes: b"\x7fELF hello",
            exec: true,
        },
    ];
    let (signed, pieces) = sealed(&mut files, &[]);
    let publisher = adkos_sign::public_key(&SEED);
    let checked = check(&signed, &publisher, &pieces);
    assert_eq!(
        checked.as_ref().err(),
        Some(&Error::Path),
        "{:?}",
        checked
            .as_ref()
            .map(|c| c.blobs.iter().map(|b| b.path.0).collect::<Vec<_>>())
    );
}

#[test]
fn an_entry_outside_the_package_or_not_a_program_is_refused() {
    for entry in [
        "../../system/bin/shell",
        "share/greeting.txt",
        "bin/missing",
    ] {
        let capsule =
            capsule().with_runtime(Runtime::Native(Native::default().with_entry(Text(entry))));
        let mut pieces = Pieces::default();
        let root = build::package(template(), capsule, &[], &mut hello(), &mut pieces).unwrap();
        let signed = envelope::seal(Kind::Package, &root, &SEED).unwrap();
        let publisher = adkos_sign::public_key(&SEED);
        let checked = check(&signed, &publisher, &pieces);
        assert!(
            checked.is_err(),
            "entry {entry:?} passed as {:?}",
            checked.map(|c| c.capsule.runtime)
        );
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.checked_rem(below).unwrap()
    }

    fn index(&mut self, len: usize) -> usize {
        usize::try_from(self.next(len as u64)).unwrap()
    }
}

/// Flips, cuts, lengthens and swaps bytes of the envelope and of every
/// record and file: no change passes and none panics.
#[test]
fn no_random_change_to_a_package_passes() {
    let (signed, pieces) = sealed(
        &mut hello(),
        &[Need::default().with_protocol(ProtocolRef::System(5))],
    );
    let publisher = adkos_sign::public_key(&SEED);
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let digests: Vec<[u8; 64]> = pieces.0.keys().copied().collect();
    for round in 0..3_000 {
        let mut envelope = signed.clone();
        let mut changed = Pieces(pieces.0.clone());
        match random.next(5) {
            0 => {
                let at = random.index(envelope.len());
                envelope[at] ^= 1 << random.next(8);
            }
            1 => envelope.truncate(random.index(envelope.len())),
            2 => envelope.insert(
                random.index(envelope.len()),
                u8::try_from(random.next(256)).unwrap(),
            ),
            3 => {
                let piece = changed
                    .0
                    .get_mut(&digests[random.index(digests.len())])
                    .unwrap();
                let at = random.index(piece.len());
                piece[at] ^= 1 << random.next(8);
            }
            _ => {
                let (one, other) = (random.index(digests.len()), random.index(digests.len()));
                let first = changed.0[&digests[one]].clone();
                let second = changed.0[&digests[other]].clone();
                if first == second {
                    continue;
                }
                changed.0.insert(digests[one], second);
                changed.0.insert(digests[other], first);
            }
        }
        assert!(
            check(&envelope, &publisher, &changed).is_err(),
            "round {round}"
        );
    }
}

/// A plain model of the path rules: no two files equal ignoring ASCII case,
/// and no file equal, ignoring case, to a folder of another.
fn clash(paths: &[&str]) -> bool {
    let folders = |path: &str| -> Vec<String> {
        path.match_indices('/')
            .map(|(at, _)| path[..at].to_ascii_lowercase())
            .collect()
    };
    paths.iter().enumerate().any(|(index, path)| {
        let lower = path.to_ascii_lowercase();
        paths.iter().enumerate().any(|(other, next)| {
            (index != other && lower == next.to_ascii_lowercase()) || folders(next).contains(&lower)
        })
    })
}

/// Random sets of paths from a small alphabet, spread over several pages,
/// are accepted exactly when the plain model finds no clash.
#[test]
fn random_paths_pass_exactly_when_nothing_clashes() {
    const PARTS: [&str; 6] = ["a", "A", "b", "a-x", "bin", "BIN"];
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    let publisher = adkos_sign::public_key(&SEED);
    let mut clashes = 0;
    for _ in 0..1_500 {
        let mut paths: Vec<String> = Vec::new();
        for _ in 0..=random.next(24) {
            let depth = 1 + random.next(3);
            let parts: Vec<&str> = (0..depth)
                .map(|_| PARTS[random.index(PARTS.len())])
                .collect();
            paths.push(parts.join("/"));
        }
        paths.sort();
        paths.dedup();
        let mut files: Vec<File<'_>> = paths
            .iter()
            .map(|path| File {
                path,
                bytes: b"x",
                exec: true,
            })
            .collect();
        let entry = paths[0].clone();
        let capsule =
            capsule().with_runtime(Runtime::Native(Native::default().with_entry(Text(&entry))));
        let mut pieces = Pieces::default();
        let root = build::package(template(), capsule, &[], &mut files, &mut pieces).unwrap();
        let signed = envelope::seal(Kind::Package, &root, &SEED).unwrap();
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let expected = clash(&refs);
        clashes += usize::from(expected);
        let got = check(&signed, &publisher, &pieces);
        assert_eq!(got.is_err(), expected, "{refs:?}: {:?}", got.err());
    }
    assert!(clashes > 100 && clashes < 1_400, "{clashes} of 1500 clash");
}
