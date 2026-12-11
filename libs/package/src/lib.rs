//! Prototype: the `adkos-signed-1` envelope and the checks a package must
//! pass before anything in it is trusted: the publisher's signature, the
//! hash of every record and file, the capsule manifest's rules and safe
//! file paths ([capsules](../../docs/capsules.md#encoding)).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_proto::capsule::{Capsule, Need, NeedIndex, NeedPage, Offers, Runtime};
use adkos_proto::package::{BLOBS_PER_PAGE, Blob, BlobIndex, BlobPage, Mode, Package};
use adkos_wire::{MAX_BODY, Ref, Wire, decode, encode};

pub mod build;
pub mod envelope;

pub use envelope::{Kind, Signature};

/// The first thing a package gets wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The envelope is malformed, of another kind, or no signature of the
    /// publisher's key verifies.
    Envelope,
    /// A record or file is missing, or its bytes do not match its hash.
    Missing,
    /// A record does not decode as the type that names it.
    Record,
    /// The capsule manifest breaks a rule of `adkos_capsule::check`.
    Capsule(adkos_capsule::Error),
    /// The package and its manifest name different capsules.
    Id,
    /// A file path that could reach outside the package, or paths out of
    /// order, repeated or that differ only in letter case.
    Path,
    /// A page before the last is not full, or the index is empty.
    Pages,
}

/// Where a reader finds a record or a file by its SHA-512; it never trusts
/// what it gets and the checks hash it again.
pub trait Store {
    fn get(&self, digest: &[u8; 64]) -> Option<&[u8]>;
}

/// A package that passed every check: its signed record, its manifest and
/// its files in order.
#[derive(Debug)]
pub struct Checked<'a> {
    pub package: Package<'a>,
    pub capsule: Capsule<'a>,
    /// What the capsule asks for, every page in order.
    pub needs: Vec<Need<'a>>,
    pub blobs: Vec<Blob<'a>>,
}

/// Opens `signed`, checks it against `publisher` and walks everything it
/// names in `store`.
pub fn check<'a>(
    signed: &'a [u8],
    publisher: &[u8; adkos_sign::PUBLIC_KEY],
    store: &'a impl Store,
) -> Result<Checked<'a>, Error> {
    let root = envelope::open(signed, Kind::Package, publisher).ok_or(Error::Envelope)?;
    let package: Package<'a> = decode(root, &[], 0).map_err(|_| Error::Record)?;
    let manifest = fetch(store, &package.capsule.0)?;
    let capsule: Capsule<'a> = decode(manifest, &[], package.level).map_err(|_| Error::Record)?;
    adkos_capsule::check(&capsule).map_err(Error::Capsule)?;
    if capsule.id.0 != package.id.0 {
        return Err(Error::Id);
    }
    let needs = needs(store, &capsule, package.level)?;
    let offers: Offers<'a> = record(store, &capsule.offers, package.level)?;
    adkos_capsule::check_offers(&offers, package.level).map_err(Error::Capsule)?;
    let blobs = blobs(store, &package)?;
    if !runs_from_the_package(&capsule.runtime, &blobs) {
        return Err(Error::Path);
    }
    for blob in &blobs {
        fetch(store, &blob.sha512.0)
            .ok()
            .filter(|bytes| bytes.len() as u64 == blob.size)
            .ok_or(Error::Missing)?;
    }
    Ok(Checked {
        package,
        capsule,
        needs,
        blobs,
    })
}

fn fetch<'a>(store: &'a impl Store, digest: &[u8; 64]) -> Result<&'a [u8], Error> {
    store
        .get(digest)
        .filter(|bytes| adkos_sign::sha512(bytes) == *digest)
        .ok_or(Error::Missing)
}

fn record<'a, T: Wire<'a>>(store: &'a impl Store, at: &Ref<T>, level: u32) -> Result<T, Error> {
    decode(fetch(store, at.digest())?, &[], level).map_err(|_| Error::Record)
}

fn needs<'a>(
    store: &'a impl Store,
    capsule: &Capsule<'a>,
    level: u32,
) -> Result<Vec<Need<'a>>, Error> {
    let index: NeedIndex = record(store, &capsule.needs, level)?;
    adkos_capsule::check_index(&index).map_err(Error::Capsule)?;
    let mut pages: Vec<NeedPage<'a>> = Vec::new();
    for at in index.pages.as_slice() {
        let bytes = fetch(store, at.digest())?;
        pages.push(decode(bytes, &[], level).map_err(|_| Error::Record)?);
    }
    adkos_capsule::check_needs(&pages, level).map_err(Error::Capsule)?;
    Ok(pages
        .iter()
        .flat_map(|page| page.needs.as_slice().iter().copied())
        .collect())
}

fn blobs<'a>(store: &'a impl Store, package: &Package<'a>) -> Result<Vec<Blob<'a>>, Error> {
    let index: BlobIndex = record(store, &package.blobs, package.level)?;
    let pages = index.pages.as_slice();
    if pages.is_empty() {
        return Err(Error::Pages);
    }
    let mut blobs: Vec<Blob<'a>> = Vec::new();
    let mut paths = Paths::default();
    for (number, at) in pages.iter().enumerate() {
        let page: BlobPage<'a> = record(store, at, package.level)?;
        let last = number.saturating_add(1) == pages.len();
        let count = page.blobs.as_slice().len();
        if count == 0 || (!last && count != BLOBS_PER_PAGE) {
            return Err(Error::Pages);
        }
        for blob in page.blobs.as_slice() {
            let ordered = blobs
                .last()
                .is_none_or(|before| before.path.0 < blob.path.0);
            if !safe_path(blob.path.0) || !ordered || !paths.add(blob.path.0) {
                return Err(Error::Path);
            }
            blobs.push(*blob);
        }
    }
    Ok(blobs)
}

/// Relative ASCII `[A-Za-z0-9._-]` parts separated by `/`, none empty, `.`
/// or `..`.
#[must_use]
pub fn safe_path(path: &str) -> bool {
    path.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    })
}

/// The files of a package and the folders they make, with ASCII letters
/// folded to lower case, so that no two files differ only in case and no
/// file has the name of a folder, wherever they sort.
#[derive(Debug, Default)]
struct Paths {
    files: BTreeSet<String>,
    folders: BTreeSet<String>,
}

impl Paths {
    /// Adds a file; false if it clashes with one already added.
    fn add(&mut self, path: &str) -> bool {
        let path = path.to_ascii_lowercase();
        if self.files.contains(&path) || self.folders.contains(&path) {
            return false;
        }
        let folders = path
            .match_indices('/')
            .map(|(at, _)| path.get(..at).unwrap_or_default());
        for folder in folders {
            if self.files.contains(folder) {
                return false;
            }
            self.folders.insert(String::from(folder));
        }
        self.files.insert(path)
    }
}

/// Whether the program the runtime starts is a file of the package: an
/// executable one for native code and WebAssembly, any file for a disk image.
fn runs_from_the_package(runtime: &Runtime<'_>, blobs: &[Blob<'_>]) -> bool {
    let (path, exec) = match runtime {
        Runtime::Native(native) => (native.entry.0, true),
        Runtime::Wasm(wasm) => (wasm.entry.0, true),
        Runtime::Vm(guest) => (guest.image.0, false),
        _ => return false,
    };
    blobs
        .iter()
        .any(|blob| blob.path.0 == path && (!exec || blob.mode.contains(Mode::EXEC)))
}

/// Encodes `value` as a record and gives its bytes.
pub fn record_bytes<'a, T: Wire<'a>>(value: &T, level: u32) -> Option<Vec<u8>> {
    let mut bytes = [0; MAX_BODY];
    let (len, _) = encode(value, level, &mut bytes, &mut []).ok()?;
    bytes.get(..len).map(<[u8]>::to_vec)
}

#[cfg(test)]
mod tests;
