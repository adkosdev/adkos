//! Making a package: the records of a capsule manifest and its files, and
//! the package record that names them, ready to be sealed.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use adkos_proto::capsule::{Capsule, NEEDS_PER_PAGE, Need, NeedIndex, NeedPage, Offers};
use adkos_proto::package::{BLOBS_PER_PAGE, Blob, BlobIndex, BlobPage, Mode, Package};
use adkos_wire::{Blob as Digest, List, Ref, Text};

use super::{Error, Store, record_bytes, safe_path};

/// Records and files by their SHA-512.
#[derive(Debug, Default)]
pub struct Pieces(pub BTreeMap<[u8; 64], Vec<u8>>);

impl Store for Pieces {
    fn get(&self, digest: &[u8; 64]) -> Option<&[u8]> {
        self.0.get(digest).map(Vec::as_slice)
    }
}

impl Pieces {
    fn add(&mut self, bytes: Vec<u8>) -> [u8; 64] {
        let digest = adkos_sign::sha512(&bytes);
        self.0.insert(digest, bytes);
        digest
    }

    fn add_record<'a, T: adkos_wire::Wire<'a>>(
        &mut self,
        value: &T,
        level: u32,
    ) -> Result<[u8; 64], Error> {
        Ok(self.add(record_bytes(value, level).ok_or(Error::Record)?))
    }
}

/// A file to put in a package.
#[derive(Debug, Clone, Copy)]
pub struct File<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
    pub exec: bool,
}

/// Fills in the manifest's needs and offers, stores every record and file
/// in `pieces` and gives the encoded package record to seal.
pub fn package(
    template: Package<'_>,
    capsule: Capsule<'_>,
    needs: &[Need<'_>],
    files: &mut [File<'_>],
    pieces: &mut Pieces,
) -> Result<Vec<u8>, Error> {
    let level = template.level;
    let mut index = NeedIndex::default();
    for chunk in needs.chunks(NEEDS_PER_PAGE) {
        let page = NeedPage::default().with_needs(List::from_slice(chunk).ok_or(Error::Pages)?);
        let at = pieces.add_record(&page, level)?;
        index.pages.push(Ref::new(at)).map_err(|_| Error::Pages)?;
    }
    let needs_at = pieces.add_record(&index, level)?;
    let offers_at = pieces.add_record(&Offers::default(), level)?;
    let capsule = capsule
        .with_needs(Ref::new(needs_at))
        .with_offers(Ref::new(offers_at));
    let capsule_at = pieces.add_record(&capsule, level)?;
    files.sort_by(|one, other| one.path.cmp(other.path));
    let mut blobs = BlobIndex::default();
    for chunk in files.chunks(BLOBS_PER_PAGE) {
        let mut page = BlobPage::default();
        for file in chunk {
            if !safe_path(file.path) {
                return Err(Error::Path);
            }
            let digest = pieces.add(file.bytes.to_vec());
            let mode = if file.exec {
                Mode::EXEC
            } else {
                Mode::default()
            };
            let blob = Blob::default()
                .with_path(Text(file.path))
                .with_size(file.bytes.len() as u64)
                .with_sha512(Digest(digest))
                .with_mode(mode);
            page.blobs.push(blob).map_err(|_| Error::Pages)?;
        }
        let at = pieces.add_record(&page, level)?;
        blobs.pages.push(Ref::new(at)).map_err(|_| Error::Pages)?;
    }
    let blobs_at = pieces.add_record(&blobs, level)?;
    let package = template
        .with_capsule(Digest(capsule_at))
        .with_blobs(Ref::new(blobs_at));
    record_bytes(&package, level).ok_or(Error::Record)
}
