//! The names of files that every client of `files` is held to.
//!
//! Attack: `fuzz serve_directory`, `fuzz serve_sealed`

use adkos_fs::v7::volume::Error;
use unicode_normalization::is_nfc;

/// The users service's private tree, which only its own channel reaches.
pub(crate) const PRIVATE: &str = "users";

/// Whether `path` is inside the users service's private tree.
pub(crate) fn private(path: &str) -> bool {
    path.split('/').find(|part| !part.is_empty()) == Some(PRIVATE)
}

/// Refuses a new name that is easy to mistake for another: one that starts or
/// ends with white space, or is not in Unicode normalization form C.
pub(crate) fn check_new(path: &str) -> Result<(), Error> {
    let name = last_name(path);
    if name.trim() == name && is_nfc(name) {
        Ok(())
    } else {
        Err(Error::BadName)
    }
}

pub(crate) fn last_name(path: &str) -> &str {
    let path = path.trim_end_matches('/');
    path.rsplit('/').next().unwrap_or(path)
}
