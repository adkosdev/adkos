//! Which new names are refused, and the name of the users service's tree.
//!
//! Attack: `fuzz serve_directory`, `fuzz serve_sealed`

use adkos_fs::v7::volume::Error;
use unicode_normalization::is_nfc;

/// The users service's private tree, which only its own channel reaches.
pub(crate) const PRIVATE: &str = "users";

/// Refuses a new name that is easy to mistake for another: one that starts or
/// ends with white space, or is not in Unicode normalization form C.
pub(crate) fn check_new(name: &str) -> Result<(), Error> {
    if name.trim() == name && is_nfc(name) {
        Ok(())
    } else {
        Err(Error::BadName)
    }
}
