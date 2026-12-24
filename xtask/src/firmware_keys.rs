//! The Secure Boot keys in OVMF's variable store, changed as an owner who
//! enrols keys of their own would leave them.

use std::fs;
use std::path::Path;

use crate::Result;

/// The start of an authenticated variable that OVMF keeps: its start mark
/// and the state of a variable neither replaced nor being deleted.
const KEPT: [u8; 3] = [0xaa, 0x55, 0x3f];
/// The bytes of a variable's header, before its name and its value.
const HEADER: usize = 60;
/// Where the header holds the sizes in bytes of the name and of the value.
const NAME_SIZE: usize = 36;
const VALUE_SIZE: usize = 40;
/// What precedes a 2048-bit RSA modulus in a certificate: a DER integer of
/// 257 bytes, whose first is zero.
const MODULUS: [u8; 5] = [0x02, 0x82, 0x01, 0x01, 0x00];

/// Gives `PK` and `KEK` in the variable store at `path` another RSA key each,
/// and leaves `db`, which says what the firmware runs, as it is.
pub fn replace_owner_keys(path: &Path) -> Result {
    let mut store = fs::read(path)?;
    for name in ["PK", "KEK"] {
        let modulus = modulus(&store, name)
            .ok_or_else(|| format!("{name} holds no RSA key in {}", path.display()))?;
        store[modulus] ^= 0xff;
    }
    Ok(fs::write(path, store)?)
}

/// Where in `store` a byte inside the modulus of the key in the variable
/// `name` is.
fn modulus(store: &[u8], name: &str) -> Option<usize> {
    let name: Vec<u8> = name
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    (0..store.len()).step_by(4).find_map(|start| {
        let variable = &store[start..];
        let size = |at: usize| {
            let bytes = variable.get(at..at + 4)?.try_into().ok()?;
            usize::try_from(u32::from_le_bytes(bytes)).ok()
        };
        if !variable.starts_with(&KEPT) || size(NAME_SIZE)? != name.len() {
            return None;
        }
        let value = variable.get(HEADER..)?.strip_prefix(&name[..])?;
        let value = value.get(..size(VALUE_SIZE)?)?;
        let found = value
            .windows(MODULUS.len())
            .position(|bytes| bytes == MODULUS)?;
        Some(start + HEADER + name.len() + found + 2 * MODULUS.len())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A variable as OVMF stores it, in `state`, padded to 4 bytes.
    fn variable(state: u8, name: &str, value: &[u8]) -> Vec<u8> {
        let name: Vec<u8> = name
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let size = |bytes: &[u8]| u32::try_from(bytes.len()).unwrap().to_le_bytes();
        let mut bytes = vec![0; HEADER];
        bytes[..3].copy_from_slice(&[0xaa, 0x55, state]);
        bytes[NAME_SIZE..][..4].copy_from_slice(&size(&name));
        bytes[VALUE_SIZE..][..4].copy_from_slice(&size(value));
        bytes.extend(name);
        bytes.extend(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0xff);
        bytes
    }

    #[test]
    fn only_the_kept_owner_keys_change() {
        let key = [&[7; 3][..], &MODULUS, &[9; 256]].concat();
        let entries = [
            variable(0x3c, "PK", &key),
            variable(0x3f, "PKs", &key),
            variable(0x3f, "PK", &key),
            variable(0x3f, "db", &key),
            variable(0x3f, "KEK", &key),
        ];
        let starts: Vec<usize> = (0..=entries.len())
            .map(|count| entries[..count].iter().map(Vec::len).sum())
            .collect();
        let path = std::env::temp_dir().join(format!("adkos-keys-{}", std::process::id()));
        fs::write(&path, entries.concat()).unwrap();
        replace_owner_keys(&path).unwrap();
        let changed = fs::read(&path).unwrap();
        fs::write(&path, entries[3].as_slice()).unwrap();
        let missing = replace_owner_keys(&path);
        fs::remove_file(&path).unwrap();
        assert!(missing.unwrap_err().to_string().starts_with("PK holds no"));
        let differ: Vec<usize> = (0..entries.len())
            .filter(|&entry| changed[starts[entry]..starts[entry + 1]] != entries[entry])
            .collect();
        assert_eq!(differ, [2, 4]);
    }
}
