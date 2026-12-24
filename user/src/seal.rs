//! What a volume header keeps of the machine secret's seal: the TPM profile
//! of its record and the sealed object of a slot, from and to the blob the
//! TPM library reads.
//!
//! Attack: `fuzz tpm_responses`, `mutants user/src/seal.rs`

use alloc::vec::Vec;

use adkos_tpm::{Format, Hash, Profile, SEALED_PCRS};
use adkos_vault::header::{Header, Sealed, Slot, TpmProfile};

/// The [`SEALED_PCRS`] as the set of bits a [`TpmProfile`] holds.
fn sealed_pcrs() -> u32 {
    SEALED_PCRS.iter().fold(0, |set, pcr| set | 1 << pcr)
}

/// The profile that the header of a volume sealed as `blob` records, with no
/// revocation index yet; `None` when `blob` is no seal.
#[must_use]
pub fn profile(blob: &[u8]) -> Option<TpmProfile> {
    let sealed = adkos_tpm::unpin(blob).filter(|sealed| sealed.format != Format::Key)?;
    Some(TpmProfile {
        bank: sealed.profile.hash.id(),
        aes: sealed.profile.aes,
        pcrs: sealed_pcrs(),
        revocation_index: 0,
        revocation_generation: 0,
        revoked: 0,
        primary: Vec::from(sealed.pinned),
    })
}

/// Whether the headers `one` and `other` name the same TPM: the one whose
/// primary their profiles hold.
#[must_use]
pub fn same_tpm(one: &Header, other: &Header) -> bool {
    match (one.tpm_profile(), other.tpm_profile()) {
        (Some(one), Some(other)) => one.primary == other.primary,
        _ => false,
    }
}

/// What a slot with revocation bit `bit` keeps of `blob`, a seal that opens
/// under `branches`; `None` when `blob` is no seal.
#[must_use]
pub fn slot(blob: &[u8], branches: Vec<Vec<u8>>, bit: u8) -> Option<Sealed> {
    let sealed = adkos_tpm::unpin(blob).filter(|sealed| sealed.format != Format::Key)?;
    Some(Sealed {
        bit,
        branches,
        object: Vec::from(sealed.object),
    })
}

/// The blob of the seal a slot keeps as `sealed` in a header with `profile`;
/// `None` when this release does not seal that way.
#[must_use]
pub fn blob(profile: &TpmProfile, sealed: &Sealed) -> Option<Vec<u8>> {
    let hash = Hash::from_id(profile.bank).filter(|_| profile.pcrs == sealed_pcrs())?;
    let format = match sealed.branches.as_slice() {
        [_] => Format::Release,
        [held, raised] => Format::Either([held, raised]),
        _ => return None,
    };
    let key = Profile {
        hash,
        aes: profile.aes,
    };
    let blob = adkos_tpm::pin(key, &sealed.object, &profile.primary, format);
    adkos_tpm::unpin(&blob).is_some().then_some(blob)
}

/// The seal the disk prompt's `slot` keeps, as the TPM takes it: empty for a
/// volume that uses no TPM, and one the TPM refuses as corrupt when the slot
/// and the `profile` make none.
#[must_use]
pub fn kept(slot: Option<&Slot>, profile: Option<&TpmProfile>) -> Vec<u8> {
    let Some(sealed) = slot.and_then(Slot::sealed) else {
        return Vec::new();
    };
    profile
        .and_then(|profile| blob(profile, sealed))
        .unwrap_or_else(|| alloc::vec![0])
}

/// The mode a header `recorded`: `strict` (0) when it records none, and `None`
/// for a record this release does not understand.
#[must_use]
pub const fn mode_value(recorded: Option<&[u8]>) -> Option<u8> {
    match recorded {
        None => Some(0),
        Some(&[mode]) if mode != 0 => Some(mode),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use adkos_vault::Secret;
    use adkos_vault::header::{
        COST_FLOOR, Factor, Header, Kind, NO_ACCOUNT, NewSlot, Password, SLOT_RANDOM, Suite,
    };

    use super::*;

    const DIGEST: [u8; 48] = [7; 48];

    /// A `TPM2B_PRIVATE` and the `TPM2B_PUBLIC` of a sealed object.
    fn object() -> Vec<u8> {
        let private = [0, 4, 1, 2, 3, 4];
        let public = [0, 12, 0, 8, 0, 12, 0, 0, 0, 0x12, 0, 0, 0, 16];
        [&private[..], &public].concat()
    }

    fn sealed(format: Format<'_>) -> Vec<u8> {
        let key = Profile {
            hash: Hash::Sha384,
            aes: 256,
        };
        let primary = [&Hash::Sha384.id().to_be_bytes()[..], &DIGEST].concat();
        adkos_tpm::pin(key, &object(), &primary, format)
    }

    /// The slot of a password with the TPM that keeps `object`.
    fn tpm_slot(profile: &TpmProfile, object: Sealed) -> Slot {
        let mut header = Header::new(Suite::AesXts, [9; 32], 4096);
        assert!(header.set_record(Kind::TpmProfile, 0, profile.encode().unwrap()));
        let new = NewSlot::TpmPassword {
            password: Password {
                hint: NO_ACCOUNT,
                policy: 1,
                cost: COST_FLOOR,
            },
            machine: &Secret::new([3; 32]),
            sealed: object,
            auth_nonce: [6; 16],
        };
        let random = [4; SLOT_RANDOM];
        let factor =
            Factor::password(b"pin4adkos", random.first_chunk().unwrap(), COST_FLOOR).unwrap();
        header
            .wrap_slot(&new, &factor, &[7; adkos_vault::KEY], &random)
            .unwrap();
        header.disk_slot().unwrap()
    }

    #[test]
    fn a_seal_goes_through_the_header_unchanged() {
        let either = [&DIGEST[..], &[8; 48]];
        for (format, branches) in [
            (Format::Release, std::vec![DIGEST.to_vec()]),
            (
                Format::Either(either),
                either.iter().map(|branch| branch.to_vec()).collect(),
            ),
        ] {
            let stored = sealed(format);
            let kept = slot(&stored, branches, 5).unwrap();
            let profile = profile(&stored).unwrap();
            assert_eq!((kept.bit, profile.aes), (5, 256));
            assert_eq!(blob(&profile, &kept), Some(stored));
        }
    }

    #[test]
    fn what_this_release_does_not_seal_makes_no_blob() {
        let stored = sealed(Format::Release);
        let kept = slot(&stored, std::vec![DIGEST.to_vec()], 0).unwrap();
        let right = profile(&stored).unwrap();
        for change in [
            |profile: &mut TpmProfile| profile.bank = 4,
            |profile: &mut TpmProfile| profile.aes = 192,
            |profile: &mut TpmProfile| profile.pcrs |= 1,
            |profile: &mut TpmProfile| profile.primary.truncate(9),
        ] {
            let mut wrong = right.clone();
            change(&mut wrong);
            assert_eq!(blob(&wrong, &kept), None);
        }
        for branches in [0, 3] {
            let kept = Sealed {
                branches: std::vec![DIGEST.to_vec(); branches],
                ..kept.clone()
            };
            assert_eq!(blob(&right, &kept), None);
        }
        assert_eq!(profile(&[0]), None);
        assert_eq!(slot(&[], Vec::new(), 0), None);
    }

    #[test]
    fn the_profile_names_the_pcrs_the_seal_is_bound_to() {
        let set = profile(&sealed(Format::Release)).unwrap().pcrs;
        assert_eq!(set, 1 << 4 | 1 << 7 | 1 << 12 | 1 << 13 | 1 << 14 | 1 << 15);
    }

    #[test]
    fn a_tpm_is_the_same_only_under_the_same_primary() {
        let header = |primary: Option<u8>| {
            let mut header = Header::new(Suite::AesXts, [9; 32], 4096);
            if let Some(byte) = primary {
                let mut profile = profile(&sealed(Format::Release)).unwrap();
                profile.primary = std::vec![byte; 50];
                assert!(header.set_record(Kind::TpmProfile, 0, profile.encode().unwrap()));
            }
            header
        };
        assert!(same_tpm(&header(Some(1)), &header(Some(1))));
        assert!(!same_tpm(&header(Some(1)), &header(Some(2))));
        assert!(!same_tpm(&header(None), &header(Some(1))));
        assert!(!same_tpm(&header(None), &header(None)));
    }

    #[test]
    fn a_mode_no_header_records_is_strict() {
        assert_eq!(mode_value(None), Some(0));
        assert_eq!(mode_value(Some(&[2])), Some(2));
        for unknown in [&[0][..], &[], &[1, 1]] {
            assert_eq!(mode_value(Some(unknown)), None);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Argon2id takes too long")]
    fn a_disk_prompt_without_a_tpm_slot_has_no_seal() {
        let right = profile(&sealed(Format::Release)).unwrap();
        assert!(kept(None, Some(&right)).is_empty());
        let wrap = |kept| tpm_slot(&right, kept);
        let stored = sealed(Format::Release);
        let object = slot(&stored, std::vec![DIGEST.to_vec()], 0).unwrap();
        let slot = wrap(object);
        assert_eq!(kept(Some(&slot), Some(&right)), stored);
        assert_eq!(kept(Some(&slot), None), [0]);
    }
}
