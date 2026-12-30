//! Which slots of a header what a person typed opens: its password slot, or
//! its recovery slot for the recovery code.
//!
//! Attack: `mutants libs/vault/src/header/unlock.rs`, `fuzz volume_header`

use super::{Claims, Factor, Header, Kind, MAX_TRIES, SECRET, Secret32, Slot};
use crate::disk_secret::parse_code;
use crate::{Key, Refused, Secret};

/// The hint of the slots of no account, which the disk prompt tries.
pub const NO_ACCOUNT: u16 = 0;

impl Claims<'_> {
    /// [`Header::recover`], from the slots as the header claims them.
    #[must_use]
    pub fn recover(&self, code: &[u8; SECRET]) -> Option<Secret<Key>> {
        self.0.recover(code)
    }

    /// The slot the disk prompt's password is for, if there is one.
    #[must_use]
    pub fn disk_slot(&self) -> Option<Slot> {
        self.0.disk_slot()
    }
}

impl Slot {
    /// What `typed` becomes for this password slot.
    ///
    /// # Errors
    ///
    /// As [`Factor::password`]; [`Refused::Wrong`] for a slot without a
    /// password.
    pub fn stretch(&self, typed: &[u8]) -> Result<Factor, Refused> {
        let password = self.password().ok_or(Refused::Wrong)?;
        Factor::password(typed, self.salt(), password.cost)
    }

    /// The `machine` secret when the slot needs one.
    #[must_use]
    pub fn needed<'m>(&self, machine: &'m Secret32) -> Option<&'m Secret32> {
        self.kind().uses_tpm().then_some(machine)
    }
}

impl Header {
    /// The volume key, from the recovery `code`: no more than [`MAX_TRIES`]
    /// slots are tried, lowest id first.
    #[must_use]
    pub fn recover(&self, code: &[u8; SECRET]) -> Option<Secret<Key>> {
        self.slots(Kind::Recovery)
            .iter()
            .take(MAX_TRIES)
            .find_map(|slot| slot.volume_key(&Factor::random(code, slot.salt()), None))
    }

    /// The slot of the password the disk prompt asks for: the first of no
    /// account.
    #[must_use]
    pub fn disk_slot(&self) -> Option<Slot> {
        self.password_slots(NO_ACCOUNT).into_iter().next()
    }

    /// The volume key, when `typed` opens a slot only the machine's owner
    /// holds: the recovery slot when it has the shape of a code, or the disk's
    /// password slot with the `machine` secret. A server's disk secret, typed
    /// at every boot, has the shape of a code too, so it proves nothing.
    ///
    /// # Errors
    ///
    /// [`Refused::NoMemory`] when `typed` was never checked.
    pub fn owner_key(&self, typed: &[u8], machine: &Secret32) -> Result<Secret<Key>, Refused> {
        let key = if let Some(code) = parse_code(typed) {
            self.recover(code.expose())
        } else {
            let slot = self.disk_slot().ok_or(Refused::Wrong)?;
            slot.volume_key(&slot.stretch(typed)?, slot.needed(machine))
        };
        key.ok_or(Refused::Wrong)
    }

    /// Removes every recovery slot.
    pub fn remove_recovery_slots(&mut self) {
        for slot in self.slots(Kind::Recovery) {
            self.remove_slot(slot.id());
        }
    }

    /// Removes every password slot, with the records of their auth values.
    pub fn remove_password_slots(&mut self) {
        for kind in [Kind::TpmPassword, Kind::Password] {
            for slot in self.slots(kind) {
                self.remove_slot(slot.id());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::super::{COST_FLOOR, NewSlot, Password, SLOT_RANDOM, Sealed, Suite, TpmProfile};
    use super::*;
    use crate::disk_secret::code_text;

    const KEY: Key = [7; 64];
    const CODE: [u8; SECRET] = [5; SECRET];
    const TYPED: &[u8] = b"hunter42";
    const RANDOM: [u8; SLOT_RANDOM] = [4; SLOT_RANDOM];

    fn machine() -> Secret32 {
        Secret::new([3; SECRET])
    }

    fn password() -> Password {
        Password {
            hint: NO_ACCOUNT,
            policy: 1,
            cost: COST_FLOOR,
        }
    }

    /// A header with a recovery slot and one with the TPM for [`TYPED`].
    fn header() -> Header {
        let mut header = Header::new(Suite::AesXts, [9; 32], 4096);
        let profile = TpmProfile {
            bank: 0xb,
            aes: 256,
            pcrs: 1,
            revocation_index: 0,
            revocation_number: 0,
            revoked: 0,
            primary: std::vec![1; 34],
        };
        assert!(header.set_record(Kind::TpmProfile, 0, profile.encode().unwrap()));
        let salt = RANDOM.first_chunk().unwrap();
        let recovery = Factor::random(&CODE, salt);
        header
            .wrap_slot(&NewSlot::Recovery, &recovery, &KEY, &RANDOM)
            .unwrap();
        let slot = NewSlot::TpmPassword {
            password: password(),
            machine: &machine(),
            sealed: Sealed {
                bit: 0,
                branches: std::vec![std::vec![1; 32]],
                object: std::vec![2; 8],
            },
            auth_nonce: [6; 16],
        };
        let factor = Factor::password(TYPED, salt, COST_FLOOR).unwrap();
        header.wrap_slot(&slot, &factor, &KEY, &RANDOM).unwrap();
        header
    }

    #[test]
    #[cfg_attr(miri, ignore = "Argon2id takes too long")]
    fn the_password_and_the_recovery_code_prove_the_owner() {
        let header = header();
        let text = code_text(&CODE);
        let other = code_text(&[6; SECRET]);
        let key = |typed: &[u8], machine: Secret32| {
            let key = header.owner_key(typed, &machine);
            key.map(|key| *key.expose())
        };
        assert_eq!(key(TYPED, machine()), Ok(KEY));
        assert_eq!(key(text.expose(), machine()), Ok(KEY));
        let wrong = Err(Refused::Wrong);
        assert_eq!(key(other.expose(), machine()), wrong);
        assert_eq!(key(b"hunter43", machine()), wrong);
        assert_eq!(key(TYPED, Secret::new([4; SECRET])), wrong);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Argon2id takes too long")]
    fn a_servers_disk_secret_does_not_prove_the_owner() {
        let mut header = Header::new(Suite::AesXts, [9; 32], 4096);
        let new = NewSlot::Password {
            password: password(),
        };
        let secret = code_text(&[6; SECRET]);
        let salt = RANDOM.first_chunk().unwrap();
        let factor = Factor::password(secret.expose(), salt, COST_FLOOR).unwrap();
        header.wrap_slot(&new, &factor, &KEY, &RANDOM).unwrap();
        let slot = header.disk_slot().unwrap();
        let typed = slot.stretch(secret.expose()).unwrap();
        assert_eq!(slot.volume_key(&typed, None).unwrap().expose(), &KEY);
        let refused = header.owner_key(secret.expose(), &machine());
        assert_eq!(refused.err(), Some(Refused::Wrong));
    }

    #[test]
    #[cfg_attr(miri, ignore = "Argon2id takes too long")]
    fn without_its_password_slots_only_the_code_opens_a_volume() {
        let mut header = header();
        let claimed = Claims(&header);
        assert_eq!(claimed.disk_slot().unwrap().kind(), Kind::TpmPassword);
        assert_eq!(claimed.recover(&CODE).unwrap().expose(), &KEY);
        header.remove_password_slots();
        assert!(header.disk_slot().is_none());
        let refused = header.owner_key(TYPED, &machine());
        assert_eq!(refused.err(), Some(Refused::Wrong));
        assert_eq!(header.recover(&CODE).unwrap().expose(), &KEY);
        assert!(header.recover(&[6; SECRET]).is_none());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Argon2id takes too long")]
    fn without_its_recovery_slots_only_the_password_opens_a_volume() {
        let mut header = header();
        header.remove_recovery_slots();
        assert!(header.recover(&CODE).is_none());
        let key = header.owner_key(TYPED, &machine()).ok().unwrap();
        assert_eq!(key.expose(), &KEY);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Argon2id takes too long")]
    fn a_slot_without_the_tpm_opens_with_the_password_alone() {
        let mut header = Header::new(Suite::AesXts, [9; 32], 4096);
        let new = NewSlot::Password {
            password: password(),
        };
        let salt = RANDOM.first_chunk().unwrap();
        let factor = Factor::password(TYPED, salt, COST_FLOOR).unwrap();
        header.wrap_slot(&new, &factor, &KEY, &RANDOM).unwrap();
        let slot = header.disk_slot().unwrap();
        assert!(slot.needed(&machine()).is_none());
        let key = header.owner_key(TYPED, &machine()).ok().unwrap();
        assert_eq!(key.expose(), &KEY);
        header.remove_password_slots();
        assert!(header.disk_slot().is_none());
    }
}
