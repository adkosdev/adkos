extern crate std;

use std::vec::Vec;

use super::*;

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The TPM's point and the ephemeral secret of the salt tests, the ECDH pair
/// of RFC 5903.
const EK_X: &str = "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63";
const EK_Y: &str = "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";
const EPHEMERAL: &str = "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433";

/// The values below come from a Python model written apart from this crate,
/// with `hashlib`, `hmac` and the `cryptography` package's ECDH and
/// AES-128-CFB, following TPM 2.0 part 1, section 24 and annex C.6.1, and
/// the TCG EK Credential Profile's template L-2; the model also checked
/// that `EK_POLICY` is the digest of `PolicySecret(TPM_RH_ENDORSEMENT)`.
const CREATE_EK: &str = concat!(
    "8002000000a3000001314000000b00000009400000090000000000000400000000007a",
    "0023000b000300b20020837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2",
    "a1da1b331469aa00060080004300100003001000200000000000000000000000000000",
    "00000000000000000000000000000000000000200000000000000000000000000000000",
    "000000000000000000000000000000000000000000000",
);
const EK_NAME: &str = "000b63cf716ff0eb5e2b7aa42831e84e6e448323543ce49fbde554bbf3a562d04076";
const ID_OBJECT: &str = concat!(
    "00200f6c05e304bcfe66b6518c140a69c79b29f9a09ae9eb6a000a057d74e923ee79",
    "56922fb5570a07ef9093991c3337df1b47f8781f2269024a6615b99261678a3d343e",
);
const SECRET: &str = concat!(
    "0020dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180",
    "00205271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3",
);
const SESSION: &str = concat!(
    "80010000003b000001764000000740000007002044444444444444444444444444444444",
    "444444444444444444444444444444440000010010000b",
);
const POLICY_ENDORSEMENT: &str =
    "800200000029000001514000000b030000000000000940000009000000000000000000000000000000";
const ACTIVATE: &str = concat!(
    "8002000000d4000001478000000180000002000000324000000900000000000300000000",
    "2044444444444444444444444444444444444444444444444444444444444444440100",
    "00004400200f6c05e304bcfe66b6518c140a69c79b29f9a09ae9eb6a000a057d74e923",
    "ee7956922fb5570a07ef9093991c3337df1b47f8781f2269024a6615b99261678a3d34",
    "3e00440020dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c377258",
    "118000205271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990b",
    "b3",
);
const ACTIVATED: &str = concat!(
    "80020000003a0000000000000022002022222222222222222222222222222222222222",
    "2222222222222222222222222200000000000000010000",
);

fn ek_point() -> [u8; 64] {
    hex(&[EK_X, EK_Y].concat()).try_into().unwrap()
}

fn object_name() -> Vec<u8> {
    [&[0, 0x0b][..], &[0x11; 32]].concat()
}

fn ek_answer(area: &[u8]) -> Vec<u8> {
    let body = [
        &[0x80, 0, 0, 2, 0, 0, 0, 0][..],
        &u16::try_from(area.len()).unwrap().to_be_bytes(),
        area,
    ]
    .concat();
    let len = u32::try_from(body.len().checked_add(10).unwrap()).unwrap();
    [&[0x80, 0x01][..], &len.to_be_bytes(), &[0; 4], &body].concat()
}

#[test]
fn the_endorsement_key_is_created_from_template_l_2_and_named() {
    assert_eq!(endorsement_key(), hex(CREATE_EK));
    let area = [&template()[..], &[0, 32], &hex(EK_X), &[0, 32], &hex(EK_Y)].concat();
    let ek = endorsement_primary(&ek_answer(&area)).unwrap();
    assert_eq!(ek.handle, 0x8000_0002);
    assert_eq!(ek.point, ek_point());
    assert_eq!(ek.name, hex(EK_NAME));
    let mut other = area;
    other[7] ^= 1;
    assert_eq!(endorsement_primary(&ek_answer(&other)), Err(MALFORMED));
}

#[test]
#[cfg_attr(miri, ignore = "P-256 ECDH takes many minutes under Miri")]
fn a_credential_is_made_as_the_specification_makes_it() {
    let ephemeral: [u8; 32] = hex(EPHEMERAL).try_into().unwrap();
    let (id_object, secret) =
        make_credential(&ek_point(), &ephemeral, &object_name(), &[0x22; 32]).unwrap();
    assert_eq!(id_object, hex(ID_OBJECT));
    assert_eq!(secret, hex(SECRET));
    let (other, _) = make_credential(&ek_point(), &ephemeral, &[0, 0x0b], &[0x22; 32]).unwrap();
    assert_ne!(other, id_object);
    let mut off_curve = ek_point();
    off_curve[63] ^= 1;
    assert_eq!(
        make_credential(&off_curve, &ephemeral, &object_name(), &[0x22; 32]),
        None
    );
}

#[test]
fn the_activation_commands_match_the_specification_encoding() {
    let nonce = [0x44; 32];
    assert_eq!(endorsement_session(&nonce), hex(SESSION));
    assert_eq!(policy_endorsement(0x0300_0000), hex(POLICY_ENDORSEMENT));
    let (id_object, secret) = (hex(ID_OBJECT), hex(SECRET));
    assert_eq!(
        activate_credential(
            0x8000_0001,
            (0x8000_0002, 0x0300_0000),
            &nonce,
            (&id_object, &secret)
        ),
        hex(ACTIVATE)
    );
}

#[test]
fn only_the_same_credential_counts_as_activated() {
    let answer = hex(ACTIVATED);
    assert_eq!(activated(&answer, &[0x22; 32]), Ok(true));
    assert_eq!(activated(&answer, &[0x23; 32]), Ok(false));
    assert_eq!(activated(&answer, &[0x22; 31]), Ok(false));
    let short = &answer[..answer.len() - 1];
    assert_eq!(activated(short, &[0x22; 32]), Err(MALFORMED));
    let refused = hex("80010000000a00000922");
    assert_eq!(activated(&refused, &[0x22; 32]), Err(0x922));
}
