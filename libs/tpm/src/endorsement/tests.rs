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
/// AES-128-CFB, following TPM 2.0 part 1, section 23 and annex C.6, and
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
const SESSION: &str = concat!(
    "80010000003b000001764000000740000007002044444444444444444444444444444444",
    "444444444444444444444444444444440000010010000b",
);
const POLICY_ENDORSEMENT: &str =
    "800200000029000001514000000b030000000000000940000009000000000000000000000000000000";
const IMPORT: &str = concat!(
    "8002000001250000015680000002000000290300000000204444444444444444444444444444",
    "444444444444444444444444444444444444010000000000300008000b000504400000000500",
    "0b002075f81c145249f6df445708fe0bca5fdea71f6e7be44c4a67e0f4d70c52856308006c00",
    "20bd16de1a117a6dbf547dd399e1be4cbf274d4a402483f0df3ac5c551f79cf7c06574b63c8e",
    "71ded869235d39c94148c4633d525019231e288660471e1b4f4f00486993a4d332748eeb98a1",
    "5370ff0348b32c028c026eeb29184055f3485a4c763102e60597226d11bd3b00440020dad0b6",
    "5394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c377258118000205271a0461cdb82",
    "52d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb30010",
);
const IMPORTED: &str = concat!("80020000001d000000000000000a000855555555555555550000010000",);
const LOAD: &str = concat!(
    "8002000000770000015780000002000000290300000000204444444444444444444444444444",
    "4444444444444444444444444444444444440100000008555555555555555500300008000b00",
    "05044000000005000b002075f81c145249f6df445708fe0bca5fdea71f6e7be44c4a67e0f4d7",
    "0c52856308",
);
/// The answer to a `TPM2_CreatePrimary`, with a public area of 4 bytes.
const CREATED: &str = concat!(
    "80020000009200000000800000010000007b0004999999990005888888888800206666666666",
    "6666666666666666666666666666666666666666666666666666668021400000010020777777",
    "77777777777777777777777777777777777777777777777777777777770022000b0f8ab800b8",
    "b1ce9fd61c6ea9bd4f383e9ae9ba6badb110c1024dc3fa002658100000010000",
);
const CERTIFY: &str = concat!(
    "80020000006d0000014a80000003800000010000000940000009000000000000000020666666",
    "6666666666666666666666666666666666666666666666666666666666001080214000000100",
    "207777777777777777777777777777777777777777777777777777777777777777",
);
/// The statement that the TPM created [`object_name`], signed with [`KEY`].
const CERTIFIED: &str = concat!(
    "8002000000c400000000000000b1008bff544347801a0022000baaaaaaaaaaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000000000000000000000000000000000000",
    "0000000000000000000022000b11111111111111111111111111111111111111111111111111",
    "1111111111111100206666666666666666666666666666666666666666666666666666666666",
    "6666660005000b3289f83eb867f01820cb4a7732eb1c18331c5d6fa255e03dd06e0643fd483f",
    "090000010000",
);
/// What a TPM with CVE-2026-6726 can sign with [`KEY`] about a key that is not
/// in it: a `TPM2_Certify` statement that names it.
const OTHER_STATEMENT: &str = concat!(
    "8002000000c600000000000000b3008dff54434780170022000baaaaaaaaaaaaaaaaaaaaaaaa",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000000000000000000000000000000000000",
    "0000000000000000000022000b11111111111111111111111111111111111111111111111111",
    "111111111111110022000b111111111111111111111111111111111111111111111111111111",
    "11111111110005000b10b39aa49cc525f5c23d3a2fd58cc41da1dea7a55fad9de84cbb6498a1",
    "5641510000010000",
);
/// The HMAC key of the proof, and what hides it in its name.
const KEY: [u8; 32] = [0x22; 32];
const BLIND: [u8; 32] = [0x33; 32];
const NONCE: [u8; 32] = [0x44; 32];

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

fn certifier(ek_point: &[u8; 64]) -> Option<Certifier> {
    let ephemeral = hex(EPHEMERAL).try_into().unwrap();
    Certifier::new(ek_point, &ephemeral, &KEY, &BLIND)
}

#[test]
fn the_certifier_is_wrapped_to_the_endorsement_key_as_the_specification_says() {
    let key = certifier(&ek_point()).unwrap();
    assert_eq!(key.import(0x8000_0002, 0x0300_0000, &NONCE), hex(IMPORT));
    let load = |answer: &[u8]| key.load(answer, 0x8000_0002, 0x0300_0000, &NONCE);
    assert_eq!(load(&hex(IMPORTED)), Ok(hex(LOAD)));
    assert_eq!(load(&hex("80010000000a00000922")), Err(0x922));
    let mut longer = hex(IMPORTED);
    longer[15] = 7;
    assert_eq!(load(&longer), Err(MALFORMED));
    let mut off_curve = ek_point();
    off_curve[63] ^= 1;
    assert_eq!(certifier(&off_curve), None);
}

#[test]
fn the_session_commands_match_the_specification_encoding() {
    assert_eq!(endorsement_session(&NONCE), hex(SESSION));
    assert_eq!(policy_endorsement(0x0300_0000), hex(POLICY_ENDORSEMENT));
}

#[test]
fn a_creation_is_certified_with_the_ticket_the_tpm_gave() {
    let created = hex(CREATED);
    let creation = Creation::read(&created).unwrap();
    assert_eq!(creation.certify(0x8000_0003, 0x8000_0001), hex(CERTIFY));
    let refused = hex("80010000000a00000922");
    assert_eq!(Creation::read(&refused), Err(0x922));
}

#[test]
fn only_a_signed_statement_that_the_tpm_created_the_object_certifies_it() {
    let answer = hex(CERTIFIED);
    assert_eq!(certified(&answer, &KEY, &object_name()), Ok(true));
    assert_eq!(certified(&answer, &BLIND, &object_name()), Ok(false));
    assert_eq!(certified(&answer, &KEY, &[0, 0x0b]), Ok(false));
    let refused = hex("80010000000a00000922");
    assert_eq!(certified(&refused, &KEY, &object_name()), Err(0x922));
}

#[test]
fn a_statement_of_another_kind_about_the_object_certifies_nothing() {
    let answer = hex(OTHER_STATEMENT);
    assert_eq!(certified(&answer, &KEY, &object_name()), Ok(false));
}

#[test]
fn a_statement_cut_short_or_with_more_after_it_names_nothing() {
    let answer = hex(CERTIFIED);
    let statement = Reader(&answer[14..]).sized().unwrap();
    assert_eq!(created_name(statement), Some(&object_name()[..]));
    for len in 0..statement.len() {
        assert_eq!(created_name(&statement[..len]), None);
    }
    assert_eq!(created_name(&[statement, &[0]].concat()), None);
    let mut not_generated = statement.to_vec();
    not_generated[0] ^= 1;
    assert_eq!(created_name(&not_generated), None);
}

#[test]
fn an_answer_without_a_session_is_not_read() {
    let mut answer = hex(CERTIFIED);
    answer[1] = 1;
    assert_eq!(certified(&answer, &KEY, &object_name()), Err(MALFORMED));
}
