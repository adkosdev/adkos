extern crate std;

use std::format;
use std::vec;
use std::vec::Vec;

use adkos_bytes::be;

use super::*;

pub(crate) fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn sum(parts: &[usize]) -> usize {
    parts
        .iter()
        .try_fold(0, |sum: usize, part| sum.checked_add(*part))
        .unwrap()
}

pub(crate) fn response(code: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(sum(&[HEADER, body.len()])).unwrap();
    [
        &NO_SESSIONS.to_be_bytes()[..],
        &len.to_be_bytes(),
        &code.to_be_bytes(),
        body,
    ]
    .concat()
}

#[test]
fn commands_match_the_specification_encoding() {
    assert_eq!(random(32), hex("80010000000c0000017b0020"));
    assert_eq!(startup(), hex("80010000000c000001440000"));
    assert_eq!(shutdown(), hex("80010000000c000001450000"));
    assert_eq!(flush(0x8000_0001), hex("80010000000e0000016580000001"));
    assert_eq!(
        policy_pcr(0x0300_0000, Hash::Sha256),
        hex("80010000001a0000017f03000000000000000001000b0390f000")
    );
    assert_eq!(
        policy_pcr(0x0300_0000, Hash::Sha384),
        hex("80010000001a0000017f03000000000000000001000c0390f000")
    );
    let extended = extend(&[Hash::Sha256], b"event");
    assert_eq!(
        extended,
        [
            &hex("800200000041000001820000000f0000000940000009000000000000000001000b")[..],
            &adkos_crypto::sha256(b"event"),
        ]
        .concat()
    );
    let both = extend(&[Hash::Sha256, Hash::Sha384], b"event");
    assert_eq!(
        both,
        [
            &hex("800200000073000001820000000f0000000940000009000000000000000002000b")[..],
            &adkos_crypto::sha256(b"event"),
            &[0, 0x0c],
            &adkos_crypto::sha384(b"event"),
        ]
        .concat()
    );
    assert_eq!(expected_len(&both), Some(both.len()));
    assert_eq!(
        pcr_banks(),
        hex("8001000000160000017a000000050000000000000001")
    );
}

const OLD: Profile = Profile {
    hash: Hash::Sha256,
    aes: 128,
};
const STRONG: Profile = Profile {
    hash: Hash::Sha384,
    aes: 256,
};

#[test]
fn test_parms_asks_for_the_primary_parameters() {
    assert_eq!(
        test_parms(STRONG),
        hex("8001000000180000018a0023000601000043001000030010")
    );
    assert_eq!(
        test_parms(OLD),
        hex("8001000000180000018a0023000600800043001000030010")
    );
}

#[test]
fn banks_holding_every_sealed_pcr_are_listed() {
    let answer = |entries: &[u8], count: u32| {
        let body = [&[0][..], &5u32.to_be_bytes(), &count.to_be_bytes(), entries].concat();
        response(0, &body)
    };
    let all = hex("000403ffffff000b0390f000000c0390f010000d03ffffff");
    assert_eq!(
        banks(&answer(&all, 4)),
        Ok(vec![Hash::Sha256, Hash::Sha384])
    );
    let without_14 = hex("000b0390f000000c0390b000");
    assert_eq!(banks(&answer(&without_14, 2)), Ok(vec![Hash::Sha256]));
    let short_select = hex("000c01ff");
    assert_eq!(banks(&answer(&short_select, 1)), Ok(vec![]));
    assert_eq!(banks(&answer(&all, 5)), Err(MALFORMED));
    let wrong = [&[0][..], &6u32.to_be_bytes(), &0u32.to_be_bytes()].concat();
    assert_eq!(banks(&response(0, &wrong)), Err(MALFORMED));
    assert_eq!(banks(&response(0x9a2, &[])), Err(0x9a2));
}

#[test]
fn the_seal_policy_binds_the_boot_and_both_indexes_with_no_options_and_pcr_15_reset() {
    let policy = policy(
        Hash::Sha256,
        &[vec![3; 32], vec![4; 32], vec![5; 32]],
        &[0; 32],
        RELEASED,
    )
    .unwrap();
    assert_eq!(
        policy,
        hex("d125279c3f63d61b89ac470b58ae33c4fb7cbd7d822badd357c9328541f94b7e")
    );
    assert_eq!(
        release_pcr(Hash::Sha256, (3, 5)),
        hex("4989f316cf9537516b9e738e4f1ff18b8d5365415f89880a85e69a9fa47b596f")
    );
    let session = test_session(Hash::Sha256);
    let command = create_sealed(&parent(&session), &[7; 32], &[8; 32], &policy, Hash::Sha256);
    let (sensitive, public) = created_areas(&session, &command);
    assert_eq!(
        sensitive,
        [&[0, 32][..], &[8; 32], &[0, 32], &[7; 32]].concat()
    );
    assert_eq!(public[4..8], hex("00000012"));
    assert!(command.windows(32).any(|window| window == policy));
    assert!(command.windows(4).any(|window| window == hex("0008000b")));
    assert_eq!(
        read_pcrs(Hash::Sha256),
        hex("8001000000140000017e00000001000b0390f000")
    );
    assert_eq!(expected_len(&command), Some(command.len()));
    assert_eq!(expected_len(&primary(OLD)), Some(primary(OLD).len()));
    let strong = policy_of_sha384();
    assert_eq!(
        strong,
        hex(
            "a3306d286287df1ce2fac3698f147d160bfac1a3411db3adfc718b52dcd7ac52238fb30aae7e96cbc6decfd355c5b8aa"
        )
    );
    let session = test_session(Hash::Sha384);
    let command = create_sealed(&parent(&session), &[7; 32], &[8; 32], &strong, Hash::Sha384);
    assert!(command.windows(48).any(|window| window == strong));
    assert!(command.windows(4).any(|window| window == hex("0008000c")));
    assert_eq!(
        read_pcrs(Hash::Sha384),
        hex("8001000000140000017e00000001000c0390f000")
    );
    let created = primary(STRONG);
    assert!(created.windows(4).any(|window| window == hex("00060100")));
    assert_eq!(expected_len(&created), Some(created.len()));
}

/// A TPM that answers each `GetRandom` with the bytes `answer` makes for
/// the count it was asked, and records the counts.
fn random_tpm<'a>(
    asked: &'a mut Vec<u16>,
    answer: impl Fn(u16) -> Vec<u8> + 'a,
) -> impl FnMut(&[u8]) -> Result<Vec<u8>, &'static str> + 'a {
    move |command| {
        let count = be::u16([command[10], command[11]]);
        asked.push(count);
        Ok(response(0, &answer(count)))
    }
}

fn sized(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    [&len.to_be_bytes()[..], bytes].concat()
}

#[test]
fn tpm_randomness_is_mixed_into_every_byte_in_chunks() {
    let mut drawn = [0x0f; 70];
    let mut asked = Vec::new();
    let tpm = random_tpm(&mut asked, |count| sized(&vec![0xff; usize::from(count)]));
    assert_eq!(mix_random(&mut drawn, tpm), Ok(()));
    assert_eq!(drawn, [0xf0; 70]);
    assert_eq!(asked, [32, 32, 6]);
}

#[test]
fn a_tpm_answer_of_another_length_or_with_more_after_it_is_refused() {
    for answer in [&[0, 1, 5][..], &[0, 3, 5, 6, 7], &[0, 2, 5, 6, 7]] {
        let mut asked = Vec::new();
        let mut drawn = [0; 2];
        let tpm = random_tpm(&mut asked, |_| answer.to_vec());
        assert_eq!(
            mix_random(&mut drawn, tpm),
            Err(RandomError::Answer(MALFORMED))
        );
    }
    let mut drawn = [0; 2];
    let refused = |_: &[u8]| Ok::<_, &str>(response(INITIALIZE, &[]));
    assert_eq!(
        mix_random(&mut drawn, refused),
        Err(RandomError::Answer(INITIALIZE))
    );
    let mut calls = 0;
    let fails_second = |_: &[u8]| {
        calls += 1;
        if calls == 2 {
            Err("busy")
        } else {
            Ok(response(0, &sized(&[1; 32])))
        }
    };
    let mut drawn = [0; 64];
    assert_eq!(
        mix_random(&mut drawn, fails_second),
        Err(RandomError::Call("busy"))
    );
}

#[test]
fn responses_are_checked_and_parsed() {
    assert_eq!(handle(&response(0, &[0x80, 0, 0, 2, 9])), Ok(0x8000_0002));
    assert_eq!(handle(&response(0x9a2, &[])), Err(0x9a2));
    assert_eq!(done(&response(INITIALIZE, &[])), Err(INITIALIZE));
    assert!(policy_failed(0x99d) && policy_failed(0x09d));
    assert!(!policy_failed(0x9a2) && !policy_failed(INITIALIZE));
    let blob = [0, 2, 1, 2, 0, 1, 3];
    assert!(load(0x8000_0000, &blob).is_some_and(|command| command.ends_with(&blob)));
    assert_eq!(load(0x8000_0000, &blob[..5]), None);
    assert_eq!(load(0x8000_0000, &[&blob[..], &[0]].concat()), None);
    assert_eq!(expected_len(&[0x80, 1, 0, 0, 0, 4]), None);
    let values = [
        &[0, 0, 0, 7][..],
        &selection(Hash::Sha256),
        &[0, 0, 0, 6, 0, 32],
        &[1; 32],
        &[0, 32],
        &[2; 32],
        &[0, 32],
        &[3; 32],
        &[0, 32],
        &[4; 32],
        &[0, 32],
        &[5; 32],
        &[0, 32],
        &[6; 32],
    ]
    .concat();
    let read = |values: &[u8], hash| pcr_values(&response(0, values), hash);
    assert_eq!(
        read(&values, Hash::Sha256),
        Ok([
            vec![1; 32],
            vec![2; 32],
            vec![3; 32],
            vec![4; 32],
            vec![5; 32],
            vec![6; 32]
        ])
    );
    assert_eq!(
        read(&values[..values.len() - 1], Hash::Sha256),
        Err(MALFORMED)
    );
    assert_eq!(read(&values, Hash::Sha384), Err(MALFORMED));
    let strong = [
        &[0, 0, 0, 7][..],
        &selection(Hash::Sha384),
        &[0, 0, 0, 6, 0, 48],
        &[1; 48],
        &[0, 48],
        &[2; 48],
        &[0, 48],
        &[3; 48],
        &[0, 48],
        &[4; 48],
        &[0, 48],
        &[5; 48],
        &[0, 48],
        &[6; 48],
    ]
    .concat();
    assert_eq!(
        read(&strong, Hash::Sha384),
        Ok([
            vec![1; 48],
            vec![2; 48],
            vec![3; 48],
            vec![4; 48],
            vec![5; 48],
            vec![6; 48]
        ])
    );
    let mut narrow = strong.clone();
    narrow[19] = 32;
    assert_eq!(read(&narrow, Hash::Sha384), Err(MALFORMED));
}

fn policy_of_sha384() -> Vec<u8> {
    policy(
        Hash::Sha384,
        &[vec![3; 48], vec![4; 48], vec![5; 48]],
        &[0; 48],
        RELEASED,
    )
    .unwrap()
}

const RELEASED: Requirement<'static> = Requirement {
    values: (3, 5),
    revocation: revocation::Index {
        handle: CLEAR.handle,
        writer: &WRITER,
        reference: &[0x55; 32],
    },
    bit: CLEAR.number,
};

const CLEAR: revocation::Bit = revocation::Bit {
    handle: revocation::HANDLES[0],
    number: 5,
};

#[test]
fn counter_commands_match_the_specification_encoding() {
    let password = "00000009400000090000000000";
    let counter = "0180ad00";
    assert_eq!(
        define_counter(),
        hex(&format!(
            "80020000002d0000012a40000001{password}0000000e{counter}000b0204001400000008"
        ))
    );
    assert_eq!(
        read_counter_public(),
        hex(&format!("80010000000e00000169{counter}"))
    );
    assert_eq!(
        increment_counter(),
        hex(&format!("80020000001f00000134{counter}{counter}{password}"))
    );
    assert_eq!(
        read_counter_unproven(),
        hex(&format!(
            "8002000000230000014e{counter}{counter}{password}00080000"
        ))
    );
    let session = test_session(Hash::Sha256);
    assert_eq!(read_counter(&session, &CALLER_NONCE), hex(READ_COUNTER));
}

/// `TPM2_NV_Read` of the boot counter through the session of
/// [`test_session`], and a TPM's answer of 0x102, both computed apart from
/// this crate with Python's `hmac` and `hashlib` from TPM 2.0 part 1.
const READ_COUNTER: &str = concat!(
    "8002000000470000014e0180ad000180ad000000002d02000000000433333333000020",
    "7fd56878f088ecf4d7311e2da3134ed620e95f5e1e2a4d9ec6e3801bd52ff42600080000"
);
const COUNTER_READ: &str = concat!(
    "800200000041000000000000000a0008000000000000010200044444444400002",
    "0fb6814dbc30233b564bc42d215af63affc12a8380a405b393a6fa136f38979e3"
);

#[test]
fn the_release_index_is_written_only_by_its_own_writer() {
    let writer = [&[0, 0x0b][..], &[0x77; 32]].concat();
    let other = [&[0, 0x0b][..], &[0x78; 32]].concat();
    let answer = |public: &[u8]| {
        let size = u16::try_from(public.len()).unwrap();
        let mut body = size.to_be_bytes().to_vec();
        body.extend_from_slice(public);
        body.extend_from_slice(&release_name(&writer, false));
        response(0, &body)
    };
    let public = release_public(&writer);
    let mut written = public.clone();
    written[6] |= 1 << 5;
    assert_eq!(read_release_public(), hex("80010000000e000001690180ad01"));
    assert_eq!(release_written_by(&answer(&public), &writer), Ok(true));
    assert_eq!(release_written_by(&answer(&written), &writer), Ok(true));
    assert_eq!(release_written_by(&answer(&public), &other), Ok(false));
    assert_eq!(
        release_written_by(&answer(&public[..6]), &writer),
        Ok(false)
    );
    assert_eq!(
        release_written_by(&response(0x18b, &[]), &writer),
        Err(0x18b)
    );
}

#[test]
fn only_our_counter_is_genuine_and_its_value_is_read() {
    let public = |attributes: u32, size: u16| {
        let mut body = hex("000e0180ad00000b");
        body.extend_from_slice(&attributes.to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&size.to_be_bytes());
        body.extend_from_slice(&hex("0022000b"));
        body.extend_from_slice(&[0; 32]);
        response(0, &body)
    };
    let ours = 0x0204_0014;
    assert_eq!(counter_is_genuine(&public(ours, 8)), Ok(true));
    assert_eq!(counter_is_genuine(&public(ours | 1 << 29, 8)), Ok(true));
    assert_eq!(counter_is_genuine(&public(0x0204_0004, 8)), Ok(false));
    assert_eq!(counter_is_genuine(&public(ours | 1 << 26, 8)), Ok(false));
    assert_eq!(counter_is_genuine(&public(ours, 16)), Ok(false));
    assert_eq!(counter_is_genuine(&response(0x18b, &[])), Err(0x18b));
    assert_eq!(counter_is_new(&public(ours, 8)), Ok(true));
    assert_eq!(counter_is_new(&public(ours | 1 << 29, 8)), Ok(false));
    assert_eq!(counter_is_new(&response(0x18b, &[])), Err(0x18b));
    assert_eq!(counter_is_new(&response(0, &[0, 0])), Err(MALFORMED));

    let session = test_session(Hash::Sha256);
    let read = hex(COUNTER_READ);
    assert_eq!(counter_value(&read, &session, &CALLER_NONCE), Ok(0x102));
    let mut forged = read.clone();
    forged[21] ^= 1;
    assert_eq!(
        counter_value(&forged, &session, &CALLER_NONCE),
        Err(MALFORMED)
    );
    assert_eq!(counter_value(&read, &session, &[0x55; 4]), Err(MALFORMED));
    let unauthenticated = response(0, &hex("0000000a00080000000000000102"));
    assert_eq!(
        counter_value(&unauthenticated, &session, &CALLER_NONCE),
        Err(MALFORMED)
    );
    assert_eq!(
        counter_value(&response(0x14a, &[]), &session, &CALLER_NONCE),
        Err(0x14a)
    );
}
const SHARED_X: &str = "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63";
const SHARED_Y: &str = "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";

fn tpm_point() -> [u8; 64] {
    hex(&[SHARED_X, SHARED_Y].concat()).try_into().unwrap()
}

fn primary_answer(area: &[u8]) -> Vec<u8> {
    let body = [
        &[0x80, 0, 0, 1, 0, 0, 0, 0][..],
        &u16::try_from(area.len()).unwrap().to_be_bytes(),
        area,
    ]
    .concat();
    response(0, &body)
}

fn area(profile: Profile) -> Vec<u8> {
    [
        &template(profile)[..],
        &[0, 32],
        &hex(SHARED_X),
        &[0, 32],
        &hex(SHARED_Y),
    ]
    .concat()
}

#[test]
fn the_primary_key_is_parsed_and_named() {
    let primary = primary_key(&primary_answer(&area(OLD)), OLD).unwrap();
    assert_eq!(primary.handle, 0x8000_0001);
    assert_eq!(primary.point, tpm_point());
    assert_eq!(
        primary.name,
        hex("000b100dca452ea397196111500cca7a8071e739b6630de3db1bb458e707e457b6f4")
    );
    let strong = primary_key(&primary_answer(&area(STRONG)), STRONG).unwrap();
    assert_eq!(
        strong.name,
        hex(
            "000ce928010c80aa540ba036ddd6eec74e2d693d88f9eea79c001dc9ebd5fe27b1c0e961a28633c93983ebf602954c7eb00b"
        )
    );
    assert_eq!(
        primary_key(&primary_answer(&area(OLD)), STRONG),
        Err(MALFORMED)
    );
    let mut other = area(OLD);
    other[4] ^= 1;
    assert_eq!(primary_key(&primary_answer(&other), OLD), Err(MALFORMED));
    let x = hex(SHARED_X);
    let stripped = [
        &template(OLD)[..],
        &[0, 31],
        &x[1..],
        &[0, 32],
        &hex(SHARED_Y),
    ]
    .concat();
    let mut padded = tpm_point();
    padded[0] = 0;
    assert_eq!(
        primary_key(&primary_answer(&stripped), OLD).map(|primary| primary.point),
        Ok(padded)
    );
    let whole = primary_answer(&area(OLD));
    let short = whole[..whole.len() - 1].to_vec();
    assert_eq!(primary_key(&short, OLD), Err(MALFORMED));
}

/// Values from an independent Python model of TPM 2.0 part 1 (`KDFe`, `KDFa`
/// and XOR parameter encryption, with `hashlib` and `hmac`), with the ECDH
/// pair of RFC 5903.
struct Model {
    hash: Hash,
    salt: &'static str,
    key: &'static str,
    cipher: &'static str,
    proof: &'static str,
    request: &'static str,
    mask: &'static str,
    long_key_mask: &'static str,
}

const MODELS: [Model; 2] = [
    Model {
        hash: Hash::Sha256,
        salt: "2589bb2dd3472dd50d6a9fba9e61e5b7dd9870a61f4ce3bf4d4a56fbbb6e1224",
        key: "9dc7c59a2a62774368a9681e9f429fcdf3659531d2b6a894a497ed225894f0d6",
        cipher: "227df84c732b9ba39a40e3669c8da0cb3575c81af65c48a47a858bdc48b68dd3",
        proof: "2d290abe31f5a73226c10dc0265cd4fefcc603fd6e8c18c3a81b4c2fe7241d64",
        request: "a7b6c9462c85e4b9d9fa683514cccaa5a7697ab0cdc7da3103b8c9739158fa0d",
        mask: "b3547bba999a5a10abf7437ea118469cfc69f4830a64f03b100002c77732675771e16bee0b7e659f",
        long_key_mask: "cb85d96c55a01406c556333a8b13d56224f6f5e03408d571e49e08d1e95fe75a21cd8f6da957999c",
    },
    Model {
        hash: Hash::Sha384,
        salt: "d8c955c34b7b4bce2b1243a5230400f6f5ad08e8d302509de440eb3a0cd550c4a2eba61ec7cec9c44aba8adad15a9a4b",
        key: "d92f3a537fa48d1ac8aa2e2a67722d5eedfa182b741d41929c4bdaa1e702df3f153671c0b07f3c506afe1bd1f45dd792",
        cipher: "e5db948de5e5b4b780139154a8e84809766d12d91542fc29b7175f4e04165f7c",
        proof: "9e53cd43f20a7cb322335f2fba1436fed2f7ab8e43fb30d35313d3ee83acd4994f8c530bba98dca2a6b68f290827ab7c",
        request: "b10c841354af41ef6b2dcf863d07dcc3f09337153a2f21a6515c4f68a74e4844997ddeb0bfdd9a9430de1ac1d12b821f",
        mask: "82d3e3c58c11dfbc2a5e7cc57573ce4b95dab21fcc162ed244ed572281d23a427ab2d148c1a1c929",
        long_key_mask: "dcccc968deb569aac13d8027cd3831fe613118ee15e3a9fa67ffb7547be6d36bd537067eea861663",
    },
];

fn ephemeral() -> [u8; 32] {
    hex("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433")
        .try_into()
        .unwrap()
}

#[test]
fn the_salt_session_key_and_mask_match_the_specification_with_sha256() {
    salt_session_key_and_mask_match(&MODELS[0]);
}

#[test]
fn the_salt_session_key_and_mask_match_the_specification_with_sha384() {
    salt_session_key_and_mask_match(&MODELS[1]);
}

#[test]
fn policy_auth_value_is_encoded_as_the_specification_says() {
    assert_eq!(
        policy_auth_value(0x0300_0000),
        hex("80010000000e0000016b03000000")
    );
}

/// One test per model, so each stays within Miri's time.
fn salt_session_key_and_mask_match(model: &Model) {
    let hash = model.hash;
    let (share, salt) = salt(hash, &ephemeral(), &tpm_point()).unwrap();
    assert_eq!(
        share[..32],
        hex("dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180")[..]
    );
    assert_eq!(*salt.expose(), hex(model.salt));
    let size = hash.size();
    let key = session_key(hash, salt.expose(), &vec![3; size], &vec![4; size]);
    assert_eq!(*key.expose(), hex(model.key));
    assert_eq!(
        *kdfa(hash, &[7; 32], b"XOR", &[1; 16], &[2; 16], 40).expose(),
        hex(model.mask)
    );
    assert_eq!(
        *kdfa(hash, &[7; 200], b"XOR", &[1; 16], &[2; 16], 40).expose(),
        hex(model.long_key_mask)
    );
    let session = Session {
        handle: 0x0300_0000,
        hash,
        key,
        nonce: vec![3; size],
    };
    answers_are_checked_and_decrypted(&session, model);
    requests_carry_the_hmac(&session, model);
    assert!(refuses_a_point_off_the_curve(hash));
}

fn answers_are_checked_and_decrypted(session: &Session, model: &Model) {
    let cipher = hex(model.cipher);
    let proof = hex(model.proof);
    let size = u8::try_from(proof.len()).unwrap();
    let nonce = session.hash.size();
    let answer = |cipher: &[u8], attributes: u8| {
        let body = [
            &[0, 0, 0, 34, 0, 32][..],
            cipher,
            &u16::try_from(nonce).unwrap().to_be_bytes(),
            &vec![5; nonce],
            &[attributes, 0, size],
            &proof,
        ]
        .concat();
        let mut bytes = response(0, &body);
        bytes[..2].copy_from_slice(&SESSIONS.to_be_bytes());
        bytes
    };
    let ours = vec![6; nonce];
    assert_eq!(
        opened(&answer(&cipher, ENCRYPT), session, &ours),
        Ok(vec![9; 32])
    );
    assert_eq!(opened(&answer(&cipher, 0), session, &ours), Err(MALFORMED));
    let mut short = answer(&cipher, ENCRYPT);
    short.pop();
    let len = u32::try_from(short.len()).unwrap().to_be_bytes();
    short[2..6].copy_from_slice(&len);
    let last = short.len().checked_sub(proof.len()).unwrap();
    short[last] = size.checked_sub(1).unwrap();
    assert_eq!(opened(&short, session, &ours), Err(MALFORMED));
    let mut trailing = answer(&cipher, ENCRYPT);
    trailing.push(0);
    let len = u32::try_from(trailing.len()).unwrap().to_be_bytes();
    trailing[2..6].copy_from_slice(&len);
    assert_eq!(opened(&trailing, session, &ours), Err(MALFORMED));
    let mut untagged = answer(&cipher, ENCRYPT);
    untagged[..2].copy_from_slice(&NO_SESSIONS.to_be_bytes());
    assert_eq!(opened(&untagged, session, &ours), Err(MALFORMED));
    let mut flipped = cipher.clone();
    flipped[0] ^= 1;
    assert_eq!(
        opened(&answer(&flipped, ENCRYPT), session, &ours),
        Err(MALFORMED)
    );
}

#[test]
fn a_secret_is_taken_only_if_the_tpm_hid_it_and_said_nothing_else() {
    let session = test_session(Hash::Sha256);
    let fresh = [0x44; 4];
    let rp_hash = |parameters: &[u8]| {
        Hash::Sha256.digest(&[&[0; 4][..], &UNSEAL.to_be_bytes(), parameters].concat())
    };
    let answer = |parameters: &[u8], attributes: u8| {
        let key = session.key.expose();
        let signed = [
            &rp_hash(parameters),
            &fresh[..],
            &CALLER_NONCE,
            &[attributes],
        ];
        let proof = hmac(Hash::Sha256, key, &signed);
        let size = u32::try_from(parameters.len()).unwrap().to_be_bytes();
        let end = [&[0, 4][..], &fresh, &[attributes, 0, 0x20], &proof].concat();
        let mut bytes = response(0, &[&size, parameters, &end].concat());
        bytes[..2].copy_from_slice(&SESSIONS.to_be_bytes());
        opened(&bytes, &session, &CALLER_NONCE)
    };
    assert_eq!(answer(&[0, 2, 1, 2], ENCRYPT).map(|data| data.len()), Ok(2));
    assert_eq!(answer(&[0, 2, 1, 2], 0), Err(MALFORMED));
    assert_eq!(answer(&[0, 2, 1, 2, 3], ENCRYPT), Err(MALFORMED));
}

/// What [`unsealed`] answers, to compare.
fn opened(response: &[u8], session: &Session, nonce: &[u8]) -> Result<Vec<u8>, u32> {
    unsealed(response, session, nonce).map(|data| data.expose().clone())
}

fn requests_carry_the_hmac(session: &Session, model: &Model) {
    let size = session.hash.size();
    let name = [&session.hash.id().to_be_bytes()[..], &vec![8; size]].concat();
    let auth = sum(&[4, 2, size, 1, 2, size]);
    let total = sum(&[10, 4, 4, auth]);
    assert_eq!(
        unseal(0x8000_0001, &name, session, &vec![6; size]),
        hex(&[
            &format!("8002{total:08x}0000015e80000001{auth:08x}03000000{size:04x}"),
            &"06".repeat(size),
            &format!("40{size:04x}"),
            model.request,
        ]
        .concat())
    );
}

fn refuses_a_point_off_the_curve(hash: Hash) -> bool {
    let mut point = tpm_point();
    point[63] ^= 1;
    salt(hash, &ephemeral(), &point).is_none()
}

#[test]
fn the_session_is_salted_and_encrypts_with_xor() {
    let ours = [1; 32];
    let command = session(0x8000_0001, &ours, &tpm_point(), Hash::Sha256);
    assert_eq!(expected_len(&command), Some(command.len()));
    assert_eq!(&command[10..18], &hex("8000000140000007")[..]);
    assert!(command.ends_with(&[&hex(SHARED_Y)[..], &hex("01000a000b000b")].concat()));
    let strong = session(0x8000_0001, &ours, &tpm_point(), Hash::Sha384);
    assert!(strong.ends_with(&[&hex(SHARED_Y)[..], &hex("01000a000c000c")].concat()));
    let hmac_only = hmac_session(0x8000_0001, &ours, &tpm_point(), Hash::Sha256);
    assert!(hmac_only.ends_with(&[&hex(SHARED_Y)[..], &hex("00000a000b000b")].concat()));
}

#[test]
fn a_session_starts_only_with_a_whole_nonce() {
    let answer = |nonce: &[u8]| {
        let size = u16::try_from(nonce.len()).unwrap().to_be_bytes();
        response(0, &[&[3, 0, 0, 0][..], &size, nonce].concat())
    };
    for hash in [Hash::Sha256, Hash::Sha384] {
        let nonce = vec![7; hash.size()];
        assert_eq!(
            started(&answer(&nonce), hash),
            Ok((0x0300_0000, &nonce[..]))
        );
        for len in [0, 1, hash.size() - 1, hash.size() + 1] {
            assert_eq!(started(&answer(&vec![7; len]), hash), Err(MALFORMED));
        }
    }
}

#[test]
fn sealed_blobs_carry_their_profile_and_the_pinned_name() {
    let object = hex("0002010200080008000b00000012");
    let old_own = hex("000b43fd6a80b22e340749b42765931a75a819eeabf030c854773f6f5d4d44d1f832");
    let strong_own = hex(
        "000c02c2cb2b93e9892357c4815d06ab4cebe0bb642b4bf0ce70a07e6a9a95b32821e4f466bd3471d3aa096f0a7041af63f0",
    );
    for (profile, own) in [(OLD, old_own), (STRONG, strong_own)] {
        let name = [&own[..2], &vec![9; profile.hash.size()]].concat();
        let seal_before_index = pin(profile, &object, &name, Format::Key);
        let released = pin(profile, &object, &name, Format::Release(CLEAR));
        assert_eq!(
            released,
            [&seal_before_index[..], &hex("010180ad0205")].concat()
        );
        assert_eq!(
            unpin(&released),
            Some(Sealed {
                profile,
                object: &object,
                name: own,
                pinned: &name,
                format: Format::Release(CLEAR),
            })
        );
        assert_eq!(unpin(&seal_before_index), None);
        assert_eq!(unpin(&[&seal_before_index[..], &[1]].concat()), None);
        assert_eq!(unpin(&[&released[..], &[0]].concat()), None);
        assert_eq!(
            unpin(&[&seal_before_index[..], &hex("020180ad0205")].concat()),
            None
        );
        assert_eq!(unpin(&released[..released.len() - 1]), None);
        assert_eq!(
            unpin(&[&seal_before_index[..], &hex("000180ad0205")].concat()),
            None
        );
        assert_eq!(unpin(&released[4..]), None);
    }
    let name = [&[0, 0x0b][..], &[9; 32]].concat();
    let before_auth = hex("0002010200080008000b00000412");
    assert_eq!(unpin(&pin(OLD, &before_auth, &name, Format::Key)), None);
    assert_eq!(
        unpin(&pin(OLD, &before_auth, &name, Format::Release(CLEAR))),
        None
    );
    let other_attributes = hex("0002010200080008000b00000052");
    assert_eq!(
        unpin(&pin(OLD, &other_attributes, &name, Format::Release(CLEAR))),
        None
    );
    let pinned_before = [&object[..], &[0, 34, 0, 0x0b], &[9; 32]].concat();
    assert_eq!(unpin(&pinned_before), None);
    let mismatched = pin(
        STRONG,
        &object,
        &[&[0, 0x0b][..], &[9; 48]].concat(),
        Format::Release(CLEAR),
    );
    assert_eq!(unpin(&mismatched), None);
    let short_name = pin(
        STRONG,
        &object,
        &[&[0, 0x0c][..], &[9; 32]].concat(),
        Format::Release(CLEAR),
    );
    assert_eq!(unpin(&short_name), None);
    let odd_key = pin(
        Profile {
            hash: Hash::Sha384,
            aes: 192,
        },
        &object,
        &[&[0, 0x0c][..], &[9; 48]].concat(),
        Format::Release(CLEAR),
    );
    assert_eq!(unpin(&odd_key), None);
    let unknown = [&[0, 0x0d, 1, 0][..], &object, &[0, 0]].concat();
    assert_eq!(unpin(&unknown), None);
}

#[test]
fn a_seal_during_a_raise_records_both_branches() {
    let object = hex("0002010200080008000b00000012");
    let name = [&[0, 0x0b][..], &[9; 32]].concat();
    let held = [1; 32];
    let raised = [2; 32];
    let either = pin(OLD, &object, &name, Format::Either(CLEAR, [&held, &raised]));
    let release = pin(OLD, &object, &name, Format::Release(CLEAR));
    assert_eq!(
        either,
        [
            &release[..release.len() - 6],
            &hex("020180ad0205"),
            &held,
            &raised
        ]
        .concat()
    );
    assert_eq!(
        unpin(&either).map(|sealed| sealed.format),
        Some(Format::Either(CLEAR, [&held[..], &raised[..]]))
    );
    assert_eq!(unpin(&either[..either.len() - 1]), None);
    assert_eq!(unpin(&[&either[..], &[0]].concat()), None);
    let before_auth = hex("0002010200080008000b00000412");
    let without_auth = pin(
        OLD,
        &before_auth,
        &name,
        Format::Either(CLEAR, [&held, &raised]),
    );
    assert_eq!(unpin(&without_auth), None);
    let strong_name = [&[0, 0x0c][..], &[9; 48]].concat();
    let short = pin(
        STRONG,
        &object,
        &strong_name,
        Format::Either(CLEAR, [&held, &raised]),
    );
    assert_eq!(unpin(&short), None);
}

#[test]
fn policy_or_matches_the_specification() {
    let held = hex("784b7f7b96238ca3bcb46fda088b4f3dd29c7775beeacaa775e17002b8168ddb");
    assert_eq!(
        either_policy(Hash::Sha256, [&held, &[0x11; 32]]),
        hex("9f1305c785413f237c46d53a46c28fb61631c6641944e8e6cd6ae59c0d113626")
    );
    assert_eq!(
        either_policy(Hash::Sha384, [&[1; 48], &[2; 48]]),
        hex(concat!(
            "61c7e92668db8424f29bc4c9571571c2244a3c6b0006f36e",
            "d99575f2d372d55c7a79cf1a92bab7c977369cb0481e6374"
        ))
    );
    assert_eq!(
        policy_or(0x0300_0000, [&[1; 32], &[2; 32]]),
        [
            &hex("8001000000560000017103000000000000020020")[..],
            &[1; 32],
            &[0, 0x20],
            &[2; 32],
        ]
        .concat()
    );
    assert!(no_branch_held(0x1c4));
    assert!(!no_branch_held(0x9d));
    assert!(!policy_failed(0x1c4));
}

#[test]
fn a_raise_seals_to_either_the_held_or_the_raised_values() {
    let measured = [vec![3; 32], vec![4; 32], vec![5; 32]];
    let held = policy(Hash::Sha256, &measured, &[0; 32], RELEASED).unwrap();
    let raised_requirement = Requirement {
        values: (4, 6),
        ..RELEASED
    };
    let raised = policy(Hash::Sha256, &measured, &[0; 32], raised_requirement).unwrap();
    let during =
        ReleasePolicy::new(Hash::Sha256, &measured, &[0; 32], RELEASED, Some((4, 6))).unwrap();
    assert_eq!(during.digest, either_policy(Hash::Sha256, [&held, &raised]));
    assert_eq!(
        during.format(),
        Format::Either(CLEAR, [&held[..], &raised[..]])
    );
    assert_eq!(during.branches(), [held.clone(), raised.clone()]);
    assert_ne!(during.digest, held);
    assert_ne!(during.digest, raised);
    let without = ReleasePolicy::new(Hash::Sha256, &measured, &[0; 32], RELEASED, None).unwrap();
    assert_eq!(without.digest, held);
    assert_eq!(without.format(), Format::Release(CLEAR));
    assert_eq!(without.branches().concat(), held);
    let strong = ReleasePolicy::new(
        Hash::Sha384,
        &[vec![3; 48], vec![4; 48], vec![5; 48]],
        &[0; 48],
        RELEASED,
        None,
    )
    .unwrap();
    assert_eq!(strong.digest, policy_of_sha384());
    let past = Requirement {
        bit: revocation::BITS,
        ..RELEASED
    };
    for raised in [None, Some((4, 6))] {
        let none = ReleasePolicy::new(Hash::Sha256, &measured, &[0; 32], past, raised);
        assert_eq!(none, None);
    }
}

#[test]
fn hashes_name_their_digests() {
    assert_eq!((Hash::Sha256.size(), Hash::Sha256.label()), (32, "sha256"));
    assert_eq!((Hash::Sha384.size(), Hash::Sha384.label()), (48, "sha384"));
    assert_eq!(Hash::Sha384.digest(b"abc"), adkos_crypto::sha384(b"abc"));
    assert_eq!(Hash::from_id(0x0004), None);
}

#[test]
fn a_boot_record_keeps_the_loader_apart() {
    let record = boot_record(Hash::Sha384, &[1; 48], &[2; 48]);
    assert_eq!(record.len(), 2 + 2 * 48);
    assert_eq!(
        recorded_manager(&record),
        Some((Hash::Sha384, &[1; 48][..]))
    );
    assert_ne!(record, boot_record(Hash::Sha384, &[1; 48], &[3; 48]));
    let record = boot_record(Hash::Sha256, &[1; 32], &[2; 32]);
    assert_eq!(
        recorded_manager(&record),
        Some((Hash::Sha256, &[1; 32][..]))
    );
    let digest_of_both = [&record[..2], &[3; 32]].concat();
    assert_eq!(recorded_manager(&digest_of_both), None);
    assert_eq!(recorded_manager(&record[..record.len() - 1]), None);
    assert_eq!(recorded_manager(&[record.clone(), vec![0]].concat()), None);
    assert_eq!(recorded_manager(&[0]), None);
    assert_eq!(recorded_manager(&[0, 1]), None);
    assert!(!names_signing_key(&[], &[0x5a; MODULUS]));
}

/// `TPM2_Create` of a Secure Boot key through the session of
/// [`test_session`], computed apart from this crate with Python's `hmac` and
/// `hashlib` from TPM 2.0 part 1 (`KDFa`, XOR parameter encryption, cpHash).
const SIGNING_KEY_COMMAND: &str = concat!(
    "80020000008500000153800000000000002d0200000000043333333320002089bc3e4f243f",
    "2f3bfd8aef2dd8885d3ce484bcd7ec182669eb0e0cb644f7f64000248e3d08a438f67ca3bd",
    "cce1391979d7c33c0abd5145b175a14782374b377e0cdf735ea45f00180001000b00040472",
    "000000100014000b0800000000000000000000000000"
);

const SIGNING_TEMPLATE: &str = concat!(
    "0001", "000b", "00040472", "0000", "0010", "0014", "000b", "0800", "00000000"
);

#[test]
fn a_secure_boot_key_is_rsa_2048_signing_with_its_auth_value_alone() {
    let session = test_session(Hash::Sha256);
    let command = create_signing_key(&parent(&session), &[0xaa; 32], Hash::Sha256);
    assert_eq!(command, hex(SIGNING_KEY_COMMAND));
    let (sensitive, public) = created_areas(&session, &command);
    assert_eq!(
        sensitive,
        [&hex("0020")[..], &[0xaa; 32], &hex("0000")].concat()
    );
    assert_eq!(public, hex(&[SIGNING_TEMPLATE, "0000"].concat()));
    let session = test_session(Hash::Sha384);
    let command = create_signing_key(&parent(&session), &[0xaa; 32], Hash::Sha384);
    let (_, public) = created_areas(&session, &command);
    assert_eq!(public[2..4], [0, 0x0c]);
    let public = [&hex(SIGNING_TEMPLATE)[..], &hex("0100"), &[0x5a; MODULUS]].concat();
    let object = |public: &[u8]| {
        [
            &hex("0003010203")[..],
            &u16::try_from(public.len()).unwrap().to_be_bytes(),
            public,
        ]
        .concat()
    };
    assert_eq!(
        signing_modulus(&object(&public), Hash::Sha256),
        Some([0x5a; MODULUS])
    );
    assert_eq!(signing_modulus(&object(&public), Hash::Sha384), None);
    let short = &public[..public.len() - 1];
    assert_eq!(signing_modulus(&object(short), Hash::Sha256), None);
    let mut decrypts = public.clone();
    decrypts[5] |= 0x02;
    assert_eq!(signing_modulus(&object(&decrypts), Hash::Sha256), None);
    let trailing = [&object(&public)[..], &[0]].concat();
    assert_eq!(signing_modulus(&trailing, Hash::Sha256), None);
}

#[test]
fn a_secure_boot_keys_name_follows_from_its_modulus() {
    for hash in [Hash::Sha256, Hash::Sha384] {
        let public = [&signing_template(hash)[..], &hex("0100"), &[0x5a; MODULUS]].concat();
        let object = [
            &hex("0003010203")[..],
            &u16::try_from(public.len()).unwrap().to_be_bytes(),
            &public,
        ]
        .concat();
        let pinned = [&hash.id().to_be_bytes()[..], &vec![7; hash.size()]].concat();
        let blob = pin(Profile { hash, aes: 128 }, &object, &pinned, Format::Key);
        let key = unpin(&blob).unwrap();
        assert!(names_signing_key(&key.name, &[0x5a; MODULUS]));
        assert!(!names_signing_key(&key.name, &[0x5b; MODULUS]));
        assert!(!names_signing_key(
            &key.name[..key.name.len() - 1],
            &[0x5a; MODULUS]
        ));
        let mut other_bank = key.name.clone();
        other_bank[1] = if hash == Hash::Sha256 { 0x0c } else { 0x0b };
        assert!(!names_signing_key(&other_bank, &[0x5a; MODULUS]));
        let either = pin(
            Profile { hash, aes: 128 },
            &object,
            &pinned,
            Format::Either(CLEAR, [&vec![1; hash.size()], &vec![2; hash.size()]]),
        );
        assert_eq!(unpin(&either), None);
        let release = pin(
            Profile { hash, aes: 128 },
            &object,
            &pinned,
            Format::Release(CLEAR),
        );
        assert_eq!(unpin(&release), None);
    }
}

#[test]
fn the_writer_is_persisted_and_evicted_at_its_own_handle() {
    let password = "00000009400000090000000000";
    assert_eq!(
        persist(0x8000_0001),
        hex(&format!(
            "800200000023000001204000000180000001{password}8102ad01"
        ))
    );
    assert_eq!(
        evict(),
        hex(&format!(
            "80020000002300000120400000018102ad01{password}8102ad01"
        ))
    );
    assert_eq!(
        read_public(WRITER_HANDLE),
        hex("80010000000e000001738102ad01")
    );
    assert!((0x8102_0000..0x8180_0000).contains(&WRITER_HANDLE));
}

#[test]
fn a_persistent_writer_is_taken_only_by_the_name_its_public_area_hashes_to() {
    let answer = |public: &[u8]| {
        let sized = [
            &u16::try_from(public.len()).unwrap().to_be_bytes()[..],
            public,
        ]
        .concat();
        response(0, &[&sized[..], &hex("0002000b0002000b")].concat())
    };
    for hash in [Hash::Sha256, Hash::Sha384] {
        let public = [&signing_template(hash)[..], &hex("0100"), &[0x5a; MODULUS]].concat();
        let writer = name(hash, &public);
        assert_eq!(
            public_signing_key(&answer(&public), &writer),
            Some([0x5a; MODULUS])
        );
        let other = [&signing_template(hash)[..], &hex("0100"), &[0x5b; MODULUS]].concat();
        assert_eq!(public_signing_key(&answer(&other), &writer), None);
        let mut decrypts = public.clone();
        decrypts[5] |= 0x02;
        assert_eq!(public_signing_key(&answer(&decrypts), &writer), None);
        let short = &public[..public.len() - 1];
        assert_eq!(public_signing_key(&answer(short), &writer), None);
        assert_eq!(public_signing_key(&response(0x18b, &[]), &writer), None);
        assert_eq!(public_signing_key(&answer(&public), &writer[1..]), None);
    }
}

pub(crate) fn test_session(hash: Hash) -> Session {
    Session {
        handle: 0x0200_0000,
        hash,
        key: adkos_crypto::Secret::new(vec![0x11; hash.size()]),
        nonce: vec![0x22; hash.size()],
    }
}

const PARENT_NAME: [u8; 6] = [0, 0x0b, 1, 2, 3, 4];
pub(crate) const CALLER_NONCE: [u8; 4] = [0x33; 4];

fn parent(session: &Session) -> Authorized<'_> {
    Authorized {
        handle: 0x8000_0000,
        name: &PARENT_NAME,
        session,
        nonce: &CALLER_NONCE,
    }
}

/// The sensitive area of a `TPM2_Create` once unmasked, and its public area,
/// after checking the auth area: the HMAC session with the decrypt attribute
/// and an HMAC over the command's parameters.
fn created_areas(session: &Session, command: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut reader = Reader(command);
    assert_eq!(reader.u16(), Some(SESSIONS));
    assert_eq!(reader.u32().map(|len| len as usize), Some(command.len()));
    assert_eq!(reader.u32(), Some(CREATE));
    assert_eq!(reader.u32(), Some(0x8000_0000));
    let auth_len = reader.u32().unwrap() as usize;
    let mut auth = Reader(reader.take(auth_len).unwrap());
    let parameters = reader.0;
    assert_eq!(auth.u32(), Some(session.handle));
    assert_eq!(auth.sized(), Some(&CALLER_NONCE[..]));
    assert_eq!(auth.u8(), Some(DECRYPT));
    let cp_hash = session
        .hash
        .digest(&[&CREATE.to_be_bytes()[..], &PARENT_NAME, parameters].concat());
    let proof = hmac(
        session.hash,
        session.key.expose(),
        &[&cp_hash, &CALLER_NONCE, &session.nonce, &[DECRYPT]],
    );
    assert_eq!(auth.sized(), Some(&proof[..]));
    assert!(auth.0.is_empty());
    let mut fields = Reader(parameters);
    let masked = fields.sized().unwrap();
    let mask = kdfa(
        session.hash,
        session.key.expose(),
        b"XOR",
        &CALLER_NONCE,
        &session.nonce,
        masked.len(),
    );
    let sensitive: Vec<u8> = masked
        .iter()
        .zip(mask.expose())
        .map(|(a, b)| a ^ b)
        .collect();
    let public = fields.sized().unwrap().to_vec();
    assert_eq!(fields.0, hex("000000000000"));
    (sensitive, public)
}

#[test]
fn a_created_object_is_taken_only_with_the_tpm_hmac() {
    let session = test_session(Hash::Sha256);
    let object = [0, 2, 1, 2, 0, 1, 3];
    let parameters = [&object[..], &[0, 0, 0xff]].concat();
    let fresh = [0x44; 4];
    let answer = |parameters: &[u8], proof: &[u8], attributes: u8| {
        let body = [
            &u32::try_from(parameters.len()).unwrap().to_be_bytes()[..],
            parameters,
            &[0, 4],
            &fresh,
            &[attributes],
            &u16::try_from(proof.len()).unwrap().to_be_bytes(),
            proof,
        ]
        .concat();
        let mut bytes = response(0, &body);
        bytes[..2].copy_from_slice(&SESSIONS.to_be_bytes());
        bytes
    };
    let rp_hash = Hash::Sha256.digest(&[&[0; 4][..], &CREATE.to_be_bytes(), &parameters].concat());
    let proof_with = |key: &[u8]| {
        hmac(
            Hash::Sha256,
            key,
            &[&rp_hash, &fresh, &CALLER_NONCE, &[DECRYPT]],
        )
    };
    let proof = proof_with(session.key.expose());
    let genuine = answer(&parameters, &proof, DECRYPT);
    assert_eq!(created(&genuine, &session, &CALLER_NONCE), Ok(&object[..]));
    let mut untagged = genuine.clone();
    untagged[..2].copy_from_slice(&NO_SESSIONS.to_be_bytes());
    let mut trailing = genuine.clone();
    trailing.push(0);
    let len = u32::try_from(trailing.len()).unwrap().to_be_bytes();
    trailing[2..6].copy_from_slice(&len);
    let mut failed = genuine.clone();
    failed[6..10].copy_from_slice(&0x101u32.to_be_bytes());
    for refused in [
        answer(&parameters, &proof_with(&[0x12; 32]), DECRYPT),
        answer(&parameters, &proof, 0),
        untagged,
        trailing,
    ] {
        assert_eq!(created(&refused, &session, &CALLER_NONCE), Err(MALFORMED));
    }
    assert_eq!(created(&failed, &session, &CALLER_NONCE), Err(0x101));
    let mut forged = parameters.clone();
    forged[2] ^= 1;
    assert_eq!(
        created(&answer(&forged, &proof, DECRYPT), &session, &CALLER_NONCE),
        Err(MALFORMED)
    );
    assert_eq!(created(&genuine, &session, &[0x55; 4]), Err(MALFORMED));
}

pub(crate) const WRITER: [u8; 34] = {
    let mut name = [0x77; 34];
    name[0] = 0;
    name[1] = 0x0b;
    name
};
const RELEASE_PUBLIC: &str = concat!(
    "0180ad01000b02021008",
    "00200c57b87fcd0b0088668f508b5bdc6a72ed52496e197fcacb058ed5db9c686a57",
    "0010"
);
const FRESH_RELEASE: &str = "000bbf690192546e8a7efd5d8d93922aed777291dd2abc9e606c7ba4d43787eb5673";
const WRITTEN_RELEASE: &str =
    "000b04a88e6c33429696393a990bbf8d577c77bc1be15c5d4be844bba998dcad8aaa";
const FIRST_WRITE: &str = concat!(
    "800200000057000001370180ad010180ad010000002d02000000000433333333000020",
    "7f333cd9d5b5b9f43bfcdd121a2aabc08fa6485cf4abf51213ad5db71e5c28be",
    "0010000000000000000300000000000000050000"
);
const LATER_WRITE: &str = concat!(
    "800200000057000001370180ad010180ad010000002d02000000000433333333000020",
    "b19cde172aa041c748bdeda84a954860aa727d6345c8e9b6dba86061a163e4e0",
    "0010000000000000000300000000000000050000"
);
const READ_RELEASE: &str = concat!(
    "8002000000470000014e400000010180ad010000002d02000000000433333333000020",
    "0e0fa62028630fb49620911f16a9e3699ec2aa6f9557f76acf7c9813d533075b",
    "00100000"
);
const POLICY_SECRET_COMMAND: &str = concat!(
    "80020000008d0000015181000001030000000000002d0200000000043333333300002009a300",
    "a3910da7a153f985bd2a134254a0bc5e1cd23d82e36ce5f0fdad497017002066666666666666",
    "66666666666666666666666666666666666666666666666666002053f67354e3b85927db119a",
    "546a8873a0439fad2b1eff1b2c9307df18384f47c700000000003c"
);
const POLICY_RELEASE: &str = concat!(
    "800200000039000001494000000101",
    "80ad0103000000000000094000000900000000000010",
    "00000000000000030000000000000005",
    "00000000"
);

#[test]
fn an_index_already_written_keeps_its_written_name() {
    let mut public = release_public(&WRITER);
    let attributes = RELEASE_ATTRIBUTES | WRITTEN;
    public[6..10].copy_from_slice(&attributes.to_be_bytes());
    assert_eq!(written_name(public), release_name(&WRITER, true));
}

#[test]
fn the_release_index_is_written_only_with_the_writer_key() {
    let define = [
        &hex("80020000004d0000012a40000001000000094000000900000000000000002e")[..],
        &hex(RELEASE_PUBLIC),
    ]
    .concat();
    assert_eq!(define_release(&WRITER), define);
    assert_eq!(
        undefine_release(),
        hex("80020000001f00000122400000010180ad0100000009400000090000000000")
    );
    assert_eq!(release_name(&WRITER, false), hex(FRESH_RELEASE));
    assert_eq!(release_name(&WRITER, true), hex(WRITTEN_RELEASE));
    let mut other = WRITER;
    other[33] = 0x78;
    assert_ne!(writer_policy(&other), writer_policy(&WRITER));
    assert_ne!(release_name(&other, true), hex(WRITTEN_RELEASE));
}

#[test]
fn the_release_index_commands_match_the_specification_encoding() {
    let session = test_session(Hash::Sha256);
    let first = write_release(&WRITER, false, (3, 5));
    assert_eq!(first.command(&session, &CALLER_NONCE), hex(FIRST_WRITE));
    let later = write_release(&WRITER, true, (3, 5));
    assert_eq!(later.command(&session, &CALLER_NONCE), hex(LATER_WRITE));
    assert_eq!(
        read_release(&WRITER, &session, &CALLER_NONCE),
        hex(READ_RELEASE)
    );
    let auth = [&[0x99; 31][..], &[1, 0, 0]].concat();
    let keyed = Session {
        key: adkos_crypto::Secret::new([&session.key.expose()[..], &auth[..32]].concat()),
        ..test_session(Hash::Sha256)
    };
    let policy = Session {
        handle: 0x0300_0000,
        nonce: vec![0x66; 32],
        ..test_session(Hash::Sha256)
    };
    let key = (0x8100_0001, &WRITER[..]);
    let secret = policy_secret(key, (&policy, &[]), &later, &keyed, &CALLER_NONCE);
    assert_eq!(secret, hex(POLICY_SECRET_COMMAND));
    assert_eq!(policy_release(0x0300_0000, (3, 5)), hex(POLICY_RELEASE));
}

#[test]
fn the_seal_policy_requires_exactly_the_release_values() {
    let expected = [
        (
            Hash::Sha256,
            "03c7220f327b84214919ad0384edb174741c3a0ee6e1d2df5ff2c79075d392e4",
        ),
        (
            Hash::Sha384,
            concat!(
                "69c8f1751d2cb34505374784e0d678b10eae3b853c1243a6",
                "70f5170cf6d7ec7af1c88e382e3b1d7b8b25e632f01b81f7"
            ),
        ),
    ];
    for (hash, digest) in expected {
        let start = vec![0; hash.size()];
        assert_eq!(release_policy(hash, &start, &WRITER, (3, 5)), hex(digest));
    }
}

/// The answer to the command `code` with `parameters`, under the session of
/// [`test_session`] with `key`.
pub(crate) fn authenticated_answer(code: u32, parameters: &[u8], key: &[u8]) -> Vec<u8> {
    let fresh = [0x44; 4];
    let rp_hash = Hash::Sha256.digest(&[&[0; 4][..], &code.to_be_bytes(), parameters].concat());
    let proof = hmac(Hash::Sha256, key, &[&rp_hash, &fresh, &CALLER_NONCE, &[0]]);
    let size = u32::try_from(parameters.len()).unwrap().to_be_bytes();
    let body = [
        &size[..],
        parameters,
        &[0, 4],
        &fresh,
        &[0, 0, 0x20],
        &proof,
    ]
    .concat();
    let mut bytes = response(0, &body);
    bytes[..2].copy_from_slice(&SESSIONS.to_be_bytes());
    bytes
}

#[test]
fn release_values_are_taken_only_with_the_tpm_hmac() {
    let session = test_session(Hash::Sha256);
    let answer = authenticated_answer;
    let values = hex("001000000000000000030000000000000005");
    let read = |answer: Vec<u8>| release_values(&answer, &session, &CALLER_NONCE);
    assert_eq!(
        read(answer(NV_READ, &values, session.key.expose())),
        Ok((3, 5))
    );
    assert_eq!(read(answer(NV_READ, &values, &[0x12; 32])), Err(MALFORMED));
    assert_eq!(
        read(answer(NV_WRITE, &values, session.key.expose())),
        Err(MALFORMED)
    );
    let short = hex("00080000000000000003");
    assert_eq!(
        read(answer(NV_READ, &short, session.key.expose())),
        Err(MALFORMED)
    );
    let trailing = [&values[..], &[0]].concat();
    assert_eq!(
        read(answer(NV_READ, &trailing, session.key.expose())),
        Err(MALFORMED)
    );
    let empty = answer(NV_WRITE, &[], session.key.expose());
    let write = write_release(&WRITER, true, (3, 5));
    assert_eq!(write.done(&empty, &session, &CALLER_NONCE), Ok(()));
    let more = answer(NV_WRITE, &[0], session.key.expose());
    assert_eq!(write.done(&more, &session, &CALLER_NONCE), Err(MALFORMED));
    assert_eq!(
        secret_proved(&empty, &session, &CALLER_NONCE),
        Err(MALFORMED)
    );
}

#[test]
fn the_lockout_limits_match_the_specification_encoding() {
    let expected = hex(concat!(
        "8002000000270000013a4000000a",
        "00000009400000090000000000",
        "000000200000025800015180"
    ));
    assert_eq!(lockout_parameters(32, 600, 86_400), expected);
}

#[test]
fn the_lockout_auth_is_hidden_and_proved_as_the_specification_says() {
    let session = test_session(Hash::Sha256);
    let auth = [0x55; 32];
    let key = session.key.expose();
    let mask = kdfa(Hash::Sha256, key, b"XOR", &CALLER_NONCE, &session.nonce, 32);
    let hidden: Vec<u8> = mask.expose().iter().map(|mask| mask ^ 0x55).collect();
    let parameters = [&[0, 32][..], &hidden].concat();
    let cp_hash = Hash::Sha256.digest(&[&hex("000001294000000a")[..], &parameters].concat());
    let signed = [&cp_hash[..], &CALLER_NONCE, &session.nonce, &[DECRYPT]];
    let proof = hmac(Hash::Sha256, key, &signed);
    let sized = |bytes: &[u8]| [&u16::try_from(bytes.len()).unwrap().to_be_bytes(), bytes].concat();
    let handle = session.handle.to_be_bytes();
    let by = [
        &handle[..],
        &sized(&CALLER_NONCE),
        &[DECRYPT],
        &sized(&proof),
    ]
    .concat();
    let long = |bytes: &[u8]| u32::try_from(bytes.len()).unwrap();
    let rest = [
        &hex("000001294000000a")[..],
        &long(&by).to_be_bytes(),
        &by,
        &parameters,
    ]
    .concat();
    let size = long(&rest).checked_add(6).unwrap().to_be_bytes();
    assert_eq!(
        change_lockout_auth(&session, &CALLER_NONCE, &auth),
        [&SESSIONS.to_be_bytes()[..], &size, &rest].concat()
    );
}

#[test]
fn the_question_for_the_lockout_owner_is_encoded_as_the_specification_says() {
    let expected = hex("8001000000160000017a000000060000020000000001");
    assert_eq!(permanent(), expected);
}

#[test]
fn an_auth_value_keys_the_session_without_its_trailing_zeros() {
    let session = test_session(Hash::Sha256);
    let key = |auth: &[u8]| with_auth(&session, auth).key.expose().clone();
    assert_eq!(
        key(&[1, 0, 2, 0, 0]),
        [&session.key.expose()[..], &[1, 0, 2]].concat()
    );
    assert_eq!(key(&[0, 0]), *session.key.expose());
    assert_eq!(key(&[]), *session.key.expose());
}

#[test]
fn a_lockout_auth_change_is_taken_only_with_the_hmac_of_the_new_auth() {
    let session = test_session(Hash::Sha256);
    let auth = [0x55; 32];
    let fresh = [0x44; 4];
    let rp_hash =
        Hash::Sha256.digest(&[&[0; 4][..], &HIERARCHY_CHANGE_AUTH.to_be_bytes()].concat());
    let answer = |key: &[u8]| {
        let proof = hmac(Hash::Sha256, key, &[&rp_hash, &fresh, &CALLER_NONCE, &[0]]);
        let body = [&[0, 0, 0, 0, 0, 4][..], &fresh, &[0, 0, 0x20], &proof].concat();
        let mut bytes = response(0, &body);
        bytes[..2].copy_from_slice(&SESSIONS.to_be_bytes());
        bytes
    };
    let proved = with_auth(&session, &auth);
    assert_eq!(
        lockout_changed(&answer(proved.key.expose()), &proved, &CALLER_NONCE),
        Ok(())
    );
    assert_eq!(
        lockout_changed(&answer(session.key.expose()), &proved, &CALLER_NONCE),
        Err(MALFORMED)
    );
    assert!(lockout_changed(&response(0, &[]), &proved, &CALLER_NONCE).is_err());
}

#[test]
fn the_lockout_owner_bit_and_wrong_auth_codes_are_read() {
    let properties = |property: u32, value: u32| {
        let body = [
            &[0][..],
            &CAP_PROPERTIES.to_be_bytes(),
            &1u32.to_be_bytes(),
            &property.to_be_bytes(),
            &value.to_be_bytes(),
        ]
        .concat();
        response(0, &body)
    };
    assert_eq!(lockout_owned(&properties(PERMANENT, 1 << 2)), Ok(true));
    assert_eq!(lockout_owned(&properties(PERMANENT, !(1 << 2))), Ok(false));
    assert_eq!(lockout_owned(&properties(0x201, 1 << 2)), Err(MALFORMED));
    assert!(wrong_auth(0x98e));
    assert!(wrong_auth(0x8e));
    assert!(!wrong_auth(0x9a2));
    assert!(!wrong_auth(LOCKOUT));
    assert!(refused_auth(0x98e) && refused_auth(0x9a2) && refused_auth(0xa2));
    assert!(!refused_auth(0x28b) && !refused_auth(LOCKOUT) && !refused_auth(RETRY));
}

#[test]
fn the_release_index_is_read_plainly_as_the_loader_reads_it() {
    assert_eq!(
        read_release_plainly(),
        hex(concat!(
            "8002000000230000014e400000010180ad01",
            "00000009400000090000000000",
            "00100000"
        ))
    );
    let values = hex("00000000000000030000000000000005");
    let parameters = [&[0, 16][..], &values].concat();
    let answer = |parameters: &[u8]| {
        let size = u32::try_from(parameters.len()).unwrap().to_be_bytes();
        response(0, &[&size[..], parameters, &[0, 0, 1, 0, 0]].concat())
    };
    assert_eq!(plain_release(&answer(&parameters)), Ok((3, 5)));
    assert_eq!(plain_release(&answer(&parameters[..17])), Err(MALFORMED));
    assert_eq!(
        plain_release(&answer(&[&parameters[..], &[0]].concat())),
        Err(MALFORMED)
    );
    assert_eq!(plain_release(&response(0x28b, &[])), Err(0x28b));
    assert!(index_missing(0x28b) && index_missing(0x14a));
    assert!(!index_missing(0x18b) && !index_missing(0x9a2));
}

#[test]
fn the_release_index_is_read_and_measured_as_the_loader_does() {
    use adkos_bootinfo::Release;
    assert_eq!(read_release_plainly(), Release::TPM_READ);
    let release = Release { keys: 3, floor: 5 };
    for hash in [Hash::Sha256, Hash::Sha384] {
        let event = hash.digest(&release.to_bytes());
        let extended = hash.digest(&[&vec![0; hash.size()][..], &event].concat());
        assert_eq!(release_pcr(hash, (3, 5)), extended);
    }
}

#[test]
fn the_secure_boot_key_signs_a_digest_with_its_own_scheme() {
    for hash in [Hash::Sha256, Hash::Sha384] {
        let session = test_session(hash);
        let digest = [0x5c; 32];
        let command = sign(
            (0x8000_0001, &PARENT_NAME),
            &digest,
            &session,
            &CALLER_NONCE,
        );
        let parameters = [&[0, 32][..], &digest, &hex("00108024400000070000")].concat();
        assert_eq!(command[..2], SESSIONS.to_be_bytes());
        assert_eq!(
            command[2..6],
            u32::try_from(command.len()).unwrap().to_be_bytes()
        );
        assert_eq!(command[6..10], SIGN.to_be_bytes());
        assert_eq!(command[10..14], 0x8000_0001u32.to_be_bytes());
        assert!(command.ends_with(&parameters));
        let cp_hash = hash.digest(&[&SIGN.to_be_bytes()[..], &PARENT_NAME, &parameters].concat());
        let proof = hmac(
            hash,
            session.key.expose(),
            &[&cp_hash, &CALLER_NONCE, &session.nonce, &[0]],
        );
        assert!(command.windows(proof.len()).any(|part| part == proof));
    }
}

#[test]
fn a_signature_is_taken_only_with_the_tpm_hmac() {
    for hash in [Hash::Sha256, Hash::Sha384] {
        a_signature_is_taken_only_with_the_tpm_hmac_on(hash);
    }
}

fn a_signature_is_taken_only_with_the_tpm_hmac_on(hash: Hash) {
    let session = test_session(hash);
    let fresh = [0x44; 4];
    let answer = |code: u32, values: &[u8], key: &[u8]| {
        let rp_hash = hash.digest(&[&[0; 4][..], &code.to_be_bytes(), values].concat());
        let proof = hmac(hash, key, &[&rp_hash, &fresh, &CALLER_NONCE, &[0]]);
        let size = u32::try_from(values.len()).unwrap().to_be_bytes();
        let proof_size = u16::try_from(proof.len()).unwrap().to_be_bytes();
        let body = [
            &size[..],
            values,
            &[0, 4],
            &fresh,
            &[0],
            &proof_size,
            &proof,
        ]
        .concat();
        let mut bytes = response(0, &body);
        bytes[..2].copy_from_slice(&SESSIONS.to_be_bytes());
        bytes
    };
    let rsassa = |algorithms: &str, len: u16| {
        let signature = vec![0xa7; usize::from(len)];
        [&hex(algorithms)[..], &len.to_be_bytes(), &signature].concat()
    };
    let read = |answer: Vec<u8>| signature(&answer, &session, &CALLER_NONCE);
    let good = rsassa("0014000b", 256);
    assert_eq!(
        read(answer(SIGN, &good, session.key.expose())),
        Ok([0xa7; MODULUS])
    );
    assert_eq!(read(answer(SIGN, &good, &[0x12; 32])), Err(MALFORMED));
    assert_eq!(
        read(answer(UNSEAL, &good, session.key.expose())),
        Err(MALFORMED)
    );
    for wrong in [
        rsassa("0016000b", 256),
        rsassa("0014000c", 256),
        rsassa("0014000b", 255),
        rsassa("0014000b", 257),
    ] {
        assert_eq!(
            read(answer(SIGN, &wrong, session.key.expose())),
            Err(MALFORMED)
        );
    }
    let trailing = [&good[..], &[0]].concat();
    assert_eq!(
        read(answer(SIGN, &trailing, session.key.expose())),
        Err(MALFORMED)
    );
    let refused = response(0x9a2, &[]);
    assert!(read(refused).is_err());
}

#[test]
fn a_mode_mark_moves_pcr_13_as_one_extend_from_its_reset_value() {
    assert_eq!(options_pcr(Hash::Sha256, None), vec![0; 32]);
    let mark = b"adkos-mode-no-iommu";
    let expected = Hash::Sha384.digest(&[&[0; 48][..], &Hash::Sha384.digest(mark)].concat());
    assert_eq!(options_pcr(Hash::Sha384, Some(mark)), expected);
    let measured = [vec![3; 32], vec![4; 32], vec![5; 32]];
    let marked = options_pcr(Hash::Sha256, Some(mark));
    assert_ne!(
        policy(Hash::Sha256, &measured, &marked, RELEASED),
        policy(Hash::Sha256, &measured, &[0; 32], RELEASED)
    );
}

/// A `GetCapability` answer about properties with `pairs`.
fn properties_answer(pairs: &[(u32, u32)]) -> Vec<u8> {
    let mut body = vec![0];
    body.extend(6u32.to_be_bytes());
    body.extend(u32::try_from(pairs.len()).unwrap().to_be_bytes());
    for (property, value) in pairs {
        body.extend(property.to_be_bytes());
        body.extend(value.to_be_bytes());
    }
    response(0, &body)
}

#[test]
fn a_report_asks_only_questions_that_read() {
    for question in probe::questions() {
        assert!(probe::reads_only(&question));
    }
    assert!(probe::reads_only(&probe::read_boot_pcrs()));
    for question in probe::certificate_questions() {
        assert!(probe::reads_only(&question));
    }
    assert!(probe::reads_only(&read_counter_public()));
    assert!(probe::reads_only(&read_counter_unproven()));
    assert!(!probe::reads_only(&increment_counter()));
    assert!(!probe::reads_only(&define_counter()));
    assert!(!probe::reads_only(&startup()));
    assert!(!probe::reads_only(&random(8)));
    assert!(!probe::reads_only(&extend(&[Hash::Sha256], b"event")));
    let mut longer = probe::questions()[0].clone();
    longer.push(0);
    assert!(!probe::reads_only(&longer));
    let another = Command::new(false, NV_READ_PUBLIC).u32(0x0180_0001);
    assert!(!probe::reads_only(&another.finish()));
    assert!(probe::reads_only(&crate::certificate::buffer_question()));
    assert!(probe::reads_only(&crate::certificate::size_question()));
    for (offset, len) in [(0, 1), (0, 0x12c), (0x12c, 0x200), (u16::MAX, u16::MAX)] {
        assert!(probe::reads_only(&crate::certificate::read_piece(
            offset, len
        )));
    }
    let mut other_index = crate::certificate::read_piece(0, 16);
    if let Some(byte) = other_index.get_mut(17) {
        *byte ^= 1;
    }
    assert!(!probe::reads_only(&other_index));
    assert!(!probe::reads_only(&[0; 3]));
}

#[test]
fn describes_the_tpm_from_its_answers() {
    let mut banks = vec![0];
    banks.extend(5u32.to_be_bytes());
    banks.extend(2u32.to_be_bytes());
    banks.extend([0x00, 0x04, 3, 0, 0, 0]);
    banks.extend([0x00, 0x0b, 3, 0xff, 0xff, 0xff]);
    let answers = [
        Some(properties_answer(&[(0x105, be::u32(*b"AMD\0"))])),
        Some(properties_answer(&[
            (0x10b, 0x0003_0057),
            (0x10c, 0x0000_0005),
        ])),
        Some(properties_answer(&[
            (0x20e, 1),
            (0x20f, 32),
            (0x210, 600),
            (0x211, 86_400),
        ])),
        Some(response(0, &banks)),
    ];
    let fields = probe::describe(&answers);
    let expected: [(&str, &str); 7] = [
        ("started", "yes"),
        ("vendor", "AMD"),
        ("firmware", "3.87 build 0.5"),
        ("lockout", "1/32"),
        ("lockout-interval-s", "600"),
        ("lockout-recovery-s", "86400"),
        ("banks", "sha256"),
    ];
    assert_eq!(fields.len(), expected.len());
    for ((key, value), (wanted_key, wanted)) in fields.iter().zip(expected) {
        assert_eq!((*key, value.as_str()), (wanted_key, wanted));
    }
}

#[test]
fn a_tpm_the_firmware_did_not_start_says_only_that() {
    let not_started = Some(response(INITIALIZE, &[]));
    let fields = probe::describe(&[not_started.clone(), not_started.clone(), not_started, None]);
    assert_eq!(fields.len(), 1);
    assert_eq!((fields[0].0, fields[0].1.as_str()), ("started", "no"));
}

#[test]
fn a_missing_or_malformed_answer_leaves_its_fields_out() {
    let answers = [
        None,
        Some(response(0, &[1, 2, 3])),
        Some(properties_answer(&[(0x20e, 0)])),
        None,
    ];
    assert!(probe::describe(&answers).is_empty());
    let skipped = Some(properties_answer(&[(0x106, 1)]));
    let fields = probe::describe(&[skipped, None, None, None]);
    assert_eq!(fields.len(), 1);
    assert_eq!((fields[0].0, fields[0].1.as_str()), ("started", "yes"));
}

/// An answer to `PCR_Read` in the SHA-256 bank with the `selected` bitmap
/// and one value of each of `values`' bytes repeated.
fn boot_pcrs_answer(selected: &[u8], values: &[u8]) -> Vec<u8> {
    let mut body = 9u32.to_be_bytes().to_vec();
    body.extend([0, 0, 0, 1, 0x00, 0x0b, 3]);
    body.extend(selected);
    body.extend(u32::try_from(values.len()).unwrap().to_be_bytes());
    for &byte in values {
        body.extend([0, 32]);
        body.extend([byte; 32]);
    }
    response(0, &body)
}

#[test]
fn reads_pcrs_0_to_7_and_takes_their_values_only_when_all_are_there() {
    assert!(probe::read_boot_pcrs().ends_with(&[0, 0, 0, 1, 0x00, 0x0b, 3, 0xff, 0, 0]));
    let all = [0, 1, 2, 3, 4, 5, 6, 7];
    let values = probe::boot_pcr_values(&boot_pcrs_answer(&[0xff, 0, 0], &all)).unwrap();
    assert_eq!(values.map(|value| value[0]), all);
    assert_eq!(values[7], [7; 32]);

    assert_eq!(
        probe::boot_pcr_values(&boot_pcrs_answer(&[0x0f, 0, 0], &all[..4])),
        None
    );
    assert_eq!(
        probe::boot_pcr_values(&boot_pcrs_answer(&[0xff, 0, 0], &all[..7])),
        None
    );
    assert_eq!(probe::boot_pcr_values(&response(INITIALIZE, &[])), None);
}

/// An `NV_ReadPublic` answer for `index` holding `size` bytes.
fn nv_public(index: u32, size: u16) -> Vec<u8> {
    let mut public = Vec::new();
    public.extend(index.to_be_bytes());
    public.extend(0x000b_u16.to_be_bytes());
    public.extend(0x2004_0002_u32.to_be_bytes());
    public.extend(0_u16.to_be_bytes());
    public.extend(size.to_be_bytes());
    let mut body = Vec::new();
    body.extend(u16::try_from(public.len()).unwrap().to_be_bytes());
    body.extend(public);
    body.extend(34_u16.to_be_bytes());
    body.extend([0; 34]);
    response(0, &body)
}

#[test]
fn says_which_certificate_indices_hold_something_and_roughly_how_much() {
    let [rsa, p256, _] = probe::CERTIFICATES.map(|(index, _)| index);
    let answers = [
        Some(nv_public(rsa, 1250)),
        Some(response(0x18b, &[])),
        Some(nv_public(p256, 900)),
    ];
    assert_eq!(
        probe::describe_certificates(&answers),
        vec![
            ("ek-cert-rsa", alloc::string::String::from("1216")),
            ("ek-cert-p256", alloc::string::String::from("no")),
        ]
    );
    assert_eq!(
        probe::describe_certificates(&[None, Some(response(0x28b, &[])), Some(vec![0; 3])]),
        Vec::new()
    );
}
