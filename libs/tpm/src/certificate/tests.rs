#![allow(
    clippy::arithmetic_side_effects,
    reason = "offsets and lengths of fixed test certificates"
)]

extern crate std;

use std::vec::Vec;

use super::*;

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn point(text: &str) -> [u8; 64] {
    hex(text).try_into().unwrap()
}

/// A test chain made apart from this crate, with a DER encoder written for
/// it in Python and the `cryptography` package's ECDSA: two self-signed CAs,
/// `CA_256` on P-256 named in three sets as usual and `CA_384` on P-384
/// named in a single set whose attributes (CN, O, C) are not in DER's sorted
/// order, and EK leaves shaped as the EK Credential Profile's (an empty
/// subject, a critical `subjectAltName` with the TPM manufacturer, model and
/// version, a critical `basicConstraints` and `keyUsage` `keyAgreement`) for
/// the P-256 point `EK_POINT`, each named for what it tests. OpenSSL
/// verified every leaf against its CA.
const CA_256: &str = concat!(
    "3082018130820128a003020102020101300a06082a8648ce3d0403023040310b3009060355040613",
    "02585831183016060355040a0c0f546573742054504d2056656e646f723117301506035504030c0e",
    "5465737420454b20434120323536301e170d3230303130313030303030305a170d33303031303130",
    "30303030305a3040310b300906035504061302585831183016060355040a0c0f546573742054504d",
    "2056656e646f723117301506035504030c0e5465737420454b204341203235363059301306072a86",
    "48ce3d020106082a8648ce3d030107034200047844d7b05caf91361421ac446a526e0773cb1c8f8f",
    "d7a0792d2250e7600993f625cd3a4eb88119b11e7c9bb2b53748f3c35b73e0dc4bab6e79377feab9",
    "c207c3a3133011300f0603551d130101ff040530030101ff300a06082a8648ce3d04030203470030",
    "440220454ba74d792c527ac6395b851c841fbce313cf9af0e1e385304a8f707e0a17910220673eda",
    "518409e456d0775e261f80180486baa18abdd529bbce741ffc7c5e400d",
);
const CA_384: &str = concat!(
    "308201b73082013da003020102020102300a06082a8648ce3d040303303c313a301506035504030c",
    "0e5465737420454b204341203338343016060355040a0c0f546573742054504d2056656e646f7230",
    "09060355040613025858301e170d3230303130313030303030305a170d3330303130313030303030",
    "305a303c313a301506035504030c0e5465737420454b204341203338343016060355040a0c0f5465",
    "73742054504d2056656e646f7230090603550406130258583076301006072a8648ce3d020106052b",
    "810400220362000483b2da321a57f865de73e925207b71f79daaa5253f187ad0fd97b6ae1ef4ede7",
    "07772437b99a49a93e616668339c7feccaa0a29e125f6a0f8e71bbae24193854415ad6ddf1c50367",
    "5d7944d95cff92e55e5a18c92e2410103b2794bb200dfacaa3133011300f0603551d130101ff0405",
    "30030101ff300a06082a8648ce3d0403030368003065023005409c189b274cbabe9ce88f6db38589",
    "a54d42d158a9ffaaaa4c00a99735fd88b3f9d61129db2fd46a57f7c7371cf9c8023100b406032abb",
    "21ae8ffa25fca1fc3c974e6ecc4a77d94bf9f37a6b70f0e1f43d400c226013572d14960caa5e42ad",
    "c98ff8",
);
const LEAF_256: &str = concat!(
    "308201b130820157a00302010202147fa1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d300a06082a",
    "8648ce3d0403023040310b300906035504061302585831183016060355040a0c0f54657374205450",
    "4d2056656e646f723117301506035504030c0e5465737420454b20434120323536301e170d323030",
    "3130313030303030305a170d3330303130313030303030305a30003059301306072a8648ce3d0201",
    "06082a8648ce3d0301070342000493af889b74497a8e59e19edd398894bccfd1b04bc1f17cb57dc8",
    "f63692ff5ef2605403b5974a88286e412b9f67d0ec1cd9f61667bb4ee74a527ee915450a1706a36f",
    "306d304d0603551d110101ff04433041a43f303d313b3014060567810502010c0b69643a35343435",
    "35333534300d060567810502020c04544553543014060567810502030c0b69643a30303031303030",
    "32300c0603551d130101ff04023000300e0603551d0f0101ff040403020308300a06082a8648ce3d",
    "040302034800304502204418f7a64e0a04a2d5fd428027581878fbf2107faac571b8aa837a01d4bd",
    "945f022100f6aeaef013826a16d0f8ecbc8babcf40114b86eee625f949941ffb7dd31dce62",
);
const LEAF_384_UNSORTED: &str = concat!(
    "308201ba30820140a00302010202010b300a06082a8648ce3d040303303c313a301506035504030c",
    "0e5465737420454b204341203338343016060355040a0c0f546573742054504d2056656e646f7230",
    "09060355040613025858301e170d3230303130313030303030305a170d3330303130313030303030",
    "305a30003059301306072a8648ce3d020106082a8648ce3d0301070342000493af889b74497a8e59",
    "e19edd398894bccfd1b04bc1f17cb57dc8f63692ff5ef2605403b5974a88286e412b9f67d0ec1cd9",
    "f61667bb4ee74a527ee915450a1706a36f306d304d0603551d110101ff04433041a43f303d313b30",
    "14060567810502010c0b69643a3534343535333534300d060567810502020c045445535430140605",
    "67810502030c0b69643a3030303130303032300c0603551d130101ff04023000300e0603551d0f01",
    "01ff040403020308300a06082a8648ce3d0403030368003065023100b80682e8dda6c2397dc67158",
    "79d48a9efcd236ff7bae5fa290c200b08fd28abe27419bac35c581a6b30f2563c9cbf94902305a84",
    "5bcc59ed89c14e1a515c0e3339be9dbaa4eaddb1192acc5614d47bc49e44350dfff7f1319d982a98",
    "92d618943d2c",
);
const LEAF_SHA256_BY_384: &str = concat!(
    "308201bb30820140a00302010202010c300a06082a8648ce3d040302303c313a301506035504030c",
    "0e5465737420454b204341203338343016060355040a0c0f546573742054504d2056656e646f7230",
    "09060355040613025858301e170d3230303130313030303030305a170d3330303130313030303030",
    "305a30003059301306072a8648ce3d020106082a8648ce3d0301070342000493af889b74497a8e59",
    "e19edd398894bccfd1b04bc1f17cb57dc8f63692ff5ef2605403b5974a88286e412b9f67d0ec1cd9",
    "f61667bb4ee74a527ee915450a1706a36f306d304d0603551d110101ff04433041a43f303d313b30",
    "14060567810502010c0b69643a3534343535333534300d060567810502020c045445535430140605",
    "67810502030c0b69643a3030303130303032300c0603551d130101ff04023000300e0603551d0f01",
    "01ff040403020308300a06082a8648ce3d0403020369003066023100b47c943044a108096bebfd15",
    "db1e4ec1d7e48c2ccf208e4e495802daa43f483224cb58b3b31c1be3d4ad059a7b094c5d023100c9",
    "e08c81ee3072240e6aa98d96940ff939b39d5374f8e3714cb2c310feeb7f533b5abcaf4abe6675d2",
    "f20fc0580db5ad",
);
const LEAF_SHA384_BY_256: &str = concat!(
    "3082019e30820144a00302010202010d300a06082a8648ce3d0403033040310b3009060355040613",
    "02585831183016060355040a0c0f546573742054504d2056656e646f723117301506035504030c0e",
    "5465737420454b20434120323536301e170d3230303130313030303030305a170d33303031303130",
    "30303030305a30003059301306072a8648ce3d020106082a8648ce3d0301070342000493af889b74",
    "497a8e59e19edd398894bccfd1b04bc1f17cb57dc8f63692ff5ef2605403b5974a88286e412b9f67",
    "d0ec1cd9f61667bb4ee74a527ee915450a1706a36f306d304d0603551d110101ff04433041a43f30",
    "3d313b3014060567810502010c0b69643a3534343535333534300d060567810502020c0454455354",
    "3014060567810502030c0b69643a3030303130303032300c0603551d130101ff04023000300e0603",
    "551d0f0101ff040403020308300a06082a8648ce3d0403030348003045022100e3577751f7549178",
    "1dd39031511790ae732154bc65906759ad9c0915126640fd02204d999cc2ad105390e4443d356baa",
    "deb4a596f33922094711dcb9e72ce9431a17",
);
const LEAF_PRINTABLE_ISSUER: &str = concat!(
    "3082019e30820144a00302010202010e300a06082a8648ce3d0403023040310b3009060355040613",
    "02585831183016060355040a130f546573742054504d2056656e646f72311730150603550403130e",
    "5465737420454b20434120323536301e170d3230303130313030303030305a170d33303031303130",
    "30303030305a30003059301306072a8648ce3d020106082a8648ce3d0301070342000493af889b74",
    "497a8e59e19edd398894bccfd1b04bc1f17cb57dc8f63692ff5ef2605403b5974a88286e412b9f67",
    "d0ec1cd9f61667bb4ee74a527ee915450a1706a36f306d304d0603551d110101ff04433041a43f30",
    "3d313b3014060567810502010c0b69643a3534343535333534300d060567810502020c0454455354",
    "3014060567810502030c0b69643a3030303130303032300c0603551d130101ff04023000300e0603",
    "551d0f0101ff040403020308300a06082a8648ce3d0403020348003045022031d37fab181cb17c17",
    "18ee2a47fdca32d548e1f3553cec896606d135b3a836d7022100e70479788693193e7e703e7d63c1",
    "5a373bf92dcbc571a270927bd0570a7e2843",
);
const LEAF_P384_KEY: &str = concat!(
    "308201ba30820161a00302010202010f300a06082a8648ce3d0403023040310b3009060355040613",
    "02585831183016060355040a0c0f546573742054504d2056656e646f723117301506035504030c0e",
    "5465737420454b20434120323536301e170d3230303130313030303030305a170d33303031303130",
    "30303030305a30003076301006072a8648ce3d020106052b810400220362000419dabc8a7e224fd6",
    "8a42ce673b4a514e2187ba2605234e7e37af9c6fa4dc07f389f047e6ac16968fa4e9e533bc97b153",
    "46f3f8349f17f8fdbf61629ca5c01d7684e053a7be9e64558b31558d357d2baed1b462a90ffbfcf2",
    "95861b781728904ea36f306d304d0603551d110101ff04433041a43f303d313b3014060567810502",
    "010c0b69643a3534343535333534300d060567810502020c04544553543014060567810502030c0b",
    "69643a3030303130303032300c0603551d130101ff04023000300e0603551d0f0101ff0404030203",
    "08300a06082a8648ce3d040302034700304402207c0d005401d732e0f642f5d23eae35a1f1406af7",
    "0b625a1446628125e5f0332b022072678eb0f24c6023e3d73785be974612ae4f99234ff7e490eded",
    "29b6bbc4d41a",
);
const LEAF_RSA: &str = concat!(
    "3082025b30820145a003020102020110300b06092a864886f70d01010b3040310b30090603550406",
    "1302585831183016060355040a0c0f546573742054504d2056656e646f723117301506035504030c",
    "0e5465737420454b20434120323536301e170d3230303130313030303030305a170d333030313031",
    "3030303030305a30003059301306072a8648ce3d020106082a8648ce3d0301070342000493af889b",
    "74497a8e59e19edd398894bccfd1b04bc1f17cb57dc8f63692ff5ef2605403b5974a88286e412b9f",
    "67d0ec1cd9f61667bb4ee74a527ee915450a1706a36f306d304d0603551d110101ff04433041a43f",
    "303d313b3014060567810502010c0b69643a3534343535333534300d060567810502020c04544553",
    "543014060567810502030c0b69643a3030303130303032300c0603551d130101ff04023000300e06",
    "03551d0f0101ff040403020308300b06092a864886f70d01010b0382010100000102030405060708",
    "090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30",
    "3132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758",
    "595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80",
    "8182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8",
    "a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0",
    "d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8",
    "f9fafbfcfdfeff",
);
/// A second test chain, made the same way with Python's `cryptography`:
/// `CA_521`, a self-signed CA on P-521 that signs with SHA-512, and
/// `CA_384_SHA512`, one on P-384 that signs with SHA-512, each named in three
/// sets as usual, with EK leaves of the same shape as above for `EK_POINT`.
/// OpenSSL verified every leaf against its CA.
const CA_521: &str = concat!(
    "3082020a3082016ba003020102020103300a06082a8648ce3d0403043040310b3009060355040613",
    "02585831183016060355040a0c0f546573742054504d2056656e646f723117301506035504030c0e",
    "5465737420454b20434120353231301e170d3230303130313030303030305a170d33303031303130",
    "30303030305a3040310b300906035504061302585831183016060355040a0c0f546573742054504d",
    "2056656e646f723117301506035504030c0e5465737420454b2043412035323130819b301006072a",
    "8648ce3d020106052b81040023038186000400e6261cbbecc79d6c10f8b1a8f74a81ad6ec5b0fa58",
    "dc430b1c34cdea57645b46c6574a54ca7aaae7437747a612bfbbc7ba2cfc4807b33f85d36a93f9a0",
    "f27780170029d141a6f051fc0fd254a44fbc4646b79702e3dc7e526a994506233d586314dd6fbabc",
    "efe742f22cc9191e883c534e3aa8a390c7d745b968acf62d54319e02c4ffa3133011300f0603551d",
    "130101ff040530030101ff300a06082a8648ce3d04030403818c00308188024201a47940da932b10",
    "d2bda58b008121e1d4976972f62560a02c405ca5eac4e8e1f4d64168a0cbc762acf07e213ed65fe5",
    "c7844d201a5f4c6a7e5003c8fbab365c5965024200d71fdb29c2daf7d5864cb28c5c8cbbc189354d",
    "c71c1d95d22f6aa8fde90b29dba34f53db4901620815ba91f1096517274cbb3f262b08886ffa637b",
    "f09ebe24b7ba",
);
const CA_384_SHA512: &str = concat!(
    "308201ce30820153a003020102020104300a06082a8648ce3d0403043047310b3009060355040613",
    "02585831183016060355040a0c0f546573742054504d2056656e646f72311e301c06035504030c15",
    "5465737420454b2043412033383420534841353132301e170d3230303130313030303030305a170d",
    "3330303130313030303030305a3047310b300906035504061302585831183016060355040a0c0f54",
    "6573742054504d2056656e646f72311e301c06035504030c155465737420454b2043412033383420",
    "5348413531323076301006072a8648ce3d020106052b81040022036200047b6bb0f3277a6a520a59",
    "0c29bf1f15713bea04cf86bfc7eb800c3b7de10aba16f1ebde0ed64081b2f46badeea5caf8ec0404",
    "0abb2002550421aa35f4a6f500f2551054180bcf77136c8987de2cb37116b24f243f9f7924801a19",
    "d11766bc2275a3133011300f0603551d130101ff040530030101ff300a06082a8648ce3d04030403",
    "69003066023100ff800773894ef0efb417fe3790f8574e9a9e96dcf6b30a6af1efbd08d535aa9437",
    "41d9ec3d7b10be2f6fc7147df40a65023100d3c03a4f5c68847c296f5d342cf846dfa99f40681054",
    "f4de4aac42988feffc1e9c9d4b38f7e6fd5f02219234a1e11097",
);
const LEAF_SHA512_BY_521: &str = concat!(
    "308201e330820144a003020102020111300a06082a8648ce3d0403043040310b3009060355040613",
    "02585831183016060355040a0c0f546573742054504d2056656e646f723117301506035504030c0e",
    "5465737420454b20434120353231301e170d3230303130313030303030305a170d33303031303130",
    "30303030305a30003059301306072a8648ce3d020106082a8648ce3d0301070342000493af889b74",
    "497a8e59e19edd398894bccfd1b04bc1f17cb57dc8f63692ff5ef2605403b5974a88286e412b9f67",
    "d0ec1cd9f61667bb4ee74a527ee915450a1706a36f306d304d0603551d110101ff04433041a43f30",
    "3d313b300d060567810502020c04544553543014060567810502010c0b69643a3534343535333534",
    "3014060567810502030c0b69643a3030303130303032300c0603551d130101ff04023000300e0603",
    "551d0f0101ff040403020308300a06082a8648ce3d04030403818c00308188024200c59510af7154",
    "4170acaea195bb7031f752ddd6531a8ce9b3a08532090a6de2a934b0ecbb4cdcd1bd66b2ef740d2e",
    "9986cb8597a1629667b7562e262510321e0c350242008ccb84dcd3cfa6ef95a17c9e35f11e300a7d",
    "3278a6f57aa46e035a047e090fd2058143dbb6c84d6aae3b844117de4d013a6b4bce15923ac514a8",
    "47638175c22caa",
);
const LEAF_SHA256_BY_521: &str = concat!(
    "308201e230820144a003020102020112300a06082a8648ce3d0403023040310b3009060355040613",
    "02585831183016060355040a0c0f546573742054504d2056656e646f723117301506035504030c0e",
    "5465737420454b20434120353231301e170d3230303130313030303030305a170d33303031303130",
    "30303030305a30003059301306072a8648ce3d020106082a8648ce3d0301070342000493af889b74",
    "497a8e59e19edd398894bccfd1b04bc1f17cb57dc8f63692ff5ef2605403b5974a88286e412b9f67",
    "d0ec1cd9f61667bb4ee74a527ee915450a1706a36f306d304d0603551d110101ff04433041a43f30",
    "3d313b300d060567810502020c04544553543014060567810502010c0b69643a3534343535333534",
    "3014060567810502030c0b69643a3030303130303032300c0603551d130101ff04023000300e0603",
    "551d0f0101ff040403020308300a06082a8648ce3d04030203818b00308187024200aebf58134052",
    "bfe837dd50af9d41e16fb3b612a1ed35cbffc4962732eb2ab4e50d23ceaed83f321053c86b6e39b8",
    "96abc4b7a144d071584f71f07a5318dcaddc2102417ead63fb44685d6ed6853ecbc9ed965d3ba46c",
    "bb9d43cacf2295d511a6c4c81a6d9350a77dfd0e127f140c3a5ba81bd371e416b1297486d612d260",
    "f7846aa989b4",
);
const LEAF_SHA512_BY_384: &str = concat!(
    "308201c53082014ba003020102020113300a06082a8648ce3d0403043047310b3009060355040613",
    "02585831183016060355040a0c0f546573742054504d2056656e646f72311e301c06035504030c15",
    "5465737420454b2043412033383420534841353132301e170d3230303130313030303030305a170d",
    "3330303130313030303030305a30003059301306072a8648ce3d020106082a8648ce3d0301070342",
    "000493af889b74497a8e59e19edd398894bccfd1b04bc1f17cb57dc8f63692ff5ef2605403b5974a",
    "88286e412b9f67d0ec1cd9f61667bb4ee74a527ee915450a1706a36f306d304d0603551d110101ff",
    "04433041a43f303d313b300d060567810502020c04544553543014060567810502010c0b69643a35",
    "343435353335343014060567810502030c0b69643a3030303130303032300c0603551d130101ff04",
    "023000300e0603551d0f0101ff040403020308300a06082a8648ce3d040304036800306502307389",
    "af5489e4b402e9839b9bda7dd92962375404feae1b5168c9a7be048e17a94c0ddbae9c981c25fc97",
    "745a9af8d40e023100a3cfb787b1ca41724c7436430cd1f99d0c61cdd471990c1c1fd6b0fac1c4cf",
    "d193ae8d2e05a67dfbfafd9514db44c60f",
);
const EK_POINT: &str = concat!(
    "93af889b74497a8e59e19edd398894bccfd1b04bc1f17cb57dc8f63692ff5ef2",
    "605403b5974a88286e412b9f67d0ec1cd9f61667bb4ee74a527ee915450a1706",
);

static TEST_ANCHORS: std::sync::LazyLock<Vec<Anchor>> = std::sync::LazyLock::new(|| {
    std::vec![
        Anchor {
            name: "Test EK CA 256",
            der: hex(CA_256).leak(),
        },
        Anchor {
            name: "Test EK CA 384",
            der: hex(CA_384).leak(),
        },
        Anchor {
            name: "Test EK CA 521",
            der: hex(CA_521).leak(),
        },
        Anchor {
            name: "Test EK CA 384 SHA512",
            der: hex(CA_384_SHA512).leak(),
        },
    ]
});

fn verdict(certificate: &[u8]) -> Verdict {
    check_against(certificate, &point(EK_POINT), &TEST_ANCHORS)
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_leaf_a_known_ca_signed_for_the_ek_is_genuine() {
    assert_eq!(verdict(&hex(LEAF_256)), Verdict::Genuine("Test EK CA 256"));
    assert_eq!(
        verdict(&hex(LEAF_384_UNSORTED)),
        Verdict::Genuine("Test EK CA 384")
    );
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_shorter_digest_is_widened_and_a_longer_one_cut_to_the_curve() {
    assert_eq!(
        verdict(&hex(LEAF_SHA256_BY_384)),
        Verdict::Genuine("Test EK CA 384")
    );
    assert_eq!(
        verdict(&hex(LEAF_SHA384_BY_256)),
        Verdict::Genuine("Test EK CA 256")
    );
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_leaf_a_p521_ca_signed_for_the_ek_is_genuine() {
    assert_eq!(
        verdict(&hex(LEAF_SHA512_BY_521)),
        Verdict::Genuine("Test EK CA 521")
    );
    assert_eq!(
        verdict(&hex(LEAF_SHA256_BY_521)),
        Verdict::Genuine("Test EK CA 521")
    );
    let mut changed = hex(LEAF_SHA512_BY_521);
    flip_signature(&mut changed);
    assert_eq!(verdict(&changed), Verdict::Forged(Forged::BadSignature));
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_sha512_digest_is_cut_to_a_smaller_curve() {
    assert_eq!(
        verdict(&hex(LEAF_SHA512_BY_384)),
        Verdict::Genuine("Test EK CA 384 SHA512")
    );
}

/// The P-521 CA is its own issuer, so it goes through the check as a leaf
/// of itself: its signature verifies, but its key is not the EK's curve.
#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_certificate_for_a_p521_key_is_forged() {
    let ca = hex(CA_521);
    assert!(matches!(parse(&ca).unwrap().key, PublicKey::P521(_)));
    assert_eq!(verdict(&ca), Verdict::Forged(Forged::NotP256));
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn an_unsorted_multi_valued_name_is_matched_as_its_bytes_stand() {
    let leaf = hex(LEAF_384_UNSORTED);
    let ca = hex(CA_384);
    let issuer = parse(&leaf).unwrap().issuer;
    assert_eq!(issuer, parse(&ca).unwrap().subject);
    let first_attribute_type = &issuer[6..11];
    assert_eq!(
        first_attribute_type,
        [0x06, 0x03, 0x55, 0x04, 0x03],
        "CN first"
    );
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn an_issuer_in_printable_strings_matches_a_subject_in_utf8_strings() {
    assert_eq!(
        verdict(&hex(LEAF_PRINTABLE_ISSUER)),
        Verdict::Genuine("Test EK CA 256")
    );
}

#[test]
fn names_with_another_value_or_another_tag_are_different() {
    let ca = hex(CA_256);
    let subject = parse(&ca).unwrap().subject.to_vec();
    let mut other_value = subject.clone();
    *other_value.last_mut().unwrap() ^= 1;
    assert!(!same_name(&subject, &other_value));
    let mut ia5 = subject.clone();
    let utf8 = ia5.iter().rposition(|&byte| byte == 0x0c).unwrap();
    ia5[utf8] = 0x16;
    assert!(!same_name(&subject, &ia5));
    assert!(!same_name(&subject, &subject[..subject.len() - 1]));
    assert!(same_name(&subject, &subject));
}

/// Flips the last bit of the signature's `r`.
fn flip_signature(certificate: &mut [u8]) {
    let Signature::Ecdsa { r, .. } = parse(certificate).unwrap().signature else {
        panic!("not ECDSA");
    };
    let at = certificate
        .windows(r.len())
        .rposition(|window| window == r)
        .unwrap();
    certificate[at + r.len() - 1] ^= 1;
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_changed_signature_is_forged() {
    let mut leaf = hex(LEAF_256);
    flip_signature(&mut leaf);
    assert_eq!(verdict(&leaf), Verdict::Forged(Forged::BadSignature));
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_certificate_for_another_point_is_forged() {
    let mut other = point(EK_POINT);
    other[63] ^= 1;
    assert_eq!(
        check_against(&hex(LEAF_256), &other, &TEST_ANCHORS),
        Verdict::Forged(Forged::OtherKey)
    );
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_certificate_for_a_key_off_p256_is_forged() {
    assert_eq!(
        verdict(&hex(LEAF_P384_KEY)),
        Verdict::Forged(Forged::NotP256)
    );
}

#[test]
fn an_issuer_missing_from_the_anchors_is_unknown() {
    let only_384 = &TEST_ANCHORS[1..];
    assert_eq!(
        check_against(&hex(LEAF_256), &point(EK_POINT), only_384),
        Verdict::Unknown(Unknown::UnknownIssuer)
    );
    assert_eq!(
        check(&hex(LEAF_256), &point(EK_POINT)),
        Verdict::Unknown(Unknown::UnknownIssuer)
    );
}

#[test]
fn another_algorithm_from_an_issuer_missing_from_the_anchors_is_unknown() {
    assert_eq!(
        check_against(&hex(LEAF_RSA), &point(EK_POINT), &[]),
        Verdict::Unknown(Unknown::UnsupportedAlgorithm)
    );
    assert_eq!(
        verdict(&hex(LEAF_RSA)),
        Verdict::Forged(Forged::BadSignature)
    );
}

/// `LEAF_256` with ecdsa-with-SHA224 (`...04 03 01`) in both its signature
/// algorithms: an anchor's name with an algorithm the check does not take
/// is forged, never unknown.
#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_known_issuer_with_another_algorithm_is_forged() {
    let sha256 = "06082a8648ce3d040302";
    let leaf = LEAF_256;
    assert_eq!(leaf.matches(sha256).count(), 2);
    let changed = hex(&leaf.replace(sha256, "06082a8648ce3d040301"));
    assert_eq!(parse(&changed).unwrap().signature, Signature::Unsupported);
    assert_eq!(verdict(&changed), Verdict::Forged(Forged::BadSignature));
}

#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn the_nv_header_and_padding_are_unwrapped() {
    let leaf = hex(LEAF_256);
    let len = u16::try_from(leaf.len()).unwrap().to_be_bytes();
    let header = [&[0x10, 0x01, 0x00][..], &len].concat();
    let padding = [0xff; 300];
    for blob in [
        [&leaf[..], &padding].concat(),
        [&header[..], &leaf].concat(),
        [&header[..], &leaf, &padding].concat(),
    ] {
        assert_eq!(unwrap_nv(&blob), Some(&leaf[..]));
        assert_eq!(verdict(&blob), Verdict::Genuine("Test EK CA 256"));
    }
}

#[test]
fn an_empty_index_has_no_certificate_and_anything_else_is_malformed() {
    let leaf = hex(LEAF_256);
    let short = u16::try_from(leaf.len() - 1).unwrap().to_be_bytes();
    let cut_by_header = [&[0x10, 0x01, 0x00][..], &short, &leaf].concat();
    assert_eq!(verdict(&[]), Verdict::Unknown(Unknown::NoCertificate));
    assert_eq!(verdict(&[0xff; 64]), Verdict::Unknown(Unknown::Malformed));
    assert_eq!(
        verdict(&cut_by_header),
        Verdict::Unknown(Unknown::Malformed)
    );
    assert_eq!(
        verdict(&[0x10, 0x01, 0x00, 0xff]),
        Verdict::Unknown(Unknown::Malformed)
    );
}

#[test]
fn every_verdict_has_its_own_reason() {
    let verdicts = [
        Verdict::Genuine("a"),
        Verdict::Unknown(Unknown::NoCertificate),
        Verdict::Unknown(Unknown::Malformed),
        Verdict::Unknown(Unknown::UnsupportedAlgorithm),
        Verdict::Unknown(Unknown::UnknownIssuer),
        Verdict::Forged(Forged::BadSignature),
        Verdict::Forged(Forged::OtherKey),
        Verdict::Forged(Forged::NotP256),
    ];
    let mut reasons: Vec<_> = verdicts.iter().map(|verdict| verdict.reason()).collect();
    reasons.sort_unstable();
    reasons.dedup();
    assert_eq!(reasons.len(), verdicts.len());
}

/// The `r` read from a certificate around a signature whose `r` is
/// `r_content` and `s` is 1, with any `TBSCertificate`.
fn with_r(r_content: &[u8]) -> Option<Vec<u8>> {
    let leaf = hex(LEAF_256);
    let tbs_len = usize::from(u16::from_be_bytes([leaf[6], leaf[7]])) + 4;
    let tbs = &leaf[4..4 + tbs_len];
    let algorithm = [
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    let r_len = u8::try_from(r_content.len()).unwrap();
    let pair = [
        &[0x30, r_len + 5, 0x02, r_len][..],
        r_content,
        &[0x02, 0x01, 0x01],
    ]
    .concat();
    let bits = [
        &[0x03, u8::try_from(pair.len() + 1).unwrap(), 0x00][..],
        &pair,
    ]
    .concat();
    let body = [tbs, &algorithm, &bits].concat();
    let len = u16::try_from(body.len()).unwrap().to_be_bytes();
    let certificate = [&[0x30, 0x82][..], &len, &body].concat();
    match parse(&certificate)?.signature {
        Signature::Ecdsa {
            hash: SignatureHash::Sha256,
            r,
            s: &[1],
        } => Some(r.to_vec()),
        _ => None,
    }
}

#[test]
fn signature_scalars_are_read_as_strict_der_integers() {
    assert_eq!(with_r(&[0x7f]), Some(std::vec![0x7f]));
    assert_eq!(with_r(&[0x00, 0x80]), Some(std::vec![0x80]));
    assert_eq!(with_r(&[0x00]), Some(std::vec![0x00]));
    assert_eq!(with_r(&[0x80]), None, "negative");
    assert_eq!(with_r(&[0x00, 0x7f]), None, "a zero DER does not allow");
    assert_eq!(with_r(&[]), None, "empty");
    assert!(with_r(&[0x01; 66]).is_some());
    assert_eq!(with_r(&[0x01; 67]), None, "longer than P-521's");
}

#[test]
fn lengths_are_definite_shortest_and_within_the_input() {
    let read = |bytes: &[u8]| {
        der::Der(bytes)
            .element()
            .map(|element| element.content.len())
    };
    assert_eq!(read(&[0x04, 0x01, 0xaa]), Some(1));
    assert_eq!(read(&[0x04, 0x02, 0xaa]), None, "past the end");
    assert_eq!(read(&[0x30, 0x80, 0x00, 0x00]), None, "indefinite");
    assert_eq!(read(&[0x04, 0x81, 0x7f]), None, "not the shortest");
    assert_eq!(read(&[0x04, 0x82, 0x00, 0xff]), None, "not the shortest");
    assert_eq!(
        read(&[0x04, 0x83, 0x00, 0x01, 0x00]),
        None,
        "too long a length"
    );
    assert_eq!(read(&[0x1f, 0x01, 0x00]), None, "a tag of more bytes");
    let long = [&[0x04, 0x81, 0x80][..], &[0; 0x80]].concat();
    assert_eq!(read(&long), Some(0x80));
}

/// Every prefix of `blob`, and `blob` with one bit flipped in each byte in
/// turn.
fn damaged(blob: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    let cut = (0..blob.len()).map(|len| blob[..len].to_vec());
    let flipped = (0..blob.len()).map(|at| {
        let mut changed = blob.to_vec();
        changed[at] ^= 1 << (at % 8);
        changed
    });
    cut.chain(flipped)
}

#[test]
#[cfg_attr(
    miri,
    ignore = "thousands of checks with signatures take hours under Miri"
)]
fn a_truncated_or_flipped_leaf_never_panics_and_is_never_genuine() {
    for leaf in [LEAF_256, LEAF_384_UNSORTED, LEAF_SHA512_BY_521] {
        for blob in damaged(&hex(leaf)) {
            assert!(!matches!(verdict(&blob), Verdict::Genuine(_)));
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "every anchor cut and flipped takes hours under Miri")]
fn truncated_or_flipped_vendor_certificates_never_panic() {
    for anchor in ANCHORS {
        for blob in damaged(anchor.der) {
            let _ = unwrap_nv(&blob).and_then(parse);
        }
    }
}

#[test]
fn every_anchor_is_one_ecdsa_certificate_with_a_key_on_a_nist_curve() {
    for anchor in ANCHORS {
        let certificate = parse(anchor.der).unwrap_or_else(|| panic!("{}", anchor.name));
        assert!(
            matches!(
                certificate.key,
                PublicKey::P256(_) | PublicKey::P384(_) | PublicKey::P521(_)
            ),
            "{}",
            anchor.name
        );
        assert_ne!(
            certificate.signature,
            Signature::Unsupported,
            "{}",
            anchor.name
        );
    }
}

/// The vendor roots above the anchors, shipped only for this test, with the
/// SHA-256 of each file as published by its vendor, each matching the
/// fingerprint tpm-ca-certificates records (SHA-1 for Nuvoton's).
const ROOTS: [(&[u8], &str); 6] = [
    (
        include_bytes!("../../anchors/roots/infineon-ecc-root-ca.der"),
        "cfeb02fecd55ad7a73c6e1d11985d4c47dee248ab63dcb66091a2489660443c3",
    ),
    (
        include_bytes!("../../anchors/roots/globalsign-tpm-ecc-root-ca.der"),
        "5a8c7b5eb888cfce9322068e80e82b28b554ffeb7fdc9638dcb3763077401d26",
    ),
    (
        include_bytes!("../../anchors/roots/stm-tpm-ecc-root-ca-01.der"),
        "c541d7e5b9e3f935621acbd403896225ec641036c9ae3b5f7ac793a606ff9b79",
    ),
    (
        include_bytes!("../../anchors/roots/stsafe-ecc-root-ca-02.der"),
        "fd1e7b68accd825636b27b3177c67402d463a7f04c97b6c47ab705fcdc1a04f6",
    ),
    (
        include_bytes!("../../anchors/roots/nuvoton-ecc521-rootca.der"),
        "083e7bd13e8fe0bb9b0c64db9e0c8356681df65714d2d5c4925eb98ae1369d40",
    ),
    (
        include_bytes!("../../anchors/roots/infineon-ecc-root-ca-2.der"),
        "ee0c827555c4e9012037df4257bb8aaa26084a17b13ede41cd7895c8d6c11190",
    ),
];

#[test]
fn the_roots_are_the_files_their_vendors_publish() {
    for (der, sha256) in ROOTS {
        assert_eq!(adkos_crypto::sha256(der).to_vec(), hex(sha256));
    }
}

/// The anchors whose own file is pinned by its SHA-256, since no root
/// signs them: Nuvoton's self-signed roots, each matching the SHA-1
/// fingerprint tpm-ca-certificates records, as Nuvoton publishes them.
const PINNED: [(&str, &str); 7] = [
    (
        "Nuvoton TPM Root CA 1110",
        "2782e51a95e86d9557fe4204316cf805bd6f5898f81f9732e944d742bcdc5f54",
    ),
    (
        "Nuvoton TPM Root CA 1111",
        "e38c280f7c0e0b49f31efc7531032bb6a86c3fba4eb89beb1d510eaa4510ae4a",
    ),
    (
        "NuvotonTPMRootCA1210",
        "ba70a6ea7b77c7fee8947a07b1e70e0b26d39ce5e6307f63d5e4b9507f19a157",
    ),
    (
        "Nuvoton TPM Root CA 2111",
        "cd8185ff8995ed09811970090a8c36fafab34ef87f47fa51fdb9ecf95c9c2e04",
    ),
    (
        "Nuvoton TPM Root CA 2112",
        "66e3a1013d4f697700f731e7d68c69b58351f90ec9580d85862d020ab4abf1af",
    ),
    (
        "NuvotonTPMRootCA2210",
        "fc61abbc18100f460205ebe09d8c3e6995ac2be2234344a7facb62e15f9a7584",
    ),
    (
        "NuvotonTPMRootCA2211",
        "2bbc5db224b8f28a6d2cf336d4da7ab21c8c490e3d60ef497801dc0b6ac00227",
    ),
];

/// Whether `anchor`'s file is the one [`PINNED`] holds for its name.
fn pinned(anchor: &Anchor) -> bool {
    PINNED.iter().any(|(name, sha256)| {
        *name == anchor.name && adkos_crypto::sha256(anchor.der).to_vec() == hex(sha256)
    })
}

/// Every anchor is tied to a pinned file: a self-signed one is itself
/// pinned and verifies under its own key; any other is issued by one of
/// [`ROOTS`], each pinned above, and verifies under it, P-521 roots
/// included. No anchor passes on a name alone.
#[test]
#[cfg_attr(miri, ignore = "sixty signature checks take many minutes under Miri")]
fn every_anchor_is_tied_to_a_pinned_root() {
    let roots: Vec<_> = ROOTS.iter().map(|(der, _)| parse(der).unwrap()).collect();
    let mut self_signed = 0;
    for anchor in ANCHORS {
        let certificate = parse(anchor.der).unwrap();
        if same_name(certificate.subject, certificate.issuer) {
            assert!(pinned(anchor), "self-signed {} not pinned", anchor.name);
            assert!(signed_by(&certificate, certificate.key), "{}", anchor.name);
            self_signed += 1;
            continue;
        }
        let root = roots
            .iter()
            .find(|root| same_name(root.subject, certificate.issuer))
            .unwrap_or_else(|| panic!("no pinned root for {}", anchor.name));
        assert!(signed_by(&certificate, root.key), "{}", anchor.name);
    }
    assert_eq!(self_signed, PINNED.len(), "a pin no anchor uses");
}

/// Every root verifies under its issuer's key, its own but for STM's, which
/// another root signs; P-521 roots included.
#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn every_root_verifies_under_its_issuer() {
    let roots: Vec<_> = ROOTS.iter().map(|(der, _)| parse(der).unwrap()).collect();
    for root in &roots {
        let issuer = roots
            .iter()
            .find(|issuer| same_name(issuer.subject, root.issuer))
            .unwrap();
        assert!(signed_by(root, issuer.key));
    }
    let p521 = |root: &&Certificate<'_>| matches!(root.key, PublicKey::P521(_));
    assert_eq!(roots.iter().filter(p521).count(), 3);
    assert!(!same_name(roots[2].subject, roots[2].issuer), "STM's root");
}

/// A real vendor-signed P-256 key: Nuvoton's legacy root 1110 is a
/// self-signed P-256 certificate named in one unsorted multi-valued set, the
/// same shape as the EK certificates it signs, so it goes through the check
/// as a leaf of itself.
#[test]
#[cfg_attr(miri, ignore = "signature checks take many minutes under Miri")]
fn a_vendor_signed_p256_certificate_goes_through_the_check() {
    let der: &[u8] = include_bytes!("../../anchors/nuvoton/root-ca-1110.der");
    let PublicKey::P256(own) = parse(der).unwrap().key else {
        panic!("not P-256");
    };
    assert_eq!(
        check(der, own),
        Verdict::Genuine("Nuvoton TPM Root CA 1110")
    );
    let mut other = *own;
    other[0] ^= 1;
    assert_eq!(check(der, &other), Verdict::Forged(Forged::OtherKey));
    let mut changed = der.to_vec();
    flip_signature(&mut changed);
    assert_eq!(check(&changed, own), Verdict::Forged(Forged::BadSignature));
    let without: Vec<_> = ANCHORS
        .iter()
        .copied()
        .filter(|anchor| anchor.name != "Nuvoton TPM Root CA 1110")
        .collect();
    assert_eq!(
        check_against(der, own, &without),
        Verdict::Unknown(Unknown::UnknownIssuer)
    );
}

#[test]
fn the_certificate_index_is_read_publicly_then_in_chunks() {
    assert_eq!(
        read_certificate_public(),
        hex("80010000000e0000016901c0000a")
    );
    assert_eq!(
        read_certificate(EK_CERTIFICATE, (512, 512)),
        hex("8002000000230000014e01c0000a01c0000a0000000940000009000000000002000200")
    );
    let reads: Vec<_> = chunks(1100).collect();
    assert_eq!(reads, [(0, 512), (512, 512), (1024, 76)]);
    assert_eq!(chunks(0).count(), 0);
    assert_eq!(chunks(512).collect::<Vec<_>>(), [(0, 512)]);
}

/// An answer to `TPM2_NV_ReadPublic` of the certificate index with
/// `attributes` and a size of 0x0321.
fn nv_public(index: u32, attributes: u32) -> Vec<u8> {
    let public = [
        &index.to_be_bytes()[..],
        &[0x00, 0x0b],
        &attributes.to_be_bytes(),
        &[0x00, 0x00, 0x03, 0x21],
    ]
    .concat();
    let name = [0x00, 0x02, 0xaa, 0xbb];
    let len = u16::try_from(public.len()).unwrap().to_be_bytes();
    let body = [&len[..], &public, &name].concat();
    let size = u32::try_from(body.len() + 10).unwrap().to_be_bytes();
    [&[0x80, 0x01][..], &size, &[0, 0, 0, 0], &body].concat()
}

#[test]
fn the_index_is_read_with_its_own_auth_value_when_it_allows() {
    let profile = 0x620c_2002 | AUTH_READ | OWNER_READ;
    assert_eq!(
        stored_certificate(&nv_public(EK_CERTIFICATE, profile)),
        Ok(Stored {
            size: 0x0321,
            reader: EK_CERTIFICATE
        })
    );
    assert_eq!(
        stored_certificate(&nv_public(EK_CERTIFICATE, OWNER_READ)),
        Ok(Stored {
            size: 0x0321,
            reader: OWNER
        })
    );
    assert_eq!(
        stored_certificate(&nv_public(EK_CERTIFICATE, 0)),
        Err(MALFORMED)
    );
    assert_eq!(
        stored_certificate(&nv_public(0x01c0_0002, profile)),
        Err(MALFORMED)
    );
}

fn nv_read_answer(data: &[u8]) -> Vec<u8> {
    let parameters = [&u16::try_from(data.len()).unwrap().to_be_bytes()[..], data].concat();
    let parameter_size = u32::try_from(parameters.len()).unwrap().to_be_bytes();
    let session = [0x00, 0x00, 0x01, 0x00, 0x00];
    let body = [&parameter_size[..], &parameters, &session].concat();
    let size = u32::try_from(body.len() + 10).unwrap().to_be_bytes();
    [&[0x80, 0x02][..], &size, &[0, 0, 0, 0], &body].concat()
}

#[test]
fn a_chunk_is_exactly_the_bytes_asked_for() {
    let data = [7; 76];
    let answer = nv_read_answer(&data);
    assert_eq!(certificate_chunk(&answer, 76), Ok(&data[..]));
    assert_eq!(certificate_chunk(&answer, 77), Err(MALFORMED));
    let mut without_sessions = answer.clone();
    without_sessions[1] = 0x01;
    assert_eq!(certificate_chunk(&without_sessions, 76), Err(MALFORMED));
    assert_eq!(
        certificate_chunk(&answer[..answer.len() - 1], 76),
        Err(MALFORMED)
    );
}
