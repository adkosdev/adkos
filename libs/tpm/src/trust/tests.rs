use super::*;
use crate::certificate::{Forged, Unknown};

const GENUINE: Verdict = Verdict::Genuine("CA");
const UNKNOWN: [Verdict; 4] = [
    Verdict::Unknown(Unknown::NoCertificate),
    Verdict::Unknown(Unknown::Malformed),
    Verdict::Unknown(Unknown::UnsupportedAlgorithm),
    Verdict::Unknown(Unknown::UnknownIssuer),
];
const FORGED: [Verdict; 3] = [
    Verdict::Forged(Forged::BadSignature),
    Verdict::Forged(Forged::OtherKey),
    Verdict::Forged(Forged::NotP256),
];
const INTERFACES: [Interface; 2] = [Interface::Discrete, Interface::Firmware];
const CHOICES: [Choice; 3] = [Choice::Unasked, Choice::Without, Choice::Unverified];

const fn checked(verdict: Verdict, proved: bool) -> Evidence {
    Evidence::Checked { verdict, proved }
}

#[test]
fn a_genuine_tpm_that_activates_the_credential_seals_on_any_interface() {
    for interface in INTERFACES {
        for choice in CHOICES {
            assert_eq!(
                decide(interface, checked(GENUINE, true), choice),
                Action::Seal
            );
        }
    }
}

#[test]
fn a_forged_certificate_or_a_failed_proof_is_refused_whatever_the_owner_chose() {
    let refused = FORGED
        .iter()
        .flat_map(|&verdict| [checked(verdict, true), checked(verdict, false)])
        .chain(
            UNKNOWN
                .iter()
                .chain([&GENUINE])
                .map(|&verdict| checked(verdict, false)),
        );
    for evidence in refused {
        for interface in INTERFACES {
            for choice in CHOICES {
                assert_eq!(decide(interface, evidence, choice), Action::Refuse);
            }
        }
    }
}

#[test]
fn an_unverified_discrete_tpm_is_used_only_once_the_owner_confirms() {
    let unverified = UNKNOWN
        .iter()
        .map(|&verdict| checked(verdict, true))
        .chain([Evidence::NoEndorsementKey]);
    for evidence in unverified {
        let decided = |choice| decide(Interface::Discrete, evidence, choice);
        assert_eq!(decided(Choice::Unasked), Action::Ask);
        assert_eq!(decided(Choice::Without), Action::WithoutTpm);
        assert_eq!(decided(Choice::Unverified), Action::SealUnverified);
    }
}

#[test]
fn a_firmware_tpm_keeps_sealing_unverified_and_warns_only_without_an_endorsement_key() {
    for choice in CHOICES {
        for verdict in UNKNOWN {
            assert_eq!(
                decide(Interface::Firmware, checked(verdict, true), choice),
                Action::Seal
            );
        }
        assert_eq!(
            decide(Interface::Firmware, Evidence::NoEndorsementKey, choice),
            Action::SealWarned
        );
    }
}

#[test]
fn the_reason_names_a_failed_proof_unless_the_certificate_is_forged() {
    assert_eq!(Evidence::NoEndorsementKey.reason(), "no endorsement key");
    assert_eq!(
        checked(UNKNOWN[3], true).reason(),
        "issuer not among the anchors"
    );
    assert_eq!(
        checked(UNKNOWN[3], false).reason(),
        "credential not activated"
    );
    assert_eq!(checked(FORGED[0], false).reason(), "bad signature");
    assert_eq!(checked(GENUINE, true).reason(), "genuine");
}
