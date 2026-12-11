//! The CA certificates whose keys sign EK certificates, by vendor: the
//! CAs that sign the leaves themselves, each with a P-256, P-384 or P-521
//! key. Where each comes from is in `libs/tpm/anchors/README.md`.

use super::Anchor;

macro_rules! anchor {
    ($name:literal, $file:literal) => {
        Anchor {
            name: $name,
            der: include_bytes!(concat!("../../anchors/", $file)),
        }
    };
}

/// Every anchor [`super::check`] knows.
pub static ANCHORS: &[Anchor] = &[
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 000",
        "infineon/ecc-manufacturing-ca-000.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 001",
        "infineon/ecc-manufacturing-ca-001.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 002",
        "infineon/ecc-manufacturing-ca-002.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 003",
        "infineon/ecc-manufacturing-ca-003.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 004",
        "infineon/ecc-manufacturing-ca-004.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 005",
        "infineon/ecc-manufacturing-ca-005.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 006",
        "infineon/ecc-manufacturing-ca-006.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 007",
        "infineon/ecc-manufacturing-ca-007.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 008",
        "infineon/ecc-manufacturing-ca-008.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 009",
        "infineon/ecc-manufacturing-ca-009.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 010",
        "infineon/ecc-manufacturing-ca-010.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 011",
        "infineon/ecc-manufacturing-ca-011.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 012",
        "infineon/ecc-manufacturing-ca-012.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 013",
        "infineon/ecc-manufacturing-ca-013.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 016",
        "infineon/ecc-manufacturing-ca-016.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 017",
        "infineon/ecc-manufacturing-ca-017.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 018",
        "infineon/ecc-manufacturing-ca-018.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 019",
        "infineon/ecc-manufacturing-ca-019.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 020",
        "infineon/ecc-manufacturing-ca-020.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 021",
        "infineon/ecc-manufacturing-ca-021.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 022",
        "infineon/ecc-manufacturing-ca-022.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 023",
        "infineon/ecc-manufacturing-ca-023.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 024",
        "infineon/ecc-manufacturing-ca-024.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 025",
        "infineon/ecc-manufacturing-ca-025.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 026",
        "infineon/ecc-manufacturing-ca-026.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 029",
        "infineon/ecc-manufacturing-ca-029.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 030",
        "infineon/ecc-manufacturing-ca-030.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 033",
        "infineon/ecc-manufacturing-ca-033.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 034",
        "infineon/ecc-manufacturing-ca-034.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 035",
        "infineon/ecc-manufacturing-ca-035.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) ECC Manufacturing CA 036",
        "infineon/ecc-manufacturing-ca-036.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 037",
        "infineon/tpm20-ecc-ca-037.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 038",
        "infineon/tpm20-ecc-ca-038.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 039",
        "infineon/tpm20-ecc-ca-039.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 040",
        "infineon/tpm20-ecc-ca-040.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 041",
        "infineon/tpm20-ecc-ca-041.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 042",
        "infineon/tpm20-ecc-ca-042.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 052",
        "infineon/tpm20-ecc-ca-052.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 054",
        "infineon/tpm20-ecc-ca-054.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 055",
        "infineon/tpm20-ecc-ca-055.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 056",
        "infineon/tpm20-ecc-ca-056.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 059",
        "infineon/tpm20-ecc-ca-059.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 061",
        "infineon/tpm20-ecc-ca-061.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 062",
        "infineon/tpm20-ecc-ca-062.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 064",
        "infineon/tpm20-ecc-ca-064.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 065",
        "infineon/tpm20-ecc-ca-065.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 066",
        "infineon/tpm20-ecc-ca-066.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 069",
        "infineon/tpm20-ecc-ca-069.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 070",
        "infineon/tpm20-ecc-ca-070.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 071",
        "infineon/tpm20-ecc-ca-071.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 074",
        "infineon/tpm20-ecc-ca-074.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 075",
        "infineon/tpm20-ecc-ca-075.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 077",
        "infineon/tpm20-ecc-ca-077.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 078",
        "infineon/tpm20-ecc-ca-078.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 079",
        "infineon/tpm20-ecc-ca-079.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 080",
        "infineon/tpm20-ecc-ca-080.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 081",
        "infineon/tpm20-ecc-ca-081.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 084",
        "infineon/tpm20-ecc-ca-084.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 085",
        "infineon/tpm20-ecc-ca-085.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 086",
        "infineon/tpm20-ecc-ca-086.der"
    ),
    anchor!(
        "Infineon OPTIGA(TM) TPM 2.0 ECC CA 087",
        "infineon/tpm20-ecc-ca-087.der"
    ),
    anchor!(
        "STM TPM ECC Intermediate CA 01",
        "stmicro/ecc-intermediate-ca-01.der"
    ),
    anchor!(
        "STM TPM ECC Intermediate CA 02",
        "stmicro/ecc-intermediate-ca-02.der"
    ),
    anchor!(
        "STM TPM ECC Intermediate CA 03",
        "stmicro/ecc-intermediate-ca-03.der"
    ),
    anchor!(
        "STM TPM ECC384 Intermediate CA 01",
        "stmicro/ecc384-intermediate-ca-01.der"
    ),
    anchor!(
        "STM TPM ECC384 Intermediate CA 02",
        "stmicro/ecc384-intermediate-ca-02.der"
    ),
    anchor!(
        "STM TPM ECC384 Intermediate CA 03 for CISCO",
        "stmicro/ecc384-intermediate-ca-03-cisco.der"
    ),
    anchor!(
        "STSAFE TPM ECC Intermediate CA 10",
        "stmicro/stsafe-ecc-intermediate-ca-10.der"
    ),
    anchor!(
        "STSAFE TPM ECC Intermediate CA 11",
        "stmicro/stsafe-ecc-intermediate-ca-11.der"
    ),
    anchor!(
        "STSAFE TPM ECC Intermediate CA 20",
        "stmicro/stsafe-ecc-intermediate-ca-20.der"
    ),
    anchor!(
        "STSAFE TPM ECC Intermediate CA 21",
        "stmicro/stsafe-ecc-intermediate-ca-21.der"
    ),
    anchor!(
        "NPCTxxx ECC384 LeafCA 012110",
        "nuvoton/ecc384-leafca-012110.der"
    ),
    anchor!(
        "NPCTxxx ECC384 LeafCA 012111",
        "nuvoton/ecc384-leafca-012111.der"
    ),
    anchor!(
        "NPCTxxx ECC384 LeafCA 022110",
        "nuvoton/ecc384-leafca-022110.der"
    ),
    anchor!(
        "NPCTxxx ECC384 LeafCA 022111",
        "nuvoton/ecc384-leafca-022111.der"
    ),
    anchor!("Nuvoton TPM Root CA 1110", "nuvoton/root-ca-1110.der"),
    anchor!("Nuvoton TPM Root CA 1111", "nuvoton/root-ca-1111.der"),
    anchor!("NuvotonTPMRootCA1210", "nuvoton/root-ca-1210.der"),
    anchor!("Nuvoton TPM Root CA 2111", "nuvoton/root-ca-2111.der"),
    anchor!("Nuvoton TPM Root CA 2112", "nuvoton/root-ca-2112.der"),
    anchor!("NuvotonTPMRootCA2210", "nuvoton/root-ca-2210.der"),
    anchor!("NuvotonTPMRootCA2211", "nuvoton/root-ca-2211.der"),
];
