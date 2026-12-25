//! The manufacturers' CA certificates, one line per file under
//! `libs/tpm/manufacturers/`. A test checks each folder holds exactly the
//! files listed here.
//!
//! Attack: `fuzz ek_chain`

/// The certificates named, as `.bin` files of `folder`, and their names.
/// The anchors end with the boot scenarios' test CA, whose key
/// `cargo xtask` publishes, in a build with the `test-manufacturer` feature
/// alone: images that ship are built without it.
macro_rules! certificates {
    ("anchors": $($name:literal,)*) => {
        Certificates {
            ders: &[
                $(include_bytes!(concat!("../../manufacturers/anchors/", $name, ".bin")),)*
                #[cfg(feature = "test-manufacturer")]
                include_bytes!("../../manufacturers/scenarios/ek-ca.bin"),
            ],
            names: &[$($name),*],
        }
    };
    ($folder:literal: $($name:literal,)*) => {
        Certificates {
            ders: &[$(include_bytes!(concat!("../../manufacturers/", $folder, "/", $name, ".bin"))),*],
            names: &[$($name),*],
        }
    };
}

/// The certificates of one folder, in DER, and their file names without
/// `.bin`, in the same order.
struct Certificates {
    ders: &'static [&'static [u8]],
    names: &'static [&'static str],
}

const ANCHORS_LIST: Certificates = certificates!("anchors":
    "infineon-optiga-ecc-root-ca",
    "infineon-optiga-ecc-root-ca-2",
    "infineon-optiga-ecc-root-ca-3",
    "infineon-optiga-rsa-root-ca",
    "infineon-optiga-rsa-root-ca-2",
    "infineon-optiga-rsa-root-ca-3",
    "intel-ondie-root-ca",
    "nuvoton-npct-ecc521-root-ca",
    "nuvoton-tpm-root-ca-1110",
    "nuvoton-tpm-root-ca-1111",
    "nuvoton-tpm-root-ca-1210",
    "nuvoton-tpm-root-ca-2110",
    "nuvoton-tpm-root-ca-2111",
    "nuvoton-tpm-root-ca-2112",
    "nuvoton-tpm-root-ca-2210",
    "nuvoton-tpm-root-ca-2211",
    "st-stsafe-ecc-root-02",
    "st-stsafe-rsa-root-02",
    "st-tpm-ecc-root-01",
    "st-tpm-root",
);
pub const ANCHORS: &[&[u8]] = ANCHORS_LIST.ders;
pub const ANCHORS_NAMES: &[&str] = ANCHORS_LIST.names;

/// The anchors of TPMs built into the processor, each also in [`ANCHORS`].
pub const PROCESSOR_ANCHORS: &[&[u8]] = &[
    include_bytes!("../../manufacturers/anchors/intel-ondie-root-ca.bin"),
    #[cfg(feature = "test-manufacturer")]
    include_bytes!("../../manufacturers/scenarios/ek-ca.bin"),
];

const INTERMEDIATES_LIST: Certificates = certificates!("intermediates":
    "infineon-optiga-ecc-mfr-ca-003",
    "infineon-optiga-ecc-mfr-ca-007",
    "infineon-optiga-ecc-mfr-ca-009",
    "infineon-optiga-ecc-mfr-ca-010",
    "infineon-optiga-ecc-mfr-ca-011",
    "infineon-optiga-ecc-mfr-ca-016",
    "infineon-optiga-ecc-mfr-ca-017",
    "infineon-optiga-ecc-mfr-ca-018",
    "infineon-optiga-ecc-mfr-ca-019",
    "infineon-optiga-ecc-mfr-ca-020",
    "infineon-optiga-ecc-mfr-ca-021",
    "infineon-optiga-ecc-mfr-ca-022",
    "infineon-optiga-ecc-mfr-ca-029",
    "infineon-optiga-ecc-mfr-ca-034",
    "infineon-optiga-ecc-mfr-ca-035",
    "infineon-optiga-ecc-mfr-ca-036",
    "infineon-optiga-ecc-mfr-ca-039",
    "infineon-optiga-ecc-mfr-ca-040",
    "infineon-optiga-ecc-mfr-ca-041",
    "infineon-optiga-ecc-mfr-ca-042",
    "infineon-optiga-ecc-mfr-ca-052",
    "infineon-optiga-ecc-mfr-ca-054",
    "infineon-optiga-ecc-mfr-ca-055",
    "infineon-optiga-ecc-mfr-ca-056",
    "infineon-optiga-ecc-mfr-ca-059",
    "infineon-optiga-ecc-mfr-ca-061",
    "infineon-optiga-ecc-mfr-ca-062",
    "infineon-optiga-ecc-mfr-ca-064",
    "infineon-optiga-ecc-mfr-ca-065",
    "infineon-optiga-ecc-mfr-ca-066",
    "infineon-optiga-ecc-mfr-ca-069",
    "infineon-optiga-ecc-mfr-ca-070",
    "infineon-optiga-ecc-mfr-ca-071",
    "infineon-optiga-ecc-mfr-ca-074",
    "infineon-optiga-ecc-mfr-ca-075",
    "infineon-optiga-ecc-mfr-ca-077",
    "infineon-optiga-ecc-mfr-ca-078",
    "infineon-optiga-ecc-mfr-ca-079",
    "infineon-optiga-ecc-mfr-ca-080",
    "infineon-optiga-ecc-mfr-ca-081",
    "infineon-optiga-ecc-mfr-ca-084",
    "infineon-optiga-ecc-mfr-ca-085",
    "infineon-optiga-ecc-mfr-ca-086",
    "infineon-optiga-ecc-mfr-ca-087",
    "infineon-optiga-rsa-mfr-ca-003",
    "infineon-optiga-rsa-mfr-ca-007",
    "infineon-optiga-rsa-mfr-ca-009",
    "infineon-optiga-rsa-mfr-ca-010",
    "infineon-optiga-rsa-mfr-ca-011",
    "infineon-optiga-rsa-mfr-ca-016",
    "infineon-optiga-rsa-mfr-ca-017",
    "infineon-optiga-rsa-mfr-ca-018",
    "infineon-optiga-rsa-mfr-ca-019",
    "infineon-optiga-rsa-mfr-ca-020",
    "infineon-optiga-rsa-mfr-ca-021",
    "infineon-optiga-rsa-mfr-ca-022",
    "infineon-optiga-rsa-mfr-ca-029",
    "infineon-optiga-rsa-mfr-ca-034",
    "infineon-optiga-rsa-mfr-ca-035",
    "infineon-optiga-rsa-mfr-ca-036",
    "infineon-optiga-rsa-mfr-ca-039",
    "infineon-optiga-rsa-mfr-ca-040",
    "infineon-optiga-rsa-mfr-ca-041",
    "infineon-optiga-rsa-mfr-ca-042",
    "infineon-optiga-rsa-mfr-ca-052",
    "infineon-optiga-rsa-mfr-ca-054",
    "infineon-optiga-rsa-mfr-ca-055",
    "infineon-optiga-rsa-mfr-ca-056",
    "infineon-optiga-rsa-mfr-ca-059",
    "infineon-optiga-rsa-mfr-ca-061",
    "infineon-optiga-rsa-mfr-ca-062",
    "infineon-optiga-rsa-mfr-ca-064",
    "infineon-optiga-rsa-mfr-ca-065",
    "infineon-optiga-rsa-mfr-ca-066",
    "infineon-optiga-rsa-mfr-ca-069",
    "infineon-optiga-rsa-mfr-ca-070",
    "infineon-optiga-rsa-mfr-ca-071",
    "infineon-optiga-rsa-mfr-ca-074",
    "infineon-optiga-rsa-mfr-ca-075",
    "infineon-optiga-rsa-mfr-ca-077",
    "infineon-optiga-rsa-mfr-ca-078",
    "infineon-optiga-rsa-mfr-ca-079",
    "infineon-optiga-rsa-mfr-ca-080",
    "infineon-optiga-rsa-mfr-ca-081",
    "infineon-optiga-rsa-mfr-ca-084",
    "infineon-optiga-rsa-mfr-ca-085",
    "infineon-optiga-rsa-mfr-ca-086",
    "infineon-optiga-rsa-mfr-ca-087",
    "nuvoton-npct-ecc384-leaf-ca-012110",
    "nuvoton-npct-ecc384-leaf-ca-012111",
    "nuvoton-npct-ecc384-leaf-ca-022110",
    "nuvoton-npct-ecc384-leaf-ca-022111",
    "st-tpm-ecc-intermediate-ca-01",
    "st-tpm-ecc-intermediate-ca-02",
    "st-tpm-ecc-intermediate-ca-03",
    "st-tpm-ecc384-intermediate-ca-01",
    "st-tpm-ecc384-intermediate-ca-02",
    "st-tpm-ecc384-intermediate-ca-03",
    "st-tpm-ek-intermediate-ca-01",
    "st-tpm-ek-intermediate-ca-02",
    "st-tpm-ek-intermediate-ca-03",
    "st-tpm-ek-intermediate-ca-04",
    "st-tpm-ek-intermediate-ca-05",
    "st-tpm-ek-intermediate-ca-06",
    "st-tpm-ek-intermediate-ca-07",
    "stsafe-tpm-ecc-intermediate-ca-10",
    "stsafe-tpm-ecc-intermediate-ca-11",
    "stsafe-tpm-ecc-intermediate-ca-20",
    "stsafe-tpm-ecc-intermediate-ca-21",
    "stsafe-tpm-rsa-intermediate-ca-10",
    "stsafe-tpm-rsa-intermediate-ca-11",
    "stsafe-tpm-rsa-intermediate-ca-20",
    "stsafe-tpm-rsa-intermediate-ca-21",
);
pub const INTERMEDIATES: &[&[u8]] = INTERMEDIATES_LIST.ders;
pub const INTERMEDIATES_NAMES: &[&str] = INTERMEDIATES_LIST.names;

#[cfg(test)]
const ISSUERS_LIST: Certificates = certificates!("issuers":
    "st-globalsign-tpm-ecc-root",
    "st-globalsign-tpm-root",
);
#[cfg(test)]
pub const ISSUERS: &[&[u8]] = ISSUERS_LIST.ders;
#[cfg(test)]
pub const ISSUERS_NAMES: &[&str] = ISSUERS_LIST.names;
