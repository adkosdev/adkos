# EK certificate anchors

The CA certificates whose keys sign TPM endorsement key (EK) certificates,
compiled into `adkos-tpm` (`libs/tpm/src/certificate/anchors.rs`) for the
check described in [TPM hardening](../../../docs/tpm.md#the-tpm-bus). Each is
the CA that signs EK certificates itself, with a P-256, P-384 or P-521 key;
a chain through a CA that is not here comes out `Unknown`. `roots/` holds the vendor
roots above them, used only by the unit test that checks every anchor's
signature, and never compiled into an image.

Every file is a vendor's published DER certificate, unmodified, from the URL
its vendor gives. They were taken from two public collections of those
files, which record each URL and SHA-256: the mirror bundles of
[tpm-ca-certificates](https://github.com/loicsikidi/tpm-ca-certificates)
and the `tpm-ek-anchors` directory of
[irlume](https://github.com/archledger/irlume); `keylime/tpm_cert_store`
holds a subset. Each signature was checked with OpenSSL against its root when
imported, and is checked again by the unit tests below.

- **Infineon** (61): `infineon/ecc-manufacturing-ca-NNN.der` (OPTIGA(TM) ECC
  Manufacturing CA 000 to 036, P-256) and `infineon/tpm20-ecc-ca-NNN.der`
  (OPTIGA(TM) TPM 2.0 ECC CA, P-256, P-384 and, under ECC Root CA 2, P-521), from
  `https://pki.infineon.com/OptigaEccMfrCANNN/OptigaEccMfrCANNN.crt`, under
  `roots/infineon-ecc-root-ca.der` (OPTIGA(TM) ECC Root CA, P-384,
  `https://pki.infineon.com/OptigaEccRootCA/OptigaEccRootCA.crt`); and the
  OPTIGA(TM) TPM 2.0 ECC CAs on P-521 (052, 054, 056, 059, 061, 062, 064,
  065, 066, 069, 070, 071, 079, 080 and 081, the same URLs) under
  `roots/infineon-ecc-root-ca-2.der` (OPTIGA(TM) ECC Root CA 2, P-521,
  `https://pki.infineon.com/OptigaEccRootCA2/OptigaEccRootCA2.crt`), which
  sign EK certificates with ECDSA on SHA-512. Where a CA was re-issued under
  the same key (034 and 042, in 2023), the current certificate is here. The
  CAs under ECC Root CA 3 (053, 060, 067, 068, 072, 073, 082 and 083) are
  left out: only irlume records them and their root, and tpm-ca-certificates
  does not, so no second source confirms their fingerprints.
- **STMicroelectronics** (10): `stmicro/ecc-intermediate-ca-0N.der` (STM TPM
  ECC Intermediate CA 01 to 03, P-256),
  `stmicro/ecc384-intermediate-ca-0N.der` (STM TPM ECC384 Intermediate CA 01
  to 03, P-384), from `https://secure.globalsign.com/stmtpmeccint0N.crt` and
  `stmtpmecc384int0N.crt`, under `roots/stm-tpm-ecc-root-ca-01.der`
  (`https://secure.globalsign.com/stmtpmeccroot01.crt`, P-384), itself under
  `roots/globalsign-tpm-ecc-root-ca.der`
  (`https://secure.globalsign.com/cacert/tpmeccroot.crt`, P-384); and
  `stmicro/stsafe-ecc-intermediate-ca-NN.der` (STSAFE TPM ECC Intermediate CA
  10, 11, 20 and 21, P-384, `https://sw-center.st.com/STSAFE/stsafetpmeccintNN.crt`),
  under `roots/stsafe-ecc-root-ca-02.der` (P-521,
  `https://sw-center.st.com/STSAFE/STSAFEEccRootCA02.crt`). ST lists them in
  its technical note TN1330. Four of the 2018 intermediates name their root
  in `UTF8String` where the root's own subject is in `PrintableString`, which
  the check's name comparison allows.
- **Nuvoton** (11): `nuvoton/root-ca-NNNN.der`, the self-signed roots that
  sign EK certificates directly (Nuvoton TPM Root CA 1110, 1111, 2111 and
  2112 on P-256; NuvotonTPMRootCA 1210, 2210 and 2211 on P-384), and
  `nuvoton/ecc384-leafca-NNNNNN.der` (NPCTxxx ECC384 LeafCA 012110, 012111,
  022110 and 022111, P-384) under `roots/nuvoton-ecc521-rootca.der` (P-521),
  from `https://www.nuvoton.com/security/NTC-TPM-EK-Cert/`, as listed with
  their SHA-1 thumbprints in Nuvoton's "TPM EK Certificate Chain" document,
  revision 2.2. Nuvoton TPM Root CA 0100, found only in `keylime`, is left
  out, having no vendor source. Nuvoton TPM Root CA 2110 is left out too:
  its fingerprint could not be confirmed by any source other than the
  collection it came from (tpm-ca-certificates does not list it, and
  Nuvoton's own document could not be reached), so an EK certificate it
  signs comes out `Unknown`.

The unit test `every_anchor_is_tied_to_a_pinned_root` ties every anchor to
a pinned file, and none by name alone. The roots' SHA-256 are pinned in its
`ROOTS` table, and every anchor under a root must verify under it, P-521
roots included (Infineon's ECC Root CA 2, Nuvoton's ECC521 root and ST's
STSAFE ECC Root CA 02, which sign with SHA-512 or SHA-384);
`every_root_verifies_under_its_issuer` checks each root's own signature.
Nuvoton's self-signed roots, which no other root signs, have their own
SHA-256 pinned in its `PINNED` table. Every pin matches the fingerprint
tpm-ca-certificates records for the file (`.tpm-roots.yaml`,
`.tpm-intermediates.yaml`; SHA-1 for Nuvoton's, which is what Nuvoton
publishes).
