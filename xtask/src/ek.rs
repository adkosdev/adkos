//! The test manufacturer of the boot scenarios' TPMs: a P-256 CA whose key
//! the build host keeps, which a scenario build of `users` trusts (the
//! `scenarios` feature), and the certificate it gives each new TPM's
//! endorsement key, written where a manufacturer writes it. Images that
//! ship neither trust this CA nor know its key.

use std::fs;
use std::path::{Path, PathBuf};

use adkos_tpm::{certificate, endorsement};

use crate::{Result, build, qemu};

/// `TPM_ST_SESSIONS`, `TPM_RH_PLATFORM`, `TPM_RS_PW` and `TPM_ALG_SHA256`.
const SESSIONS: u16 = 0x8002;
const PLATFORM: u32 = 0x4000_000c;
const PASSWORD: u32 = 0x4000_0009;
const SHA256: u16 = 0x000b;
const NV_DEFINE_SPACE: u32 = 0x0000_012a;
const NV_WRITE: u32 = 0x0000_0137;
/// The attributes manufacturers give an EK certificate's index: written by
/// the platform, read by it, the owner or anyone with its empty auth value,
/// outside the dictionary attack count, and created by the platform, so
/// clearing the TPM keeps it (`TPMA_NV_PPWRITE`, `PPREAD`, `OWNERREAD`,
/// `AUTHREAD`, `NO_DA` and `PLATFORMCREATE`).
const INDEX_ATTRIBUTES: u32 = 1 | 1 << 16 | 1 << 17 | 1 << 18 | 1 << 25 | 1 << 30;
/// The most bytes one `TPM2_NV_Write` carries; swtpm takes 1024.
const WRITE_PIECE: usize = 512;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const BOOLEAN_TRUE: [u8; 3] = [0x01, 0x01, 0xff];
const ECDSA_SHA256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const EC_PUBLIC_KEY: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];
const BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1d, 0x13];
const KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x0f];
const SUBJECT_ALT_NAME: [u8; 3] = [0x55, 0x1d, 0x11];
const EXTENDED_KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x25];
const TPM_MANUFACTURER: [u8; 5] = [0x67, 0x81, 0x05, 0x02, 0x01];
const TPM_MODEL: [u8; 5] = [0x67, 0x81, 0x05, 0x02, 0x02];
const TPM_VERSION: [u8; 5] = [0x67, 0x81, 0x05, 0x02, 0x03];
const EK_CERTIFICATE: [u8; 5] = [0x67, 0x81, 0x05, 0x08, 0x01];
/// `keyCertSign` and `cRLSign`, and `keyAgreement`, as BIT STRINGs.
const CA_USAGE: [u8; 4] = [BIT_STRING, 0x02, 0x01, 0x06];
const EK_USAGE: [u8; 4] = [BIT_STRING, 0x02, 0x03, 0x08];
const CA_NAME: &str = "adkos scenarios EK CA";

/// Writes the test CA's certificate under the target directory, unless one
/// for its key is there already, so `users` is not built again, and
/// answers its path, for `ADKOS_TEST_EK_CA`.
pub fn test_ca_file() -> Result<PathBuf> {
    let seed = build::test_ek_ca_seed()?;
    let path = build::target_directory().join("keys").join("ek-ca.der");
    let public = public_key(&seed)?;
    let kept = fs::read(&path).is_ok_and(|old| old.windows(64).any(|bytes| bytes == public));
    if kept {
        return Ok(path);
    }
    let tbs = sequence(&[
        &version_and_serial(1)?,
        &algorithm()?,
        &name()?,
        &validity()?,
        &name()?,
        &key_info(&public)?,
        &extensions(&[
            &extension(&BASIC_CONSTRAINTS, true, &sequence(&[&BOOLEAN_TRUE])?)?,
            &extension(&KEY_USAGE, true, &CA_USAGE)?,
        ])?,
    ])?;
    fs::write(&path, signed(&seed, &tbs)?)?;
    Ok(path)
}

/// Certifies the endorsement key of the TPM a machine booting `esp` keeps,
/// as a manufacturer would: the L-2 key `users` checks, at its index.
pub fn certify_tpm(esp: &Path) -> Result {
    let answer = qemu::tpm_command(esp, &endorsement::endorsement_key())?;
    let key = endorsement::endorsement_primary(&answer)
        .map_err(|code| format!("no endorsement key: {code:#x}"))?;
    let der = ek_certificate(&key.point)?;
    let size = u16::try_from(der.len())?;
    let mut public = Vec::new();
    public.extend_from_slice(&certificate::INDEX.to_be_bytes());
    public.extend_from_slice(&SHA256.to_be_bytes());
    public.extend_from_slice(&INDEX_ATTRIBUTES.to_be_bytes());
    public.extend_from_slice(&[0, 0]);
    public.extend_from_slice(&size.to_be_bytes());
    let mut define = vec![0, 0];
    define.extend_from_slice(&sized(&public)?);
    done(esp, &command(NV_DEFINE_SPACE, &[PLATFORM], &define)?)?;
    for (index, piece) in der.chunks(WRITE_PIECE).enumerate() {
        let offset = u16::try_from(index.saturating_mul(WRITE_PIECE))?;
        let mut write = sized(piece)?;
        write.extend_from_slice(&offset.to_be_bytes());
        done(
            esp,
            &command(NV_WRITE, &[PLATFORM, certificate::INDEX], &write)?,
        )?;
    }
    Ok(())
}

/// The test CA's certificate for the EK `point` (`x || y`), as the TCG EK
/// profile has it: no subject, the TPM's maker in its `subjectAltName`, and
/// the EK certificate's purpose.
fn ek_certificate(point: &[u8; 64]) -> Result<Vec<u8>> {
    let seed = build::test_ek_ca_seed()?;
    let maker = sequence(&[
        &attribute(&TPM_MANUFACTURER, "id:41444B53")?,
        &attribute(&TPM_MODEL, "scenario TPM")?,
        &attribute(&TPM_VERSION, "id:00000001")?,
    ])?;
    let alt_name = sequence(&[&der(0xa4, &maker)?])?;
    let purposes = sequence(&[&der(OID, &EK_CERTIFICATE)?])?;
    let tbs = sequence(&[
        &version_and_serial(2)?,
        &algorithm()?,
        &name()?,
        &validity()?,
        &sequence(&[])?,
        &key_info(point)?,
        &extensions(&[
            &extension(&BASIC_CONSTRAINTS, true, &sequence(&[])?)?,
            &extension(&KEY_USAGE, true, &EK_USAGE)?,
            &extension(&SUBJECT_ALT_NAME, true, &alt_name)?,
            &extension(&EXTENDED_KEY_USAGE, false, &purposes)?,
        ])?,
    ])?;
    signed(&seed, &tbs)
}

/// The certificate of `tbs`, signed with ECDSA on P-256 over SHA-256 by the
/// key `seed`.
fn signed(seed: &[u8; 32], tbs: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(tbs.len())?;
    let mut signature = [0; 64];
    let signs = |signature: &mut [u8; 64]| -> Result<bool> {
        let nonce = build::random::<32>()?;
        Ok(libcrux_p256::ecdsa_sign_p256_sha2(
            signature, len, tbs, seed, &nonce,
        ))
    };
    if !(signs(&mut signature)? || signs(&mut signature)?) {
        return Err("the test EK CA could not sign".into());
    }
    let (r, s) = signature.split_at(32);
    let value = sequence(&[&integer(r)?, &integer(s)?])?;
    let mut bits = vec![0];
    bits.extend_from_slice(&value);
    sequence(&[tbs, &algorithm()?, &der(BIT_STRING, &bits)?])
}

/// The public point (`x || y`) of the P-256 key `seed`.
fn public_key(seed: &[u8; 32]) -> Result<[u8; 64]> {
    let mut point = [0; 64];
    if !libcrux_p256::dh_initiator(&mut point, seed) {
        return Err("the test EK CA's seed is not a P-256 key: delete it".into());
    }
    Ok(point)
}

fn version_and_serial(serial: u8) -> Result<Vec<u8>> {
    let mut both = der(0xa0, &der(INTEGER, &[2])?)?;
    both.extend_from_slice(&der(INTEGER, &[serial])?);
    Ok(both)
}

fn algorithm() -> Result<Vec<u8>> {
    sequence(&[&der(OID, &ECDSA_SHA256)?])
}

fn name() -> Result<Vec<u8>> {
    sequence(&[&der(
        SET,
        &sequence(&[
            &der(OID, &COMMON_NAME)?,
            &der(UTF8_STRING, CA_NAME.as_bytes())?,
        ])?,
    )?])
}

/// From 2019, before the EK certificate's own date, to the end of time.
fn validity() -> Result<Vec<u8>> {
    sequence(&[
        &der(UTC_TIME, b"190101000000Z")?,
        &der(GENERALIZED_TIME, b"99991231235959Z")?,
    ])
}

fn key_info(point: &[u8; 64]) -> Result<Vec<u8>> {
    let mut key = vec![0, 4];
    key.extend_from_slice(point);
    sequence(&[
        &sequence(&[&der(OID, &EC_PUBLIC_KEY)?, &der(OID, &PRIME256V1)?])?,
        &der(BIT_STRING, &key)?,
    ])
}

fn attribute(oid: &[u8], value: &str) -> Result<Vec<u8>> {
    der(
        SET,
        &sequence(&[&der(OID, oid)?, &der(UTF8_STRING, value.as_bytes())?])?,
    )
}

fn extensions(each: &[&[u8]]) -> Result<Vec<u8>> {
    der(0xa3, &sequence(each)?)
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Result<Vec<u8>> {
    let oid = der(OID, oid)?;
    let value = der(OCTET_STRING, value)?;
    if critical {
        sequence(&[&oid, &BOOLEAN_TRUE, &value])
    } else {
        sequence(&[&oid, &value])
    }
}

/// The DER INTEGER of the unsigned big-endian `bytes`.
fn integer(bytes: &[u8]) -> Result<Vec<u8>> {
    let first = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    let mut value = vec![0];
    value.extend_from_slice(bytes.get(first..).unwrap_or_default());
    let high = value.get(1).is_some_and(|&byte| byte & 0x80 != 0);
    if high || value.len() == 1 {
        der(INTEGER, &value)
    } else {
        der(INTEGER, value.get(1..).unwrap_or_default())
    }
}

fn sequence(parts: &[&[u8]]) -> Result<Vec<u8>> {
    der(SEQUENCE, &parts.concat())
}

/// The DER element of `tag` holding `contents`, up to 64 KiB.
fn der(tag: u8, contents: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(contents.len())?;
    let mut element = vec![tag];
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => element.push(short),
        Ok(long) => element.extend_from_slice(&[0x81, long]),
        Err(_) => {
            element.push(0x82);
            element.extend_from_slice(&len.to_be_bytes());
        }
    }
    element.extend_from_slice(contents);
    Ok(element)
}

/// `bytes` after their size, as a `TPM2B`.
fn sized(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = u16::try_from(bytes.len())?.to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    Ok(out)
}

/// A command authorized by the platform hierarchy's empty password, which
/// a new TPM has until its firmware sets one.
fn command(code: u32, handles: &[u32], parameters: &[u8]) -> Result<Vec<u8>> {
    let mut body: Vec<u8> = handles
        .iter()
        .flat_map(|handle| handle.to_be_bytes())
        .collect();
    body.extend_from_slice(&9_u32.to_be_bytes());
    body.extend_from_slice(&PASSWORD.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0, 0]);
    body.extend_from_slice(parameters);
    let size = u32::try_from(body.len().saturating_add(10))?;
    let mut command = SESSIONS.to_be_bytes().to_vec();
    command.extend_from_slice(&size.to_be_bytes());
    command.extend_from_slice(&code.to_be_bytes());
    command.extend_from_slice(&body);
    Ok(command)
}

fn done(esp: &Path, command: &[u8]) -> Result {
    let answer = qemu::tpm_command(esp, command)?;
    adkos_tpm::done(&answer).map_err(|code| format!("the TPM refused {code:#x}").into())
}

#[cfg(test)]
mod tests {
    use super::{der, integer};

    #[test]
    fn encodes_lengths_and_integers_as_der() {
        assert_eq!(der(0x04, &[1; 3]).ok(), Some(vec![0x04, 3, 1, 1, 1]));
        assert_eq!(
            der(0x04, &[0; 200]).ok().map(|d| d[..3].to_vec()),
            Some(vec![0x04, 0x81, 200])
        );
        assert_eq!(
            der(0x04, &[0; 300]).ok().map(|d| d[..4].to_vec()),
            Some(vec![0x04, 0x82, 1, 44])
        );
        assert_eq!(integer(&[0, 0, 0x7f]).ok(), Some(vec![0x02, 1, 0x7f]));
        assert_eq!(integer(&[0, 0x80]).ok(), Some(vec![0x02, 2, 0, 0x80]));
        assert_eq!(integer(&[0, 0]).ok(), Some(vec![0x02, 1, 0]));
    }
}
