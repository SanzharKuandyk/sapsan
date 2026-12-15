//! Minimal RFC 5280 X.509 v3 DER generator for self-signed ECDSA P-256 certificates.

use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use dimpl::DtlsCertificate;
use p256::{
    SecretKey,
    ecdsa::{DerSignature, SigningKey, signature::Signer},
    elliptic_curve::Generate,
    pkcs8::{EncodePrivateKey, EncodePublicKey},
};
use rand::Rng;

// OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
// OID 2.5.4.3 (id-at-commonName)
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

const ONE_DAY: Duration = Duration::from_secs(86_400);
const VALIDITY_PERIOD: Duration = Duration::from_secs(365 * 86_400);

/// Generates a fresh ECDSA P-256 keypair and self-signed X.509 v3 certificate in DER.
pub(crate) fn generate_self_signed(common_name: &str) -> io::Result<DtlsCertificate> {
    let secret = SecretKey::generate_from_rng(&mut rand::rng());
    let private_key = secret
        .to_pkcs8_der()
        .map_err(io::Error::other)?
        .as_bytes()
        .to_vec();
    let spki = secret
        .public_key()
        .to_public_key_der()
        .map_err(io::Error::other)?;

    let mut serial = [0u8; 16];
    rand::rng().fill_bytes(&mut serial);
    // Positive, non-zero 127-bit serial number (MSB cleared, leading byte non-zero).
    serial[0] = (serial[0] & 0x7f) | 0x01;

    let now = SystemTime::now();
    let not_before = now.checked_sub(ONE_DAY).unwrap_or(UNIX_EPOCH);
    let not_after = now.checked_add(VALIDITY_PERIOD).unwrap_or(now);

    let alg_id = der_sequence(&der_tlv(0x06, OID_ECDSA_WITH_SHA256));
    let name = encode_common_name(common_name);

    let mut validity_body = Vec::with_capacity(34);
    validity_body.extend_from_slice(&encode_time(not_before)?);
    validity_body.extend_from_slice(&encode_time(not_after)?);
    let validity = der_sequence(&validity_body);

    let mut tbs_body = Vec::with_capacity(256);
    // version [0] EXPLICIT INTEGER v3(2)
    tbs_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[2])));
    // serialNumber INTEGER
    tbs_body.extend_from_slice(&der_tlv(0x02, &serial));
    // signature AlgorithmIdentifier
    tbs_body.extend_from_slice(&alg_id);
    // issuer Name
    tbs_body.extend_from_slice(&name);
    // validity Validity
    tbs_body.extend_from_slice(&validity);
    // subject Name (self-signed)
    tbs_body.extend_from_slice(&name);
    // subjectPublicKeyInfo SubjectPublicKeyInfo (already DER-encoded SEQUENCE)
    tbs_body.extend_from_slice(spki.as_bytes());
    let tbs = der_sequence(&tbs_body);

    let signing_key = SigningKey::from(&secret);
    let signature: DerSignature = signing_key.sign(&tbs);
    let mut sig_bits = Vec::with_capacity(1 + signature.as_bytes().len());
    sig_bits.push(0); // 0 unused bits
    sig_bits.extend_from_slice(signature.as_bytes());

    let mut cert_body = Vec::with_capacity(tbs.len() + alg_id.len() + sig_bits.len() + 8);
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&alg_id);
    cert_body.extend_from_slice(&der_tlv(0x03, &sig_bits));
    let certificate = der_sequence(&cert_body);

    Ok(DtlsCertificate {
        certificate,
        private_key,
    })
}

fn encode_common_name(common_name: &str) -> Vec<u8> {
    let mut atv = Vec::with_capacity(12 + common_name.len());
    atv.extend_from_slice(&der_tlv(0x06, OID_COMMON_NAME));
    atv.extend_from_slice(&der_tlv(0x0c, common_name.as_bytes()));
    let rdn = der_tlv(0x31, &der_sequence(&atv));
    der_sequence(&rdn)
}

fn encode_time(time: SystemTime) -> io::Result<Vec<u8>> {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::other("system clock predates Unix epoch"))?
        .as_secs();
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days);

    // RFC 5280 §4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050 onward.
    if (1950..=2049).contains(&year) {
        let formatted = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        Ok(der_tlv(0x17, formatted.as_bytes()))
    } else {
        let formatted = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year, month, day, hour, minute, second
        );
        Ok(der_tlv(0x18, formatted.as_bytes()))
    }
}

/// Converts days since 1970-01-01 to proleptic Gregorian `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

fn der_sequence(content: &[u8]) -> Vec<u8> {
    der_tlv(0x30, content)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::Certificate;

    #[test]
    fn self_signed_certificate_is_valid_p256_and_unique() {
        let first = Certificate::generate_self_signed().unwrap();
        let second = Certificate::generate_self_signed().unwrap();
        assert_ne!(first.fingerprint(), second.fingerprint());
        assert_eq!(first.fingerprint().as_bytes().len(), 32);
        assert!(!first.certificate_der().is_empty());
        assert!(!first.private_key_der().is_empty());

        let first_id = first.into_server_identity().unwrap();
        let second_id = second.into_server_identity().unwrap();
        assert_ne!(first_id.0.certificate, second_id.0.certificate);
    }

    #[test]
    fn civil_date_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_802), (2026, 12, 15));
    }
}
