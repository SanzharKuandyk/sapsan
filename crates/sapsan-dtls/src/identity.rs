//! DTLS certificate inputs, fingerprinting and backend key conversion.

use std::io;

use dimpl::DtlsCertificate;
use p256::{elliptic_curve::Generate, pkcs8::EncodePrivateKey};
use sha2::{Digest, Sha256};

/// SHA-256 fingerprint of the exact server leaf certificate in DER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Uses a provisioned SHA-256 digest.
    pub const fn from_sha256(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// Computes the fingerprint of a DER certificate.
    pub fn of_der(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }
}

/// ECDSA certificate and matching private key supplied by the server operator.
#[derive(Debug, Clone)]
pub struct Certificate(DtlsCertificate);

impl Certificate {
    /// Takes ownership of an ECDSA certificate and private key encoded in DER.
    pub fn from_der(certificate: Vec<u8>, private_key: Vec<u8>) -> Self {
        Self(DtlsCertificate {
            certificate,
            private_key,
        })
    }

    /// Returns the pin to provision over a trusted channel.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_der(&self.0.certificate)
    }

    /// Validates the certificate and key formats once before opening server sessions.
    ///
    /// # Errors
    /// Returns an error for unsupported certificate or private key formats.
    pub fn into_server_identity(self) -> io::Result<ServerIdentity> {
        dimpl::crypto::cert_named_group(&self.0.certificate).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an ECDSA leaf certificate",
            )
        })?;
        dimpl::crypto::rust_crypto::default_provider()
            .key_provider
            .load_private_key(&self.0.private_key)
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid ECDSA private key")
            })?;
        Ok(ServerIdentity(self.0))
    }
}

/// Locally provisioned identity accepted by the DTLS backend.
#[derive(Debug, Clone)]
pub struct ServerIdentity(pub(crate) DtlsCertificate);

pub(crate) fn client_identity() -> io::Result<DtlsCertificate> {
    // dimpl requires a local signing key even without a client certificate.
    let key = p256::SecretKey::generate_from_rng(&mut rand::rng())
        .to_pkcs8_der()
        .map_err(io::Error::other)?;
    Ok(DtlsCertificate {
        certificate: Vec::new(),
        private_key: key.as_bytes().to_vec(),
    })
}
