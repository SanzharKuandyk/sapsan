//! DTLS 1.3 backend for Sapsan protected datagram endpoints.
#![forbid(unsafe_code)]

mod dtls;
mod identity;

use std::{io, time::Instant};

use sapsan_session::ServerTransport;

pub use dtls::{DtlsConfig, DtlsSession};
pub use identity::{Certificate, Fingerprint, ServerIdentity};

/// Certificate and transport configuration shared by a DTLS server's connections.
#[derive(Debug)]
pub struct DtlsServer {
    config: DtlsConfig,
    identity: ServerIdentity,
}

impl DtlsServer {
    /// Validates the identity and configures the largest outbound UDP datagram.
    ///
    /// # Errors
    /// Returns an error if the certificate, private key, or datagram size is unsupported.
    pub fn new(certificate: Certificate, max_datagram_bytes: usize) -> io::Result<Self> {
        Ok(Self {
            identity: certificate.into_server_identity()?,
            config: DtlsConfig::new(max_datagram_bytes)?,
        })
    }
}

impl ServerTransport for DtlsServer {
    type Session = DtlsSession;

    fn accepts(&self, datagram: &[u8]) -> bool {
        dtls::is_client_hello(datagram)
    }

    fn start(&self, now: Instant) -> DtlsSession {
        DtlsSession::server(&self.config, &self.identity, now)
    }
}
