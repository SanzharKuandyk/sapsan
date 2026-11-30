//! Shared DTLS configuration and identity for new server sessions.

use sapsan_transport::{Certificate, ServerIdentity, Transport, TransportConfig};
use std::{io, time::Instant};

pub(crate) struct ServerProtection {
    config: TransportConfig,
    identity: ServerIdentity,
}

impl ServerProtection {
    pub(crate) fn new(certificate: Certificate, max_datagram: usize) -> io::Result<Self> {
        Ok(Self {
            identity: certificate.into_server_identity()?,
            config: TransportConfig::new(max_datagram)?,
        })
    }

    pub(super) fn start(&self, now: Instant) -> Transport {
        Transport::server(&self.config, &self.identity, now)
    }
}
