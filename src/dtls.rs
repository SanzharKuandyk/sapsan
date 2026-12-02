//! Default endpoint constructors for the optional DTLS backend.

use std::{
    io,
    net::{SocketAddr, ToSocketAddrs},
    time::Instant,
};

use sapsan_dtls::{DtlsConfig, DtlsServer, DtlsSession};

use crate::{
    Certificate, ChannelSet, Client, EndpointProfile, Fingerprint, Limits, RetryTiming, Scheduler,
    Server, ServerConfig,
};

impl<C: ChannelSet, P: EndpointProfile, S: Scheduler, R: RetryTiming>
    Client<C, P, S, R, DtlsSession>
{
    /// Binds a local socket and starts the DTLS handshake.
    ///
    /// Provision the expected server certificate pin through a trusted channel.
    ///
    /// # Errors
    /// Returns an error when the limits or credential are invalid, the socket
    /// cannot bind, or the transport cannot start.
    pub fn connect(
        local: impl ToSocketAddrs,
        remote: SocketAddr,
        pin: Fingerprint,
        credential: &[u8],
        limits: Limits,
        now: Instant,
    ) -> io::Result<Self> {
        Self::connect_with_transport(
            local,
            remote,
            credential,
            limits,
            now,
            |max_datagram, now| DtlsSession::client(&DtlsConfig::new(max_datagram)?, pin, now),
        )
    }
}

impl<C: ChannelSet, P: EndpointProfile, S: Scheduler, R: RetryTiming, Identity: Clone>
    Server<C, P, S, R, Identity, DtlsSession>
{
    /// Binds a DTLS server and installs the application's credential check.
    ///
    /// The callback returns the server's configured identity type. The library
    /// calls it after the protected session is established.
    ///
    /// # Errors
    /// Returns an error when the server's limits or certificate are invalid
    /// or the UDP socket cannot bind.
    pub fn bind(
        addr: impl ToSocketAddrs,
        certificate: Certificate,
        config: ServerConfig,
        authorize: impl FnMut(&[u8]) -> Option<Identity> + Send + 'static,
    ) -> io::Result<Self> {
        Self::bind_with_transport(addr, config, authorize, |max_datagram| {
            DtlsServer::new(certificate, max_datagram)
        })
    }
}
