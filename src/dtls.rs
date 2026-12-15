//! Default UDP + DTLS 1.3 constructors and socket helpers for [`Client`] and [`Server`].

use std::{
    io,
    net::{SocketAddr, ToSocketAddrs},
    time::Instant,
};

use sapsan_dtls::{DtlsClient, DtlsServer};

use crate::{
    Certificate, ChannelSet, Client, EndpointProfile, Fingerprint, Limits, Server, ServerConfig,
};

impl<C: ChannelSet, P: EndpointProfile> Client<C, P, DtlsClient> {
    /// Binds a local UDP socket and starts the DTLS 1.3 handshake.
    ///
    /// Provision the expected server certificate pin through a trusted channel.
    ///
    /// # Errors
    /// Returns an error when the limits or credential are invalid, the socket
    /// cannot bind, or the DTLS session cannot start.
    pub fn connect(
        local: impl ToSocketAddrs,
        remote: SocketAddr,
        pin: Fingerprint,
        credential: &[u8],
        limits: Limits,
        now: Instant,
    ) -> io::Result<Self> {
        const { P::SETTINGS.validate() };
        let transport = DtlsClient::connect(
            local,
            remote,
            pin,
            P::SETTINGS.max_datagram_bytes,
            P::SETTINGS.packets_per_pass,
            now,
        )?;
        Self::with_transport(transport, credential, limits, now)
    }

    /// Returns the bound local UDP socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.transport().local_addr()
    }
}

impl<C: ChannelSet, Identity: Clone, P: EndpointProfile> Server<C, Identity, P, DtlsServer> {
    /// Binds a UDP + DTLS 1.3 server and installs the application's credential check.
    ///
    /// The callback returns the server's configured `Identity` type and is called
    /// only after the protected DTLS session is established.
    ///
    /// # Errors
    /// Returns an error when the server's limits or certificate are invalid
    /// or the UDP socket cannot bind.
    pub fn bind(
        addr: impl ToSocketAddrs,
        certificate: Certificate,
        config: ServerConfig,
        mut authorize: impl FnMut(&[u8]) -> Option<Identity> + Send + 'static,
    ) -> io::Result<Self> {
        const { P::SETTINGS.validate() };
        let transport = DtlsServer::bind(
            addr,
            certificate,
            P::SETTINGS.max_datagram_bytes,
            P::SETTINGS.packets_per_pass,
            config.max_handshakes,
        )?;
        Self::with_transport(transport, config, move |_, credential| {
            authorize(credential)
        })
    }

    /// Returns the bound local UDP socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.transport().local_addr()
    }
}
