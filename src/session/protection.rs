//! Bridge from the session driver to protected UDP datagrams.

use std::{
    io,
    net::{SocketAddr, UdpSocket},
    time::Instant,
};

use sapsan_transport::{
    Poll, ServerIdentity, Transport, TransportConfig, TransportError, is_client_hello,
};

use crate::{Certificate, DisconnectReason, Fingerprint, socket::send_datagram};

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

    pub(crate) fn can_start(&self, datagram: &[u8]) -> bool {
        is_client_hello(datagram)
    }

    pub(super) fn start(&self, now: Instant) -> ProtectedConnection {
        ProtectedConnection(Transport::server(&self.config, &self.identity, now))
    }
}

pub(super) struct ProtectedConnection(Transport);

pub(super) enum Output<'a> {
    Progress,
    Plaintext(&'a [u8]),
    Flushed,
    Blocked,
    Closed(DisconnectReason),
}

impl ProtectedConnection {
    pub(super) fn connect(pin: Fingerprint, max_datagram: usize, now: Instant) -> io::Result<Self> {
        let config = TransportConfig::new(max_datagram)?;
        Ok(Self(Transport::client(&config, pin, now)?))
    }

    pub(super) fn receive(&mut self, datagram: &[u8]) -> Result<(), DisconnectReason> {
        self.0.input(datagram).map_err(DisconnectReason::from)
    }

    pub(super) fn tick(&mut self, now: Instant) -> Result<(), DisconnectReason> {
        self.0.advance(now).map_err(DisconnectReason::from)
    }

    pub(super) fn can_send(&self) -> bool {
        self.0.ready() && !self.0.blocked()
    }

    pub(super) fn queue(&mut self, plaintext: &[u8]) -> Result<(), DisconnectReason> {
        self.0.send(plaintext).map_err(DisconnectReason::from)
    }

    pub(super) fn close(&mut self) {
        self.0.close();
    }

    pub(super) fn flush_next<'a>(
        &mut self,
        socket: &UdpSocket,
        address: SocketAddr,
        buffer: &'a mut [u8],
    ) -> io::Result<Output<'a>> {
        let output = match self.0.poll(buffer) {
            Poll::Datagram(datagram) => {
                if !send_datagram(socket, address, datagram.bytes())? {
                    return Ok(Output::Blocked);
                }
                datagram.sent();
                Output::Progress
            }
            Poll::Progress => Output::Progress,
            Poll::Plaintext(bytes) => Output::Plaintext(bytes),
            Poll::Idle(_) => Output::Flushed,
            Poll::AmplificationLimited => Output::Blocked,
            Poll::BufferTooSmall { .. } => Output::Closed(DisconnectReason::Transport),
            Poll::Closed(reason) => Output::Closed(reason.into()),
        };
        Ok(output)
    }
}

impl From<TransportError> for DisconnectReason {
    fn from(error: TransportError) -> Self {
        match error {
            TransportError::Certificate => Self::Certificate,
            TransportError::Closed => Self::Closed,
            TransportError::NotReady | TransportError::Protocol => Self::Transport,
        }
    }
}
