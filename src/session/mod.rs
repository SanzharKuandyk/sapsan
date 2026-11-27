//! Admission and message state for one protected connection.

mod admission;

use sapsan_core::{ChannelSet, Connection, Limits, RetryTiming};
use sapsan_transport::{
    Fingerprint, HANDSHAKE_TIMEOUT, Poll, ServerIdentity, Transport, TransportConfig,
    TransportError,
};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use crate::{ClientId, DisconnectReason, socket::send_datagram};

pub(crate) use admission::MAX_CREDENTIAL;
use admission::{Reply, Role};

const IDLE: Duration = Duration::from_secs(15);

pub(crate) struct Session<C, R> {
    transport: Transport,
    role: Role,
    core_packet: bool,
    response: Option<Reply>,
    deadline: Instant,
    next_control: Instant,
    last_activity: Instant,
    pub(crate) id: Option<ClientId>,
    pub(crate) core: Option<Connection<C, R>>,
}

impl<C: ChannelSet, R: RetryTiming> Session<C, R> {
    pub(crate) fn server(
        config: &TransportConfig,
        identity: &ServerIdentity,
        wire: Vec<u8>,
        now: Instant,
    ) -> Self {
        Self::new(
            Transport::server(config, identity, now),
            Role::Server { wire },
            now,
        )
    }

    pub(crate) fn client(
        config: &TransportConfig,
        pin: Fingerprint,
        wire: Vec<u8>,
        credential: &[u8],
        now: Instant,
    ) -> io::Result<Self> {
        Ok(Self::new(
            Transport::client(config, pin, now)?,
            Role::client(wire, credential),
            now,
        ))
    }

    fn new(transport: Transport, role: Role, now: Instant) -> Self {
        Self {
            transport,
            role,
            core_packet: false,
            response: None,
            deadline: now + HANDSHAKE_TIMEOUT,
            next_control: now,
            last_activity: now,
            id: None,
            core: None,
        }
    }

    pub(crate) fn input(&mut self, packet: &[u8]) -> Result<(), DisconnectReason> {
        self.transport.input(packet).map_err(Into::into)
    }

    pub(crate) fn advance(&mut self, now: Instant) -> Result<(), DisconnectReason> {
        let expired = if self.id.is_some() {
            now.saturating_duration_since(self.last_activity) >= IDLE
        } else {
            now >= self.deadline
        };
        if expired {
            return Err(DisconnectReason::Timeout);
        }
        if let Some(core) = &mut self.core {
            core.expire(now);
        }
        self.transport.advance(now).map_err(Into::into)
    }

    pub(crate) fn drain<const BUFFER: usize>(
        &mut self,
        socket: &UdpSocket,
        address: SocketAddr,
        now: Instant,
        limits: Limits,
        admit: &mut impl FnMut(&[u8]) -> Option<ClientId>,
    ) -> io::Result<Option<DisconnectReason>> {
        let mut output = [0; BUFFER];
        for _ in 0..64 {
            let plaintext = match self.transport.poll(&mut output) {
                Poll::Progress => continue,
                Poll::Datagram(datagram) => {
                    if !send_datagram(socket, address, datagram.bytes())? {
                        break;
                    }
                    datagram.sent();
                    continue;
                }
                Poll::Plaintext(bytes) => bytes,
                Poll::Idle(_) => {
                    if self.core_packet {
                        if let Some(core) = &mut self.core {
                            core.sent(now);
                        }
                        self.core_packet = false;
                    }
                    break;
                }
                Poll::AmplificationLimited => break,
                Poll::BufferTooSmall { .. } => return Ok(Some(DisconnectReason::Transport)),
                Poll::Closed(error) => return Ok(Some(error.into())),
            };
            if let Err(reason) = self.application(plaintext, now, limits, admit) {
                return Ok(Some(reason));
            }
        }
        Ok(None)
    }

    pub(crate) fn available(&self) -> bool {
        self.transport.ready()
            && !self.transport.blocked()
            && !self.core_packet
            && self.response.is_none()
    }

    pub(crate) fn data(&mut self, packet: &[u8]) -> Result<(), DisconnectReason> {
        self.transport.send(packet)?;
        self.core_packet = true;
        Ok(())
    }

    pub(crate) fn close(&mut self) {
        self.transport.close();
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
