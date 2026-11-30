//! Admission and message state for one protected connection.

mod admission;
mod protection;

use sapsan_core::{ChannelSet, Connection, Limits, ReadySend, RetryTiming};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    time::Instant,
};

use crate::{ClientId, DisconnectReason, EndpointSettings, Fingerprint};

pub(crate) use admission::MAX_CREDENTIAL;
use admission::{Reply, Role};
pub(crate) use protection::ServerProtection;
use sapsan_transport::{Poll, Transport, TransportConfig};

struct Admitted<C, R> {
    id: ClientId,
    messages: Connection<C, R>,
}

pub(crate) struct Session<C, R> {
    protection: Transport,
    settings: &'static EndpointSettings,
    role: Role,
    response: Option<Reply>,
    started: Instant,
    next_control: Option<Instant>,
    last_activity: Instant,
    admitted: Option<Admitted<C, R>>,
}

impl<C: ChannelSet, R: RetryTiming> Session<C, R> {
    pub(crate) fn server(
        protection: &ServerProtection,
        wire: &'static [u8],
        settings: &'static EndpointSettings,
        now: Instant,
    ) -> Self {
        Self::new(protection.start(now), Role::Server { wire }, settings, now)
    }

    pub(crate) fn client(
        settings: &'static EndpointSettings,
        pin: Fingerprint,
        wire: &[u8],
        credential: &[u8],
        now: Instant,
    ) -> io::Result<Self> {
        Ok(Self::new(
            Transport::client(
                &TransportConfig::new(settings.max_datagram_bytes)?,
                pin,
                now,
            )?,
            Role::client(wire, credential),
            settings,
            now,
        ))
    }

    fn new(
        protection: Transport,
        role: Role,
        settings: &'static EndpointSettings,
        now: Instant,
    ) -> Self {
        Self {
            protection,
            settings,
            role,
            response: None,
            started: now,
            next_control: Some(now),
            last_activity: now,
            admitted: None,
        }
    }

    pub(crate) fn id(&self) -> Option<ClientId> {
        self.admitted.as_ref().map(|client| client.id)
    }

    pub(crate) fn messages(&self) -> Option<&Connection<C, R>> {
        self.admitted.as_ref().map(|client| &client.messages)
    }

    pub(crate) fn queued_bytes(&self) -> usize {
        self.messages().map_or(0, Connection::queued_bytes)
    }

    pub(crate) fn messages_mut(&mut self) -> Option<&mut Connection<C, R>> {
        self.admitted.as_mut().map(|client| &mut client.messages)
    }

    pub(crate) fn receive_datagram(&mut self, packet: &[u8]) -> Result<(), DisconnectReason> {
        self.protection.input(packet).map_err(Into::into)
    }

    pub(crate) fn advance_time(&mut self, now: Instant) -> Result<(), DisconnectReason> {
        let expired = if self.admitted.is_some() {
            now.saturating_duration_since(self.last_activity) >= self.settings.idle_timeout
        } else {
            now.saturating_duration_since(self.started) >= self.settings.admission_timeout
        };
        if expired {
            return Err(DisconnectReason::Timeout);
        }
        if let Some(messages) = self.messages_mut() {
            messages.expire(now);
        }
        self.protection.advance(now).map_err(Into::into)
    }

    pub(crate) fn flush(
        &mut self,
        socket: &UdpSocket,
        address: SocketAddr,
        now: Instant,
        limits: Limits,
        admit: &mut impl FnMut(&[u8]) -> Option<ClientId>,
    ) -> io::Result<Option<DisconnectReason>> {
        let mut scratch = [0; crate::socket::SCRATCH_BYTES];
        let output = &mut scratch[..=self.settings.max_datagram_bytes];
        for _ in 0..64 {
            let plaintext = match self.protection.poll(output) {
                Poll::Datagram(datagram) => {
                    if !crate::socket::send_datagram(socket, address, datagram.bytes())? {
                        break;
                    }
                    datagram.sent();
                    continue;
                }
                Poll::Plaintext(bytes) => bytes,
                Poll::Progress => continue,
                Poll::Idle(_) => {
                    if let Some(admitted) = &mut self.admitted {
                        admitted.messages.sent(now);
                    }
                    break;
                }
                Poll::AmplificationLimited => break,
                Poll::Closed(error) => return Ok(Some(error.into())),
                Poll::BufferTooSmall { .. } => return Ok(Some(DisconnectReason::Transport)),
            };
            if let Err(reason) = self.application(plaintext, now, limits, admit) {
                return Ok(Some(reason));
            }
        }
        Ok(None)
    }

    pub(crate) fn ready_sends(&self, client: u64, now: Instant, ready: &mut Vec<ReadySend>) {
        if self.protection.can_send()
            && self.response.is_none()
            && let Some(messages) = self.messages()
        {
            messages.ready_sends(client, now, ready);
        }
    }

    pub(crate) fn prepare_send(
        &mut self,
        first_channel: u8,
        now: Instant,
        packet: &mut Vec<u8>,
    ) -> Result<bool, DisconnectReason> {
        if !self
            .messages_mut()
            .is_some_and(|messages| messages.prepare(first_channel, now, packet))
        {
            return Ok(false);
        }
        self.protection.send(packet)?;
        Ok(true)
    }

    pub(crate) fn close(&mut self) {
        self.protection.close();
    }
}
