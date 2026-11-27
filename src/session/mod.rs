//! Admission and message state for one protected connection.

mod admission;
mod protection;

use sapsan_core::{ChannelSet, Connection, Limits, ReadySend, RetryTiming};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use crate::{ClientId, DisconnectReason, Fingerprint};

pub(crate) use admission::MAX_CREDENTIAL;
use admission::{Reply, Role};
pub(crate) use protection::ServerProtection;
use protection::{Output, ProtectedConnection};

const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(15);

struct Admitted<C, R> {
    id: ClientId,
    messages: Connection<C, R>,
}

pub(crate) struct Session<C, R> {
    protection: ProtectedConnection,
    role: Role,
    packet_waiting_for_socket: bool,
    response: Option<Reply>,
    deadline: Instant,
    next_control: Instant,
    last_activity: Instant,
    admitted: Option<Admitted<C, R>>,
}

impl<C: ChannelSet, R: RetryTiming> Session<C, R> {
    pub(crate) fn server(protection: &ServerProtection, wire: Vec<u8>, now: Instant) -> Self {
        Self::new(protection.start(now), Role::Server { wire }, now)
    }

    pub(crate) fn client(
        max_datagram: usize,
        pin: Fingerprint,
        wire: Vec<u8>,
        credential: &[u8],
        now: Instant,
    ) -> io::Result<Self> {
        Ok(Self::new(
            ProtectedConnection::connect(pin, max_datagram, now)?,
            Role::client(wire, credential),
            now,
        ))
    }

    fn new(protection: ProtectedConnection, role: Role, now: Instant) -> Self {
        Self {
            protection,
            role,
            packet_waiting_for_socket: false,
            response: None,
            deadline: now + ADMISSION_TIMEOUT,
            next_control: now,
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

    pub(crate) fn messages_mut(&mut self) -> Option<&mut Connection<C, R>> {
        self.admitted.as_mut().map(|client| &mut client.messages)
    }

    pub(crate) fn receive_datagram(&mut self, packet: &[u8]) -> Result<(), DisconnectReason> {
        self.protection.receive(packet)
    }

    pub(crate) fn advance_time(&mut self, now: Instant) -> Result<(), DisconnectReason> {
        let expired = if self.admitted.is_some() {
            now.saturating_duration_since(self.last_activity) >= IDLE
        } else {
            now >= self.deadline
        };
        if expired {
            return Err(DisconnectReason::Timeout);
        }
        if let Some(messages) = self.messages_mut() {
            messages.expire(now);
        }
        self.protection.tick(now)
    }

    pub(crate) fn flush<const BUFFER: usize>(
        &mut self,
        socket: &UdpSocket,
        address: SocketAddr,
        now: Instant,
        limits: Limits,
        admit: &mut impl FnMut(&[u8]) -> Option<ClientId>,
    ) -> io::Result<Option<DisconnectReason>> {
        let mut output = [0; BUFFER];
        for _ in 0..64 {
            let plaintext = match self.protection.flush_next(socket, address, &mut output)? {
                Output::Progress => continue,
                Output::Plaintext(bytes) => bytes,
                Output::Flushed => {
                    if self.packet_waiting_for_socket {
                        if let Some(messages) = self.messages_mut() {
                            messages.sent(now);
                        }
                        self.packet_waiting_for_socket = false;
                    }
                    break;
                }
                Output::Blocked => break,
                Output::Closed(reason) => return Ok(Some(reason)),
            };
            if let Err(reason) = self.application(plaintext, now, limits, admit) {
                return Ok(Some(reason));
            }
        }
        Ok(None)
    }

    pub(crate) fn ready_sends(&self, client: u64, now: Instant, ready: &mut Vec<ReadySend>) {
        if self.protection.can_send()
            && !self.packet_waiting_for_socket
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
        self.protection.queue(packet)?;
        self.packet_waiting_for_socket = true;
        Ok(true)
    }

    pub(crate) fn close(&mut self) {
        self.protection.close();
    }
}
