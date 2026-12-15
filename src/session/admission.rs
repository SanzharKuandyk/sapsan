//! Protected application admission and keepalive messages.

use std::time::Instant;

use sapsan_core::{CONTROL_TAG_MAX, ChannelSet, Connection, Limits, PACKET_SIZE, RetryTiming};

use crate::{ClientId, DisconnectReason};

use super::{Admitted, Session};

pub(crate) const MAX_CREDENTIAL: usize = 256;
const JOIN: u8 = 1;
const ACCEPT: u8 = 2;
const REJECT: u8 = 3;
const HEARTBEAT: u8 = 4;
const INCOMPATIBLE_LAYOUT: u64 = 1;

const _: () = {
    assert!(JOIN > 0 && JOIN <= CONTROL_TAG_MAX);
    assert!(ACCEPT > 0 && ACCEPT <= CONTROL_TAG_MAX);
    assert!(REJECT > 0 && REJECT <= CONTROL_TAG_MAX);
    assert!(HEARTBEAT > 0 && HEARTBEAT <= CONTROL_TAG_MAX);
};

pub(super) enum Reply {
    Accepted(ClientId),
    Rejected,
    Incompatible,
}

impl Reply {
    fn encode(self) -> [u8; 9] {
        let (kind, value) = match self {
            Self::Accepted(id) => (ACCEPT, id.0),
            Self::Rejected => (REJECT, 0),
            Self::Incompatible => (REJECT, INCOMPATIBLE_LAYOUT),
        };
        let mut packet = [kind; 9];
        packet[1..].copy_from_slice(&value.to_be_bytes());
        packet
    }
}

pub(super) enum Role {
    Client {
        join: Vec<u8>,
    },
    Server {
        wire: &'static [u8],
        peer_identity: Option<Box<[u8]>>,
    },
}

impl Role {
    pub(super) fn client(wire: &[u8], credential: &[u8]) -> Self {
        let mut join = vec![JOIN];
        join.extend((wire.len() as u16).to_be_bytes());
        join.extend_from_slice(wire);
        join.extend_from_slice(credential);
        Self::Client { join }
    }
}

impl<C: ChannelSet, R: RetryTiming> Session<C, R> {
    pub(crate) fn on_plaintext(
        &mut self,
        packet: &[u8],
        now: Instant,
        limits: Limits,
        admit: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Option<ClientId>,
    ) -> Result<(), DisconnectReason> {
        if packet.len() > PACKET_SIZE {
            return Ok(());
        }
        self.last_activity = now;
        match (packet.split_first(), &self.role) {
            (
                Some((&JOIN, data)),
                Role::Server {
                    wire,
                    peer_identity,
                },
            ) => {
                if let Some(id) = self.id() {
                    self.response = Some(Reply::Accepted(id));
                    return Ok(());
                }
                let Some((&size, data)) = data.split_first_chunk::<2>() else {
                    return Ok(());
                };
                let Some((settings, credential)) =
                    data.split_at_checked(usize::from(u16::from_be_bytes(size)))
                else {
                    return Ok(());
                };
                if settings != *wire {
                    self.response = Some(Reply::Incompatible);
                } else if credential.len() <= MAX_CREDENTIAL {
                    if let Some(id) = admit(peer_identity.as_deref(), credential) {
                        self.open(id, limits, now)?;
                        self.response = Some(Reply::Accepted(id));
                    } else {
                        self.response = Some(Reply::Rejected);
                    }
                }
            }
            (Some((&ACCEPT, data)), Role::Client { .. }) if self.admitted.is_none() => {
                if let Ok(bytes) = <[u8; 8]>::try_from(data) {
                    self.open(ClientId(u64::from_be_bytes(bytes)), limits, now)?;
                    if let Role::Client { join } = &mut self.role {
                        join.fill(0);
                        join.clear();
                    }
                }
            }
            (Some((&REJECT, data)), Role::Client { .. }) if self.admitted.is_none() => {
                return Err(if data == INCOMPATIBLE_LAYOUT.to_be_bytes() {
                    DisconnectReason::Incompatible
                } else {
                    DisconnectReason::Rejected
                });
            }
            (Some((&HEARTBEAT, [])), _) => {}
            (Some(_), _) => {
                if let Some(messages) = self.messages_mut() {
                    messages.ingest(packet, now);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn open(&mut self, id: ClientId, limits: Limits, now: Instant) -> Result<(), DisconnectReason> {
        let messages = Connection::new(limits).map_err(|_| DisconnectReason::Transport)?;
        self.admitted = Some(Admitted { id, messages });
        self.next_control = Some(now);
        if let Role::Server { peer_identity, .. } = &mut self.role {
            *peer_identity = None;
        }
        Ok(())
    }

    /// Writes a pending control message (`ACCEPT`/`REJECT`, `JOIN`, or `HEARTBEAT`)
    /// into `output` when one is due and no application packet is awaiting confirmation.
    pub(crate) fn next_control_packet(&mut self, now: Instant, output: &mut Vec<u8>) -> bool {
        if self.messages().is_some_and(Connection::has_prepared_packet) {
            return false;
        }
        if let Some(reply) = self.response.take() {
            output.clear();
            output.extend_from_slice(&reply.encode());
            return true;
        }
        if self.next_control.is_some_and(|at| now >= at) {
            if let Role::Client { join } = &self.role
                && self.admitted.is_none()
            {
                output.clear();
                output.extend_from_slice(join);
                self.next_control = now.checked_add(self.settings.join_interval);
                return true;
            }
            if self.admitted.is_some() {
                output.clear();
                output.push(HEARTBEAT);
                self.next_control = now.checked_add(self.settings.heartbeat_interval);
                return true;
            }
        }
        false
    }
}
