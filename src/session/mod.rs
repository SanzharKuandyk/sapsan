//! Transport-agnostic admission and message state for one connection.

use std::time::Instant;

use sapsan_core::{ChannelSet, Connection, ConnectionStats, ReadySend, RetryTiming};

use crate::{ClientId, DisconnectReason, EndpointSettings};

mod admission;

pub(crate) use admission::MAX_CREDENTIAL;
use admission::{Reply, Role};

struct Admitted<C, R> {
    id: ClientId,
    messages: Connection<C, R>,
}

/// Protocol session state for one peer, decoupled from any specific transport.
///
/// # Type Parameters
/// - `C`: Channel layout type implementing [`ChannelSet`].
///   Used for per-channel message queues and wire-layout checks.
/// - `R`: Retransmission timer strategy implementing [`RetryTiming`].
///   Used for computing backoff delays on reliable frames.
pub(crate) struct Session<C, R> {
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
        wire: &'static [u8],
        peer_identity: Option<&[u8]>,
        settings: &'static EndpointSettings,
        now: Instant,
    ) -> Self {
        Self::new(
            Role::Server {
                wire,
                peer_identity: peer_identity.map(Box::from),
            },
            settings,
            now,
        )
    }

    pub(crate) fn client(
        settings: &'static EndpointSettings,
        wire: &[u8],
        credential: &[u8],
        now: Instant,
    ) -> Self {
        Self::new(Role::client(wire, credential), settings, now)
    }

    fn new(role: Role, settings: &'static EndpointSettings, now: Instant) -> Self {
        Self {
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

    pub(crate) fn messages_mut(&mut self) -> Option<&mut Connection<C, R>> {
        self.admitted.as_mut().map(|client| &mut client.messages)
    }

    pub(crate) fn queued_bytes(&self) -> usize {
        self.messages().map_or(0, Connection::queued_bytes)
    }

    pub(crate) fn stats(&self, now: Instant) -> Option<ConnectionStats> {
        self.messages().map(|messages| messages.stats(now))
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
        Ok(())
    }

    pub(crate) fn on_flushed(&mut self, now: Instant) {
        if let Some(admitted) = &mut self.admitted {
            admitted.messages.sent(now);
        }
    }

    pub(crate) fn ready_sends(&self, client: u64, now: Instant, ready: &mut Vec<ReadySend>) {
        if self.response.is_none()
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
    ) -> bool {
        self.messages_mut()
            .is_some_and(|messages| messages.prepare(first_channel, now, packet))
    }
}
