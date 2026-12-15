//! Transport polling and multi-packet burst scheduling for a server tick.

use std::{io, sync::PoisonError, time::Instant};

use sapsan_core::transport::{PeerId, ServerTransport, ServerTransportEvent};

use crate::{
    ChannelSet, ClientId, DisconnectReason, EndpointProfile, Scheduler, ServerEvent,
    session::Session,
};

use super::{ConnectedClient, Server, record_event, remove_session};

impl<C: ChannelSet, Identity: Clone, P: EndpointProfile, T: ServerTransport>
    Server<C, Identity, P, T>
{
    /// Advances the server using a monotonically increasing clock.
    ///
    /// # Errors
    /// Returns unexpected transport I/O errors. Connection failures are reported as events.
    pub fn tick(&mut self, now: Instant) -> io::Result<()> {
        self.poll(now)?;
        self.flush(now)
    }

    /// Polls the transport and advances protocol timers.
    /// Call this before processing messages in a simulation loop.
    pub fn poll(&mut self, now: Instant) -> io::Result<()> {
        {
            let Server {
                config,
                transport,
                wire,
                sessions,
                clients,
                next_id,
                queued_bytes,
                authorizer,
                to_close,
                events,
                ..
            } = self;
            let authorizer = authorizer.get_mut().unwrap_or_else(PoisonError::into_inner);
            transport.poll(now, &mut |event| match event {
                ServerTransportEvent::Connected { peer, identity } => {
                    if sessions.contains_key(&peer) {
                        return;
                    }
                    if sessions.len().saturating_sub(clients.len()) >= config.max_handshakes {
                        to_close.push(peer);
                        return;
                    }
                    sessions.insert(peer, Session::server(wire, identity, &P::SETTINGS, now));
                }
                ServerTransportEvent::Plaintext { peer, bytes } => {
                    let Some(state) = sessions.get_mut(&peer) else {
                        return;
                    };
                    let mut admitted_player = None;
                    let mut admit = |peer_identity: Option<&[u8]>, credential: &[u8]| {
                        if clients.len() >= config.max_clients {
                            return None;
                        }
                        let player = (authorizer)(peer_identity, credential)?;
                        let id = ClientId(*next_id);
                        *next_id = next_id.checked_add(1)?;
                        admitted_player = Some(player);
                        Some(id)
                    };
                    let before = state.queued_bytes();
                    let result = state.on_plaintext(bytes, now, config.connection, &mut admit);
                    *queued_bytes -= before - state.queued_bytes();

                    if let (Some(player_id), Some(client_id)) = (admitted_player, state.id()) {
                        clients.insert(
                            client_id,
                            ConnectedClient {
                                peer,
                                player_id: player_id.clone(),
                            },
                        );
                        record_event(
                            events,
                            config.max_clients,
                            ServerEvent::Connected {
                                client_id,
                                player_id,
                            },
                        );
                    }
                    if let Err(reason) = result {
                        to_close.push(peer);
                        remove_session(
                            peer,
                            reason,
                            sessions,
                            clients,
                            queued_bytes,
                            events,
                            config.max_clients,
                        );
                    }
                }
                ServerTransportEvent::Flushed { peer } => {
                    if let Some(state) = sessions.get_mut(&peer) {
                        let before = state.queued_bytes();
                        state.on_flushed(now);
                        *queued_bytes -= before - state.queued_bytes();
                    }
                }
                ServerTransportEvent::Disconnected { peer, error } => {
                    remove_session(
                        peer,
                        error.into(),
                        sessions,
                        clients,
                        queued_bytes,
                        events,
                        config.max_clients,
                    );
                }
            })?;
        }
        for peer in self.to_close.drain(..) {
            self.transport.close_peer(peer);
        }
        self.advance_sessions(now)
    }

    fn commit_flushed(&mut self, peer: PeerId, now: Instant) {
        if let Some(state) = self.sessions.get_mut(&peer) {
            let before = state.queued_bytes();
            state.on_flushed(now);
            self.queued_bytes -= before - state.queued_bytes();
        }
    }

    fn advance_sessions(&mut self, now: Instant) -> io::Result<()> {
        let mut peers = std::mem::take(&mut self.peers);
        peers.clear();
        peers.extend(self.sessions.keys().copied());
        for &peer in &peers {
            let Some(state) = self.sessions.get_mut(&peer) else {
                continue;
            };
            if let Err(reason) = state.advance_time(now) {
                self.remove(peer, reason, true);
                continue;
            }
            if self.transport.can_send(peer) && state.next_control_packet(now, &mut self.packet) {
                let _ = self.send_peer_packet(peer, now)?;
            }
        }
        self.peers = peers;
        Ok(())
    }

    /// Schedules and transmits queued messages and protocol feedback across clients.
    ///
    /// Emits up to `P::SETTINGS.packets_per_pass` packets per call, rotating
    /// across ready clients via the configured [`Scheduler`] while allowing
    /// active clients to burst up to their congestion window.
    pub fn flush(&mut self, now: Instant) -> io::Result<()> {
        let mut peers = std::mem::take(&mut self.peers);
        peers.clear();
        peers.extend(self.clients.values().map(|client| client.peer));
        for &peer in &peers {
            if !self.transport.can_send(peer) && self.transport.flush_peer(peer)? {
                self.commit_flushed(peer, now);
            }
        }
        self.peers = peers;

        for _ in 0..P::SETTINGS.packets_per_pass {
            self.ready.clear();
            for (&id, client) in &self.clients {
                if self.transport.can_send(client.peer)
                    && let Some(state) = self.sessions.get(&client.peer)
                {
                    state.ready_sends(id.0, now, &mut self.ready);
                }
            }
            let Some(candidate) = self
                .scheduler
                .select(&self.ready)
                .and_then(|index| self.ready.get(index))
                .copied()
            else {
                break;
            };
            let id = ClientId(candidate.client);
            let Some(client) = self.clients.get(&id) else {
                continue;
            };
            let peer = client.peer;
            let Some(state) = self.sessions.get_mut(&peer) else {
                continue;
            };
            if !state.prepare_send(candidate.channel, now, &mut self.packet) {
                continue;
            }
            let _ = self.send_peer_packet(peer, now)?;
        }
        Ok(())
    }

    fn send_peer_packet(&mut self, peer: PeerId, now: Instant) -> io::Result<bool> {
        if let Err(error) = self.transport.send(peer, &self.packet) {
            self.remove(peer, DisconnectReason::from(error), true);
            return Ok(false);
        }
        let flushed = self.transport.flush_peer(peer)?;
        if flushed {
            self.commit_flushed(peer, now);
        }
        Ok(flushed)
    }
}
