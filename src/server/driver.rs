//! Socket polling and scheduling for a server tick.

use super::{ConnectedClient, Server};
use crate::{
    ChannelSet, ClientId, EndpointProfile, RetryTiming, Scheduler, ServerEvent, session::Session,
};
use sapsan_transport::{DatagramSession, udp};
use std::{io, net::SocketAddr, time::Instant};

impl<
    C: ChannelSet,
    P: EndpointProfile,
    S: Scheduler,
    R: RetryTiming,
    Identity: Clone,
    T: DatagramSession,
> Server<C, P, S, R, Identity, T>
{
    /// Advances the server using a monotonically increasing time.
    ///
    /// # Errors
    /// Returns unexpected socket errors. Connection failures are reported as events.
    pub fn tick(&mut self, now: Instant) -> io::Result<()> {
        self.poll(now)?;
        self.flush(now)
    }

    /// Reads UDP and advances protocol timers. May transmit handshake or pending transport records.
    /// Call this before processing messages in a simulation loop.
    pub fn poll(&mut self, now: Instant) -> io::Result<()> {
        self.receive_datagrams(now)?;
        self.advance_sessions(now)
    }

    fn receive_datagrams(&mut self, now: Instant) -> io::Result<()> {
        let mut scratch = [0; udp::SCRATCH_BYTES];
        let buffer = &mut scratch[..=P::SETTINGS.max_datagram_bytes];
        for _ in 0..P::SETTINGS.packets_per_pass {
            let Some((size, addr)) = udp::receive_from(&self.socket, buffer)? else {
                break;
            };
            if size > P::SETTINGS.max_datagram_bytes {
                continue;
            }
            if !self.sessions.contains_key(&addr) {
                if !self.transport.accepts(&buffer[..size])
                    || self.sessions.len().saturating_sub(self.clients.len())
                        >= self.config.max_handshakes
                {
                    continue;
                }
                let state =
                    Session::server(self.transport.start(now), self.wire, &P::SETTINGS, now);
                self.sessions.insert(addr, state);
            }
            if let Some(state) = self.sessions.get_mut(&addr)
                && let Err(reason) = state.receive_datagram(&buffer[..size])
            {
                self.remove(addr, reason);
                continue;
            }
            self.flush_session(addr, now)?;
        }

        Ok(())
    }

    fn advance_sessions(&mut self, now: Instant) -> io::Result<()> {
        let mut addresses = std::mem::take(&mut self.addresses);
        addresses.clear();
        addresses.extend(self.sessions.keys().copied());
        for &addr in &addresses {
            let Some(state) = self.sessions.get_mut(&addr) else {
                continue;
            };
            if let Err(reason) = state.advance_time(now) {
                self.remove(addr, reason);
                continue;
            }
            self.flush_session(addr, now)?;
            if let Some(session) = self.sessions.get_mut(&addr) {
                match session.control(now) {
                    Ok(()) => self.flush_session(addr, now)?,
                    Err(reason) => self.remove(addr, reason),
                }
            }
        }
        self.addresses = addresses;

        Ok(())
    }

    /// Schedules queued messages and protocol feedback. Call after producing outbound messages.
    pub fn flush(&mut self, now: Instant) -> io::Result<()> {
        self.ready.clear();
        for (&id, client) in &self.clients {
            if let Some(state) = self.sessions.get(&client.address) {
                state.ready_sends(id.0, now, &mut self.ready);
            }
        }
        for _ in 0..P::SETTINGS.packets_per_pass {
            let Some(candidate) = self
                .scheduler
                .select(&self.ready)
                .and_then(|index| self.ready.get(index))
                .copied()
            else {
                break;
            };
            let id = ClientId(candidate.client);
            self.ready.retain(|item| item.client != candidate.client);
            let Some(client) = self.clients.get(&id) else {
                continue;
            };
            let addr = client.address;
            let Some(state) = self.sessions.get_mut(&addr) else {
                continue;
            };
            match state.prepare_send(candidate.channel, now, &mut self.packet) {
                Ok(true) => self.flush_session(addr, now)?,
                Ok(false) => {}
                Err(reason) => self.remove(addr, reason),
            }
        }
        Ok(())
    }

    pub(super) fn flush_session(&mut self, addr: SocketAddr, now: Instant) -> io::Result<()> {
        let Some(state) = self.sessions.get_mut(&addr) else {
            return Ok(());
        };
        let mut admitted_player = None;
        let mut admit = |credential: &[u8]| {
            if self.clients.len() >= self.config.max_clients {
                return None;
            }
            let player = (self.authorizer)(credential)?;
            let id = ClientId(self.next_id);
            self.next_id = self.next_id.checked_add(1)?;
            admitted_player = Some(player);
            Some(id)
        };
        let limits = self.config.connection;
        let before = state.queued_bytes();
        let result = state.flush(&self.socket, addr, now, limits, &mut admit);
        self.queued_bytes -= before - state.queued_bytes();
        // A flush can open the session and then encounter a socket error.
        if let (Some(player_id), Some(client_id)) = (admitted_player, state.id()) {
            self.clients.insert(
                client_id,
                ConnectedClient {
                    address: addr,
                    player_id: player_id.clone(),
                },
            );
            self.record(ServerEvent::Connected {
                client_id,
                player_id,
            });
        }
        if let Some(reason) = result? {
            self.remove(addr, reason);
        }
        Ok(())
    }
}
