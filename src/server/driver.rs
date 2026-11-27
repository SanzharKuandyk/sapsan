//! Socket polling and scheduling for a server tick.

use super::Server;
use crate::{
    ChannelSet, ClientId, Event, RetryTiming, Scheduler, session::Session, socket::receive_from,
};
use sapsan_transport::is_client_hello;
use std::{io, net::SocketAddr, time::Instant};

impl<
    C: ChannelSet,
    S: Scheduler,
    R: RetryTiming,
    const UDP_BUFFER: usize,
    const PACKETS_PER_TICK: usize,
> Server<C, S, R, UDP_BUFFER, PACKETS_PER_TICK>
{
    /// Advances the server using a monotonically increasing time.
    ///
    /// # Errors
    /// Returns unexpected socket errors. Connection failures are reported as events.
    pub fn tick(&mut self, now: Instant) -> io::Result<()> {
        let mut buffer = [0; UDP_BUFFER];
        for _ in 0..PACKETS_PER_TICK {
            let Some((size, addr)) = receive_from(&self.socket, &mut buffer)? else {
                break;
            };
            if size >= UDP_BUFFER {
                continue;
            }
            if !self.sessions.contains_key(&addr) {
                if !is_client_hello(&buffer[..size])
                    || self.sessions.len().saturating_sub(self.clients.len())
                        >= self.config.max_handshakes
                {
                    continue;
                }
                let state =
                    Session::server(&self.transport, &self.identity, self.wire.clone(), now);
                self.sessions.insert(addr, state);
            }
            if let Some(state) = self.sessions.get_mut(&addr)
                && let Err(reason) = state.input(&buffer[..size])
            {
                self.remove(addr, reason);
                continue;
            }
            self.drive(addr, now, false)?;
        }

        let mut addresses = std::mem::take(&mut self.addresses);
        addresses.clear();
        addresses.extend(self.sessions.keys().copied());
        for &addr in &addresses {
            self.drive(addr, now, true)?;
        }
        self.addresses = addresses;

        self.candidates.clear();
        for (&id, addr) in &self.clients {
            if let Some(state) = self.sessions.get(addr).filter(|state| state.available())
                && let Some(core) = &state.core
            {
                core.candidates(id.0, now, &mut self.candidates);
            }
        }
        for _ in 0..PACKETS_PER_TICK {
            let Some(candidate) = self
                .scheduler
                .select(&self.candidates)
                .and_then(|index| self.candidates.get(index))
                .copied()
            else {
                break;
            };
            let id = ClientId(candidate.client);
            self.candidates
                .retain(|item| item.client != candidate.client);
            let Some(&addr) = self.clients.get(&id) else {
                continue;
            };
            let Some(state) = self.sessions.get_mut(&addr) else {
                continue;
            };
            if state
                .core
                .as_mut()
                .is_some_and(|core| core.prepare(candidate.channel, now, &mut self.packet))
            {
                match state.data(&self.packet) {
                    Ok(()) => self.drive(addr, now, false)?,
                    Err(reason) => self.remove(addr, reason),
                }
            }
        }
        Ok(())
    }

    pub(super) fn drive(
        &mut self,
        addr: SocketAddr,
        now: Instant,
        advance: bool,
    ) -> io::Result<()> {
        let Some(state) = self.sessions.get_mut(&addr) else {
            return Ok(());
        };
        if advance && let Err(reason) = state.advance(now) {
            self.remove(addr, reason);
            return Ok(());
        }
        let previous = state.id;
        let limit = self.config.max_clients;
        let count = self.clients.len();
        let authorize = &mut self.authorizer;
        let next_id = &mut self.next_id;
        let mut admit = |credential: &[u8]| {
            if count >= limit || !authorize(credential) {
                return None;
            }
            let id = ClientId(*next_id);
            *next_id = next_id.checked_add(1)?;
            Some(id)
        };
        let limits = self.config.connection;
        let closed = state.drain::<UDP_BUFFER>(&self.socket, addr, now, limits, &mut admit)?;
        let closed = match closed {
            None if advance => match state.control(now) {
                Ok(()) => state.drain::<UDP_BUFFER>(&self.socket, addr, now, limits, &mut admit)?,
                Err(reason) => Some(reason),
            },
            closed => closed,
        };
        if let Some(reason) = closed {
            self.remove(addr, reason);
        } else if let Some(id) = state.id.filter(|_| previous.is_none()) {
            self.clients.insert(id, addr);
            self.record(Event::Connected(id));
        }
        Ok(())
    }
}
