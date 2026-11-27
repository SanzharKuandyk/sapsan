//! Socket polling and scheduling for a server tick.

use super::Server;
use crate::{
    ChannelSet, ClientId, Event, RetryTiming, Scheduler, session::Session, socket::receive_from,
};
use std::{io, net::SocketAddr, time::Instant};

#[derive(Clone, Copy)]
enum Work {
    Flush,
    Advance,
}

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
        self.receive_datagrams(now)?;
        self.advance_sessions(now)?;
        self.send_queued(now)
    }

    fn receive_datagrams(&mut self, now: Instant) -> io::Result<()> {
        let mut buffer = [0; UDP_BUFFER];
        for _ in 0..PACKETS_PER_TICK {
            let Some((size, addr)) = receive_from(&self.socket, &mut buffer)? else {
                break;
            };
            if size >= UDP_BUFFER {
                continue;
            }
            if !self.sessions.contains_key(&addr) {
                if !self.protection.can_start(&buffer[..size])
                    || self.sessions.len().saturating_sub(self.clients.len())
                        >= self.config.max_handshakes
                {
                    continue;
                }
                let state = Session::server(&self.protection, self.wire.clone(), now);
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
            self.service_session(addr, now, Work::Advance)?;
        }
        self.addresses = addresses;

        Ok(())
    }

    fn send_queued(&mut self, now: Instant) -> io::Result<()> {
        self.ready.clear();
        for (&id, addr) in &self.clients {
            if let Some(state) = self.sessions.get(addr) {
                state.ready_sends(id.0, now, &mut self.ready);
            }
        }
        for _ in 0..PACKETS_PER_TICK {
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
            let Some(&addr) = self.clients.get(&id) else {
                continue;
            };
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
        self.service_session(addr, now, Work::Flush)
    }

    fn service_session(&mut self, addr: SocketAddr, now: Instant, work: Work) -> io::Result<()> {
        let Some(state) = self.sessions.get_mut(&addr) else {
            return Ok(());
        };
        if matches!(work, Work::Advance)
            && let Err(reason) = state.advance_time(now)
        {
            self.remove(addr, reason);
            return Ok(());
        }
        let previous = state.id();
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
        let closed = state.flush::<UDP_BUFFER>(&self.socket, addr, now, limits, &mut admit)?;
        let closed = match closed {
            None if matches!(work, Work::Advance) => match state.control(now) {
                Ok(()) => state.flush::<UDP_BUFFER>(&self.socket, addr, now, limits, &mut admit)?,
                Err(reason) => Some(reason),
            },
            closed => closed,
        };
        if let Some(reason) = closed {
            self.remove(addr, reason);
        } else if let Some(id) = state.id().filter(|_| previous.is_none()) {
            self.clients.insert(id, addr);
            self.record(Event::Connected(id));
        }
        Ok(())
    }
}
