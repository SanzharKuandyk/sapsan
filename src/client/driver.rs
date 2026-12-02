//! Read incoming UDP, advance the connection, and send queued work.

use super::Client;
use crate::{ChannelSet, EndpointProfile, Event, RetryTiming, Scheduler};
use sapsan_transport::{DatagramSession, udp};
use std::{io, time::Instant};

impl<C: ChannelSet, P: EndpointProfile, S: Scheduler, R: RetryTiming, T: DatagramSession>
    Client<C, P, S, R, T>
{
    /// Reads the socket, advances timers, and sends queued work.
    ///
    /// Supply a monotonically increasing clock. Use `next_event` to observe
    /// connection changes and `receive` to take complete messages.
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
        let previous = self.id();
        self.receive_datagrams(now)?;
        self.advance_session(now)?;
        if let Some(id) = self.id().filter(|_| previous.is_none()) {
            self.events.push_back(Event::Connected(id));
        }
        Ok(())
    }

    fn receive_datagrams(&mut self, now: Instant) -> io::Result<()> {
        let mut scratch = [0; udp::SCRATCH_BYTES];
        let buffer = &mut scratch[..=P::SETTINGS.max_datagram_bytes];
        for _ in 0..P::SETTINGS.packets_per_pass {
            let Some(session) = &mut self.session else {
                break;
            };
            let Some((size, addr)) = udp::receive_from(&self.socket, buffer)? else {
                break;
            };
            if addr != self.remote || size > P::SETTINGS.max_datagram_bytes {
                continue;
            }
            if let Err(reason) = session.receive_datagram(&buffer[..size]) {
                self.end(reason);
                break;
            }
            self.flush_session(now)?;
        }
        Ok(())
    }

    fn advance_session(&mut self, now: Instant) -> io::Result<()> {
        let Some(session) = &mut self.session else {
            return Ok(());
        };
        if let Err(reason) = session
            .advance_time(now)
            .and_then(|()| session.control(now))
        {
            self.end(reason);
            return Ok(());
        }
        self.flush_session(now)
    }

    /// Schedules queued messages and protocol feedback. Call after producing outbound messages.
    pub fn flush(&mut self, now: Instant) -> io::Result<()> {
        let Some(session) = &mut self.session else {
            return Ok(());
        };
        self.ready.clear();
        session.ready_sends(0, now, &mut self.ready);
        let Some(send) = self
            .scheduler
            .select(&self.ready)
            .and_then(|index| self.ready.get(index))
        else {
            return Ok(());
        };
        match session.prepare_send(send.channel, now, &mut self.packet) {
            Ok(true) => self.flush_session(now),
            Ok(false) => Ok(()),
            Err(reason) => {
                self.end(reason);
                Ok(())
            }
        }
    }

    fn flush_session(&mut self, now: Instant) -> io::Result<()> {
        if let Some(session) = &mut self.session
            && let Some(reason) =
                session.flush(&self.socket, self.remote, now, self.limits, &mut |_| None)?
        {
            self.end(reason);
        }
        Ok(())
    }
}
