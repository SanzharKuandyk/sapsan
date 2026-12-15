//! Read incoming transport events, advance the connection, and send queued work.

use std::{io, time::Instant};

use sapsan_core::transport::{ClientTransport, ClientTransportEvent};

use crate::{ChannelSet, DisconnectReason, EndpointProfile, Event, Scheduler};

use super::Client;

impl<C: ChannelSet, P: EndpointProfile, T: ClientTransport> Client<C, P, T> {
    /// Polls the transport, advances timers, and sends queued work.
    ///
    /// Supply a monotonically increasing clock. Use `next_event` to observe
    /// connection changes and `receive` to take complete messages.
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
        if self.session.is_none() {
            return Ok(());
        }
        let previous = self.id();
        let mut close_transport = false;
        {
            let Client {
                transport,
                session,
                limits,
                events,
                ..
            } = self;
            transport.poll(now, &mut |event| {
                let Some(active) = session.as_mut() else {
                    return;
                };
                match event {
                    ClientTransportEvent::Plaintext(bytes) => {
                        if let Err(reason) =
                            active.on_plaintext(bytes, now, *limits, &mut |_, _| None)
                            && let Some(ended) = session.take()
                        {
                            close_transport = true;
                            events.push_back(Event::Disconnected(ended.id(), reason));
                        }
                    }
                    ClientTransportEvent::Flushed => active.on_flushed(now),
                    ClientTransportEvent::Disconnected(error) => {
                        if let Some(ended) = session.take() {
                            events.push_back(Event::Disconnected(ended.id(), error.into()));
                        }
                    }
                }
            })?;
        }
        if close_transport {
            self.transport.close();
        }
        self.advance_session(now)?;
        if let Some(id) = self.id().filter(|_| previous.is_none()) {
            self.events.push_back(Event::Connected(id));
        }
        Ok(())
    }

    fn advance_session(&mut self, now: Instant) -> io::Result<()> {
        let Some(session) = &mut self.session else {
            return Ok(());
        };
        if let Err(reason) = session.advance_time(now) {
            self.end(reason);
            return Ok(());
        }
        if self.transport.can_send() && session.next_control_packet(now, &mut self.packet) {
            self.send_packet(now)?;
        }
        Ok(())
    }

    /// Schedules and transmits queued messages and protocol feedback.
    ///
    /// Emits up to `P::SETTINGS.packets_per_pass` packets while the congestion
    /// window and transport permit.
    pub fn flush(&mut self, now: Instant) -> io::Result<()> {
        if self.session.is_none() {
            return Ok(());
        }
        if !self.transport.can_send()
            && self.transport.flush()?
            && let Some(session) = &mut self.session
        {
            session.on_flushed(now);
        }
        for _ in 0..P::SETTINGS.packets_per_pass {
            if !self.transport.can_send() {
                break;
            }
            let Some(session) = &mut self.session else {
                break;
            };
            self.ready.clear();
            session.ready_sends(0, now, &mut self.ready);
            let Some(send) = self
                .scheduler
                .select(&self.ready)
                .and_then(|index| self.ready.get(index))
            else {
                break;
            };
            if !session.prepare_send(send.channel, now, &mut self.packet) {
                break;
            }
            if !self.send_packet(now)? {
                break;
            }
        }
        Ok(())
    }

    fn send_packet(&mut self, now: Instant) -> io::Result<bool> {
        if let Err(error) = self.transport.send(&self.packet) {
            self.end(DisconnectReason::from(error));
            return Ok(false);
        }
        let flushed = self.transport.flush()?;
        if flushed && let Some(session) = &mut self.session {
            session.on_flushed(now);
        }
        Ok(flushed && self.session.is_some())
    }
}
