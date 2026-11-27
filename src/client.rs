//! Public client API and socket polling.

use crate::{
    AdaptiveRetry, ChannelSet, ClientId, DeficitRoundRobin, DisconnectReason, Event, Fingerprint,
    Limits, Message, RetryTiming, Scheduler, SendError, SendOutcome, Trace,
    session::{MAX_CREDENTIAL, Session},
    socket::{DEFAULT_BUFFER, DEFAULT_PACKET_LIMIT, bind, receive_from, validate_profile},
};
use sapsan_core::{Candidate, Connection};
use sapsan_transport::TransportConfig;
use std::{
    collections::VecDeque,
    io,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    time::Instant,
};

/// Caller-driven network client.
/// The final two const parameters select the UDP scratch size (including the
/// truncation-detection byte) and the packet limit for each polling pass.
pub struct Client<
    C,
    S = DeficitRoundRobin,
    R = AdaptiveRetry,
    const UDP_BUFFER: usize = DEFAULT_BUFFER,
    const PACKETS_PER_TICK: usize = DEFAULT_PACKET_LIMIT,
> {
    socket: UdpSocket,
    remote: SocketAddr,
    session: Option<Session<C, R>>,
    limits: Limits,
    scheduler: S,
    candidates: Vec<Candidate>,
    packet: Vec<u8>,
    events: VecDeque<Event>,
}

impl<
    C: ChannelSet,
    S: Scheduler,
    R: RetryTiming,
    const UDP_BUFFER: usize,
    const PACKETS_PER_TICK: usize,
> Client<C, S, R, UDP_BUFFER, PACKETS_PER_TICK>
{
    /// Binds a local socket and starts connecting to the remote server.
    ///
    /// Provision the expected certificate pin through a trusted channel.
    ///
    /// # Errors
    /// Returns an error for invalid limits, an oversized credential or a socket failure.
    pub fn connect(
        local: impl ToSocketAddrs,
        remote: SocketAddr,
        pin: Fingerprint,
        credential: &[u8],
        limits: Limits,
        now: Instant,
    ) -> io::Result<Self> {
        validate_profile::<UDP_BUFFER, PACKETS_PER_TICK>();
        let wire = Connection::<C, R>::new(limits)?.wire_settings();
        if credential.len() > MAX_CREDENTIAL {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "credential exceeds 256 bytes",
            ));
        }
        let socket = bind(local)?;
        Ok(Self {
            socket,
            remote,
            session: Some(Session::client(
                &TransportConfig::new(UDP_BUFFER - 1)?,
                pin,
                wire,
                credential,
                now,
            )?),
            limits,
            scheduler: S::default(),
            candidates: Vec::new(),
            packet: Vec::new(),
            events: VecDeque::new(),
        })
    }

    /// Returns the bound socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Returns the client identifier once admitted.
    pub fn id(&self) -> Option<ClientId> {
        self.session.as_ref()?.id
    }

    /// Queues an owned message for the server.
    pub fn send(&mut self, channel: u8, message: Message) -> Result<SendOutcome, SendError> {
        self.send_inner(channel, None, message)
    }

    /// Queues a message with an application key for a replacement strategy.
    pub fn send_keyed(
        &mut self,
        channel: u8,
        key: u64,
        message: Message,
    ) -> Result<SendOutcome, SendError> {
        self.send_inner(channel, Some(key), message)
    }

    fn send_inner(
        &mut self,
        channel: u8,
        key: Option<u64>,
        message: Message,
    ) -> Result<SendOutcome, SendError> {
        let Some(core) = self.session.as_mut().and_then(|state| state.core.as_mut()) else {
            return Err(SendError::Disconnected(message));
        };
        core.send(channel, key, message, self.limits.send_bytes, usize::MAX)
    }

    /// Takes the next complete message from the server on this channel.
    pub fn receive(&mut self, channel: u8) -> Option<Message> {
        self.session.as_mut()?.core.as_mut()?.receive(channel)
    }

    /// Returns the next retained connection event.
    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Returns the next retained trace event.
    pub fn next_trace(&mut self) -> Option<Trace> {
        self.session.as_mut()?.core.as_mut()?.next_trace()
    }

    /// Advances the client using a monotonically increasing time.
    ///
    /// # Errors
    /// Returns unexpected socket errors. Connection failures are reported as events.
    pub fn tick(&mut self, now: Instant) -> io::Result<()> {
        let Some(state) = &mut self.session else {
            return Ok(());
        };
        let previous = state.id;
        let mut buffer = [0; UDP_BUFFER];
        let mut refuse = |_: &[u8]| None;
        for _ in 0..PACKETS_PER_TICK {
            let Some((size, addr)) = receive_from(&self.socket, &mut buffer)? else {
                break;
            };
            if addr != self.remote || size >= UDP_BUFFER {
                continue;
            }
            if let Err(reason) = state.input(&buffer[..size]) {
                self.end(reason);
                return Ok(());
            }
            if let Some(reason) = state.drain::<UDP_BUFFER>(
                &self.socket,
                self.remote,
                now,
                self.limits,
                &mut refuse,
            )? {
                self.end(reason);
                return Ok(());
            }
        }
        if let Err(reason) = state.advance(now).and_then(|()| state.control(now)) {
            self.end(reason);
            return Ok(());
        }
        if let Some(reason) =
            state.drain::<UDP_BUFFER>(&self.socket, self.remote, now, self.limits, &mut refuse)?
        {
            self.end(reason);
            return Ok(());
        }
        if let Some(id) = state.id.filter(|_| previous.is_none()) {
            self.events.push_back(Event::Connected(id));
        }
        if state.available()
            && let Some(core) = &mut state.core
        {
            self.candidates.clear();
            core.candidates(0, now, &mut self.candidates);
            let selected = self
                .scheduler
                .select(&self.candidates)
                .and_then(|index| self.candidates.get(index));
            if selected
                .is_some_and(|candidate| core.prepare(candidate.channel, now, &mut self.packet))
            {
                if let Err(reason) = state.data(&self.packet) {
                    self.end(reason);
                } else if let Some(reason) = state.drain::<UDP_BUFFER>(
                    &self.socket,
                    self.remote,
                    now,
                    self.limits,
                    &mut refuse,
                )? {
                    self.end(reason);
                }
            }
        }
        Ok(())
    }

    /// Closes the session. The close message is best effort.
    pub fn disconnect(&mut self, now: Instant) -> io::Result<()> {
        if let Some(state) = &mut self.session {
            state.close();
            let _ = state.drain::<UDP_BUFFER>(
                &self.socket,
                self.remote,
                now,
                self.limits,
                &mut |_| None,
            )?;
        }
        self.end(DisconnectReason::Closed);
        Ok(())
    }

    fn end(&mut self, reason: DisconnectReason) {
        if let Some(state) = self.session.take() {
            self.events.push_back(Event::Disconnected(state.id, reason));
        }
    }
}
