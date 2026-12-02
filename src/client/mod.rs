//! Public client API.

mod driver;

use crate::{
    AdaptiveRetry, ChannelSet, ClientId, DeficitRoundRobin, DisconnectReason, EndpointProfile,
    Event, Limits, Message, ReadySend, RetryTiming, Scheduler, SendError, SendOutcome, Trace,
    session::{MAX_CREDENTIAL, Session},
};
use sapsan_core::Connection;
use sapsan_transport::{DatagramSession, udp};
use std::{
    collections::VecDeque,
    io,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    time::Instant,
};

/// Caller-driven network client.
/// The optional profile selects local polling and session settings.
pub struct Client<
    C,
    P = crate::DefaultProfile,
    S = DeficitRoundRobin,
    R = AdaptiveRetry,
    T = crate::DefaultTransport,
> {
    profile: std::marker::PhantomData<fn() -> P>,
    socket: UdpSocket,
    remote: SocketAddr,
    session: Option<Session<C, R, T>>,
    limits: Limits,
    scheduler: S,
    ready: Vec<ReadySend>,
    packet: Vec<u8>,
    events: VecDeque<Event>,
}

impl<C: ChannelSet, P: EndpointProfile, S: Scheduler, R: RetryTiming, T: DatagramSession>
    Client<C, P, S, R, T>
{
    /// Binds a socket and creates a protected association for the remote address.
    ///
    /// The factory receives the maximum UDP payload and the connection's start time.
    ///
    /// # Errors
    /// Returns an error for invalid limits, an oversized credential or a socket failure.
    pub fn connect_with_transport(
        local: impl ToSocketAddrs,
        remote: SocketAddr,
        credential: &[u8],
        limits: Limits,
        now: Instant,
        create_transport: impl FnOnce(usize, Instant) -> io::Result<T>,
    ) -> io::Result<Self> {
        const { P::SETTINGS.validate() };
        let wire = Connection::<C, R>::admission_settings(limits)?;
        if credential.len() > MAX_CREDENTIAL {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "credential exceeds 256 bytes",
            ));
        }
        let socket = udp::bind(local)?;
        let transport = create_transport(P::SETTINGS.max_datagram_bytes, now)?;
        Ok(Self {
            profile: std::marker::PhantomData,
            socket,
            remote,
            session: Some(Session::client(
                &P::SETTINGS,
                transport,
                wire,
                credential,
                now,
            )),
            limits,
            scheduler: S::default(),
            ready: Vec::new(),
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
        self.session.as_ref()?.id()
    }

    /// Queues a message for the server on the channel you choose.
    ///
    /// Call `tick` to send queued messages. Success means the queue accepted the payload.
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
        let Some(messages) = self.session.as_mut().and_then(Session::messages_mut) else {
            return Err(SendError::Disconnected(message));
        };
        messages.send(channel, key, message, self.limits.send_bytes, usize::MAX)
    }

    /// Takes the next complete message from the server on this channel.
    pub fn receive(&mut self, channel: u8) -> Option<Message> {
        self.session.as_mut()?.messages_mut()?.receive(channel)
    }

    /// Returns the next retained connection event.
    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Returns the next retained trace event.
    pub fn next_trace(&mut self) -> Option<Trace> {
        self.session.as_mut()?.messages_mut()?.next_trace()
    }

    /// Closes the session. The close message is best effort.
    pub fn disconnect(&mut self, now: Instant) -> io::Result<()> {
        if let Some(state) = &mut self.session {
            state.close();
            let _ = state.flush(&self.socket, self.remote, now, self.limits, &mut |_| None)?;
        }
        self.end(DisconnectReason::Closed);
        Ok(())
    }

    fn end(&mut self, reason: DisconnectReason) {
        if let Some(state) = self.session.take() {
            self.events
                .push_back(Event::Disconnected(state.id(), reason));
        }
    }
}
