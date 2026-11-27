//! Public server API and per-client state.

mod driver;

use crate::{
    AdaptiveRetry, Certificate, ChannelSet, ClientId, DeficitRoundRobin, DisconnectReason, Event,
    Limits, Message, RetryTiming, Scheduler, SendError, SendOutcome, Trace,
    session::Session,
    socket::{DEFAULT_BUFFER, DEFAULT_PACKET_LIMIT, bind, validate_profile},
};
use sapsan_core::{Candidate, Connection};
use sapsan_transport::{ServerIdentity, TransportConfig};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    time::Instant,
};
type Authorize = dyn FnMut(&[u8]) -> bool + Send;

/// Resource limits for the server and each admitted connection.
#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    /// Maximum number of admitted clients.
    pub max_clients: usize,
    /// Maximum number of pending handshakes or admissions.
    pub max_handshakes: usize,
    /// Maximum queued send bytes across admitted clients.
    pub send_bytes: usize,
    /// Per-connection limits. The aggregate receive ceiling is this receive
    /// budget multiplied by the configured maximum number of clients.
    pub connection: Limits,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_clients: 64,
            max_handshakes: 32,
            send_bytes: 4 * 1024 * 1024,
            connection: Limits::default(),
        }
    }
}

/// Caller-driven network server.
///
/// The final two const parameters select the UDP scratch size (including the
/// truncation-detection byte) and the packet limit for each polling pass.
pub struct Server<
    C,
    S = DeficitRoundRobin,
    R = AdaptiveRetry,
    const UDP_BUFFER: usize = DEFAULT_BUFFER,
    const PACKETS_PER_TICK: usize = DEFAULT_PACKET_LIMIT,
> {
    socket: UdpSocket,
    config: ServerConfig,
    identity: ServerIdentity,
    transport: TransportConfig,
    wire: Vec<u8>,
    sessions: BTreeMap<SocketAddr, Session<C, R>>,
    clients: BTreeMap<ClientId, SocketAddr>,
    next_id: u64,
    authorizer: Box<Authorize>,
    scheduler: S,
    candidates: Vec<Candidate>,
    addresses: Vec<SocketAddr>,
    packet: Vec<u8>,
    events: VecDeque<Event>,
    receive_cursor: Option<ClientId>,
}

impl<
    C: ChannelSet,
    S: Scheduler,
    R: RetryTiming,
    const UDP_BUFFER: usize,
    const PACKETS_PER_TICK: usize,
> Server<C, S, R, UDP_BUFFER, PACKETS_PER_TICK>
{
    /// Binds a UDP socket and installs the game's credential check.
    ///
    /// The callback is invoked on the tick thread after DTLS and wire negotiation.
    /// Return true to admit the caller. Credentials up to 256 bytes are supported.
    ///
    /// # Errors
    /// Returns an error if the socket cannot bind or the limits are invalid.
    pub fn bind(
        addr: impl ToSocketAddrs,
        identity: Certificate,
        config: ServerConfig,
        authorize: impl FnMut(&[u8]) -> bool + Send + 'static,
    ) -> io::Result<Self> {
        validate_profile::<UDP_BUFFER, PACKETS_PER_TICK>();
        let layout = Connection::<C, R>::new(config.connection)?;
        if config.max_clients == 0
            || config.max_handshakes == 0
            || config
                .max_clients
                .checked_mul(config.connection.receive_bytes)
                .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid server capacity",
            ));
        }
        let identity = identity.into_server_identity()?;
        let socket = bind(addr)?;
        Ok(Self {
            socket,
            config,
            identity,
            transport: TransportConfig::new(UDP_BUFFER - 1)?,
            wire: layout.wire_settings(),
            sessions: BTreeMap::new(),
            clients: BTreeMap::new(),
            next_id: 1,
            authorizer: Box::new(authorize),
            scheduler: S::default(),
            candidates: Vec::new(),
            addresses: Vec::new(),
            packet: Vec::new(),
            events: VecDeque::new(),
            receive_cursor: None,
        })
    }

    /// Returns the bound socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Queues an owned message for a client.
    pub fn send(
        &mut self,
        client: ClientId,
        channel: u8,
        message: Message,
    ) -> Result<SendOutcome, SendError> {
        self.send_inner(client, channel, None, message)
    }

    /// Queues a message with an application key for a replacement strategy.
    pub fn send_keyed(
        &mut self,
        client: ClientId,
        channel: u8,
        key: u64,
        message: Message,
    ) -> Result<SendOutcome, SendError> {
        self.send_inner(client, channel, Some(key), message)
    }

    fn send_inner(
        &mut self,
        client: ClientId,
        channel: u8,
        key: Option<u64>,
        message: Message,
    ) -> Result<SendOutcome, SendError> {
        let used: usize = self
            .sessions
            .values()
            .filter_map(|state| state.core.as_ref())
            .map(Connection::queued_bytes)
            .sum();
        let max = self.config.send_bytes;
        let Some(core) = self
            .clients
            .get(&client)
            .and_then(|addr| self.sessions.get_mut(addr))
            .and_then(|state| state.core.as_mut())
        else {
            return Err(SendError::Disconnected(message));
        };
        core.send(channel, key, message, max, max.saturating_sub(used))
    }

    /// Takes the next complete message from the requested channel.
    pub fn receive(&mut self, channel: u8) -> Option<(ClientId, Message)> {
        let cursor = self.receive_cursor.unwrap_or(ClientId(0));
        use std::ops::Bound::{Excluded, Unbounded};
        for (&id, addr) in self
            .clients
            .range((Excluded(cursor), Unbounded))
            .chain(self.clients.range(..=cursor))
        {
            if let Some(message) = self
                .sessions
                .get_mut(addr)
                .and_then(|state| state.core.as_mut())
                .and_then(|core| core.receive(channel))
            {
                self.receive_cursor = Some(id);
                return Some((id, message));
            }
        }
        None
    }

    /// Returns the oldest retained connection event.
    ///
    /// The queue retains up to twice the configured client capacity, with a minimum of 16 entries.
    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Returns the next trace event retained for a connected client.
    pub fn next_trace(&mut self, client: ClientId) -> Option<Trace> {
        let state = self.sessions.get_mut(self.clients.get(&client)?)?;
        state.core.as_mut()?.next_trace()
    }

    /// Closes an admitted connection. The close message is best effort.
    pub fn disconnect(&mut self, client: ClientId, now: Instant) -> io::Result<()> {
        let Some(addr) = self.clients.get(&client).copied() else {
            return Ok(());
        };
        if let Some(state) = self.sessions.get_mut(&addr) {
            state.close();
        }
        self.drive(addr, now, false)?;
        self.remove(addr, DisconnectReason::Closed);
        Ok(())
    }

    fn remove(&mut self, address: SocketAddr, reason: DisconnectReason) {
        if let Some(id) = self.sessions.remove(&address).and_then(|state| state.id)
            && self.clients.remove(&id).is_some()
        {
            self.record(Event::Disconnected(Some(id), reason));
        }
    }

    fn record(&mut self, event: Event) {
        let max = self.config.max_clients.saturating_mul(2).max(16);
        if self.events.len() == max {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }
}
