//! Public server API and per-client state.

mod driver;

use crate::{
    AdaptiveRetry, ChannelSet, ClientId, DeficitRoundRobin, DisconnectReason, EndpointProfile,
    Limits, Message, PlayerId, ReadySend, RetryTiming, Scheduler, SendError, SendOutcome,
    ServerEvent, Trace, session::Session,
};
use sapsan_core::Connection;
use sapsan_transport::{DatagramSession, ServerTransport, udp};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    time::Instant,
};
type Authorize<Identity> = dyn FnMut(&[u8]) -> Option<Identity> + Send;

struct ConnectedClient<Identity> {
    address: SocketAddr,
    player_id: Identity,
}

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
/// The optional profile selects local polling and session settings.
pub struct Server<
    C,
    P = crate::DefaultProfile,
    S = DeficitRoundRobin,
    R = AdaptiveRetry,
    Identity = PlayerId,
    T = crate::DefaultTransport,
> {
    profile: std::marker::PhantomData<fn() -> P>,
    socket: UdpSocket,
    config: ServerConfig,
    transport: Box<dyn ServerTransport<Session = T> + Send>,
    wire: &'static [u8],
    sessions: BTreeMap<SocketAddr, Session<C, R, T>>,
    clients: BTreeMap<ClientId, ConnectedClient<Identity>>,
    next_id: u64,
    queued_bytes: usize,
    authorizer: Box<Authorize<Identity>>,
    scheduler: S,
    ready: Vec<ReadySend>,
    addresses: Vec<SocketAddr>,
    packet: Vec<u8>,
    events: VecDeque<ServerEvent<Identity>>,
    receive_cursors: BTreeMap<u8, ClientId>,
}

impl<
    C: ChannelSet,
    P: EndpointProfile,
    S: Scheduler,
    R: RetryTiming,
    Identity: Clone,
    T: DatagramSession,
> Server<C, P, S, R, Identity, T>
{
    /// Binds a socket, configures the transport, and installs the game's credential check.
    ///
    /// `tick` calls the callback after establishing the protected connection.
    /// Return the authenticated player's ID to admit the connection, or `None` to
    /// reject it. The transport factory receives the maximum UDP payload.
    ///
    /// # Errors
    /// Returns an error if the socket cannot bind or the limits are invalid.
    pub fn bind_with_transport<B: ServerTransport<Session = T> + Send + 'static>(
        addr: impl ToSocketAddrs,
        config: ServerConfig,
        authorize: impl FnMut(&[u8]) -> Option<Identity> + Send + 'static,
        create_transport: impl FnOnce(usize) -> io::Result<B>,
    ) -> io::Result<Self> {
        const { P::SETTINGS.validate() };
        let wire = Connection::<C, R>::admission_settings(config.connection)?;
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
        let transport = create_transport(P::SETTINGS.max_datagram_bytes)?;
        let socket = udp::bind(addr)?;
        Ok(Self {
            profile: std::marker::PhantomData,
            socket,
            config,
            transport: Box::new(transport),
            wire,
            sessions: BTreeMap::new(),
            clients: BTreeMap::new(),
            next_id: 1,
            queued_bytes: 0,
            authorizer: Box::new(authorize),
            scheduler: S::default(),
            ready: Vec::new(),
            addresses: Vec::new(),
            packet: Vec::new(),
            events: VecDeque::new(),
            receive_cursors: BTreeMap::new(),
        })
    }

    /// Returns the bound socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Returns the player admitted on a currently connected client ID.
    pub fn player_id(&self, client: ClientId) -> Option<Identity> {
        self.clients
            .get(&client)
            .map(|client| client.player_id.clone())
    }

    /// Iterates over live connection IDs and their application identities in connection order.
    pub fn connected_clients(&self) -> impl ExactSizeIterator<Item = (ClientId, &Identity)> {
        self.clients
            .iter()
            .map(|(&id, client)| (id, &client.player_id))
    }

    /// Takes the next message from one specific connection and channel.
    pub fn receive_from(&mut self, client: ClientId, channel: u8) -> Option<Message> {
        let address = self.clients.get(&client)?.address;
        self.sessions
            .get_mut(&address)?
            .messages_mut()?
            .receive(channel)
    }

    /// Queues a message for the given client on the channel you choose.
    ///
    /// Call `tick` to send queued messages. Success means the queue accepted the payload.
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
        self.enqueue(client, message, |connection, payload, max, free| {
            connection.send(channel, key, payload, max, free)
        })
    }

    /// Queues one recipient's reference to an immutable message. Clone the Arc for each
    /// recipient. Supply a key to use the channel's replacement policy.
    pub fn send_shared(
        &mut self,
        client: ClientId,
        channel: u8,
        key: Option<u64>,
        message: std::sync::Arc<[u8]>,
    ) -> Result<SendOutcome, SendError<std::sync::Arc<[u8]>>> {
        self.enqueue(client, message, |connection, payload, max, free| {
            connection.send_shared(channel, key, payload, max, free)
        })
    }

    fn enqueue<M>(
        &mut self,
        client: ClientId,
        payload: M,
        send: impl FnOnce(&mut Connection<C, R>, M, usize, usize) -> Result<SendOutcome, SendError<M>>,
    ) -> Result<SendOutcome, SendError<M>> {
        let Some(connection) = self
            .clients
            .get(&client)
            .and_then(|client| self.sessions.get_mut(&client.address))
            .and_then(Session::messages_mut)
        else {
            return Err(SendError::Disconnected(payload));
        };
        let before = connection.queued_bytes();
        let maximum = self.config.send_bytes;
        let result = send(connection, payload, maximum, maximum - self.queued_bytes);
        self.queued_bytes = self.queued_bytes - before + connection.queued_bytes();
        result
    }

    /// Takes the next complete message from the requested channel.
    pub fn receive(&mut self, channel: u8) -> Option<(ClientId, Message)> {
        let cursor = self
            .receive_cursors
            .get(&channel)
            .copied()
            .unwrap_or(ClientId(0));
        use std::ops::Bound::{Excluded, Unbounded};
        for (&id, client) in self
            .clients
            .range((Excluded(cursor), Unbounded))
            .chain(self.clients.range(..=cursor))
        {
            if let Some(message) = self
                .sessions
                .get_mut(&client.address)
                .and_then(Session::messages_mut)
                .and_then(|messages| messages.receive(channel))
            {
                self.receive_cursors.insert(channel, id);
                return Some((id, message));
            }
        }
        None
    }

    /// Returns the oldest retained connection event.
    ///
    /// The queue retains up to twice the configured client capacity, with a minimum of 16 entries.
    pub fn next_event(&mut self) -> Option<ServerEvent<Identity>> {
        self.events.pop_front()
    }

    /// Returns the next trace event retained for a connected client.
    pub fn next_trace(&mut self, client: ClientId) -> Option<Trace> {
        let state = self.sessions.get_mut(&self.clients.get(&client)?.address)?;
        state.messages_mut()?.next_trace()
    }

    /// Closes an admitted connection. The close message is best effort.
    pub fn disconnect(&mut self, client: ClientId, now: Instant) -> io::Result<()> {
        let Some(client) = self.clients.get(&client) else {
            return Ok(());
        };
        let addr = client.address;
        if let Some(state) = self.sessions.get_mut(&addr) {
            state.close();
        }
        self.flush_session(addr, now)?;
        self.remove(addr, DisconnectReason::Closed);
        Ok(())
    }

    fn remove(&mut self, address: SocketAddr, reason: DisconnectReason) {
        let Some(session) = self.sessions.remove(&address) else {
            return;
        };
        self.queued_bytes -= session.queued_bytes();
        if let Some(id) = session.id()
            && let Some(client) = self.clients.remove(&id)
        {
            self.record(ServerEvent::Disconnected {
                client_id: id,
                player_id: client.player_id,
                reason,
            });
        }
    }

    fn record(&mut self, event: ServerEvent<Identity>) {
        let max = self.config.max_clients.saturating_mul(2).max(16);
        if self.events.len() == max {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }
}
