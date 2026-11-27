use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    sync::Arc,
    time::Instant,
};

use sapsan_core::{Candidate, Connection};

use crate::{
    AdaptiveRetry, Certificate, ChannelSet, DeficitRoundRobin, DisconnectReason, Fingerprint,
    Limits, Message, RetryTiming, Scheduler, SendError, SendOutcome, Trace,
    session::{self, DATAGRAM_SIZE, MAX_CREDENTIAL, Session},
};

const TICK_PACKETS: usize = 128;
type Authorize = dyn FnMut(&[u8]) -> bool + Send;

/// The server-assigned identifier for one admitted client.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub(crate) u64);

/// A change in the admission or connection state.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Event {
    /// The client completed admission.
    Connected(ClientId),
    /// The connection ended. An unsuccessful client attempt has no ID.
    Disconnected(Option<ClientId>, DisconnectReason),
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
pub struct Server<C, S = DeficitRoundRobin, R = AdaptiveRetry> {
    socket: UdpSocket,
    config: ServerConfig,
    identity: Certificate,
    dtls: Arc<dimpl::Config>,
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

impl<C: ChannelSet, S: Scheduler, R: RetryTiming> Server<C, S, R> {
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
        identity.validate()?;
        let socket = bind(addr)?;
        Ok(Self {
            socket,
            config,
            identity,
            dtls: session::config()?,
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

    /// Advances the server using a monotonically increasing time.
    ///
    /// # Errors
    /// Returns unexpected socket errors. Connection failures are reported as events.
    pub fn tick(&mut self, now: Instant) -> io::Result<()> {
        let mut buffer = [0; DATAGRAM_SIZE + 1];
        for _ in 0..TICK_PACKETS {
            let Some((size, addr)) = receive_from(&self.socket, &mut buffer)? else {
                break;
            };
            if size > DATAGRAM_SIZE {
                continue;
            }
            if !self.sessions.contains_key(&addr) {
                if !client_hello(&buffer[..size])
                    || self.sessions.len().saturating_sub(self.clients.len())
                        >= self.config.max_handshakes
                {
                    continue;
                }
                let state =
                    Session::server(self.dtls.clone(), &self.identity, self.wire.clone(), now);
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
        for _ in 0..TICK_PACKETS {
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

    fn drive(&mut self, addr: SocketAddr, now: Instant, advance: bool) -> io::Result<()> {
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
        let result = state.drain(&self.socket, addr, now, limits, &mut admit)?;
        let result = match result {
            Ok(()) if advance => match state.control(now) {
                Ok(()) => state.drain(&self.socket, addr, now, limits, &mut admit)?,
                Err(reason) => Err(reason),
            },
            result => result,
        };
        if let Err(reason) = result {
            self.remove(addr, reason);
        } else if let Some(id) = state.id.filter(|_| previous.is_none()) {
            self.clients.insert(id, addr);
            self.record(Event::Connected(id));
        }
        Ok(())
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

/// Caller-driven network client.
pub struct Client<C, S = DeficitRoundRobin, R = AdaptiveRetry> {
    socket: UdpSocket,
    remote: SocketAddr,
    session: Option<Session<C, R>>,
    limits: Limits,
    scheduler: S,
    candidates: Vec<Candidate>,
    packet: Vec<u8>,
    events: VecDeque<Event>,
}

impl<C: ChannelSet, S: Scheduler, R: RetryTiming> Client<C, S, R> {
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
                session::config()?,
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
        let mut buffer = [0; DATAGRAM_SIZE + 1];
        let mut refuse = |_: &[u8]| None;
        for _ in 0..TICK_PACKETS {
            let Some((size, addr)) = receive_from(&self.socket, &mut buffer)? else {
                break;
            };
            if addr != self.remote || size > DATAGRAM_SIZE {
                continue;
            }
            if let Err(reason) = state.input(&buffer[..size]) {
                self.end(reason);
                return Ok(());
            }
            if let Err(reason) =
                state.drain(&self.socket, self.remote, now, self.limits, &mut refuse)?
            {
                self.end(reason);
                return Ok(());
            }
        }
        if let Err(reason) = state.advance(now).and_then(|()| state.control(now)) {
            self.end(reason);
            return Ok(());
        }
        if let Err(reason) =
            state.drain(&self.socket, self.remote, now, self.limits, &mut refuse)?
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
                } else if let Err(reason) =
                    state.drain(&self.socket, self.remote, now, self.limits, &mut refuse)?
                {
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
            let _ = state.drain(&self.socket, self.remote, now, self.limits, &mut |_| None)?;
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

fn bind(addr: impl ToSocketAddrs) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(addr)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn client_hello(packet: &[u8]) -> bool {
    packet.len() >= 25 && matches!(packet[..5], [22, 0xfe, 0xfd | 0xff, 0, 0]) && packet[13] == 1
}

fn receive_from(socket: &UdpSocket, bytes: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
    loop {
        match socket.recv_from(bytes) {
            Ok(value) => return Ok(Some(value)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                ) || (cfg!(windows) && error.raw_os_error() == Some(10040)) => {}
            Err(error) => return Err(error),
        }
    }
}
