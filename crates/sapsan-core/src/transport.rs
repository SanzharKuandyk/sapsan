//! Socket-agnostic peer transport interfaces for Sapsan clients and servers.
//!
//! Implement [`ClientTransport`] and [`ServerTransport`] to plug any packet
//! backend (such as UDP + DTLS, Steam NetworkingSockets, or an in-memory test
//! harness) directly into Sapsan with static dispatch and zero intermediate
//! payload copies.

use std::{fmt, io, time::Instant};

/// Minimum supported UDP datagram payload size in bytes.
pub const MIN_DATAGRAM_BYTES: usize = 1150;
/// Maximum supported UDP datagram payload size in bytes (standard IPv4/UDP MTU).
pub const MAX_DATAGRAM_BYTES: usize = 1472;

/// Opaque transport-level handle identifying one remote peer on a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u64);

/// A protected session or transport error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// The remote endpoint did not pass the transport's authentication checks.
    Authentication,
    /// The server certificate failed pin verification.
    Certificate,
    /// The remote endpoint closed its session.
    Closed,
    /// Application data requires an established session.
    NotReady,
    /// The protected transport reported a terminal error.
    Protocol,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authentication => "transport authentication failed",
            Self::Certificate => "server certificate failed pin verification",
            Self::Closed => "protected session closed",
            Self::NotReady => "protected session is not ready for application data",
            Self::Protocol => "protected session reported a terminal protocol error",
        })
    }
}

impl std::error::Error for TransportError {}

/// Event delivered by a [`ClientTransport`] during [`ClientTransport::poll`].
pub enum ClientTransportEvent<'a> {
    /// Authenticated application payload received from the server.
    Plaintext(&'a [u8]),
    /// All queued outbound datagrams have been accepted by the underlying network.
    Flushed,
    /// The transport reached a terminal state or was closed by the server.
    Disconnected(TransportError),
}

impl fmt::Debug for ClientTransportEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plaintext(bytes) => f.debug_tuple("Plaintext").field(&bytes.len()).finish(),
            Self::Flushed => f.write_str("Flushed"),
            Self::Disconnected(error) => f.debug_tuple("Disconnected").field(error).finish(),
        }
    }
}

/// Packet transport for a Sapsan client endpoint.
///
/// The transport owns underlying I/O (such as a `UdpSocket` or Steam
/// `NetConnection`) and any transport-level encryption/authentication. It must
/// only emit [`ClientTransportEvent::Plaintext`] for authenticated payloads and
/// must only signal [`ClientTransportEvent::Flushed`] (or return `Ok(true)` from
/// [`flush`](Self::flush)) once outbound bytes have been accepted by the network.
pub trait ClientTransport {
    /// Polls underlying network I/O, advances timers, and delivers events via `on_event`.
    fn poll(
        &mut self,
        now: Instant,
        on_event: &mut dyn FnMut(ClientTransportEvent<'_>),
    ) -> io::Result<()>;

    /// Whether the transport is connected and ready to accept an outbound packet.
    fn can_send(&self) -> bool;

    /// Queues one application packet for protected transmission.
    fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError>;

    /// Attempts to transmit any pending outbound datagrams.
    ///
    /// Returns `Ok(true)` once all queued outbound datagrams have been accepted
    /// by the network, or `Ok(false)` when backpressure retained data for later.
    fn flush(&mut self) -> io::Result<bool>;

    /// Queues a best-effort close notification.
    fn close(&mut self);
}

/// Event delivered by a [`ServerTransport`] during [`ServerTransport::poll`].
pub enum ServerTransportEvent<'a> {
    /// A new peer connection was opened by the transport.
    Connected {
        /// Transport-assigned peer handle.
        peer: PeerId,
        /// Optional transport-authenticated peer identity bytes
        /// (for example, an 8-byte little-endian SteamID64 on a Steam transport).
        identity: Option<&'a [u8]>,
    },
    /// Authenticated application payload received from `peer`.
    Plaintext {
        /// Transport-assigned peer handle.
        peer: PeerId,
        /// Authenticated plaintext packet bytes.
        bytes: &'a [u8],
    },
    /// All queued outbound datagrams for `peer` have been accepted by the network.
    Flushed {
        /// Transport-assigned peer handle.
        peer: PeerId,
    },
    /// The transport closed or failed for `peer`.
    Disconnected {
        /// Transport-assigned peer handle.
        peer: PeerId,
        /// Transport-level reason the peer disconnected.
        error: TransportError,
    },
}

impl fmt::Debug for ServerTransportEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connected { peer, identity } => f
                .debug_struct("Connected")
                .field("peer", peer)
                .field("has_identity", &identity.is_some())
                .finish(),
            Self::Plaintext { peer, bytes } => f
                .debug_struct("Plaintext")
                .field("peer", peer)
                .field("len", &bytes.len())
                .finish(),
            Self::Flushed { peer } => f.debug_struct("Flushed").field("peer", peer).finish(),
            Self::Disconnected { peer, error } => f
                .debug_struct("Disconnected")
                .field("peer", peer)
                .field("error", error)
                .finish(),
        }
    }
}

/// Packet transport for a Sapsan server endpoint.
///
/// Maps remote peers (socket addresses, Steam IDs, etc.) onto compact [`PeerId`]
/// handles and manages underlying I/O and transport-level security.
pub trait ServerTransport {
    /// Polls underlying network I/O, advances timers, and delivers events via `on_event`.
    fn poll(
        &mut self,
        now: Instant,
        on_event: &mut dyn FnMut(ServerTransportEvent<'_>),
    ) -> io::Result<()>;

    /// Whether `peer` is ready to accept an outbound application packet.
    fn can_send(&self, peer: PeerId) -> bool;

    /// Queues one application packet for protected transmission to `peer`.
    fn send(&mut self, peer: PeerId, plaintext: &[u8]) -> Result<(), TransportError>;

    /// Attempts to transmit any pending outbound datagrams for `peer`.
    ///
    /// Returns `Ok(true)` once all queued outbound datagrams for `peer` have been
    /// accepted by the network, or `Ok(false)` on backpressure.
    fn flush_peer(&mut self, peer: PeerId) -> io::Result<bool>;

    /// Queues a best-effort close notification for `peer` and drops its transport slot.
    fn close_peer(&mut self, peer: PeerId);
}

/// Statically dispatched sum type for choosing between two transports at runtime
/// (for example, UDP + DTLS versus Steam NetworkingSockets) without dynamic dispatch.
///
/// # Type Parameters
/// - `A`: First transport backend type. Used when the [`EitherTransport::Left`] variant is active.
/// - `B`: Second transport backend type. Used when the [`EitherTransport::Right`] variant is active.
#[derive(Debug)]
pub enum EitherTransport<A, B> {
    /// Uses the first transport backend.
    Left(A),
    /// Uses the second transport backend.
    Right(B),
}

impl<A: ClientTransport, B: ClientTransport> ClientTransport for EitherTransport<A, B> {
    fn poll(
        &mut self,
        now: Instant,
        on_event: &mut dyn FnMut(ClientTransportEvent<'_>),
    ) -> io::Result<()> {
        match self {
            Self::Left(inner) => inner.poll(now, on_event),
            Self::Right(inner) => inner.poll(now, on_event),
        }
    }

    fn can_send(&self) -> bool {
        match self {
            Self::Left(inner) => inner.can_send(),
            Self::Right(inner) => inner.can_send(),
        }
    }

    fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError> {
        match self {
            Self::Left(inner) => inner.send(plaintext),
            Self::Right(inner) => inner.send(plaintext),
        }
    }

    fn flush(&mut self) -> io::Result<bool> {
        match self {
            Self::Left(inner) => inner.flush(),
            Self::Right(inner) => inner.flush(),
        }
    }

    fn close(&mut self) {
        match self {
            Self::Left(inner) => inner.close(),
            Self::Right(inner) => inner.close(),
        }
    }
}

impl<A: ServerTransport, B: ServerTransport> ServerTransport for EitherTransport<A, B> {
    fn poll(
        &mut self,
        now: Instant,
        on_event: &mut dyn FnMut(ServerTransportEvent<'_>),
    ) -> io::Result<()> {
        match self {
            Self::Left(inner) => inner.poll(now, on_event),
            Self::Right(inner) => inner.poll(now, on_event),
        }
    }

    fn can_send(&self, peer: PeerId) -> bool {
        match self {
            Self::Left(inner) => inner.can_send(peer),
            Self::Right(inner) => inner.can_send(peer),
        }
    }

    fn send(&mut self, peer: PeerId, plaintext: &[u8]) -> Result<(), TransportError> {
        match self {
            Self::Left(inner) => inner.send(peer, plaintext),
            Self::Right(inner) => inner.send(peer, plaintext),
        }
    }

    fn flush_peer(&mut self, peer: PeerId) -> io::Result<bool> {
        match self {
            Self::Left(inner) => inner.flush_peer(peer),
            Self::Right(inner) => inner.flush_peer(peer),
        }
    }

    fn close_peer(&mut self, peer: PeerId) {
        match self {
            Self::Left(inner) => inner.close_peer(peer),
            Self::Right(inner) => inner.close_peer(peer),
        }
    }
}
