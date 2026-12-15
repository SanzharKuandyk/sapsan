//! Endpoint lifecycle events.

use std::fmt;

use sapsan_core::transport::TransportError;

/// Server-assigned ID for one connection. Reconnecting gives a client a fresh ID.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub(crate) u64);

impl ClientId {
    /// Returns the raw server-assigned numeric identifier for this connection.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Player identity assigned by the game during admission.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlayerId(pub u64);

/// A connection change observed by the client.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Event {
    /// The client completed admission.
    Connected(ClientId),
    /// The connection ended. An unsuccessful client attempt has no ID.
    Disconnected(Option<ClientId>, DisconnectReason),
}

/// A connection change observed by the server after admission.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ServerEvent<Identity = PlayerId> {
    /// The game admitted this player on a new connection.
    Connected {
        /// Server-assigned connection handle.
        client_id: ClientId,
        /// Application identity returned by the admission authorizer.
        player_id: Identity,
    },
    /// This player's connection ended.
    Disconnected {
        /// Server-assigned connection handle.
        client_id: ClientId,
        /// Application identity that owned the connection.
        player_id: Identity,
        /// Reason the connection ended.
        reason: DisconnectReason,
    },
}

/// Why a connection closed or failed to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// The remote endpoint did not pass the transport's authentication checks.
    Authentication,
    /// The server leaf certificate failed pin verification.
    Certificate,
    /// The application declined the credential or capacity was exhausted.
    Rejected,
    /// The protocol version or channel settings did not agree.
    Incompatible,
    /// Handshake, admission or keepalive timed out.
    Timeout,
    /// An endpoint closed the session.
    Closed,
    /// The protected transport reported a terminal error.
    Transport,
}

impl From<TransportError> for DisconnectReason {
    fn from(error: TransportError) -> Self {
        match error {
            TransportError::Authentication => Self::Authentication,
            TransportError::Certificate => Self::Certificate,
            TransportError::Closed => Self::Closed,
            TransportError::NotReady | TransportError::Protocol => Self::Transport,
        }
    }
}
