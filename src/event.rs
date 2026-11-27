//! Endpoint lifecycle events.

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

/// Why a connection closed or failed to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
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
