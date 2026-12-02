//! Interface shared by protected datagram backends and the endpoint driver.

use std::{fmt, time::Instant};

use crate::Datagram;

/// A protected session error.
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

/// Next result from a protected session.
pub enum Poll<'transport, 'buffer> {
    /// Internal state advanced. Poll again for more output.
    Progress,
    /// Authenticated application bytes.
    Plaintext(&'buffer [u8]),
    /// Ciphertext to hand to the network.
    Datagram(Datagram<'transport, 'buffer>),
    /// All current output was consumed. The instant is the next transport timeout.
    Idle(Instant),
    /// The transport needs more input before it can emit a datagram.
    Blocked,
    /// The caller must provide more output space and poll again.
    BufferTooSmall { needed: usize },
    /// The session reached a terminal state.
    Closed(TransportError),
}

impl fmt::Debug for Poll<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Progress => f.write_str("Progress"),
            Self::Plaintext(bytes) => f.debug_tuple("Plaintext").field(&bytes.len()).finish(),
            Self::Datagram(datagram) => datagram.fmt(f),
            Self::Idle(at) => f.debug_tuple("Idle").field(at).finish(),
            Self::Blocked => f.write_str("Blocked"),
            Self::BufferTooSmall { needed } => f
                .debug_struct("BufferTooSmall")
                .field("needed", needed)
                .finish(),
            Self::Closed(error) => f.debug_tuple("Closed").field(error).finish(),
        }
    }
}

/// A protected datagram association driven by the application.
///
/// The driver routes one remote address to each association. Only return
/// [`Poll::Plaintext`] for data verified by the transport. Outbound records keep
/// their bytes across socket backpressure and use [`Poll::Idle`] only after
/// every queued datagram has been handed to the socket.
pub trait DatagramSession {
    /// Feeds one datagram from the associated remote address.
    fn input(&mut self, datagram: &[u8]) -> Result<(), TransportError>;

    /// Advances transport timers with monotonically increasing time.
    fn advance(&mut self, now: Instant) -> Result<(), TransportError>;

    /// Whether this association can accept a protected application record.
    fn can_send(&self) -> bool;

    /// Queues one application record to protect and send.
    fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError>;

    /// Queues a best-effort close notification.
    fn close(&mut self);

    /// Returns the next output using caller-provided scratch space.
    fn poll<'transport, 'buffer>(
        &'transport mut self,
        output: &'buffer mut [u8],
    ) -> Poll<'transport, 'buffer>;
}

/// Creates protected associations for incoming connections.
pub trait ServerTransport {
    /// The concrete association stored for each remote address.
    type Session: DatagramSession;

    /// Checks whether an initial datagram may start a connection.
    fn accepts(&self, datagram: &[u8]) -> bool;

    /// Starts a fresh association. The driver supplies the initial datagram separately.
    fn start(&self, now: Instant) -> Self::Session;
}
