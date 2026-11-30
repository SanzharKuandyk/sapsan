//! DTLS handshake and protected datagram processing.

use dimpl::{Config, Dtls, Output};
use std::{
    fmt, io,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{Datagram, Fingerprint, ServerIdentity, identity::client_identity};

/// Time allowed for the DTLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Settings shared by protected datagram sessions.
#[derive(Debug, Clone)]
pub struct TransportConfig(Arc<Config>);

impl TransportConfig {
    /// Creates a DTLS 1.3 profile with the given maximum outbound UDP payload.
    ///
    /// # Errors
    /// Returns an error when the backend rejects the configuration.
    pub fn new(max_datagram: usize) -> io::Result<Self> {
        let config = Config::builder()
            .with_crypto_provider(dimpl::crypto::rust_crypto::default_provider())
            .dtls12_cipher_suites(&[])
            .require_client_certificate(false)
            .use_server_cookie(true)
            .handshake_timeout(HANDSHAKE_TIMEOUT)
            .mtu(max_datagram)
            .max_queue_rx(8)
            .max_queue_tx(8)
            .build()
            .map_err(io::Error::other)?;
        Ok(Self(Arc::new(config)))
    }
}

/// A protected session error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// The server certificate failed pin verification.
    Certificate,
    /// The remote endpoint closed its session.
    Closed,
    /// Application data requires an established session.
    NotReady,
    /// DTLS reported a terminal error.
    Protocol,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Certificate => "server certificate failed pin verification",
            Self::Closed => "DTLS session closed",
            Self::NotReady => "DTLS session is not ready for application data",
            Self::Protocol => "DTLS reported a terminal error",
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
    /// All current output was consumed. The instant is the next DTLS timeout.
    Idle(Instant),
    /// The server needs more inbound bytes before responding to this address.
    AmplificationLimited,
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
            Self::AmplificationLimited => f.write_str("AmplificationLimited"),
            Self::BufferTooSmall { needed } => f
                .debug_struct("BufferTooSmall")
                .field("needed", needed)
                .finish(),
            Self::Closed(error) => f.debug_tuple("Closed").field(error).finish(),
        }
    }
}

/// A DTLS 1.3 session driven by the caller.
///
/// Route datagrams from the same remote address to an instance. After each
/// input or clock update, poll until idle, blocked or closed.
#[derive(Debug)]
pub struct Transport {
    engine: Dtls,
    pin: Option<Fingerprint>,
    matched: bool,
    ready: bool,
    failure: Option<TransportError>,
    pending: Vec<u8>,
    received: usize,
    sent: usize,
}

impl Transport {
    /// Creates a server session with a previously validated identity.
    pub fn server(config: &TransportConfig, identity: &ServerIdentity, now: Instant) -> Self {
        Self::new(
            Dtls::new_13(config.0.clone(), identity.0.clone(), now),
            None,
        )
    }

    /// Starts a client handshake against the specified server certificate pin.
    ///
    /// # Errors
    /// Returns an error when the backend signing key cannot be prepared.
    pub fn client(config: &TransportConfig, pin: Fingerprint, now: Instant) -> io::Result<Self> {
        let mut engine = Dtls::new_13(config.0.clone(), client_identity()?, now);
        engine.set_active(true);
        Ok(Self::new(engine, Some(pin)))
    }

    fn new(engine: Dtls, pin: Option<Fingerprint>) -> Self {
        Self {
            engine,
            pin,
            matched: false,
            ready: false,
            failure: None,
            pending: Vec::new(),
            received: 0,
            sent: 0,
        }
    }

    /// Feeds one received UDP datagram into the session.
    ///
    /// # Errors
    /// Returns the terminal error if DTLS cannot continue.
    pub fn input(&mut self, ciphertext: &[u8]) -> Result<(), TransportError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        self.received = self.received.saturating_add(ciphertext.len());
        if self.engine.handle_packet(ciphertext).is_err() {
            return Err(self.fail(TransportError::Protocol));
        }
        Ok(())
    }

    /// Advances the session using monotonically increasing time.
    ///
    /// # Errors
    /// Returns the terminal error if DTLS cannot continue.
    pub fn advance(&mut self, now: Instant) -> Result<(), TransportError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if self.engine.handle_timeout(now).is_err() {
            return Err(self.fail(TransportError::Protocol));
        }
        Ok(())
    }

    /// Reports whether the protected session can carry application data.
    pub fn ready(&self) -> bool {
        self.ready
    }

    /// Reports whether ciphertext is retained for a later poll.
    pub fn blocked(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Whether the established session can accept fresh plaintext this pass.
    pub fn can_send(&self) -> bool {
        self.ready() && !self.blocked()
    }

    /// Queues plaintext for protection on an established session.
    ///
    /// # Errors
    /// Returns an error if the session is unavailable or DTLS cannot queue the record.
    pub fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if !self.ready {
            return Err(TransportError::NotReady);
        }
        match self.engine.send_application_data(plaintext) {
            Ok(size) if size == plaintext.len() => Ok(()),
            _ => Err(self.fail(TransportError::Protocol)),
        }
    }

    /// Queues a best-effort close notification.
    pub fn close(&mut self) {
        let _ = self.engine.close();
    }

    /// Polls the next result using caller-provided scratch space.
    ///
    /// A datagram is retained until its transmission is confirmed. Plaintext
    /// borrows the scratch space.
    pub fn poll<'transport, 'buffer>(
        &'transport mut self,
        output: &'buffer mut [u8],
    ) -> Poll<'transport, 'buffer> {
        if let Some(error) = self.failure {
            return Poll::Closed(error);
        }
        if self.blocked() {
            if !self.can_amplify(self.pending.len()) {
                return Poll::AmplificationLimited;
            }
            return Poll::Datagram(Datagram::retained(&mut self.pending, &mut self.sent));
        }

        match self.engine.poll_output(output) {
            Output::Packet(bytes) => {
                if !self.can_amplify(bytes.len()) {
                    self.pending.extend_from_slice(bytes);
                    return Poll::AmplificationLimited;
                }
                Poll::Datagram(Datagram::fresh(bytes, &mut self.pending, &mut self.sent))
            }
            Output::Timeout(at) => Poll::Idle(at),
            Output::Connected if self.pin.is_some() && !self.matched => {
                Poll::Closed(self.fail(TransportError::Certificate))
            }
            Output::Connected => {
                self.ready = true;
                Poll::Progress
            }
            Output::PeerCert(der) => {
                if let Some(pin) = self.pin {
                    self.matched = Fingerprint::of_der(der) == pin;
                    if !self.matched {
                        return Poll::Closed(self.fail(TransportError::Certificate));
                    }
                }
                Poll::Progress
            }
            Output::ApplicationData(bytes) if self.ready => Poll::Plaintext(bytes),
            Output::CloseNotify => Poll::Closed(self.fail(TransportError::Closed)),
            Output::BufferTooSmall { needed } => Poll::BufferTooSmall { needed },
            _ => Poll::Progress,
        }
    }

    fn fail(&mut self, error: TransportError) -> TransportError {
        self.ready = false;
        self.failure = Some(error);
        error
    }

    fn can_amplify(&self, bytes: usize) -> bool {
        self.ready
            || self.pin.is_some()
            || bytes <= self.received.saturating_mul(3).saturating_sub(self.sent)
    }
}

/// Checks for a DTLS ClientHello header before allocating a server session.
pub fn is_client_hello(packet: &[u8]) -> bool {
    packet.len() >= 25 && matches!(packet[..5], [22, 0xfe, 0xfd | 0xff, 0, 0]) && packet[13] == 1
}
