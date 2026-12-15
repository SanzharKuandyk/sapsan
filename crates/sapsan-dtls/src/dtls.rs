//! DTLS 1.3 handshake and protected datagram processing.

use std::{
    fmt, io,
    sync::Arc,
    time::{Duration, Instant},
};

use dimpl::{Config, Dtls, Output};
use sapsan_core::transport::TransportError;

use crate::{Datagram, Fingerprint, ServerIdentity, identity::client_identity};

/// Time allowed for the DTLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Next result from polling a [`DtlsSession`].
pub enum SessionPoll<'transport, 'buffer> {
    /// Internal state advanced. Poll again for more output.
    Progress,
    /// Authenticated application bytes.
    Plaintext(&'buffer [u8]),
    /// Ciphertext to hand to the network.
    Datagram(Datagram<'transport, 'buffer>),
    /// All current output was consumed. The instant is the next DTLS timeout.
    Idle(Instant),
    /// The session needs more input before it can emit another datagram.
    Blocked,
    /// The caller must provide more output space and poll again.
    BufferTooSmall {
        /// Minimum buffer size in bytes required for the pending output.
        needed: usize,
    },
    /// The session reached a terminal state.
    Closed(TransportError),
}

impl fmt::Debug for SessionPoll<'_, '_> {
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

/// Settings shared by DTLS 1.3 sessions.
#[derive(Debug, Clone)]
pub struct DtlsConfig(Arc<Config>);

impl DtlsConfig {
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

/// A DTLS 1.3 session driven directly by the caller (usable in-memory or over UDP).
#[derive(Debug)]
pub struct DtlsSession {
    engine: Dtls,
    pin: Option<Fingerprint>,
    matched: bool,
    ready: bool,
    failure: Option<TransportError>,
    pending: Vec<u8>,
    received: usize,
    sent: usize,
}

impl DtlsSession {
    /// Creates a server session with a previously validated identity.
    pub fn server(config: &DtlsConfig, identity: &ServerIdentity, now: Instant) -> Self {
        Self::new(
            Dtls::new_13(config.0.clone(), identity.0.clone(), now),
            None,
        )
    }

    /// Starts a client handshake against the specified server certificate pin.
    ///
    /// # Errors
    /// Returns an error when the backend signing key cannot be prepared.
    pub fn client(config: &DtlsConfig, pin: Fingerprint, now: Instant) -> io::Result<Self> {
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

    /// Reports whether the protected session can carry application data.
    pub fn ready(&self) -> bool {
        self.ready
    }

    /// Reports whether ciphertext is retained for a later poll.
    pub fn blocked(&self) -> bool {
        !self.pending.is_empty()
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
    ) -> SessionPoll<'transport, 'buffer> {
        if let Some(error) = self.failure {
            return SessionPoll::Closed(error);
        }
        if self.blocked() {
            if !self.can_amplify(self.pending.len()) {
                return SessionPoll::Blocked;
            }
            return SessionPoll::Datagram(Datagram::retained(&mut self.pending, &mut self.sent));
        }

        match self.engine.poll_output(output) {
            Output::Packet(bytes) => {
                if !self.can_amplify(bytes.len()) {
                    self.pending.extend_from_slice(bytes);
                    return SessionPoll::Blocked;
                }
                SessionPoll::Datagram(Datagram::fresh(bytes, &mut self.pending, &mut self.sent))
            }
            Output::Timeout(at) => SessionPoll::Idle(at),
            Output::Connected if self.pin.is_some() && !self.matched => {
                SessionPoll::Closed(self.fail(TransportError::Certificate))
            }
            Output::Connected => {
                self.ready = true;
                SessionPoll::Progress
            }
            Output::PeerCert(der) => {
                if let Some(pin) = self.pin {
                    self.matched = Fingerprint::of_der(der) == pin;
                    if !self.matched {
                        return SessionPoll::Closed(self.fail(TransportError::Certificate));
                    }
                }
                SessionPoll::Progress
            }
            Output::ApplicationData(bytes) if self.ready => SessionPoll::Plaintext(bytes),
            Output::CloseNotify => SessionPoll::Closed(self.fail(TransportError::Closed)),
            Output::BufferTooSmall { needed } => SessionPoll::BufferTooSmall { needed },
            _ => SessionPoll::Progress,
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
pub(crate) fn is_client_hello(packet: &[u8]) -> bool {
    packet.len() >= 25 && matches!(packet[..5], [22, 0xfe, 0xfd | 0xff, 0, 0]) && packet[13] == 1
}
