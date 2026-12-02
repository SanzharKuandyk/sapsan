//! DTLS handshake and protected datagram processing.

use dimpl::{Config, Dtls, Output};
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use sapsan_session::{Datagram, DatagramSession, Poll, TransportError};

use crate::{Fingerprint, ServerIdentity, identity::client_identity};

/// Time allowed for the DTLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Settings shared by protected datagram sessions.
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

/// A DTLS 1.3 session driven by the caller.
///
/// Route datagrams from the same remote address to an instance. After each
/// input or clock update, poll until idle, blocked or closed.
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
}

impl DatagramSession for DtlsSession {
    /// Feeds one received UDP datagram into the session.
    ///
    /// # Errors
    /// Returns the terminal error if DTLS cannot continue.
    fn input(&mut self, ciphertext: &[u8]) -> Result<(), TransportError> {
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
    fn advance(&mut self, now: Instant) -> Result<(), TransportError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if self.engine.handle_timeout(now).is_err() {
            return Err(self.fail(TransportError::Protocol));
        }
        Ok(())
    }

    /// Whether the established session can accept fresh plaintext this pass.
    fn can_send(&self) -> bool {
        self.ready() && !self.blocked()
    }

    /// Queues plaintext for protection on an established session.
    ///
    /// # Errors
    /// Returns an error if the session is unavailable or DTLS cannot queue the record.
    fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError> {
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
    fn close(&mut self) {
        let _ = self.engine.close();
    }

    /// Polls the next result using caller-provided scratch space.
    ///
    /// A datagram is retained until its transmission is confirmed. Plaintext
    /// borrows the scratch space.
    fn poll<'transport, 'buffer>(
        &'transport mut self,
        output: &'buffer mut [u8],
    ) -> Poll<'transport, 'buffer> {
        if let Some(error) = self.failure {
            return Poll::Closed(error);
        }
        if self.blocked() {
            if !self.can_amplify(self.pending.len()) {
                return Poll::Blocked;
            }
            return Poll::Datagram(Datagram::retained(&mut self.pending, &mut self.sent));
        }

        match self.engine.poll_output(output) {
            Output::Packet(bytes) => {
                if !self.can_amplify(bytes.len()) {
                    self.pending.extend_from_slice(bytes);
                    return Poll::Blocked;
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
}

impl DtlsSession {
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
