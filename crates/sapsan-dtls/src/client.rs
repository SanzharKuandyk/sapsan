//! Nonblocking UDP + DTLS 1.3 client transport.

use std::{
    io,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    time::Instant,
};

use sapsan_core::transport::{ClientTransport, ClientTransportEvent, TransportError};

use crate::{DtlsConfig, DtlsSession, Fingerprint, SessionPoll, udp};

/// Nonblocking UDP + DTLS 1.3 client transport implementing [`ClientTransport`].
pub struct DtlsClient {
    socket: UdpSocket,
    remote: SocketAddr,
    session: DtlsSession,
    max_datagram_bytes: usize,
    packets_per_pass: usize,
    closed: bool,
}

impl DtlsClient {
    /// Binds a nonblocking UDP socket and starts a DTLS 1.3 handshake against `pin`.
    ///
    /// # Errors
    /// Returns an error if the DTLS config, client key, or local UDP socket fails.
    pub fn connect(
        local: impl ToSocketAddrs,
        remote: SocketAddr,
        pin: Fingerprint,
        max_datagram_bytes: usize,
        packets_per_pass: usize,
        now: Instant,
    ) -> io::Result<Self> {
        let config = DtlsConfig::new(max_datagram_bytes)?;
        let session = DtlsSession::client(&config, pin, now)?;
        let socket = udp::bind(local)?;
        Ok(Self {
            socket,
            remote,
            session,
            max_datagram_bytes,
            packets_per_pass,
            closed: false,
        })
    }

    /// Returns the locally bound UDP socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Returns the remote server UDP address.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    fn drain(
        &mut self,
        on_event: Option<&mut dyn FnMut(ClientTransportEvent<'_>)>,
    ) -> io::Result<bool> {
        if self.closed {
            return Ok(false);
        }
        let mut on_event = on_event;
        let mut scratch = [0; udp::SCRATCH_BYTES];
        let output = &mut scratch[..=self.max_datagram_bytes];
        let mut failed = None;
        let mut flushed = false;
        for _ in 0..64 {
            match self.session.poll(output) {
                SessionPoll::Datagram(datagram) => {
                    if !udp::send_datagram(&self.socket, self.remote, datagram.bytes())? {
                        break;
                    }
                    datagram.sent();
                }
                SessionPoll::Plaintext(bytes) => {
                    if let Some(callback) = on_event.as_deref_mut() {
                        callback(ClientTransportEvent::Plaintext(bytes));
                    }
                }
                SessionPoll::Progress => {}
                SessionPoll::Idle(_) => {
                    if let Some(callback) = on_event.as_deref_mut() {
                        callback(ClientTransportEvent::Flushed);
                    }
                    flushed = true;
                    break;
                }
                SessionPoll::Blocked => break,
                SessionPoll::Closed(error) => {
                    failed = Some(error);
                    break;
                }
                SessionPoll::BufferTooSmall { .. } => {
                    failed = Some(TransportError::Protocol);
                    break;
                }
            }
        }
        if let Some(error) = failed {
            self.closed = true;
            if let Some(callback) = on_event {
                callback(ClientTransportEvent::Disconnected(error));
            }
            return Ok(false);
        }
        Ok(flushed)
    }
}

impl ClientTransport for DtlsClient {
    fn poll(
        &mut self,
        now: Instant,
        on_event: &mut dyn FnMut(ClientTransportEvent<'_>),
    ) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        let mut scratch = [0; udp::SCRATCH_BYTES];
        let buffer = &mut scratch[..=self.max_datagram_bytes];
        for _ in 0..self.packets_per_pass {
            if self.closed {
                break;
            }
            let Some((size, addr)) = udp::receive_from(&self.socket, buffer)? else {
                break;
            };
            if addr != self.remote || size > self.max_datagram_bytes {
                continue;
            }
            if let Err(error) = self.session.input(&buffer[..size]) {
                self.closed = true;
                on_event(ClientTransportEvent::Disconnected(error));
                break;
            }
            let _ = self.drain(Some(on_event))?;
        }
        if !self.closed {
            if let Err(error) = self.session.advance(now) {
                self.closed = true;
                on_event(ClientTransportEvent::Disconnected(error));
            } else {
                let _ = self.drain(Some(on_event))?;
            }
        }
        Ok(())
    }

    fn can_send(&self) -> bool {
        !self.closed && self.session.can_send()
    }

    fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }
        self.session.send(plaintext)
    }

    fn flush(&mut self) -> io::Result<bool> {
        self.drain(None)
    }

    fn close(&mut self) {
        if !self.closed {
            self.session.close();
            let _ = self.drain(None);
            self.closed = true;
        }
    }
}
