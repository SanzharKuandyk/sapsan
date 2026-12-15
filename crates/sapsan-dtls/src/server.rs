//! Nonblocking UDP + DTLS 1.3 server transport multiplexing peers over one socket.

use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    time::Instant,
};

use sapsan_core::transport::{PeerId, ServerTransport, ServerTransportEvent, TransportError};

use crate::{Certificate, DtlsConfig, DtlsSession, ServerIdentity, SessionPoll, dtls, udp};

struct PeerSlot {
    address: SocketAddr,
    session: DtlsSession,
    handshake_done: bool,
}

/// Nonblocking UDP + DTLS 1.3 server transport implementing [`ServerTransport`].
pub struct DtlsServer {
    socket: UdpSocket,
    config: DtlsConfig,
    identity: ServerIdentity,
    max_datagram_bytes: usize,
    packets_per_pass: usize,
    max_handshakes: usize,
    peers: BTreeMap<PeerId, PeerSlot>,
    by_addr: BTreeMap<SocketAddr, PeerId>,
    next_peer: u64,
    peer_scratch: Vec<PeerId>,
}

impl DtlsServer {
    /// Validates the server certificate, binds a nonblocking UDP socket, and
    /// prepares DTLS 1.3 session handling.
    ///
    /// # Errors
    /// Returns an error if the certificate, key, datagram size, or UDP socket fails.
    pub fn bind(
        addr: impl ToSocketAddrs,
        certificate: Certificate,
        max_datagram_bytes: usize,
        packets_per_pass: usize,
        max_handshakes: usize,
    ) -> io::Result<Self> {
        let identity = certificate.into_server_identity()?;
        let config = DtlsConfig::new(max_datagram_bytes)?;
        let socket = udp::bind(addr)?;
        Ok(Self {
            socket,
            config,
            identity,
            max_datagram_bytes,
            packets_per_pass,
            max_handshakes,
            peers: BTreeMap::new(),
            by_addr: BTreeMap::new(),
            next_peer: 1,
            peer_scratch: Vec::new(),
        })
    }

    /// Returns the locally bound UDP socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Returns the remote UDP address associated with an active peer, if present.
    pub fn peer_addr(&self, peer: PeerId) -> Option<SocketAddr> {
        self.peers.get(&peer).map(|slot| slot.address)
    }

    fn pending_handshakes(&self) -> usize {
        self.peers
            .values()
            .filter(|slot| !slot.handshake_done)
            .count()
    }

    fn remove_peer(&mut self, peer: PeerId) {
        if let Some(slot) = self.peers.remove(&peer) {
            self.by_addr.remove(&slot.address);
        }
    }

    fn drain_peer(
        &mut self,
        peer: PeerId,
        on_event: Option<&mut dyn FnMut(ServerTransportEvent<'_>)>,
    ) -> io::Result<bool> {
        let mut on_event = on_event;
        let mut scratch = [0; udp::SCRATCH_BYTES];
        let output = &mut scratch[..=self.max_datagram_bytes];
        let mut failed = None;
        let mut flushed = false;

        if let Some(slot) = self.peers.get_mut(&peer) {
            for _ in 0..64 {
                match slot.session.poll(output) {
                    SessionPoll::Datagram(datagram) => {
                        if !udp::send_datagram(&self.socket, slot.address, datagram.bytes())? {
                            break;
                        }
                        datagram.sent();
                    }
                    SessionPoll::Plaintext(bytes) => {
                        slot.handshake_done = true;
                        if let Some(callback) = on_event.as_deref_mut() {
                            callback(ServerTransportEvent::Plaintext { peer, bytes });
                        }
                    }
                    SessionPoll::Progress => {}
                    SessionPoll::Idle(_) => {
                        if let Some(callback) = on_event.as_deref_mut() {
                            callback(ServerTransportEvent::Flushed { peer });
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
            if failed.is_none() && slot.session.can_send() {
                slot.handshake_done = true;
            }
        }

        if let Some(error) = failed {
            self.remove_peer(peer);
            if let Some(callback) = on_event {
                callback(ServerTransportEvent::Disconnected { peer, error });
            }
            return Ok(false);
        }
        Ok(flushed)
    }
}

impl ServerTransport for DtlsServer {
    fn poll(
        &mut self,
        now: Instant,
        on_event: &mut dyn FnMut(ServerTransportEvent<'_>),
    ) -> io::Result<()> {
        let mut scratch = [0; udp::SCRATCH_BYTES];
        let buffer = &mut scratch[..=self.max_datagram_bytes];
        for _ in 0..self.packets_per_pass {
            let Some((size, addr)) = udp::receive_from(&self.socket, buffer)? else {
                break;
            };
            if size > self.max_datagram_bytes {
                continue;
            }
            let peer = match self.by_addr.get(&addr).copied() {
                Some(peer) => peer,
                None => {
                    if !dtls::is_client_hello(&buffer[..size])
                        || self.pending_handshakes() >= self.max_handshakes
                    {
                        continue;
                    }
                    let Some(next) = self.next_peer.checked_add(1) else {
                        continue;
                    };
                    let peer = PeerId(self.next_peer);
                    self.next_peer = next;
                    let session = DtlsSession::server(&self.config, &self.identity, now);
                    self.peers.insert(
                        peer,
                        PeerSlot {
                            address: addr,
                            session,
                            handshake_done: false,
                        },
                    );
                    self.by_addr.insert(addr, peer);
                    on_event(ServerTransportEvent::Connected {
                        peer,
                        identity: None,
                    });
                    peer
                }
            };
            if let Some(slot) = self.peers.get_mut(&peer)
                && let Err(error) = slot.session.input(&buffer[..size])
            {
                self.remove_peer(peer);
                on_event(ServerTransportEvent::Disconnected { peer, error });
                continue;
            }
            let _ = self.drain_peer(peer, Some(on_event))?;
        }

        let mut peer_ids = std::mem::take(&mut self.peer_scratch);
        peer_ids.clear();
        peer_ids.extend(self.peers.keys().copied());
        for &peer in &peer_ids {
            if let Some(slot) = self.peers.get_mut(&peer)
                && let Err(error) = slot.session.advance(now)
            {
                self.remove_peer(peer);
                on_event(ServerTransportEvent::Disconnected { peer, error });
                continue;
            }
            let _ = self.drain_peer(peer, Some(on_event))?;
        }
        self.peer_scratch = peer_ids;
        Ok(())
    }

    fn can_send(&self, peer: PeerId) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|slot| slot.session.can_send())
    }

    fn send(&mut self, peer: PeerId, plaintext: &[u8]) -> Result<(), TransportError> {
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(TransportError::Closed);
        };
        slot.session.send(plaintext)
    }

    fn flush_peer(&mut self, peer: PeerId) -> io::Result<bool> {
        self.drain_peer(peer, None)
    }

    fn close_peer(&mut self, peer: PeerId) {
        if let Some(slot) = self.peers.get_mut(&peer) {
            slot.session.close();
            let _ = self.drain_peer(peer, None);
        }
        self.remove_peer(peer);
    }
}
