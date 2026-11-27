use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use dimpl::{Config, Dtls, DtlsCertificate, Output};
use p256::{elliptic_curve::Generate, pkcs8::EncodePrivateKey};
use sapsan_core::{ChannelSet, Connection, Limits, PACKET_SIZE, RetryTiming};
use sha2::{Digest, Sha256};

use crate::ClientId;

pub(crate) const DATAGRAM_SIZE: usize = 1150;
pub(crate) const MAX_CREDENTIAL: usize = 256;
const JOIN: u8 = 1;
const ACCEPT: u8 = 2;
const REJECT: u8 = 3;
const HEARTBEAT: u8 = 4;
const RETRY: Duration = Duration::from_millis(250);
const IDLE: Duration = Duration::from_secs(15);
const HANDSHAKE: Duration = Duration::from_secs(10);

/// SHA-256 fingerprint of the exact server leaf certificate in DER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Uses a provisioned SHA-256 digest.
    pub const fn from_sha256(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// Computes the fingerprint of a DER certificate.
    pub fn of_der(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }
}

/// ECDSA certificate and matching private key supplied by the server operator.
#[derive(Debug, Clone)]
pub struct Certificate(DtlsCertificate);

impl Certificate {
    /// Takes ownership of an ECDSA certificate and private key encoded in DER.
    pub fn from_der(certificate: Vec<u8>, private_key: Vec<u8>) -> Self {
        Self(DtlsCertificate {
            certificate,
            private_key,
        })
    }

    /// Returns the pin to provision over a trusted channel.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_der(&self.0.certificate)
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        dimpl::crypto::cert_named_group(&self.0.certificate).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an ECDSA leaf certificate",
            )
        })?;
        dimpl::crypto::rust_crypto::default_provider()
            .key_provider
            .load_private_key(&self.0.private_key)
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid ECDSA private key")
            })?;
        Ok(())
    }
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

pub(crate) fn config() -> io::Result<Arc<Config>> {
    let cfg = Config::builder()
        .with_crypto_provider(dimpl::crypto::rust_crypto::default_provider())
        .dtls12_cipher_suites(&[])
        .require_client_certificate(false)
        .use_server_cookie(true)
        .handshake_timeout(HANDSHAKE)
        .mtu(DATAGRAM_SIZE)
        .max_queue_rx(8)
        .max_queue_tx(8)
        .build()
        .map_err(io::Error::other)?;
    Ok(Arc::new(cfg))
}

enum Role {
    Client {
        pin: Fingerprint,
        matched: bool,
        join: Vec<u8>,
    },
    Server {
        wire: Vec<u8>,
    },
}

pub(crate) struct Session<C, R> {
    dtls: Dtls,
    role: Role,
    protected: bool,
    pending: Vec<u8>,
    core_packet: bool,
    response: Option<(u8, u64)>,
    deadline: Instant,
    next_control: Instant,
    last_activity: Instant,
    received: usize,
    sent: usize,
    pub(crate) id: Option<ClientId>,
    pub(crate) core: Option<Connection<C, R>>,
}

impl<C: ChannelSet, R: RetryTiming> Session<C, R> {
    pub(crate) fn server(
        cfg: Arc<Config>,
        identity: &Certificate,
        wire: Vec<u8>,
        now: Instant,
    ) -> Self {
        Self::new(
            Dtls::new_13(cfg, identity.0.clone(), now),
            Role::Server { wire },
            now,
        )
    }

    pub(crate) fn client(
        cfg: Arc<Config>,
        pin: Fingerprint,
        wire: Vec<u8>,
        credential: &[u8],
        now: Instant,
    ) -> io::Result<Self> {
        // dimpl requires a local signing key even when the server does not request a client certificate.
        let key = p256::SecretKey::generate_from_rng(&mut rand::rng())
            .to_pkcs8_der()
            .map_err(io::Error::other)?;
        let anonymous = DtlsCertificate {
            certificate: Vec::new(),
            private_key: key.as_bytes().to_vec(),
        };
        let mut dtls = Dtls::new_13(cfg, anonymous, now);
        dtls.set_active(true);
        let mut join = vec![JOIN];
        join.extend((wire.len() as u16).to_be_bytes());
        join.extend(wire);
        join.extend_from_slice(credential);
        Ok(Self::new(
            dtls,
            Role::Client {
                pin,
                matched: false,
                join,
            },
            now,
        ))
    }

    fn new(dtls: Dtls, role: Role, now: Instant) -> Self {
        Self {
            dtls,
            role,
            protected: false,
            pending: Vec::new(),
            core_packet: false,
            response: None,
            deadline: now + HANDSHAKE,
            next_control: now,
            last_activity: now,
            received: 0,
            sent: 0,
            id: None,
            core: None,
        }
    }

    pub(crate) fn input(&mut self, packet: &[u8]) -> Result<(), DisconnectReason> {
        self.received = self.received.saturating_add(packet.len());
        self.dtls
            .handle_packet(packet)
            .map_err(|_| DisconnectReason::Transport)
    }

    pub(crate) fn advance(&mut self, now: Instant) -> Result<(), DisconnectReason> {
        let expired = if self.id.is_some() {
            now.saturating_duration_since(self.last_activity) >= IDLE
        } else {
            now >= self.deadline
        };
        if expired {
            return Err(DisconnectReason::Timeout);
        }
        if let Some(core) = &mut self.core {
            core.expire(now);
        }
        self.dtls
            .handle_timeout(now)
            .map_err(|_| DisconnectReason::Transport)
    }

    pub(crate) fn drain(
        &mut self,
        socket: &UdpSocket,
        address: SocketAddr,
        now: Instant,
        limits: Limits,
        admit: &mut impl FnMut(&[u8]) -> Option<ClientId>,
    ) -> io::Result<Result<(), DisconnectReason>> {
        let mut output = [0; DATAGRAM_SIZE];
        for _ in 0..64 {
            if !self.pending.is_empty() && !self.flush(socket, address)? {
                break;
            }
            match self.dtls.poll_output(&mut output) {
                Output::Packet(bytes) => {
                    if self.within_amplification_limit(bytes.len())
                        && send_datagram(socket, address, bytes)?
                    {
                        self.sent = self.sent.saturating_add(bytes.len());
                    } else {
                        self.pending.extend_from_slice(bytes);
                        break;
                    }
                }
                Output::Timeout(_) => {
                    if self.core_packet {
                        if let Some(core) = &mut self.core {
                            core.sent(now);
                        }
                        self.core_packet = false;
                    }
                    break;
                }
                Output::Connected => {
                    if matches!(self.role, Role::Client { matched: false, .. }) {
                        return Ok(Err(DisconnectReason::Certificate));
                    }
                    self.protected = true;
                }
                Output::PeerCert(der) => {
                    if let Role::Client { pin, matched, .. } = &mut self.role {
                        *matched = Fingerprint::of_der(der) == *pin;
                        if !*matched {
                            return Ok(Err(DisconnectReason::Certificate));
                        }
                    }
                }
                Output::ApplicationData(bytes) if self.protected => {
                    if let Err(reason) = self.application(bytes, now, limits, admit) {
                        return Ok(Err(reason));
                    }
                }
                Output::CloseNotify => return Ok(Err(DisconnectReason::Closed)),
                Output::BufferTooSmall { .. } => return Ok(Err(DisconnectReason::Transport)),
                _ => {}
            }
        }
        Ok(Ok(()))
    }

    fn flush(&mut self, socket: &UdpSocket, address: SocketAddr) -> io::Result<bool> {
        if !self.within_amplification_limit(self.pending.len())
            || !send_datagram(socket, address, &self.pending)?
        {
            return Ok(false);
        }
        self.sent = self.sent.saturating_add(self.pending.len());
        self.pending.clear();
        Ok(true)
    }

    fn within_amplification_limit(&self, bytes: usize) -> bool {
        self.protected
            || !matches!(self.role, Role::Server { .. })
            || bytes <= self.received.saturating_mul(3).saturating_sub(self.sent)
    }

    fn application(
        &mut self,
        packet: &[u8],
        now: Instant,
        limits: Limits,
        admit: &mut impl FnMut(&[u8]) -> Option<ClientId>,
    ) -> Result<(), DisconnectReason> {
        if packet.len() > PACKET_SIZE {
            return Ok(());
        }
        self.last_activity = now;
        match (packet.split_first(), &self.role) {
            (Some((&JOIN, data)), Role::Server { wire }) => {
                if let Some(id) = self.id {
                    self.response = Some((ACCEPT, id.0));
                    return Ok(());
                }
                let Some((&size, data)) = data.split_first_chunk::<2>() else {
                    return Ok(());
                };
                let Some((settings, credential)) =
                    data.split_at_checked(usize::from(u16::from_be_bytes(size)))
                else {
                    return Ok(());
                };
                if settings != wire {
                    self.response = Some((REJECT, 1));
                } else if credential.len() <= MAX_CREDENTIAL {
                    if let Some(id) = admit(credential) {
                        self.core =
                            Some(Connection::new(limits).map_err(|_| DisconnectReason::Transport)?);
                        self.id = Some(id);
                        self.response = Some((ACCEPT, id.0));
                    } else {
                        self.response = Some((REJECT, 0));
                    }
                }
            }
            (Some((&ACCEPT, data)), Role::Client { .. }) if self.id.is_none() => {
                if let Ok(bytes) = <[u8; 8]>::try_from(data) {
                    self.id = Some(ClientId(u64::from_be_bytes(bytes)));
                    self.core =
                        Some(Connection::new(limits).map_err(|_| DisconnectReason::Transport)?);
                    if let Role::Client { join, .. } = &mut self.role {
                        join.fill(0);
                        join.clear();
                    }
                }
            }
            (Some((&REJECT, data)), Role::Client { .. }) if self.id.is_none() => {
                return Err(if data == 1u64.to_be_bytes() {
                    DisconnectReason::Incompatible
                } else {
                    DisconnectReason::Rejected
                });
            }
            (Some((&kind, _)), _) if kind >= 16 => {
                if let Some(core) = &mut self.core {
                    core.ingest(packet, now);
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn control(&mut self, now: Instant) -> Result<(), DisconnectReason> {
        if !self.protected || !self.pending.is_empty() || self.core_packet {
            return Ok(());
        }
        if let Some((kind, value)) = self.response.take() {
            let mut packet = [kind; 9];
            packet[1..].copy_from_slice(&value.to_be_bytes());
            return self.output(&packet);
        }
        if now >= self.next_control {
            if let Role::Client { join, .. } = &self.role
                && self.id.is_none()
            {
                send_application(&mut self.dtls, join)?;
                self.next_control = now + RETRY;
                return Ok(());
            }
            if self.id.is_some() {
                self.output(&[HEARTBEAT])?;
                self.next_control = now + Duration::from_secs(1);
            }
        }
        Ok(())
    }

    pub(crate) fn available(&self) -> bool {
        self.pending.is_empty() && !self.core_packet && self.response.is_none()
    }

    pub(crate) fn data(&mut self, packet: &[u8]) -> Result<(), DisconnectReason> {
        self.output(packet)?;
        self.core_packet = true;
        Ok(())
    }

    pub(crate) fn close(&mut self) {
        let _ = self.dtls.close();
    }

    fn output(&mut self, packet: &[u8]) -> Result<(), DisconnectReason> {
        send_application(&mut self.dtls, packet)
    }
}

fn send_application(dtls: &mut Dtls, packet: &[u8]) -> Result<(), DisconnectReason> {
    match dtls.send_application_data(packet) {
        Ok(size) if size == packet.len() => Ok(()),
        _ => Err(DisconnectReason::Transport),
    }
}

fn send_datagram(socket: &UdpSocket, address: SocketAddr, datagram: &[u8]) -> io::Result<bool> {
    match socket.send_to(datagram, address) {
        Ok(bytes) if bytes == datagram.len() => Ok(true),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error),
    }
}
