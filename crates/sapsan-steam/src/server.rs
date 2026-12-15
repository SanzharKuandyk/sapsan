//! Steam NetworkingSockets P2P server transport.

use std::{
    collections::BTreeMap,
    io,
    sync::{Mutex, PoisonError},
    time::Instant,
};

use sapsan_core::transport::{PeerId, ServerTransport, ServerTransportEvent, TransportError};
use steamworks::{
    Client, SteamError, SteamId,
    networking_sockets::{ListenSocket, NetConnection, NetPollGroup},
    networking_types::{AppNetConnectionEnd, ListenSocketEvent, NetConnectionEnd, SendFlags},
};

use crate::{AccessPermission, encode_steam_id};

const RECEIVE_BATCH_SIZE: usize = 64;

/// Configuration for a [`SteamServer`] listen socket.
#[derive(Debug, Clone)]
pub struct SteamServerConfig {
    /// Maximum number of concurrent Steam peers accepted by the transport.
    pub max_clients: usize,
    /// Access policy checked on every incoming connection request.
    pub access_permission: AccessPermission,
    /// Local virtual port for `CreateListenSocketP2P` (usually `0`).
    pub virtual_port: i32,
}

impl Default for SteamServerConfig {
    fn default() -> Self {
        Self {
            max_clients: 64,
            access_permission: AccessPermission::Public,
            virtual_port: 0,
        }
    }
}

struct PeerSlot {
    steam_id: SteamId,
    connection: NetConnection,
    pending: Option<Vec<u8>>,
}

/// Steam NetworkingSockets P2P server transport implementing [`ServerTransport`].
pub struct SteamServer {
    client: Client,
    listen_socket: Mutex<ListenSocket>,
    poll_group: NetPollGroup,
    max_clients: usize,
    access_permission: AccessPermission,
    peers: BTreeMap<PeerId, PeerSlot>,
    by_steam_id: BTreeMap<SteamId, PeerId>,
    next_peer: u64,
}

impl SteamServer {
    /// Creates a Steam P2P listen socket and poll group on the given [`steamworks::Client`].
    ///
    /// # Errors
    /// Returns an error if `max_clients` is zero or Steam cannot create the listen socket.
    pub fn new(client: &Client, config: SteamServerConfig) -> io::Result<Self> {
        if config.max_clients == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_clients must be positive",
            ));
        }
        let sockets = client.networking_sockets();
        let listen_socket = sockets
            .create_listen_socket_p2p(config.virtual_port, [])
            .map_err(|_| {
                io::Error::other(
                    "Steam NetworkingSockets rejected create_listen_socket_p2p handle creation",
                )
            })?;
        let poll_group = sockets.create_poll_group();
        Ok(Self {
            client: client.clone(),
            listen_socket: Mutex::new(listen_socket),
            poll_group,
            max_clients: config.max_clients,
            access_permission: config.access_permission,
            peers: BTreeMap::new(),
            by_steam_id: BTreeMap::new(),
            next_peer: 1,
        })
    }

    /// Updates the access policy evaluated for new incoming Steam connection requests.
    pub fn set_access_permission(&mut self, permission: AccessPermission) {
        self.access_permission = permission;
    }

    /// Returns the active access policy.
    pub fn access_permission(&self) -> &AccessPermission {
        &self.access_permission
    }

    /// Returns the Valve-authenticated [`SteamId`] for a connected transport peer.
    pub fn steam_id(&self, peer: PeerId) -> Option<SteamId> {
        self.peers.get(&peer).map(|slot| slot.steam_id)
    }

    fn remove_peer(&mut self, peer: PeerId) {
        if let Some(slot) = self.peers.remove(&peer) {
            self.by_steam_id.remove(&slot.steam_id);
            let _ = slot.connection.close(
                NetConnectionEnd::App(AppNetConnectionEnd::generic_normal()),
                Some("server closed peer"),
                false,
            );
        }
    }

    fn try_send_raw(connection: &NetConnection, bytes: &[u8]) -> Result<bool, TransportError> {
        match connection.send_message(bytes, SendFlags::UNRELIABLE_NO_NAGLE) {
            Ok(_) => Ok(true),
            Err(SteamError::LimitExceeded) => Ok(false),
            Err(SteamError::InvalidState | SteamError::Ignored) => Err(TransportError::NotReady),
            Err(_) => Err(TransportError::Closed),
        }
    }
}

impl ServerTransport for SteamServer {
    fn poll(
        &mut self,
        _now: Instant,
        on_event: &mut dyn FnMut(ServerTransportEvent<'_>),
    ) -> io::Result<()> {
        self.client.run_callbacks();

        while let Some(event) = self
            .listen_socket
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .try_receive_event()
        {
            match event {
                ListenSocketEvent::Connecting(request) => {
                    let Some(steam_id) = request.remote().steam_id() else {
                        let _ = request.reject(
                            NetConnectionEnd::App(AppNetConnectionEnd::generic_normal()),
                            Some("missing Steam ID"),
                        );
                        continue;
                    };
                    if self.peers.len() >= self.max_clients
                        || self.by_steam_id.contains_key(&steam_id)
                        || !self.access_permission.allows(&self.client, steam_id)
                    {
                        let _ = request.reject(
                            NetConnectionEnd::App(AppNetConnectionEnd::generic_normal()),
                            Some("connection rejected by access policy"),
                        );
                        continue;
                    }
                    let _ = request.accept();
                }
                ListenSocketEvent::Connected(connected) => {
                    let Some(steam_id) = connected.remote().steam_id() else {
                        let _ = connected.take_connection().close(
                            NetConnectionEnd::App(AppNetConnectionEnd::generic_normal()),
                            Some("missing Steam ID"),
                            false,
                        );
                        continue;
                    };
                    if self.peers.len() >= self.max_clients
                        || self.by_steam_id.contains_key(&steam_id)
                    {
                        let _ = connected.take_connection().close(
                            NetConnectionEnd::App(AppNetConnectionEnd::generic_normal()),
                            Some("server full or duplicate peer"),
                            false,
                        );
                        continue;
                    }
                    let Some(next) = self.next_peer.checked_add(1) else {
                        let _ = connected.take_connection().close(
                            NetConnectionEnd::App(AppNetConnectionEnd::generic_normal()),
                            Some("peer id overflow"),
                            false,
                        );
                        continue;
                    };
                    let peer = PeerId(self.next_peer);
                    self.next_peer = next;
                    let connection = connected.take_connection();
                    if connection.set_connection_user_data(peer.0 as i64).is_err() {
                        let _ = connection.close(
                            NetConnectionEnd::App(AppNetConnectionEnd::generic_normal()),
                            Some("invalid connection handle"),
                            false,
                        );
                        continue;
                    }
                    connection.set_poll_group(&self.poll_group);
                    let identity = encode_steam_id(steam_id);
                    self.peers.insert(
                        peer,
                        PeerSlot {
                            steam_id,
                            connection,
                            pending: None,
                        },
                    );
                    self.by_steam_id.insert(steam_id, peer);
                    on_event(ServerTransportEvent::Connected {
                        peer,
                        identity: Some(&identity),
                    });
                }
                ListenSocketEvent::Disconnected(disconnected) => {
                    let peer = u64::try_from(disconnected.user_data())
                        .ok()
                        .map(PeerId)
                        .filter(|id| self.peers.contains_key(id))
                        .or_else(|| {
                            disconnected
                                .remote()
                                .steam_id()
                                .and_then(|id| self.by_steam_id.get(&id).copied())
                        });
                    if let Some(peer) = peer {
                        self.remove_peer(peer);
                        on_event(ServerTransportEvent::Disconnected {
                            peer,
                            error: TransportError::Closed,
                        });
                    }
                }
            }
        }

        loop {
            let messages = self.poll_group.receive_messages(RECEIVE_BATCH_SIZE);
            let count = messages.len();
            for message in messages {
                let Ok(raw_peer) = u64::try_from(message.connection_user_data()) else {
                    continue;
                };
                let peer = PeerId(raw_peer);
                if !self.peers.contains_key(&peer) {
                    continue;
                }
                on_event(ServerTransportEvent::Plaintext {
                    peer,
                    bytes: message.data(),
                });
            }
            if count < RECEIVE_BATCH_SIZE {
                break;
            }
        }

        Ok(())
    }

    fn can_send(&self, peer: PeerId) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|slot| slot.pending.is_none())
    }

    fn send(&mut self, peer: PeerId, plaintext: &[u8]) -> Result<(), TransportError> {
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(TransportError::Closed);
        };
        if slot.pending.is_some() {
            return Err(TransportError::Protocol);
        }
        if !Self::try_send_raw(&slot.connection, plaintext)? {
            slot.pending = Some(plaintext.to_vec());
        }
        Ok(())
    }

    fn flush_peer(&mut self, peer: PeerId) -> io::Result<bool> {
        let mut failed = false;
        let mut flushed = false;
        if let Some(slot) = self.peers.get_mut(&peer) {
            if let Some(pending) = slot.pending.take() {
                match Self::try_send_raw(&slot.connection, &pending) {
                    Ok(true) => {}
                    Ok(false) => {
                        slot.pending = Some(pending);
                        return Ok(false);
                    }
                    Err(_) => {
                        failed = true;
                    }
                }
            }
            if !failed {
                let _ = slot.connection.flush_messages();
                flushed = true;
            }
        }
        if failed {
            self.remove_peer(peer);
            return Ok(false);
        }
        Ok(flushed)
    }

    fn close_peer(&mut self, peer: PeerId) {
        self.remove_peer(peer);
    }
}

impl Drop for SteamServer {
    fn drop(&mut self) {
        let peers: Vec<PeerId> = self.peers.keys().copied().collect();
        for peer in peers {
            self.remove_peer(peer);
        }
    }
}
