//! Steam NetworkingSockets client transport.

use std::{io, time::Instant};

use sapsan_core::transport::{ClientTransport, ClientTransportEvent, TransportError};
use steamworks::{
    Client, SteamError, SteamId,
    networking_sockets::NetConnection,
    networking_types::{
        AppNetConnectionEnd, NetConnectionEnd, NetworkingConnectionState, NetworkingIdentity,
        SendFlags,
    },
};

/// Steam NetworkingSockets P2P client transport implementing [`ClientTransport`].
pub struct SteamClient {
    client: Client,
    connection: Option<NetConnection>,
    connected: bool,
    closed: bool,
    pending: Option<Vec<u8>>,
}

impl SteamClient {
    /// Initiates a Valve SDR P2P connection to `host` on `virtual_port`.
    ///
    /// Call `client.networking_utils().init_relay_network_access()` during app
    /// startup so Steam can warm relay routes before connecting.
    ///
    /// # Errors
    /// Returns an error if Steam cannot open the outbound P2P connection handle.
    pub fn connect_p2p(client: &Client, host: SteamId, virtual_port: i32) -> io::Result<Self> {
        let identity = NetworkingIdentity::new_steam_id(host);
        let connection = client
            .networking_sockets()
            .connect_p2p(identity, virtual_port, [])
            .map_err(|_| {
                io::Error::other("Steam NetworkingSockets rejected connect_p2p handle creation")
            })?;
        Ok(Self {
            client: client.clone(),
            connection: Some(connection),
            connected: false,
            closed: false,
            pending: None,
        })
    }

    /// Returns whether the underlying Steam connection has entered the connected state.
    pub fn is_connected(&self) -> bool {
        self.connected && !self.closed
    }

    fn try_send_raw(&mut self, bytes: &[u8]) -> Result<bool, TransportError> {
        let Some(connection) = &self.connection else {
            return Err(TransportError::Closed);
        };
        match connection.send_message(bytes, SendFlags::UNRELIABLE_NO_NAGLE) {
            Ok(_) => Ok(true),
            Err(SteamError::LimitExceeded) => Ok(false),
            Err(SteamError::InvalidState | SteamError::Ignored) => Err(TransportError::NotReady),
            Err(_) => Err(TransportError::Closed),
        }
    }
}

impl ClientTransport for SteamClient {
    fn poll(
        &mut self,
        _now: Instant,
        on_event: &mut dyn FnMut(ClientTransportEvent<'_>),
    ) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.client.run_callbacks();

        let mut disconnect = None;
        let mut became_connected = false;
        if let Some(connection) = &self.connection
            && let Some(events) = connection.try_events()
        {
            for event in events {
                match event.new_state {
                    NetworkingConnectionState::Connected => became_connected = true,
                    NetworkingConnectionState::ClosedByPeer => {
                        disconnect = Some(TransportError::Closed);
                    }
                    NetworkingConnectionState::ProblemDetectedLocally => {
                        disconnect = Some(TransportError::Protocol);
                    }
                    _ => {}
                }
            }
        }
        if became_connected {
            self.connected = true;
        }
        if let Some(error) = disconnect {
            if let Some(connection) = self.connection.take() {
                let _ = connection.close(
                    NetConnectionEnd::App(AppNetConnectionEnd::generic_normal()),
                    Some("peer disconnected"),
                    false,
                );
            }
            self.closed = true;
            self.connected = false;
            self.pending = None;
            on_event(ClientTransportEvent::Disconnected(error));
            return Ok(());
        }

        if self.connected
            && let Some(connection) = &mut self.connection
        {
            connection.receive_messages_with(|message| {
                on_event(ClientTransportEvent::Plaintext(message.data()));
            });
        }
        Ok(())
    }

    fn can_send(&self) -> bool {
        self.connected && !self.closed && self.pending.is_none()
    }

    fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }
        if !self.connected {
            return Err(TransportError::NotReady);
        }
        if self.pending.is_some() {
            return Err(TransportError::Protocol);
        }
        if !self.try_send_raw(plaintext)? {
            self.pending = Some(plaintext.to_vec());
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<bool> {
        if self.closed {
            return Ok(false);
        }
        if let Some(pending) = self.pending.take() {
            match self.try_send_raw(&pending) {
                Ok(true) => {}
                Ok(false) => {
                    self.pending = Some(pending);
                    return Ok(false);
                }
                Err(_) => {
                    self.closed = true;
                    self.connected = false;
                    return Ok(false);
                }
            }
        }
        if let Some(connection) = &self.connection {
            let _ = connection.flush_messages();
        }
        Ok(true)
    }

    fn close(&mut self) {
        if let Some(connection) = self.connection.take() {
            let _ = connection.close(
                NetConnectionEnd::App(AppNetConnectionEnd::generic_normal()),
                Some("client closed"),
                false,
            );
        }
        self.connected = false;
        self.closed = true;
        self.pending = None;
    }
}

impl Drop for SteamClient {
    fn drop(&mut self) {
        self.close();
    }
}
