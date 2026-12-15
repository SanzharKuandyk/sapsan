//! Steam NetworkingSockets constructors for [`Client`] and [`Server`].

use std::{io, time::Instant};

use sapsan_steam::{
    SteamClient, SteamServer, SteamServerConfig, decode_steam_id,
    steamworks::{Client as SteamworksClient, SteamId},
};

use crate::{ChannelSet, Client, EndpointProfile, Limits, Server, ServerConfig};

impl<C: ChannelSet, P: EndpointProfile> Client<C, P, SteamClient> {
    /// Connects to a Steam host over Valve's NetworkingSockets P2P relay.
    ///
    /// The `credential` slice is sent inside Sapsan's `JOIN` message once the
    /// Steam connection opens (for example, display name or compatibility info).
    ///
    /// # Errors
    /// Returns an error when the limits or credential are invalid or Steam
    /// rejects opening the P2P connection.
    pub fn connect_steam(
        steam: &SteamworksClient,
        host: SteamId,
        virtual_port: i32,
        credential: &[u8],
        limits: Limits,
        now: Instant,
    ) -> io::Result<Self> {
        let transport = SteamClient::connect_p2p(steam, host, virtual_port)?;
        Self::with_transport(transport, credential, limits, now)
    }
}

impl<C: ChannelSet, Identity: Clone, P: EndpointProfile> Server<C, Identity, P, SteamServer> {
    /// Starts a Steam P2P server and installs the application's admission callback.
    ///
    /// `authorize` receives the Valve-authenticated [`SteamId`] for the peer
    /// along with any optional credential bytes sent by the client.
    ///
    /// # Errors
    /// Returns an error if the server limits are invalid or Steam cannot create
    /// the P2P listen socket.
    pub fn bind_steam(
        steam: &SteamworksClient,
        steam_config: SteamServerConfig,
        config: ServerConfig,
        mut authorize: impl FnMut(SteamId, &[u8]) -> Option<Identity> + Send + 'static,
    ) -> io::Result<Self> {
        let transport = SteamServer::new(steam, steam_config)?;
        Self::with_transport(transport, config, move |identity, credential| {
            let steam_id = decode_steam_id(identity?)?;
            authorize(steam_id, credential)
        })
    }
}
