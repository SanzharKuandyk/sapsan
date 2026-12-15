//! Caller-driven secure datagram channels for real-time applications.
//!
//! Declare the same channels on both ends with [`channels!`]. Choose a channel
//! when calling `send`, drive the endpoint with `poll` and `flush` (or `tick`),
//! and take complete messages with `receive`.
#![forbid(unsafe_code)]

pub use sapsan_core::{
    AdaptiveRetry, CONTROL_TAG_MAX, ChannelLimits, ChannelSet, ConnectionStats, DeficitRoundRobin,
    Delivery, FRAGMENT_SIZE, Limits, MAX_MESSAGE, PACKET_SIZE, Pending, QueueStrategy, ReadySend,
    ReliableOrdered, ReliableUnordered, ReplacePending, RetryTiming, ReturnFull, Scheduler,
    SendError, SendOutcome, Trace, Unreliable, channels, transport,
};
#[cfg(feature = "dtls")]
pub use sapsan_dtls::{Certificate, DtlsClient, DtlsServer, DtlsSession, Fingerprint};
#[cfg(feature = "steam")]
pub use sapsan_steam::{AccessPermission, SteamClient, SteamServer, SteamServerConfig, steamworks};

mod client;
mod config;
#[cfg(feature = "dtls")]
mod dtls;
mod event;
mod server;
mod session;
#[cfg(feature = "steam")]
mod steam;

pub use client::Client;
pub use config::{DefaultProfile, EndpointProfile, EndpointSettings, StrategyProfile};
pub use event::{ClientId, DisconnectReason, Event, PlayerId, ServerEvent};
pub use server::{Server, ServerConfig};

/// Default client transport selected by enabled crate features.
#[cfg(feature = "dtls")]
pub type DefaultClientTransport = sapsan_dtls::DtlsClient;
/// Default server transport selected by enabled crate features.
#[cfg(feature = "dtls")]
pub type DefaultServerTransport = sapsan_dtls::DtlsServer;

/// Default client transport selected by enabled crate features.
#[cfg(all(not(feature = "dtls"), feature = "steam"))]
pub type DefaultClientTransport = sapsan_steam::SteamClient;
/// Default server transport selected by enabled crate features.
#[cfg(all(not(feature = "dtls"), feature = "steam"))]
pub type DefaultServerTransport = sapsan_steam::SteamServer;

/// Placeholder client transport when no built-in transport feature is enabled.
///
/// Construct endpoints with [`Client::with_transport`] and supply a custom
/// [`transport::ClientTransport`] implementation.
#[cfg(all(not(feature = "dtls"), not(feature = "steam")))]
pub type DefaultClientTransport = ();
/// Placeholder server transport when no built-in transport feature is enabled.
///
/// Construct endpoints with [`Server::with_transport`] and supply a custom
/// [`transport::ServerTransport`] implementation.
#[cfg(all(not(feature = "dtls"), not(feature = "steam")))]
pub type DefaultServerTransport = ();

/// An owned, complete application message.
pub type Message = Vec<u8>;
