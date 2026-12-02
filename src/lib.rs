//! Caller-driven secure datagram channels for real-time applications.
//!
//! Declare the same channels on both ends with [`channels!`]. Choose a channel
//! when calling `send`, drive the endpoint with `tick`, and take complete
//! messages with `receive`.
#![forbid(unsafe_code)]

mod client;
mod config;
#[cfg(feature = "dtls")]
mod dtls;
mod event;
mod server;
mod session;

pub use client::Client;
pub use config::{DefaultProfile, EndpointProfile, EndpointSettings};
pub use event::{ClientId, DisconnectReason, Event, PlayerId, ServerEvent};
#[doc(hidden)]
pub use sapsan_core::Candidate;
pub use sapsan_core::{
    AdaptiveRetry, Channel, ChannelLimits, ChannelSet, DeficitRoundRobin, Delivery, Limits,
    Pending, QueueStrategy, ReadySend, ReliableOrdered, ReliableUnordered, ReplacePending,
    RetryTiming, ReturnFull, Scheduler, SendError, SendOutcome, Trace, Unreliable, channel_type,
    channels,
};
#[doc(hidden)]
#[cfg(feature = "dtls")]
pub use sapsan_dtls::DtlsSession as DefaultTransport;
#[cfg(feature = "dtls")]
pub use sapsan_dtls::{Certificate, Fingerprint};
#[doc(hidden)]
#[cfg(not(feature = "dtls"))]
pub type DefaultTransport = ();
pub use sapsan_transport as transport;
pub use server::{Server, ServerConfig};

/// An owned, complete application message.
pub type Message = Vec<u8>;
