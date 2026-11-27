//! Caller-driven secure datagram channels for real-time applications.
//!
//! Declare the same channels on both ends with [`channels!`]. Choose a channel
//! when calling `send`, drive the endpoint with `tick`, and take complete
//! messages with `receive`.
#![forbid(unsafe_code)]

mod client;
mod event;
mod server;
mod session;
mod socket;

pub use client::Client;
pub use event::{ClientId, DisconnectReason, Event};
pub use sapsan_core::{
    AdaptiveRetry, Channel, ChannelLimits, ChannelSet, DeficitRoundRobin, Delivery, Limits,
    Pending, QueueStrategy, ReadySend, ReliableOrdered, ReliableUnordered, ReplacePending,
    RetryTiming, ReturnFull, Scheduler, SendError, SendOutcome, Trace, Unreliable, channel_type,
    channels,
};
#[doc(hidden)]
pub use sapsan_core::{Candidate, ChannelState};
pub use sapsan_transport::{Certificate, Fingerprint};
pub use server::{Server, ServerConfig};

/// An owned, complete application message.
pub type Message = Vec<u8>;
