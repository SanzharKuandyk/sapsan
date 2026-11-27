//! Caller-driven secure datagram channels for real-time applications.
#![forbid(unsafe_code)]

mod client;
mod event;
mod server;
mod session;
mod socket;

pub use client::Client;
pub use event::{ClientId, DisconnectReason, Event};
pub use sapsan_core::{
    AdaptiveRetry, Candidate, Channel, ChannelSet, ChannelState, DeficitRoundRobin, Delivery,
    Limits, Pending, QueueStrategy, ReliableOrdered, ReliableUnordered, ReplacePending,
    RetryTiming, ReturnFull, Scheduler, SendError, SendOutcome, Trace, Unreliable, channels,
};
pub use sapsan_transport::{Certificate, Fingerprint};
pub use server::{Server, ServerConfig};

/// An owned, complete application message.
pub type Message = Vec<u8>;
