//! Caller-driven secure datagram channels for real-time applications.
#![forbid(unsafe_code)]

mod endpoint;
mod session;

pub use endpoint::{Client, ClientId, Event, Server, ServerConfig};
pub use sapsan_core::{
    AdaptiveRetry, Candidate, Channel, ChannelSet, ChannelState, DeficitRoundRobin, Delivery,
    Limits, Pending, QueueStrategy, ReliableOrdered, ReliableUnordered, ReplacePending,
    RetryTiming, ReturnFull, Scheduler, SendError, SendOutcome, Trace, Unreliable, channels,
};
pub use session::{Certificate, DisconnectReason, Fingerprint};

/// An owned, complete application message.
pub type Message = Vec<u8>;
