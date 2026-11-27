//! Deterministic message queues and plaintext packet handling for Sapsan.
#![forbid(unsafe_code)]

mod channel;
mod connection;
mod layout;
mod strategy;
mod wire;

#[doc(hidden)]
pub use channel::ChannelDefinition;
pub use channel::{
    Channel, ChannelLimits, ChannelSet, ChannelState, Delivery, Pending, QueueStrategy,
    ReliableOrdered, ReliableUnordered, ReplacePending, ReturnFull, SendError, SendOutcome,
    Unreliable,
};
pub use connection::{Connection, Limits, Trace};
#[doc(hidden)]
pub use layout::{encode_layout, validate_layout};
pub use strategy::{AdaptiveRetry, DeficitRoundRobin, ReadySend, RetryTiming, Scheduler};

#[doc(hidden)]
pub type Candidate = ReadySend;

/// Largest application packet handed to the protected transport.
pub const PACKET_SIZE: usize = 1100;
/// Maximum data carried by one fragment.
pub const FRAGMENT_SIZE: usize = 1000;
/// Upper bound on fragment bookkeeping for one message.
pub const MAX_MESSAGE: usize = 64 * FRAGMENT_SIZE;
