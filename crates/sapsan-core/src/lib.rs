//! Deterministic message queues, plaintext packet handling, and transport interfaces for Sapsan.
#![forbid(unsafe_code)]

mod channel;
mod connection;
mod layout;
mod strategy;
pub mod transport;
mod wire;

#[doc(hidden)]
pub use channel::DeliveryMode;
pub use channel::{
    ChannelLimits, Delivery, Pending, QueueStrategy, ReliableOrdered, ReliableUnordered,
    ReplacePending, ReturnFull, SendError, SendOutcome, Unreliable,
};
pub use connection::{Connection, ConnectionStats, Limits, Trace};
#[doc(hidden)]
pub use layout::Spec;
pub use layout::{ChannelSet, Layout};
pub use strategy::{AdaptiveRetry, DeficitRoundRobin, ReadySend, RetryTiming, Scheduler};

/// Highest packet tag reserved for the outer session/admission protocol (`1..=15`).
///
/// Core application frames start at `CONTROL_TAG_MAX + 1` so outer control
/// messages never collide with channel frames.
pub const CONTROL_TAG_MAX: u8 = 15;
/// Largest application packet handed to the protected transport.
pub const PACKET_SIZE: usize = 1100;
/// Maximum data carried by one fragment.
pub const FRAGMENT_SIZE: usize = 1000;
/// Upper bound on a single application message (1 MiB).
pub const MAX_MESSAGE: usize = 1024 * 1024;
