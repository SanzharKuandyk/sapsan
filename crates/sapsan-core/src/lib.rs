//! Deterministic message queues and plaintext packet handling for Sapsan.
#![forbid(unsafe_code)]

mod channel;
mod connection;
mod strategy;

pub use channel::{
    Channel, ChannelSet, ChannelState, Delivery, Pending, QueueStrategy, ReliableOrdered,
    ReliableUnordered, ReplacePending, ReturnFull, SendError, SendOutcome, Unreliable,
};
pub use connection::{Candidate, Connection, Limits, Trace};
pub use strategy::{AdaptiveRetry, DeficitRoundRobin, RetryTiming, Scheduler};

/// Largest application packet handed to the protected transport.
pub const PACKET_SIZE: usize = 1100;
/// Maximum data carried by one fragment.
pub const FRAGMENT_SIZE: usize = 1000;
/// Upper bound on fragment bookkeeping for one message.
pub const MAX_MESSAGE: usize = 64 * FRAGMENT_SIZE;

/// Declares a channel layout with stable wire IDs and concrete channel types.
///
/// Each declaration supplies a field name, public constant name, ID and channel type.
/// The ID must fit in a byte, and declarations must appear in ascending ID order.
#[macro_export]
macro_rules! channels {
    ($vis:vis struct $name:ident {
        $($field:ident : $constant:ident = $id:literal => $channel:ty),+ $(,)?
    }) => {
        $vis struct $name { $($field: $channel),+ }

        impl Default for $name {
            fn default() -> Self {
                Self { $($field: Default::default()),+ }
            }
        }

        impl $name {
            $($vis const $constant: u8 = $id;)+
        }

        const _: () = {
            let ids: &[u8] = &[$($id),+];
            let mut index = 1;
            while index < ids.len() {
                assert!(ids[index - 1] < ids[index], "channel IDs must be unique and ascending");
                index += 1;
            }
        };

        impl $crate::ChannelSet for $name {
            fn ids() -> &'static [u8] { &[$($id),+] }

            fn channel(&self, id: u8) -> Option<&dyn $crate::ChannelState> {
                match id {
                    $($id => Some(&self.$field),)+
                    _ => None,
                }
            }

            fn channel_mut(&mut self, id: u8) -> Option<&mut dyn $crate::ChannelState> {
                match id {
                    $($id => Some(&mut self.$field),)+
                    _ => None,
                }
            }
        }
    };
}
