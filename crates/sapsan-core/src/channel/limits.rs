//! Named compile-time channel limits.

/// Capacity limits for one channel on one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelLimits {
    /// Maximum number of queued or in-flight outgoing messages.
    pub send_slots: usize,
    /// Maximum outgoing payload bytes retained by the channel.
    pub send_bytes: usize,
    /// Maximum size of one complete message, in bytes.
    pub max_message_bytes: usize,
    /// Maximum number of incomplete or unread incoming messages.
    pub receive_slots: usize,
    /// Maximum incoming payload bytes retained by the channel.
    pub receive_bytes: usize,
}

impl ChannelLimits {
    /// Limits used by a channel with default const parameters.
    pub const DEFAULT: Self = Self {
        send_slots: 64,
        send_bytes: 65536,
        max_message_bytes: crate::FRAGMENT_SIZE,
        receive_slots: 16,
        receive_bytes: 65536,
    };
}

impl Default for ChannelLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Builds a channel type from a delivery mode, a queue policy, and named limits.
///
/// The limits must be a constant expression. Use `ChannelLimits::DEFAULT`
/// to fill in fields you want to keep at their defaults.
///
/// ```
/// use sapsan_core::{ChannelLimits, ReliableOrdered, ReturnFull, channel_type, channels};
///
/// const COMMAND_LIMITS: ChannelLimits = ChannelLimits {
///     send_slots: 32,
///     max_message_bytes: 4000,
///     ..ChannelLimits::DEFAULT
/// };
///
/// channels! {
///     struct GameChannels {
///         commands: COMMANDS = 0 => channel_type!(ReliableOrdered, ReturnFull, COMMAND_LIMITS),
///     }
/// }
/// assert_eq!(GameChannels::COMMANDS, 0);
/// ```
#[macro_export]
macro_rules! channel_type {
    ($delivery:ty, $policy:ty, $limits:expr $(,)?) => {
        $crate::Channel<
            $delivery,
            $policy,
            { ($limits).send_slots },
            { ($limits).send_bytes },
            { ($limits).max_message_bytes },
            { ($limits).receive_slots },
            { ($limits).receive_bytes },
        >
    };
}
