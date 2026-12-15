//! Named compile-time channel limits.

/// Capacity limits for one channel on one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelLimits {
    /// Maximum number of queued or in-flight outgoing messages.
    pub send_slots: usize,
    /// Maximum outgoing payload bytes retained by the channel.
    pub send_bytes: usize,
    /// Maximum size of one complete message, in bytes (up to [`crate::MAX_MESSAGE`]).
    pub max_message_bytes: usize,
    /// Maximum number of incomplete or unread incoming messages.
    pub receive_slots: usize,
    /// Maximum incoming payload bytes retained by the channel.
    pub receive_bytes: usize,
}

impl ChannelLimits {
    /// Default limits for a channel when no field overrides are provided.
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
