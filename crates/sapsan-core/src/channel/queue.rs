//! Public queue policy and admission outcomes.

use std::fmt;

/// Properties of a queued message before it is committed to a packet.
#[derive(Debug, Clone, Copy)]
pub struct Pending {
    /// Optional application key.
    pub key: Option<u64>,
    /// Size in bytes.
    pub bytes: usize,
}

/// Selects at most one pending message to replace on admission.
pub trait QueueStrategy: Default {
    /// Whether admission needs to inspect pending entries.
    const INSPECTS_PENDING: bool = true;

    /// Returns the index of the pending message to replace.
    fn replace(&mut self, pending: &[Pending], incoming: Pending) -> Option<usize>;
}

/// Preserves FIFO order and returns a recoverable error when full.
#[derive(Debug, Default)]
pub struct ReturnFull;

impl QueueStrategy for ReturnFull {
    const INSPECTS_PENDING: bool = false;

    fn replace(&mut self, _: &[Pending], _: Pending) -> Option<usize> {
        None
    }
}

/// Replaces a pending message that has the same application key.
#[derive(Debug, Default)]
pub struct ReplacePending;

impl QueueStrategy for ReplacePending {
    fn replace(&mut self, pending: &[Pending], incoming: Pending) -> Option<usize> {
        let key = incoming.key?;
        pending.iter().position(|entry| entry.key == Some(key))
    }
}

/// Result of accepting an outgoing message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// Accepted a new message.
    Queued,
    /// Replaced an earlier pending message.
    Replaced,
}

/// Returns ownership of the submitted payload on failure.
#[derive(Debug, PartialEq, Eq)]
pub enum SendError<M = Vec<u8>> {
    /// Capacity may become available later.
    Full(M),
    /// The message could never fit under the current limits.
    TooLarge(M),
    /// There is no admitted connection for this send.
    Disconnected(M),
    /// The channel is absent from the configured layout.
    UnknownChannel(M),
}

impl<M> SendError<M> {
    /// Recovers the payload.
    pub fn into_payload(self) -> M {
        match self {
            Self::Full(bytes)
            | Self::TooLarge(bytes)
            | Self::Disconnected(bytes)
            | Self::UnknownChannel(bytes) => bytes,
        }
    }
}

impl<M> fmt::Display for SendError<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full(_) => "send capacity is temporarily exhausted",
            Self::TooLarge(_) => "message exceeds configured limits",
            Self::Disconnected(_) => "client is disconnected",
            Self::UnknownChannel(_) => "unknown channel",
        })
    }
}

impl<M: fmt::Debug> std::error::Error for SendError<M> {}
