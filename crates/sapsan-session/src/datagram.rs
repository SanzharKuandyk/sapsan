//! Ciphertext waiting to be handed to the network.

/// A protected datagram awaiting transmission.
///
/// Confirm transmission with [`sent`](Self::sent) after the network accepts
/// the complete datagram. Dropping it preserves the ciphertext for the next
/// poll, including after a nonblocking socket returns `WouldBlock`.
pub struct Datagram<'transport, 'buffer> {
    fresh: Option<&'buffer [u8]>,
    pending: &'transport mut Vec<u8>,
    sent_bytes: &'transport mut usize,
}

impl<'transport, 'buffer> Datagram<'transport, 'buffer> {
    /// Borrows new ciphertext and retains it in `pending` if transmission is deferred.
    ///
    /// The backend must pass an empty `pending` buffer for a fresh datagram.
    pub fn fresh(
        bytes: &'buffer [u8],
        pending: &'transport mut Vec<u8>,
        sent_bytes: &'transport mut usize,
    ) -> Self {
        Self {
            fresh: Some(bytes),
            pending,
            sent_bytes,
        }
    }

    /// Returns ciphertext retained after an earlier send attempt.
    pub fn retained(pending: &'transport mut Vec<u8>, sent_bytes: &'transport mut usize) -> Self {
        Self {
            fresh: None,
            pending,
            sent_bytes,
        }
    }

    /// Bytes of the complete encrypted datagram.
    pub fn bytes(&self) -> &[u8] {
        self.fresh.unwrap_or(self.pending)
    }

    /// Confirms that the network accepted the complete datagram.
    pub fn sent(mut self) {
        *self.sent_bytes = self.sent_bytes.saturating_add(self.bytes().len());
        self.fresh = None;
        self.pending.clear();
    }
}

impl Drop for Datagram<'_, '_> {
    fn drop(&mut self) {
        if let Some(bytes) = self.fresh {
            self.pending.extend_from_slice(bytes);
        }
    }
}

impl std::fmt::Debug for Datagram<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Datagram")
            .field("len", &self.bytes().len())
            .finish_non_exhaustive()
    }
}
