//! Ciphertext waiting to be handed to the network.

enum Storage<'transport, 'buffer> {
    Fresh {
        bytes: &'buffer [u8],
        pending: &'transport mut Vec<u8>,
    },
    Retained(&'transport mut Vec<u8>),
}

/// A protected datagram awaiting transmission.
///
/// Confirm transmission with [`sent`](Self::sent) after the network accepts
/// the complete datagram. Dropping it preserves the ciphertext for the next
/// poll, including after a nonblocking socket returns `WouldBlock`.
pub struct Datagram<'transport, 'buffer> {
    storage: Storage<'transport, 'buffer>,
    sent_bytes: &'transport mut usize,
    confirmed: bool,
}

impl<'transport, 'buffer> Datagram<'transport, 'buffer> {
    pub(crate) fn fresh(
        bytes: &'buffer [u8],
        pending: &'transport mut Vec<u8>,
        sent_bytes: &'transport mut usize,
    ) -> Self {
        Self {
            storage: Storage::Fresh { bytes, pending },
            sent_bytes,
            confirmed: false,
        }
    }

    pub(crate) fn retained(
        pending: &'transport mut Vec<u8>,
        sent_bytes: &'transport mut usize,
    ) -> Self {
        Self {
            storage: Storage::Retained(pending),
            sent_bytes,
            confirmed: false,
        }
    }

    /// Bytes of the complete encrypted datagram.
    pub fn bytes(&self) -> &[u8] {
        match &self.storage {
            Storage::Fresh { bytes, .. } => bytes,
            Storage::Retained(bytes) => bytes,
        }
    }

    /// Confirms that the network accepted the complete datagram.
    pub fn sent(mut self) {
        *self.sent_bytes = self.sent_bytes.saturating_add(self.bytes().len());
        if let Storage::Retained(pending) = &mut self.storage {
            pending.clear();
        }
        self.confirmed = true;
    }
}

impl Drop for Datagram<'_, '_> {
    fn drop(&mut self) {
        if !self.confirmed
            && let Storage::Fresh { bytes, pending } = &mut self.storage
        {
            pending.extend_from_slice(bytes);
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
