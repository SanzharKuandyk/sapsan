//! DTLS 1.3 datagram protection driven by a caller-supplied clock and I/O.
#![forbid(unsafe_code)]

mod datagram;
mod dtls;
mod identity;

pub use datagram::Datagram;
pub use dtls::{
    HANDSHAKE_TIMEOUT, Poll, Transport, TransportConfig, TransportError, is_client_hello,
};
pub use identity::{Certificate, Fingerprint, ServerIdentity};
