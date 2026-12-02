//! The clock-driven interface between UDP I/O and datagram protection.
#![forbid(unsafe_code)]

mod datagram;
mod session;

pub use datagram::Datagram;
pub use session::{DatagramSession, Poll, ServerTransport, TransportError};
