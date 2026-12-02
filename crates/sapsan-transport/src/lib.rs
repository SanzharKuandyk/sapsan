//! Nonblocking UDP I/O and the protected session interface used by its callers.
#![forbid(unsafe_code)]

pub mod udp;

pub use sapsan_session::{Datagram, DatagramSession, Poll, ServerTransport, TransportError};
