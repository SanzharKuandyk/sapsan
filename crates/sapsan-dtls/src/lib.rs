//! Nonblocking UDP + DTLS 1.3 transport backend for Sapsan.
#![forbid(unsafe_code)]

mod cert;
mod client;
mod datagram;
mod dtls;
mod identity;
mod server;
mod udp;

pub use client::DtlsClient;
pub use datagram::Datagram;
pub use dtls::{DtlsConfig, DtlsSession, SessionPoll};
pub use identity::{Certificate, Fingerprint, ServerIdentity};
pub use server::DtlsServer;
