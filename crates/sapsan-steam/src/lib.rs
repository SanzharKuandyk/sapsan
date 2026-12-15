//! Steam NetworkingSockets (Valve SDR) transport backend for Sapsan.
//!
//! Steam already authenticates peers by [`steamworks::SteamId`] and encrypts
//! connections end-to-end over Valve's relay network, so this backend carries
//! Sapsan's channel packets directly without layering DTLS underneath.
#![forbid(unsafe_code)]

pub use steamworks;

mod access;
mod client;
mod server;

pub use access::AccessPermission;
pub use client::SteamClient;
pub use server::{SteamServer, SteamServerConfig};

/// Encodes a verified [`steamworks::SteamId`] into transport identity bytes.
pub(crate) fn encode_steam_id(id: steamworks::SteamId) -> [u8; 8] {
    id.raw().to_le_bytes()
}

/// Decodes a verified [`steamworks::SteamId`] from transport identity bytes.
pub fn decode_steam_id(bytes: &[u8]) -> Option<steamworks::SteamId> {
    let raw = <[u8; 8]>::try_from(bytes).ok()?;
    Some(steamworks::SteamId::from_raw(u64::from_le_bytes(raw)))
}
