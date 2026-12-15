//! Transport-level access rules evaluated before accepting a Steam peer.

use std::collections::BTreeSet;

use steamworks::{Client, FriendFlags, LobbyId, SteamId};

/// Controls which Steam users may open a NetworkingSockets connection to a [`crate::SteamServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessPermission {
    /// Accept any Steam user connecting to this host.
    Public,
    /// Reject all incoming Steam connections.
    Private,
    /// Accept only immediate Steam friends of the host (or the host itself).
    FriendsOnly,
    /// Accept only current members of the specified Steam lobby.
    InLobby(LobbyId),
    /// Accept only Steam users in the explicit allowlist.
    InList(BTreeSet<SteamId>),
}

impl AccessPermission {
    /// Evaluates whether `remote` is allowed to connect under this policy.
    pub fn allows(&self, client: &Client, remote: SteamId) -> bool {
        match self {
            Self::Public => true,
            Self::Private => false,
            Self::FriendsOnly => {
                remote == client.user().steam_id()
                    || client
                        .friends()
                        .get_friend(remote)
                        .has_friend(FriendFlags::IMMEDIATE)
            }
            Self::InLobby(lobby) => client.matchmaking().lobby_members(*lobby).contains(&remote),
            Self::InList(allowed) => allowed.contains(&remote),
        }
    }
}
