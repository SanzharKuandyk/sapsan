# Sapsan

Caller-driven, message-oriented UDP networking for Rust. Built for real-time games and simulations with compile-time channel layouts, DTLS 1.3 encryption by default, and optional Steam NetworkingSockets support. The channel model is inspired by [Renet](https://github.com/lucaspoffo/renet).

## Features

- **Typed channels:** `ReliableOrdered`, `ReliableUnordered`, and `Unreliable` delivery with opt-in fragmentation up to 1 MiB.
- **Compile-time policies:** Channel limits, queue strategies (`ReturnFull`, `ReplacePending`), packet schedulers, and retry timing configured at compile time.
- **Caller-driven loop:** Nonblocking `poll(now)` / `flush(now)` (or `tick(now)`) with no hidden async runtime or background threads.
- **Built-in telemetry:** Per-connection RTT, packet loss, and send/receive throughput via `stats(now)`.
- **Pluggable transports:** DTLS 1.3 over UDP (`dtls`, enabled by default), Steam NetworkingSockets P2P (`steam`), or custom `ClientTransport` / `ServerTransport` implementations.

## Installation

```toml
[dependencies]
sapsan = "0.1"
```

To enable Steam NetworkingSockets alongside DTLS:

```toml
[dependencies]
sapsan = { version = "0.1", features = ["steam"] }
```

## Quick Start

### 1. Define shared channels

Both client and server declare the same channel layout (validated during admission):

```rust
use sapsan::{ReliableOrdered, Unreliable, channels};

channels! {
    pub struct GameChannels {
        COMMANDS = 0 => ReliableOrdered {
            max_message_bytes: 64 * 1024,
        },
        SNAPSHOTS = 1 => Unreliable {},
    }
}
```

### 2. Start a DTLS 1.3 server and connect a client

```rust
use std::time::Instant;
use sapsan::{
    Certificate, Client, Event, Limits, PlayerId, Server, ServerConfig, ServerEvent,
};

let cert = Certificate::generate_self_signed()?;
let fingerprint = cert.fingerprint();

let mut server = Server::<GameChannels>::bind(
    ("127.0.0.1", 5000),
    cert,
    ServerConfig::default(),
    |credential| (credential == b"secret-token").then_some(PlayerId(1)),
)?;

let now = Instant::now();
let mut client = Client::<GameChannels>::connect(
    ("127.0.0.1", 0),
    server.local_addr()?,
    fingerprint,
    b"secret-token",
    Limits::default(),
    now,
)?;

// Inside your simulation tick:
client.poll(now)?;
server.poll(now)?;

while let Some(event) = server.next_event() {
    if let ServerEvent::Connected { client_id, player_id } = event {
        server.send(client_id, GameChannels::COMMANDS, b"welcome".to_vec())?;
    }
}

while let Some(event) = client.next_event() {
    if let Event::Connected(_) = event {
        client.send(GameChannels::COMMANDS, b"hello".to_vec())?;
    }
}

if let Some(msg) = client.receive(GameChannels::COMMANDS) {
    println!("server says: {}", String::from_utf8_lossy(&msg));
}

client.flush(now)?;
server.flush(now)?;
```

### 3. Optional Steam P2P transport

With `features = ["steam"]`, swap `bind` / `connect` for `bind_steam` / `connect_steam` — channels, messages, and telemetry stay identical:

```rust,ignore
use sapsan::{Limits, PlayerId, Server, ServerConfig, SteamServerConfig};

let mut server = Server::<GameChannels, PlayerId, sapsan::DefaultProfile, sapsan::SteamServer>::bind_steam(
    &steam_client,
    SteamServerConfig::default(),
    ServerConfig::default(),
    |steam_id, _credential| Some(PlayerId(steam_id.raw())),
)?;
```

## Running the Echo Example

A complete runnable loopback example lives in [examples/echo.rs](examples/echo.rs):

```sh
cargo run --locked --example echo
```

## Workspace Crates

- `sapsan` — public `Client`, `Server`, profiles, and re-exports
- `sapsan-core` — sans-IO channels, fragmentation, pacing, congestion control, and transport traits
- `sapsan-dtls` — nonblocking UDP + DTLS 1.3 transport and P-256 certificate helpers
- `sapsan-steam` — Steam NetworkingSockets P2P transport backend

## License

Licensed under the [MIT License](LICENSE).
