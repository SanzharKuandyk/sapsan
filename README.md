# Sapsan

Sapsan provides caller-driven, message-oriented networking over DTLS 1.3 and UDP.
Declare a channel layout once and use it with both `Server` and `Client`.

```rust
use sapsan::{Channel, Client, ReliableOrdered, ReturnFull, Server, Unreliable, channels};

channels! {
    pub struct Channels {
        commands: COMMANDS = 0 => Channel<ReliableOrdered, ReturnFull, 32, 65_536, 4_000>,
        updates: UPDATES = 1 => Channel<Unreliable>,
    }
}

type GameServer = Server<Channels>;
type GameClient = Client<Channels>;
```

Bind the server with its ECDSA certificate and PKCS#8 key in DER. Provision the
client with the trusted SHA-256 fingerprint of that certificate. The server's
credential callback determines which clients can open channels. Drive both
endpoints with `tick(now)` and drain their `next_event()` queues. After admission,
use `server.send(id, Channels::COMMANDS, bytes)` or
`client.send(Channels::COMMANDS, bytes)`. `receive` yields whole messages.

`Channel` uses const parameters for send slots, send bytes, maximum message size,
receive slots, and receive bytes, in that order. A maximum message size above
1,000 bytes enables fragmentation. Reliable receive windows reserve one
maximum-sized message per slot in the channel's configured receive budget. Queue
bytes are allocated on demand. Use `send_keyed` with `ReplacePending` to replace
eligible pending messages by key. Send failures return the submitted payload.

`channels!` validates wire IDs and receive limits at build time and emits
the encoded channel layout as constant bytes.

The endpoint type can also select its UDP scratch size and the cap on packets
received or scheduled for sending in each polling pass.
Use the same scratch size on both sides. This example gives DTLS up to 1,280
bytes per UDP datagram and leaves one extra byte to detect truncated reads.

```rust
use sapsan::{AdaptiveRetry, Client, DeficitRoundRobin, Server};

type GameServer = Server<Channels, DeficitRoundRobin, AdaptiveRetry, 1281, 64>;
type GameClient = Client<Channels, DeficitRoundRobin, AdaptiveRetry, 1281, 64>;
```

## Code structure

- `sapsan` owns the client and server APIs, UDP sockets, and application admission.
- `sapsan-transport` owns DTLS, certificate checks, and protected datagrams.
  The caller drives it with datagrams and time and confirms when a ciphertext
  datagram is accepted. An unconfirmed datagram is available on the next poll.
- `sapsan-core` owns channel policies, queues, application framing, reassembly,
  and reliability.

## Checks

```sh
cargo audit --file Cargo.lock --deny yanked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run --locked --example pressure
cargo run --locked --release --example baseline
```

Review crate source and provenance alongside lockfile changes before compiling.
See [DEPENDENCIES.md](DEPENDENCIES.md) for the initial review. The checked-in
certificate and key under `tests/fixtures` are public loopback test assets.

The CI matrix covers Windows and Linux. Independent DTLS 1.3 interoperability
is a release qualification check. With an approved OpenSSL 4.1 or newer,
set `SAPSAN_OPENSSL` to its executable and run
`cargo test --locked --test interop -- --ignored`.

The baseline prints active elapsed time per application packet, allocation
calls for a 256-message run, p99 queue delay using the supplied tick clock,
and peak queued send payload bytes. The release run uses encrypted loopback.
