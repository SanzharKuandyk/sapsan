# Sapsan

Send whole messages on named channels over protected UDP. The application
chooses the destination and channel on every call to `send`. Calling `tick`
reads the socket, advances timers, and transmits queued work.

## Run a client and server

```sh
cargo run --locked --example echo
```

The [echo example](examples/echo.rs) starts both endpoints on localhost. After
admission, the client sends on `REQUESTS` and the server replies on `REPLIES`.

For your own server, pass an ECDSA certificate and its matching PKCS#8 private
key to `Certificate::from_der`. Use binary DER for both. Keep the key on the
server and provision the certificate fingerprint to clients over a trusted
channel. The server's admission callback checks the client's application
credential after the protected connection is established. Return
`Some(PlayerId(account_id))` to admit the player or `None` to reject the join.

The callback may return any cloneable application identity. Sapsan infers
its type from the callback. `PlayerId` is the provided numeric default.
The server receives `ServerEvent::Connected { client_id, player_id }`. Use
`client_id` to send to that connection and `player_id` to find the game's
account or character. When processing an incoming message,
`server.player_id(client_id)` looks up its sender. A returning player gets a
fresh `ClientId` and can keep the same `PlayerId`.
The player ID stays on the server. A client receives `Event::Connected(client_id)`.

For a server-issued join token, the application delivers the token to the
client over a trusted channel and passes its bytes to `Client::connect`.
The server callback verifies the token and returns the identity it was issued
for. The application owns issuance, expiry, and any single-use policy.

## Drive an application loop

Use `tick(now)` for a single polling call. A simulation can read commands
before its update and send the resulting messages in the same frame.

```rust
server.poll(now)?;
while let Some((client, command)) = server.receive(Channels::COMMANDS) {
    server.send(client, Channels::UPDATES, handle(command))?;
}
server.flush(now)?;
```

`poll` reads input, advances timers and services the protected sessions. It may
write handshake or already-pending records. `flush` gives newly queued messages
a send opportunity subject to pacing and backpressure. For a per-client
processing budget, collect the IDs from `connected_clients()` or use the IDs
in your application's player list. Call `receive_from(client, channel)` up
to the budget for each client.

For fan-out, serialize once into an `Arc<[u8]>` and pass a clone to
`server.send_shared(client, channel, key, bytes)` for each chosen recipient.
Queue limits and outcomes apply per recipient. A full queue returns that
reference to the caller. The application decides whether to retry, discard,
or disconnect. Use replacement keys only for messages that supersede earlier
unsent messages with the same key.

## Choose channels

Use the same channel declaration on both ends. This declaration gives commands
ordered reliability and configures its queue using named compile-time limits.
Updates use best-effort delivery and the default limits.

```rust
use sapsan::{ReliableOrdered, Unreliable, channels};

channels! {
    pub struct Channels {
        COMMANDS = 0 => ReliableOrdered { send_slots: 32, max_message_bytes: 4_000 },
        UPDATES = 1 => Unreliable {},
    }
}
```

- `send(client_id, Channels::COMMANDS, bytes)` queues the server's message for
  that client on `COMMANDS`. A successful send means the queue accepted it.
  On failure the caller gets the payload back. The client's `send` already
  knows its destination and takes only the channel and payload.
- The channel's **queue policy** decides whether queued work can be replaced.
  Use `send_keyed` with `ReplacePending` to replace an unsent message with the
  same key.
- A **scheduler** picks which ready work gets the first space in the next
  packet. The packet may include ready work from other channels for the same
  client. Each message keeps its original channel.
- `receive(Channels::COMMANDS)` returns a whole message from that channel.
  The server also returns the sender's `ClientId`.

Channel IDs and receive limits are checked during compilation. Queue bytes
are allocated on demand. Messages larger than 1,000 bytes are split into
fragments when the channel's message limit permits them. The fragment size is
fixed at 1,000 bytes. To select a custom queue policy, put it after the
delivery mode, as in `Unreliable(ReplacePending) {}`.

Existing typed `channels!` declarations keep their version-one layout. A
handwritten `ChannelSet` implementation must now supply `LAYOUT` and
`replace`. The macro generates both from the channel declaration.

## Configure an endpoint

Both endpoints accept a compile-time profile. Override the fields you need.
Use the same maximum UDP payload on both peers.

```rust
use sapsan::{Client, EndpointProfile, EndpointSettings, Server};
use std::time::Duration;

struct GameNetwork;

impl EndpointProfile for GameNetwork {
    const SETTINGS: EndpointSettings = EndpointSettings {
        max_datagram_bytes: 1280,
        packets_per_pass: 32,
        idle_timeout: Duration::from_secs(20),
        ..EndpointSettings::DEFAULT
    };
}

type GameClient = Client<Channels, GameNetwork>;
type GameServer = Server<Channels, GameNetwork>;
```

The profile also sets the admission, join retry, and heartbeat timers. DTLS
enforces its own handshake deadline. `Limits` and `ServerConfig` set resource
budgets when connecting or binding.

To migrate an endpoint with custom type arguments, use
`Client<Channels, Profile, Scheduler, Retry>` or its server equivalent.
The old UDP scratch size included a truncation-detection byte. Subtract one
to get `max_datagram_bytes`. The old packet count maps to `packets_per_pass`.

## Follow the code

- [Client tick](src/client/driver.rs) and [server tick](src/server/driver.rs)
  read UDP, advance sessions, and send queued work.
- [Session](src/session/mod.rs) handles admission and drives the
  [DTLS transport](crates/sapsan-transport/src/dtls.rs) directly. Each
  ciphertext datagram is retained until the socket accepts it.
- [sapsan-core](crates/sapsan-core/src/lib.rs) owns channel queues, packet
  construction, reassembly, and retransmission.

### Using another transport

For a transport that already authenticates its peers and carries datagrams,
use one `sapsan_core::Connection` per peer. The adapter owns admission, peer
routing, and wire-layout agreement. Feed authenticated plaintext into
`ingest`, call `expire(now)` on each pass, and use `ready_sends` and `prepare`
to produce outgoing packets. Retain a prepared packet across backpressure and
call `sent(now)` once the transport accepts it. The [delivery tests](crates/sapsan-core/tests/delivery.rs)
exercise this path entirely in memory.

## Checks

```sh
cargo audit --file Cargo.lock --deny yanked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo bench --locked --bench loopback
```

The [loopback benchmark](benches/loopback.rs) reports time per application
packet, allocation calls, p99 queue delay, and peak queued payload bytes.
The [delivery tests](crates/sapsan-core/tests/delivery.rs) reproduce fragment
loss and stalled sends.

Review registry provenance and source before compiling changes to the
lockfile. See [DEPENDENCIES.md](DEPENDENCIES.md). The key in `tests/fixtures`
is a public loopback fixture.

Independent DTLS 1.3 interoperability can be checked with an approved
OpenSSL 4.1 or newer. Set `SAPSAN_OPENSSL` to its executable and run
`cargo test --locked --test interop -- --ignored`.
