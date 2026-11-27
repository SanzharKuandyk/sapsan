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
credential after the protected connection is established.

## Choose channels

Use the same channel declaration on both ends. This declaration gives commands
ordered reliability and configures its queue using named compile-time limits.
Updates use best-effort delivery and the default limits.

```rust
use sapsan::{
    Channel, ChannelLimits, ReliableOrdered, ReturnFull, Unreliable, channel_type, channels,
};

const COMMAND_LIMITS: ChannelLimits = ChannelLimits {
    send_slots: 32,
    max_message_bytes: 4_000,
    ..ChannelLimits::DEFAULT
};

channels! {
    pub struct Channels {
        commands: COMMANDS = 0 => channel_type!(ReliableOrdered, ReturnFull, COMMAND_LIMITS),
        updates: UPDATES = 1 => Channel<Unreliable>,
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
fixed at 1,000 bytes. Endpoint types also accept const parameters for the UDP
scratch size and the packet limit per polling pass. When overriding the
scratch size, use the same size on both ends.

## Follow the code

- [Client tick](src/client/driver.rs) and [server tick](src/server/driver.rs)
  read UDP, advance sessions, and send queued work.
- [Session](src/session/mod.rs) joins application admission and message state.
  [Protection](src/session/protection.rs) is the bridge to `sapsan-transport`.
  The transport crate implements the DTLS handshake and protected datagrams.
- [sapsan-core](crates/sapsan-core/src/lib.rs) owns channel queues, packet
  construction, reassembly, and retransmission.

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
