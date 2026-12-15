# Sapsan

Message-oriented UDP networking for Rust. The channel API is inspired by [Renet](https://github.com/lucaspoffo/renet).

## Features

- Reliable ordered, reliable unordered, and unreliable channels with fragmentation up to 1 MiB.
- Compile-time channel limits and configurable queue, scheduling, and retry policies.
- Bounded queues, burst congestion control, and per-connection telemetry (RTT, loss, throughput).
- Nonblocking `Client` and `Server` driven by your application's `poll`/`flush` (or `tick`) loop.
- Pluggable transports: DTLS 1.3 over UDP by default, optional Steam NetworkingSockets (`steam` feature), or custom backends.

## Example

Declare the same channels on the client and server.

```rust
use sapsan::{ReliableOrdered, channels};

channels! {
    struct EchoChannels {
        REQUESTS = 0 => ReliableOrdered {},
        REPLIES = 1 => ReliableOrdered {},
    }
}
```

The [echo example](examples/echo.rs) starts both endpoints on localhost, sends
`hello` on `REQUESTS`, and prints the server's reply from `REPLIES`.

```sh
cargo run --locked --example echo
```
