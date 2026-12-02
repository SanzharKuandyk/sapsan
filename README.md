# Sapsan

Message-oriented UDP networking for Rust. The channel API is inspired by [Renet](https://github.com/lucaspoffo/renet).

## Features

- Reliable ordered, reliable unordered, and unreliable channels.
- Compile-time channel limits and configurable queue, scheduling, and retry policies.
- Bounded queues and fragmentation for larger messages. Failed sends return the payload.
- Nonblocking `Client` and `Server` driven by your application's `tick` loop.
- DTLS 1.3 by default, with a pinned server certificate and an application credential check.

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
