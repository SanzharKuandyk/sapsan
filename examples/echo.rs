//! Exchange a request and reply between a local client and server.

use std::{
    error::Error,
    thread,
    time::{Duration, Instant},
};

use sapsan::{Certificate, Channel, Client, Event, Limits, Server, ServerConfig, channels};

channels! {
    struct EchoChannels {
        requests: REQUESTS = 0 => Channel,
        replies: REPLIES = 1 => Channel,
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    // Public fixture credentials for this loopback example.
    let identity = Certificate::from_der(
        include_bytes!("../tests/fixtures/loopback-cert.der").to_vec(),
        include_bytes!("../tests/fixtures/loopback-key.der").to_vec(),
    );
    let pin = identity.fingerprint();
    let credential = b"echo";
    let mut server = Server::<EchoChannels>::bind(
        ("127.0.0.1", 0),
        identity,
        ServerConfig::default(),
        |credential| credential == b"echo",
    )?;
    let start = Instant::now();
    let mut client = Client::<EchoChannels>::connect(
        ("127.0.0.1", 0),
        server.local_addr()?,
        pin,
        credential,
        Limits::default(),
        start,
    )?;

    while start.elapsed() < Duration::from_secs(5) {
        let now = Instant::now();
        client.tick(now)?;
        server.tick(now)?;

        while let Some(event) = client.next_event() {
            match event {
                Event::Connected(_) => {
                    client.send(EchoChannels::REQUESTS, b"hello".to_vec())?;
                }
                Event::Disconnected(_, reason) => {
                    return Err(format!("client disconnected: {reason:?}").into());
                }
            }
        }

        if let Some((id, request)) = server.receive(EchoChannels::REQUESTS) {
            server.send(id, EchoChannels::REPLIES, request)?;
        }
        if let Some(reply) = client.receive(EchoChannels::REPLIES) {
            println!("{}", String::from_utf8(reply)?);
            return Ok(());
        }
        thread::sleep(Duration::from_millis(1));
    }

    Err("timed out waiting for the echo".into())
}
