use std::{
    net::UdpSocket,
    time::{Duration, Instant},
};

use sapsan::{
    AdaptiveRetry, Certificate, Channel, Client, DeficitRoundRobin, DisconnectReason, Event,
    Fingerprint, Limits, ReliableOrdered, ReplacePending, ReturnFull, SendError, SendOutcome,
    Server, ServerConfig, Trace, Unreliable, channels,
};

type Reliable = Channel<ReliableOrdered, ReturnFull, 2, 8000, 4000>;
type Replaceable = Channel<Unreliable, ReplacePending, 1, 32, 64>;

channels! {
    struct Layout {
        reliable: RELIABLE = 1 => Reliable,
        replaceable: REPLACEABLE = 2 => Replaceable,
    }
}
channels! {
    struct Different {
        other: OTHER = 9 => Channel,
    }
}

fn certificate() -> Certificate {
    // These fixed credentials are public fixtures for loopback tests only.
    Certificate::from_der(
        include_bytes!("fixtures/loopback-cert.der").to_vec(),
        include_bytes!("fixtures/loopback-key.der").to_vec(),
    )
}

fn advance(now: &mut Instant) {
    *now += Duration::from_millis(5);
}

#[test]
fn encrypted_messages_and_queue_pressure() {
    type ConfiguredServer = Server<Layout, DeficitRoundRobin, AdaptiveRetry, 1281, 2>;
    type ConfiguredClient = Client<Layout, DeficitRoundRobin, AdaptiveRetry, 1281, 2>;
    let identity = certificate();
    let pin = identity.fingerprint();
    let mut server = ConfiguredServer::bind(
        ("127.0.0.1", 0),
        identity,
        ServerConfig::default(),
        |credential| credential == b"accepted",
    )
    .unwrap();
    let mut now = Instant::now();
    let mut client = ConfiguredClient::connect(
        ("127.0.0.1", 0),
        server.local_addr().unwrap(),
        pin,
        b"accepted",
        Limits::default(),
        now,
    )
    .unwrap();
    for _ in 0..300 {
        client.tick(now).unwrap();
        server.tick(now).unwrap();
        advance(&mut now);
        if client.id().is_some() {
            break;
        }
    }
    let id = client
        .id()
        .unwrap_or_else(|| panic!("client event: {:?}", client.next_event()));
    assert_eq!(server.next_event(), Some(Event::Connected(id)));
    assert_eq!(client.next_event(), Some(Event::Connected(id)));

    assert_eq!(
        client.send_keyed(Layout::REPLACEABLE, 7, vec![1; 20]),
        Ok(SendOutcome::Queued)
    );
    assert_eq!(
        client.send_keyed(Layout::REPLACEABLE, 7, vec![2; 20]),
        Ok(SendOutcome::Replaced)
    );
    assert_eq!(
        client.send_keyed(Layout::REPLACEABLE, 7, vec![3; 33]),
        Err(SendError::TooLarge(vec![3; 33]))
    );
    assert_eq!(
        client.send_keyed(Layout::REPLACEABLE, 8, vec![4; 5]),
        Err(SendError::Full(vec![4; 5]))
    );
    assert_eq!(
        server.send(id, Layout::RELIABLE, vec![9; 2500]),
        Ok(SendOutcome::Queued)
    );
    assert_eq!(
        server.send(id, Layout::RELIABLE, vec![8]),
        Ok(SendOutcome::Queued)
    );
    assert_eq!(
        server.send(id, Layout::RELIABLE, vec![7]),
        Err(SendError::Full(vec![7]))
    );

    let mut received = Vec::new();
    let mut replacement = None;
    for _ in 0..300 {
        client.tick(now).unwrap();
        server.tick(now).unwrap();
        advance(&mut now);
        while let Some(message) = client.receive(Layout::RELIABLE) {
            received.push(message);
        }
        replacement = replacement.or_else(|| server.receive(Layout::REPLACEABLE));
        if received.len() == 2 && replacement.is_some() {
            break;
        }
    }
    assert_eq!(received, [vec![9; 2500], vec![8]]);
    assert_eq!(replacement, Some((id, vec![2; 20])));
    client.disconnect(now).unwrap();
    server.tick(now).unwrap();
    assert_eq!(
        server.next_event(),
        Some(Event::Disconnected(Some(id), DisconnectReason::Closed))
    );
    assert_eq!(
        client.send(Layout::RELIABLE, vec![1]),
        Err(SendError::Disconnected(vec![1]))
    );
}

fn assert_connection_failure<C: sapsan::ChannelSet>(
    pin: Fingerprint,
    credential: &[u8],
    expected: DisconnectReason,
) {
    let mut now = Instant::now();
    let mut server = Server::<Layout>::bind(
        ("127.0.0.1", 0),
        certificate(),
        ServerConfig::default(),
        |candidate| candidate == b"accepted",
    )
    .unwrap();
    let mut client = Client::<C>::connect(
        ("127.0.0.1", 0),
        server.local_addr().unwrap(),
        pin,
        credential,
        Limits::default(),
        now,
    )
    .unwrap();
    let mut failure = None;
    for _ in 0..300 {
        client.tick(now).unwrap();
        server.tick(now).unwrap();
        advance(&mut now);
        failure = client.next_event();
        if failure.is_some() {
            break;
        }
    }
    assert_eq!(failure, Some(Event::Disconnected(None, expected)));
    assert_eq!(server.next_event(), None);
}

#[test]
fn wrong_pin_never_admits() {
    assert_connection_failure::<Layout>(
        Fingerprint::from_sha256([0; 32]),
        b"accepted",
        DisconnectReason::Certificate,
    );
}

#[test]
fn wrong_credential_never_admits() {
    assert_connection_failure::<Layout>(
        certificate().fingerprint(),
        b"denied",
        DisconnectReason::Rejected,
    );
}

#[test]
fn mismatched_channels_never_admit() {
    assert_connection_failure::<Different>(
        certificate().fingerprint(),
        b"accepted",
        DisconnectReason::Incompatible,
    );
}

#[test]
fn tampered_and_replayed_records_do_not_reach_channels() {
    let identity = certificate();
    let pin = identity.fingerprint();
    let mut now = Instant::now();
    let config = ServerConfig {
        connection: Limits {
            trace_events: 64,
            ..Limits::default()
        },
        ..ServerConfig::default()
    };
    let mut server = Server::<Layout>::bind(("127.0.0.1", 0), identity, config, |_| true).unwrap();
    let target = server.local_addr().unwrap();
    let proxy = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    proxy.set_nonblocking(true).unwrap();
    let mut client = Client::<Layout>::connect(
        ("127.0.0.1", 0),
        proxy.local_addr().unwrap(),
        pin,
        b"",
        Limits::default(),
        now,
    )
    .unwrap();
    let origin = client.local_addr().unwrap();
    let mut buffer = [0; 1500];
    for _ in 0..250 {
        client.tick(now).unwrap();
        server.tick(now).unwrap();
        while let Ok((size, addr)) = proxy.recv_from(&mut buffer) {
            let destination = if addr == target { origin } else { target };
            proxy.send_to(&buffer[..size], destination).unwrap();
        }
        advance(&mut now);
    }
    let id = client.id().unwrap();
    client
        .send(Layout::REPLACEABLE, b"authenticated".to_vec())
        .unwrap();
    client.tick(now).unwrap();
    let (size, from) = proxy.recv_from(&mut buffer).unwrap();
    assert_eq!(from, origin);
    let packet = &mut buffer[..size];
    packet[size - 1] ^= 1;
    proxy.send_to(packet, target).unwrap();
    server.tick(now).unwrap();
    assert_eq!(server.receive(Layout::REPLACEABLE), None);
    assert_eq!(server.next_trace(id), None);

    packet[size - 1] ^= 1;
    proxy.send_to(packet, target).unwrap();
    proxy.send_to(packet, target).unwrap();
    server.tick(now).unwrap();
    assert_eq!(
        server.receive(Layout::REPLACEABLE),
        Some((id, b"authenticated".to_vec()))
    );
    assert_eq!(server.receive(Layout::REPLACEABLE), None);
    let messages: Vec<_> = std::iter::from_fn(|| server.next_trace(id))
        .filter(|event| matches!(event, Trace::Received { .. } | Trace::Delivered { .. }))
        .collect();
    assert!(matches!(
        messages.as_slice(),
        [Trace::Received { .. }, Trace::Delivered { .. }]
    ));
}

#[test]
fn healthy_client_makes_progress_during_an_ack_stall() {
    let identity = certificate();
    let pin = identity.fingerprint();
    let limits = Limits {
        trace_events: 64,
        ..Limits::default()
    };
    let config = ServerConfig {
        connection: limits,
        send_bytes: 4096,
        ..ServerConfig::default()
    };
    let mut server = Server::<Layout>::bind(("127.0.0.1", 0), identity, config, |_| true).unwrap();
    let target = server.local_addr().unwrap();
    let mut now = Instant::now();
    let mut stalled =
        Client::<Layout>::connect(("127.0.0.1", 0), target, pin, b"", limits, now).unwrap();
    let mut healthy =
        Client::<Layout>::connect(("127.0.0.1", 0), target, pin, b"", limits, now).unwrap();
    for _ in 0..300 {
        stalled.tick(now).unwrap();
        healthy.tick(now).unwrap();
        server.tick(now).unwrap();
        advance(&mut now);
        if stalled.id().is_some() && healthy.id().is_some() {
            break;
        }
    }
    let stalled_id = stalled.id().unwrap();
    let healthy_id = healthy.id().unwrap();
    server
        .send(stalled_id, Layout::RELIABLE, vec![1; 4000])
        .unwrap();
    assert_eq!(
        server.send(healthy_id, Layout::RELIABLE, vec![2; 97]),
        Err(SendError::Full(vec![2; 97]))
    );
    server
        .send(healthy_id, Layout::RELIABLE, vec![3; 96])
        .unwrap();

    let mut delivered = None;
    for _ in 0..100 {
        server.tick(now).unwrap();
        healthy.tick(now).unwrap();
        delivered = delivered.or_else(|| healthy.receive(Layout::RELIABLE));
        advance(&mut now);
    }
    assert_eq!(delivered, Some(vec![3; 96]));
    assert!(
        std::iter::from_fn(|| server.next_trace(stalled_id))
            .any(|trace| matches!(trace, Trace::Sent { retry: true, .. }))
    );
    assert_eq!(stalled.receive(Layout::RELIABLE), None);
}
