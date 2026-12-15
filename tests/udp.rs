#![cfg(feature = "dtls")]

use std::{
    net::UdpSocket,
    time::{Duration, Instant},
};

use sapsan::{
    AdaptiveRetry, Certificate, Client, DeficitRoundRobin, DisconnectReason, EndpointProfile,
    EndpointSettings, Event, Fingerprint, Limits, PlayerId, ReliableOrdered, ReplacePending,
    SendError, SendOutcome, Server, ServerConfig, ServerEvent, Trace, Unreliable, channels,
};

channels! {
    struct Layout {
        RELIABLE = 1 => ReliableOrdered { send_slots: 2, send_bytes: 8000, max_message_bytes: 4000 },
        REPLACEABLE = 2 => Unreliable(ReplacePending) { send_slots: 1, send_bytes: 32, max_message_bytes: 64 },
    }
}

channels! {
    struct Different {
        OTHER = 9 => ReliableOrdered {},
    }
}

channels! {
    struct BurstLayout {
        SNAPSHOTS = 0 => ReliableOrdered {
            send_slots: 4,
            send_bytes: 256 * 1024,
            max_message_bytes: 128 * 1024,
            receive_slots: 4,
            receive_bytes: 256 * 1024,
        },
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
fn profile_controls_the_admission_deadline() {
    struct ShortAdmission;
    impl EndpointProfile for ShortAdmission {
        const SETTINGS: EndpointSettings = EndpointSettings {
            admission_timeout: Duration::from_millis(40),
            ..EndpointSettings::DEFAULT
        };
        type Scheduler = DeficitRoundRobin;
        type Retry = AdaptiveRetry;
    }

    let silent_peer = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let start = Instant::now();
    let mut client = Client::<Layout, ShortAdmission>::connect(
        ("127.0.0.1", 0),
        silent_peer.local_addr().unwrap(),
        certificate().fingerprint(),
        &[],
        Limits::default(),
        start,
    )
    .unwrap();
    client.tick(start + Duration::from_millis(39)).unwrap();
    assert_eq!(client.next_event(), None);
    client.tick(start + Duration::from_millis(40)).unwrap();
    assert_eq!(
        client.next_event(),
        Some(Event::Disconnected(None, DisconnectReason::Timeout))
    );
}

#[test]
fn admission_starts_keepalives_before_the_next_join_retry() {
    struct FastIdle;
    impl EndpointProfile for FastIdle {
        const SETTINGS: EndpointSettings = EndpointSettings {
            join_interval: Duration::from_secs(1),
            heartbeat_interval: Duration::from_millis(40),
            idle_timeout: Duration::from_millis(120),
            ..EndpointSettings::DEFAULT
        };
        type Scheduler = DeficitRoundRobin;
        type Retry = AdaptiveRetry;
    }

    let identity = certificate();
    let pin = identity.fingerprint();
    let mut server = Server::<Layout, PlayerId, FastIdle>::bind(
        ("127.0.0.1", 0),
        identity,
        ServerConfig::default(),
        |_| Some(PlayerId(1)),
    )
    .unwrap();
    let mut now = Instant::now();
    let mut client = Client::<Layout, FastIdle>::connect(
        ("127.0.0.1", 0),
        server.local_addr().unwrap(),
        pin,
        &[],
        Limits::default(),
        now,
    )
    .unwrap();

    // Advance four idle intervals without sending any application messages.
    for _ in 0..96 {
        client.tick(now).unwrap();
        server.tick(now).unwrap();
        advance(&mut now);
    }
    let id = client.id().expect("the client should still be connected");
    assert_eq!(client.next_event(), Some(Event::Connected(id)));
    assert_eq!(client.next_event(), None);
    assert_eq!(server.player_id(id), Some(PlayerId(1)));
    assert_eq!(
        server.next_event(),
        Some(ServerEvent::Connected {
            client_id: id,
            player_id: PlayerId(1)
        })
    );
    assert_eq!(server.next_event(), None);
}

#[test]
fn encrypted_messages_and_queue_pressure() {
    struct Loopback;
    impl EndpointProfile for Loopback {
        const SETTINGS: EndpointSettings = EndpointSettings {
            max_datagram_bytes: 1280,
            packets_per_pass: 2,
            ..EndpointSettings::DEFAULT
        };
        type Scheduler = DeficitRoundRobin;
        type Retry = AdaptiveRetry;
    }
    type ConfiguredServer = Server<Layout, PlayerId, Loopback>;
    type ConfiguredClient = Client<Layout, Loopback>;
    let identity = certificate();
    let pin = identity.fingerprint();
    let mut server = ConfiguredServer::bind(
        ("127.0.0.1", 0),
        identity,
        ServerConfig::default(),
        |credential| (credential == b"accepted").then_some(PlayerId(42)),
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
    assert_eq!(
        server.next_event(),
        Some(ServerEvent::Connected {
            client_id: id,
            player_id: PlayerId(42)
        })
    );
    assert_eq!(server.player_id(id), Some(PlayerId(42)));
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
    let server_stats = server.stats(id, now).unwrap();
    assert!(server_stats.packets_sent > 0);
    assert!(server_stats.bytes_sent_per_sec > 0.0);
    client.disconnect(now).unwrap();
    server.tick(now).unwrap();
    assert_eq!(
        server.next_event(),
        Some(ServerEvent::Disconnected {
            client_id: id,
            player_id: PlayerId(42),
            reason: DisconnectReason::Closed
        })
    );
    assert_eq!(server.player_id(id), None);
    assert_eq!(
        client.send(Layout::RELIABLE, vec![1]),
        Err(SendError::Disconnected(vec![1]))
    );
}

#[test]
fn large_burst_transfers_in_few_20hz_ticks_with_telemetry() {
    let identity = certificate();
    let pin = identity.fingerprint();
    let mut server =
        Server::<BurstLayout>::bind(("127.0.0.1", 0), identity, ServerConfig::default(), |_| {
            Some(PlayerId(1))
        })
        .unwrap();
    let mut now = Instant::now();
    let mut client = Client::<BurstLayout>::connect(
        ("127.0.0.1", 0),
        server.local_addr().unwrap(),
        pin,
        b"",
        Limits::default(),
        now,
    )
    .unwrap();
    for _ in 0..100 {
        client.tick(now).unwrap();
        server.tick(now).unwrap();
        now += Duration::from_millis(50);
        if client.id().is_some() {
            break;
        }
    }
    let id = client.id().expect("admitted");

    // 70 KB (> 64 KB old cap, 70 fragments) must burst over 20 Hz ticks rapidly.
    let payload: Vec<u8> = (0..70_000usize).map(|i| (i % 239) as u8).collect();
    server
        .send(id, BurstLayout::SNAPSHOTS, payload.clone())
        .unwrap();

    let mut ticks = 0;
    let mut received = None;
    for _ in 0..20 {
        ticks += 1;
        server.tick(now).unwrap();
        client.tick(now).unwrap();
        now += Duration::from_millis(50);
        if let Some(message) = client.receive(BurstLayout::SNAPSHOTS) {
            received = Some(message);
            break;
        }
    }
    assert_eq!(received, Some(payload));
    // Without burst flushing this would take 70+ ticks; with window bursting it finishes in <= 10.
    assert!(ticks <= 10, "70 KB burst took {ticks} ticks at 20 Hz");

    let client_stats = client.stats(now).unwrap();
    assert!(client_stats.packets_received >= 70);
    assert!(client_stats.bytes_received_per_sec >= 70_000.0);

    server.disconnect_all(now).unwrap();
    assert_eq!(server.connected_clients().len(), 0);
}

#[test]
fn reconnecting_keeps_the_player_id_and_assigns_a_fresh_connection() {
    let identity = certificate();
    let pin = identity.fingerprint();
    let player_id = PlayerId(270);
    let mut server = Server::<Layout>::bind(
        ("127.0.0.1", 0),
        identity,
        ServerConfig::default(),
        move |credential| (credential == b"returning").then_some(player_id),
    )
    .unwrap();
    let mut now = Instant::now();
    let mut connect_once = || {
        let mut client = Client::<Layout>::connect(
            ("127.0.0.1", 0),
            server.local_addr().unwrap(),
            pin,
            b"returning",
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
        let id = client.id().expect("returning player should be admitted");
        assert_eq!(
            server.next_event(),
            Some(ServerEvent::Connected {
                client_id: id,
                player_id
            })
        );
        server.disconnect(id, now).unwrap();
        assert_eq!(
            server.next_event(),
            Some(ServerEvent::Disconnected {
                client_id: id,
                player_id,
                reason: DisconnectReason::Closed,
            })
        );
        assert_eq!(server.next_event(), None);
        id
    };
    let original = connect_once();
    let reconnected = connect_once();
    assert_ne!(original, reconnected);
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
        |candidate| (candidate == b"accepted").then_some(PlayerId(42)),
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
    let mut server =
        Server::<Layout>::bind(("127.0.0.1", 0), identity, config, |_| Some(PlayerId(1))).unwrap();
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
    let mut server =
        Server::<Layout>::bind(("127.0.0.1", 0), identity, config, |_| Some(PlayerId(1))).unwrap();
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

#[test]
fn split_loop_routes_by_client_and_releases_shared_send_budget() {
    use std::sync::Arc;

    type AccountServer = Server<Layout, String>;
    let identity = certificate();
    let pin = identity.fingerprint();
    let config = ServerConfig {
        send_bytes: 32,
        ..ServerConfig::default()
    };
    let mut server = AccountServer::bind(("127.0.0.1", 0), identity, config, |bytes| {
        std::str::from_utf8(bytes).ok().map(str::to_owned)
    })
    .unwrap();
    let address = server.local_addr().unwrap();
    let mut now = Instant::now();
    let connect = |name: &[u8]| {
        Client::<Layout>::connect(("127.0.0.1", 0), address, pin, name, Limits::default(), now)
            .unwrap()
    };
    let mut first = connect(b"first");
    let mut second = connect(b"second");
    for _ in 0..300 {
        first.tick(now).unwrap();
        second.tick(now).unwrap();
        server.tick(now).unwrap();
        advance(&mut now);
        if first.id().is_some() && second.id().is_some() {
            break;
        }
    }
    let first_id = first.id().unwrap();
    let second_id = second.id().unwrap();
    assert_eq!(server.connected_clients().len(), 2);
    assert_eq!(server.player_id(second_id).as_deref(), Some("second"));

    let shared: Arc<[u8]> = Arc::from([77; 16]);
    for id in [first_id, second_id] {
        server
            .send_shared(id, Layout::RELIABLE, None, shared.clone())
            .unwrap();
    }
    assert_eq!(Arc::strong_count(&shared), 3);
    let rejected = server
        .send_shared(second_id, Layout::RELIABLE, None, shared.clone())
        .unwrap_err();
    assert!(matches!(rejected, SendError::Full(_)));
    assert!(Arc::ptr_eq(&rejected.into_payload(), &shared));

    // Removing a recipient releases only that recipient's share of the budget.
    server.disconnect(first_id, now).unwrap();
    assert_eq!(Arc::strong_count(&shared), 2);
    server
        .send_shared(second_id, Layout::RELIABLE, None, shared.clone())
        .unwrap();
    second.send(Layout::RELIABLE, vec![11]).unwrap();
    let mut received = Vec::new();
    let mut request = None;
    for _ in 0..150 {
        second.poll(now).unwrap();
        server.poll(now).unwrap();
        assert_eq!(server.receive_from(first_id, Layout::RELIABLE), None);
        request = request.or_else(|| server.receive_from(second_id, Layout::RELIABLE));
        while let Some(message) = second.receive(Layout::RELIABLE) {
            received.push(message);
        }
        second.flush(now).unwrap();
        server.flush(now).unwrap();
        advance(&mut now);
        if request.is_some() && received.len() == 2 && Arc::strong_count(&shared) == 1 {
            break;
        }
    }
    assert_eq!(request, Some(vec![11]));
    assert_eq!(received, [shared.to_vec(), shared.to_vec()]);
    assert_eq!(Arc::strong_count(&shared), 1);
    server
        .send(second_id, Layout::RELIABLE, vec![8; 32])
        .unwrap();
}

#[test]
fn generated_self_signed_certificate_completes_dtls_exchange() {
    let identity = Certificate::generate_self_signed().unwrap();
    let pin = identity.fingerprint();
    let mut server = Server::<Layout>::bind(
        ("127.0.0.1", 0),
        identity,
        ServerConfig::default(),
        |credential| (credential == b"ephemeral").then_some(PlayerId(99)),
    )
    .unwrap();
    let mut now = Instant::now();
    let mut client = Client::<Layout>::connect(
        ("127.0.0.1", 0),
        server.local_addr().unwrap(),
        pin,
        b"ephemeral",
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
        .expect("admitted with generated self-signed cert");
    assert_eq!(server.player_id(id), Some(PlayerId(99)));
    client.send(Layout::RELIABLE, b"ping".to_vec()).unwrap();
    let mut delivered = None;
    for _ in 0..64 {
        client.tick(now).unwrap();
        server.tick(now).unwrap();
        advance(&mut now);
        delivered = delivered.or_else(|| server.receive(Layout::RELIABLE));
        if delivered.is_some() {
            break;
        }
    }
    assert_eq!(delivered, Some((id, b"ping".to_vec())));
}
