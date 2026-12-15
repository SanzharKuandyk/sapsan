use std::{
    cell::RefCell,
    collections::VecDeque,
    io,
    rc::Rc,
    time::{Duration, Instant},
};

use sapsan::{
    Client, DefaultProfile, Limits, ReliableOrdered, Server, ServerConfig, ServerEvent, channels,
    transport::{
        ClientTransport, ClientTransportEvent, EitherTransport, PeerId, ServerTransport,
        ServerTransportEvent, TransportError,
    },
};

#[cfg(feature = "dtls")]
#[test]
fn protected_datagrams_can_be_driven_in_memory() {
    use sapsan_dtls::{Certificate, DtlsConfig, DtlsSession, SessionPoll};

    let certificate = Certificate::from_der(
        include_bytes!("fixtures/loopback-cert.der").to_vec(),
        include_bytes!("fixtures/loopback-key.der").to_vec(),
    );
    let pin = certificate.fingerprint();
    let identity = certificate.into_server_identity().unwrap();
    let config = DtlsConfig::new(1150).unwrap();
    let mut now = Instant::now();
    let mut client = DtlsSession::client(&config, pin, now).unwrap();
    let mut server = DtlsSession::server(&config, &identity, now);
    assert_eq!(client.send(b"too early"), Err(TransportError::NotReady));

    for _ in 0..64 {
        client.advance(now).unwrap();
        server.advance(now).unwrap();
        transfer(&mut client, &mut server);
        transfer(&mut server, &mut client);
        now += Duration::from_millis(5);
        if client.ready() && server.ready() {
            break;
        }
    }
    assert!(client.ready() && server.ready());

    let message = b"one authenticated message";
    client.send(message).unwrap();
    let mut scratch = [0; 1150];
    let ciphertext = match client.poll(&mut scratch) {
        // Dropping the handle simulates a caller whose network rejected the send.
        SessionPoll::Datagram(datagram) => datagram.bytes().to_vec(),
        event => panic!("expected encrypted datagram, got {event:?}"),
    };
    assert!(client.blocked());

    let SessionPoll::Datagram(datagram) = client.poll(&mut []) else {
        panic!("expected the retained ciphertext");
    };
    assert_eq!(datagram.bytes(), ciphertext);
    server.input(datagram.bytes()).unwrap();
    datagram.sent();
    assert!(!client.blocked());

    let mut delivered = false;
    for _ in 0..64 {
        match server.poll(&mut scratch) {
            SessionPoll::Plaintext(bytes) => {
                assert!(!delivered);
                assert_eq!(bytes, message);
                delivered = true;
            }
            SessionPoll::Datagram(datagram) => datagram.sent(),
            SessionPoll::Progress => {}
            SessionPoll::Idle(_) => break,
            event => panic!("unexpected transport event {event:?}"),
        }
    }
    assert!(delivered);
}

#[cfg(feature = "dtls")]
fn transfer(sender: &mut sapsan_dtls::DtlsSession, receiver: &mut sapsan_dtls::DtlsSession) {
    use sapsan_dtls::SessionPoll;

    let mut scratch = [0; 1150];
    for _ in 0..64 {
        match sender.poll(&mut scratch) {
            SessionPoll::Datagram(datagram) => {
                receiver.input(datagram.bytes()).unwrap();
                datagram.sent();
            }
            SessionPoll::Progress => {}
            SessionPoll::Idle(_) | SessionPoll::Blocked => return,
            event => panic!("unexpected handshake event {event:?}"),
        }
    }
    panic!("handshake output did not drain");
}

#[derive(Default)]
struct Pipe {
    client_to_server: VecDeque<Vec<u8>>,
    server_to_client: VecDeque<Vec<u8>>,
    server_notified: bool,
    closed: bool,
}

struct MockClient(Rc<RefCell<Pipe>>);
struct MockServer {
    pipe: Rc<RefCell<Pipe>>,
    verified_id: [u8; 8],
}

impl ClientTransport for MockClient {
    fn poll(
        &mut self,
        _now: Instant,
        on_event: &mut dyn FnMut(ClientTransportEvent<'_>),
    ) -> io::Result<()> {
        loop {
            let next = self.0.borrow_mut().server_to_client.pop_front();
            let Some(bytes) = next else {
                break;
            };
            on_event(ClientTransportEvent::Plaintext(&bytes));
        }
        if self.0.borrow().closed {
            on_event(ClientTransportEvent::Disconnected(TransportError::Closed));
        }
        Ok(())
    }

    fn can_send(&self) -> bool {
        !self.0.borrow().closed
    }

    fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError> {
        self.0
            .borrow_mut()
            .client_to_server
            .push_back(plaintext.to_vec());
        Ok(())
    }

    fn flush(&mut self) -> io::Result<bool> {
        Ok(true)
    }

    fn close(&mut self) {
        self.0.borrow_mut().closed = true;
    }
}

impl ServerTransport for MockServer {
    fn poll(
        &mut self,
        _now: Instant,
        on_event: &mut dyn FnMut(ServerTransportEvent<'_>),
    ) -> io::Result<()> {
        let should_notify = {
            let mut pipe = self.pipe.borrow_mut();
            let first = !pipe.server_notified;
            pipe.server_notified = true;
            first
        };
        if should_notify {
            on_event(ServerTransportEvent::Connected {
                peer: PeerId(1),
                identity: Some(&self.verified_id),
            });
        }
        loop {
            let next = self.pipe.borrow_mut().client_to_server.pop_front();
            let Some(bytes) = next else {
                break;
            };
            on_event(ServerTransportEvent::Plaintext {
                peer: PeerId(1),
                bytes: &bytes,
            });
        }
        Ok(())
    }

    fn can_send(&self, peer: PeerId) -> bool {
        peer == PeerId(1) && !self.pipe.borrow().closed
    }

    fn send(&mut self, peer: PeerId, plaintext: &[u8]) -> Result<(), TransportError> {
        if peer != PeerId(1) {
            return Err(TransportError::Closed);
        }
        self.pipe
            .borrow_mut()
            .server_to_client
            .push_back(plaintext.to_vec());
        Ok(())
    }

    fn flush_peer(&mut self, _peer: PeerId) -> io::Result<bool> {
        Ok(true)
    }

    fn close_peer(&mut self, _peer: PeerId) {
        self.pipe.borrow_mut().closed = true;
    }
}

channels! {
    struct CustomChannels {
        CHAT = 0 => ReliableOrdered {},
    }
}

#[test]
fn socket_free_custom_and_either_transport_pass_verified_identity_and_messages() {
    let pipe = Rc::new(RefCell::new(Pipe::default()));
    let verified_steam_like_id: u64 = 76561198000000042;
    let mut now = Instant::now();

    type DualServer = Server<
        CustomChannels,
        (u64, String),
        DefaultProfile,
        EitherTransport<MockServer, MockServer>,
    >;
    type DualClient =
        Client<CustomChannels, DefaultProfile, EitherTransport<MockClient, MockClient>>;

    let mut server = DualServer::with_transport(
        EitherTransport::Right(MockServer {
            pipe: pipe.clone(),
            verified_id: verified_steam_like_id.to_le_bytes(),
        }),
        ServerConfig::default(),
        |identity, credential| {
            let id = u64::from_le_bytes(identity?.try_into().ok()?);
            let name = std::str::from_utf8(credential).ok()?.to_owned();
            Some((id, name))
        },
    )
    .unwrap();

    let mut client = DualClient::with_transport(
        EitherTransport::Left(MockClient(pipe)),
        b"Sanzhar",
        Limits::default(),
        now,
    )
    .unwrap();

    for _ in 0..16 {
        client.tick(now).unwrap();
        server.tick(now).unwrap();
        now += Duration::from_millis(10);
        if client.id().is_some() {
            break;
        }
    }
    let client_id = client.id().expect("admitted over custom transport");
    assert_eq!(
        server.next_event(),
        Some(ServerEvent::Connected {
            client_id,
            player_id: (verified_steam_like_id, "Sanzhar".to_owned()),
        })
    );

    client
        .send(CustomChannels::CHAT, b"hello without udp".to_vec())
        .unwrap();
    client.tick(now).unwrap();
    server.tick(now).unwrap();
    assert_eq!(
        server.receive(CustomChannels::CHAT),
        Some((client_id, b"hello without udp".to_vec()))
    );
}
