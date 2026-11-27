use std::time::{Duration, Instant};

use sapsan_transport::{Certificate, Poll, Transport, TransportConfig, TransportError};

#[test]
fn protected_datagrams_can_be_driven_in_memory() {
    let certificate = Certificate::from_der(
        include_bytes!("fixtures/loopback-cert.der").to_vec(),
        include_bytes!("fixtures/loopback-key.der").to_vec(),
    );
    let pin = certificate.fingerprint();
    let identity = certificate.into_server_identity().unwrap();
    let config = TransportConfig::new(1150).unwrap();
    let mut now = Instant::now();
    let mut client = Transport::client(&config, pin, now).unwrap();
    let mut server = Transport::server(&config, &identity, now);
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
        Poll::Datagram(datagram) => datagram.bytes().to_vec(),
        event => panic!("expected encrypted datagram, got {event:?}"),
    };
    assert!(client.blocked());

    let Poll::Datagram(datagram) = client.poll(&mut []) else {
        panic!("expected the retained ciphertext");
    };
    assert_eq!(datagram.bytes(), ciphertext);
    server.input(datagram.bytes()).unwrap();
    datagram.sent();
    assert!(!client.blocked());

    let mut delivered = false;
    for _ in 0..64 {
        match server.poll(&mut scratch) {
            Poll::Plaintext(bytes) => {
                assert!(!delivered);
                assert_eq!(bytes, message);
                delivered = true;
            }
            Poll::Datagram(datagram) => datagram.sent(),
            Poll::Progress => {}
            Poll::Idle(_) => break,
            event => panic!("unexpected transport event {event:?}"),
        }
    }
    assert!(delivered);
}

fn transfer(sender: &mut Transport, receiver: &mut Transport) {
    let mut scratch = [0; 1150];
    for _ in 0..64 {
        match sender.poll(&mut scratch) {
            Poll::Datagram(datagram) => {
                receiver.input(datagram.bytes()).unwrap();
                datagram.sent();
            }
            Poll::Progress => {}
            Poll::Idle(_) | Poll::AmplificationLimited => return,
            event => panic!("unexpected handshake event {event:?}"),
        }
    }
    panic!("handshake output did not drain");
}
