use std::time::{Duration, Instant};

use sapsan_core::{
    AdaptiveRetry, Connection, Limits, Pending, QueueStrategy, ReadySend, ReliableOrdered,
    ReliableUnordered, Scheduler, SendError, SendOutcome, Trace, Unreliable, channels,
};

#[derive(Default)]
struct ReplaceLargest;

impl QueueStrategy for ReplaceLargest {
    fn replace(&mut self, pending: &[Pending], _: Pending) -> Option<usize> {
        pending
            .iter()
            .enumerate()
            .max_by_key(|(_, entry)| entry.bytes)
            .map(|(index, _)| index)
    }
}

channels! {
    struct Layout {
        ORDERED = 1 => ReliableOrdered { send_slots: 8, send_bytes: 16000, max_message_bytes: 3000, receive_slots: 4, receive_bytes: 12000 },
        UNORDERED = 2 => ReliableUnordered { send_slots: 8, send_bytes: 16000, max_message_bytes: 3000, receive_slots: 4, receive_bytes: 12000 },
        DISPOSABLE = 3 => Unreliable { send_slots: 8, send_bytes: 16000, max_message_bytes: 3000, receive_slots: 4, receive_bytes: 12000 },
        CUSTOM = 4 => Unreliable(ReplaceLargest) { send_slots: 1, send_bytes: 16 },
    }
}

channels! {
    struct LargeLayout {
        SNAPSHOTS = 0 => ReliableUnordered {
            send_slots: 4,
            send_bytes: 512 * 1024,
            max_message_bytes: 256 * 1024,
            receive_slots: 4,
            receive_bytes: 512 * 1024,
        },
    }
}

type Link = Connection<Layout, AdaptiveRetry>;

fn new_link() -> Link {
    Link::new(Limits {
        trace_events: 256,
        ..Limits::default()
    })
    .unwrap()
}

#[test]
fn layout_encodes_version_two_wire_format_with_32bit_message_limits() {
    channels! {
        struct WireCheck {
            DATA = 7 => ReliableOrdered { max_message_bytes: 200_000, receive_slots: 5, receive_bytes: 400_000 },
            SIGNAL = 200 => Unreliable {},
        }
    }
    let expected = [
        2, // protocol version 2
        7, 1, 0x00, 0x03, 0x0d, 0x40, 0, 2, // channel 7: Ordered, 200_000 bytes, window 2
        200, 3, 0x00, 0x00, 0x03, 0xe8, 0,
        16, // channel 200: Unreliable, 1000 bytes, window 16
    ];
    let limits = Limits::default();
    assert_eq!(
        Connection::<WireCheck>::admission_settings(limits).unwrap(),
        expected
    );
}

fn send(link: &mut Link, channel: u8, message: Vec<u8>) -> Result<SendOutcome, SendError> {
    link.send(channel, None, message, 65536, 65536)
}

fn emit(link: &mut Link, channel: u8, now: Instant) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    if link.prepare(channel, now, &mut output) {
        link.sent(now);
        Some(output)
    } else {
        None
    }
}

#[test]
fn scheduler_changes_packet_order_while_messages_keep_their_channels() {
    #[derive(Default)]
    struct UnorderedFirst;

    impl Scheduler for UnorderedFirst {
        fn select(&mut self, ready: &[ReadySend]) -> Option<usize> {
            ready
                .iter()
                .position(|send| send.channel == Layout::UNORDERED)
        }
    }

    let (mut sender, mut receiver) = (new_link(), new_link());
    let now = Instant::now();
    send(&mut sender, Layout::ORDERED, b"ordered".to_vec()).unwrap();
    send(&mut sender, Layout::UNORDERED, b"unordered".to_vec()).unwrap();

    let mut ready = Vec::new();
    sender.ready_sends(42, now, &mut ready);
    let selected = UnorderedFirst.select(&ready).unwrap();
    let packet = emit(&mut sender, ready[selected].channel, now).unwrap();
    receiver.ingest(&packet, now);

    let channels: Vec<_> = std::iter::from_fn(|| sender.next_trace())
        .filter_map(|event| match event {
            Trace::Sent { channel, .. } => Some(channel),
            _ => None,
        })
        .collect();
    assert_eq!(channels, [Layout::UNORDERED, Layout::ORDERED]);
    assert_eq!(receiver.receive(Layout::ORDERED), Some(b"ordered".to_vec()));
    assert_eq!(
        receiver.receive(Layout::UNORDERED),
        Some(b"unordered".to_vec())
    );
}

#[test]
fn fragment_zero_and_its_ack_can_be_lost() {
    for channel in [Layout::ORDERED, Layout::UNORDERED] {
        let (mut sender, mut receiver) = (new_link(), new_link());
        let start = Instant::now();
        let first = vec![42; 2500];
        let second = b"later".to_vec();
        send(&mut sender, channel, first.clone()).unwrap();
        send(&mut sender, channel, second.clone()).unwrap();
        // Hold fragment zero. Advance fast enough to send the remaining fragments before retry.
        let _dropped = emit(&mut sender, channel, start).unwrap();
        for step in 1..4 {
            let now = start + Duration::from_millis(step * 20);
            let packet = emit(&mut sender, channel, now).unwrap();
            receiver.ingest(&packet, now);
            let _dropped_ack = emit(&mut receiver, channel, now).unwrap();
        }
        if channel == Layout::ORDERED {
            assert_eq!(receiver.receive(channel), None);
        } else {
            assert_eq!(receiver.receive(channel), Some(second.clone()));
        }
        let mut delivered = Vec::new();
        for step in 4..120 {
            let now = start + Duration::from_millis(step * 20);
            if let Some(packet) = emit(&mut sender, channel, now) {
                receiver.ingest(&packet, now);
                receiver.ingest(&packet, now);
            }
            while let Some(message) = receiver.receive(channel) {
                delivered.push(message);
            }
            if let Some(packet) = emit(&mut receiver, channel, now) {
                sender.ingest(&packet, now);
            }
            if sender.queued_bytes() == 0 {
                break;
            }
        }
        if channel == Layout::ORDERED {
            assert_eq!(delivered, [first, second]);
        } else {
            assert_eq!(delivered, [first]);
        }
        assert_eq!(sender.queued_bytes(), 0);
        assert!(
            std::iter::from_fn(|| sender.next_trace()).any(|event| matches!(
                event,
                Trace::Sent {
                    message: 0,
                    part: 0,
                    retry: true,
                    ..
                }
            ))
        );
    }
}

#[test]
fn messages_larger_than_64kb_reassemble_and_recover_from_loss_across_ack_blocks() {
    let limits = Limits {
        send_bytes: 512 * 1024,
        receive_bytes: 512 * 1024,
        ..Limits::default()
    };
    let mut sender = Connection::<LargeLayout>::new(limits).unwrap();
    let mut receiver = Connection::<LargeLayout>::new(limits).unwrap();

    // 150 KB spans 150 fragments across 3 ACK bitmask blocks (0..64, 64..128, 128..150).
    let payload: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
    sender
        .send(
            LargeLayout::SNAPSHOTS,
            None,
            payload.clone(),
            512 * 1024,
            512 * 1024,
        )
        .unwrap();

    let start = Instant::now();
    let mut now = start;
    let mut packet = Vec::new();
    let mut sent_packets = 0usize;
    let mut delivered = None;

    for _ in 0..400 {
        // Burst multiple packets per simulated tick.
        for _ in 0..32 {
            if !sender.prepare(LargeLayout::SNAPSHOTS, now, &mut packet) {
                break;
            }
            sender.sent(now);
            sent_packets += 1;
            // Drop fragments in block 0, block 1, and block 2 on their first attempt.
            if !matches!(sent_packets, 1 | 70 | 140) {
                receiver.ingest(&packet, now + Duration::from_millis(10));
            }
        }
        for _ in 0..32 {
            if !receiver.prepare(
                LargeLayout::SNAPSHOTS,
                now + Duration::from_millis(10),
                &mut packet,
            ) {
                break;
            }
            receiver.sent(now + Duration::from_millis(10));
            sender.ingest(&packet, now + Duration::from_millis(20));
        }
        if let Some(message) = receiver.receive(LargeLayout::SNAPSHOTS) {
            delivered = Some(message);
        }
        if delivered.is_some() && sender.queued_bytes() == 0 {
            break;
        }
        now += Duration::from_millis(20);
    }

    assert_eq!(delivered, Some(payload));
    assert_eq!(sender.queued_bytes(), 0);

    let stats = sender.stats(now);
    assert!(stats.rtt >= Duration::from_millis(15));
    assert!(stats.packets_sent >= 153);
    assert!(stats.bytes_sent_per_sec > 0.0);
    assert!(stats.packet_loss > 0.0);
}

#[test]
fn prepared_payload_is_stable_across_backpressure() {
    let mut link = new_link();
    let now = Instant::now();
    let mut packet = Vec::new();
    send(&mut link, Layout::CUSTOM, vec![1; 12]).unwrap();
    assert!(link.prepare(Layout::CUSTOM, now, &mut packet));
    assert_eq!(
        send(&mut link, Layout::CUSTOM, vec![2; 10]),
        Err(SendError::Full(vec![2; 10]))
    );
    assert!(!link.prepare(Layout::CUSTOM, now + Duration::from_secs(1), &mut packet));
    assert_eq!(link.queued_bytes(), 12);
    assert!(
        std::iter::from_fn(|| link.next_trace()).all(|event| !matches!(event, Trace::Sent { .. }))
    );
    link.sent(now + Duration::from_secs(1));
    assert_eq!(link.queued_bytes(), 0);

    send(&mut link, Layout::CUSTOM, vec![1; 12]).unwrap();
    assert_eq!(
        send(&mut link, Layout::CUSTOM, vec![2; 10]),
        Ok(SendOutcome::Replaced)
    );
    assert_eq!(link.queued_bytes(), 10);
}

#[test]
fn incomplete_best_effort_messages_expire() {
    let (mut sender, mut receiver) = (new_link(), new_link());
    let now = Instant::now();
    send(&mut sender, Layout::DISPOSABLE, vec![1; 2000]).unwrap();
    let _missing = emit(&mut sender, Layout::DISPOSABLE, now).unwrap();
    let arrival = now + Duration::from_millis(30);
    receiver.ingest(
        &emit(&mut sender, Layout::DISPOSABLE, arrival).unwrap(),
        arrival,
    );
    receiver.expire(now + Duration::from_secs(1));
    assert_eq!(receiver.receive(Layout::DISPOSABLE), None);
    assert!(
        std::iter::from_fn(|| receiver.next_trace())
            .any(|event| matches!(event, Trace::Expired { count: 1, .. }))
    );
}

#[test]
fn credit_probe_recovers_a_lost_window_update() {
    let (mut sender, mut receiver) = (new_link(), new_link());
    let start = Instant::now();
    for value in 0..5 {
        send(&mut sender, Layout::ORDERED, vec![value]).unwrap();
    }
    for step in 0..4 {
        let now = start + Duration::from_millis(step * 25);
        receiver.ingest(&emit(&mut sender, Layout::ORDERED, now).unwrap(), now);
        sender.ingest(&emit(&mut receiver, Layout::ORDERED, now).unwrap(), now);
    }
    assert_eq!(sender.queued_bytes(), 1);
    for value in 0..4 {
        assert_eq!(receiver.receive(Layout::ORDERED), Some(vec![value]));
    }
    let now = start + Duration::from_millis(200);
    let _lost_credit = emit(&mut receiver, Layout::ORDERED, now).unwrap();
    receiver.ingest(&emit(&mut sender, Layout::ORDERED, now).unwrap(), now);
    let now = now + Duration::from_millis(30);
    sender.ingest(&emit(&mut receiver, Layout::ORDERED, now).unwrap(), now);
    receiver.ingest(&emit(&mut sender, Layout::ORDERED, now).unwrap(), now);
    assert_eq!(receiver.receive(Layout::ORDERED), Some(vec![4]));
}
