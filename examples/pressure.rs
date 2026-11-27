//! Replays a dropped fragment with ordered and unordered delivery.
use std::time::{Duration, Instant};

use sapsan::{
    AdaptiveRetry, Channel, Limits, ReliableOrdered, ReliableUnordered, ReturnFull, Trace, channels,
};
use sapsan_core::Connection;

channels! {
    struct Layout {
        first: ORDERED = 1 => Channel<ReliableOrdered, ReturnFull, 8, 12000, 3000>,
        second: UNORDERED = 2 => Channel<ReliableUnordered, ReturnFull, 8, 12000, 3000>,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    replay(Layout::ORDERED, "ordered")?;
    replay(Layout::UNORDERED, "unordered")?;
    Ok(())
}

fn replay(channel: u8, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let limits = Limits {
        trace_events: 32,
        ..Limits::default()
    };
    let mut sender = Connection::<Layout, AdaptiveRetry>::new(limits)?;
    let mut receiver = Connection::<Layout, AdaptiveRetry>::new(limits)?;
    let mut data = Vec::new();
    let mut ack = Vec::new();
    let start = Instant::now();
    sender.send(
        channel,
        None,
        vec![1; 2500],
        limits.send_bytes,
        limits.send_bytes,
    )?;
    sender.send(
        channel,
        None,
        vec![2; 64],
        limits.send_bytes,
        limits.send_bytes,
    )?;
    println!("{name}");
    for tick in 0..40 {
        let now = start + Duration::from_millis(20 * tick);
        if sender.prepare(channel, now, &mut data) {
            sender.sent(now);
            if tick == 0 {
                println!("  {tick:2} dropped first fragment of message 0");
            } else {
                receiver.ingest(&data, now);
            }
        }
        if receiver.prepare(channel, now, &mut ack) {
            receiver.sent(now);
            if tick >= 4 {
                sender.ingest(&ack, now);
            }
        }
        while let Some(message) = receiver.receive(channel) {
            println!("  {tick:2} delivered {} bytes", message.len());
        }
        while let Some(event) = sender.next_trace() {
            if matches!(event, Trace::Queue { .. } | Trace::Sent { retry: true, .. }) {
                println!("  {tick:2} {event:?}");
            }
        }
        if sender.queued_bytes() == 0 {
            break;
        }
    }
    Ok(())
}
