//! Measures allocation calls and active endpoint time on encrypted loopback.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::VecDeque,
    error::Error,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use sapsan::{
    Certificate, Client, Limits, PlayerId, ReliableOrdered, Server, ServerConfig, Trace, channels,
};

struct CountingAllocator;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: All operations forward the caller's arguments unchanged to System.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: The caller supplied a valid allocation layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, address: *mut u8, layout: Layout) {
        // SAFETY: The caller supplies a live System allocation and its layout.
        unsafe { System.dealloc(address, layout) }
    }

    unsafe fn realloc(&self, address: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: The caller supplies a live System allocation and a valid new size.
        unsafe { System.realloc(address, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

channels! {
    struct Channels {
        MESSAGES = 0 => ReliableOrdered {},
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("bytes,active_ns/app_packet,allocation_calls,p99_queue_us,peak_send_payload_bytes");
    for size in [64, 256, 1000] {
        run(size)?;
    }
    Ok(())
}

fn run(size: usize) -> Result<(), Box<dyn Error>> {
    const MESSAGES: usize = 256;
    const STEP: Duration = Duration::from_millis(2);
    let identity = Certificate::from_der(
        include_bytes!("../tests/fixtures/loopback-cert.der").to_vec(),
        include_bytes!("../tests/fixtures/loopback-key.der").to_vec(),
    );
    let pin = identity.fingerprint();
    let limits = Limits {
        trace_events: 64,
        ..Limits::default()
    };
    let config = ServerConfig {
        connection: limits,
        ..ServerConfig::default()
    };
    let mut server =
        Server::<Channels>::bind(("127.0.0.1", 0), identity, config, |_| Some(PlayerId(1)))?;
    let mut now = Instant::now();
    let mut client = Client::<Channels>::connect(
        ("127.0.0.1", 0),
        server.local_addr()?,
        pin,
        b"",
        limits,
        now,
    )?;
    for _ in 0..1000 {
        client.tick(now)?;
        server.tick(now)?;
        now += STEP;
        if client.id().is_some() {
            break;
        }
    }
    let id = client.id().ok_or("DTLS setup did not finish")?;
    let mut submitted_at = VecDeque::with_capacity(MESSAGES);
    let mut queue_times = Vec::with_capacity(MESSAGES);
    let mut packets = 0;
    let mut delivered = 0;
    let mut peak = 0;
    let mut submitted = 0;
    let initial_allocations = ALLOCATIONS.load(Ordering::Relaxed);
    let start = Instant::now();
    for tick in 0..8000 {
        if submitted < MESSAGES && tick % 24 == 0 {
            for _ in 0..4 {
                client.send(Channels::MESSAGES, vec![0; size])?;
                submitted_at.push_back(now);
                submitted += 1;
            }
        }
        client.tick(now)?;
        server.tick(now)?;
        while server.receive(Channels::MESSAGES).is_some() {
            delivered += 1;
        }
        while let Some(trace) = client.next_trace() {
            match trace {
                Trace::Queue { charged, .. } => peak = peak.max(charged),
                Trace::Sent {
                    part: 0,
                    retry: false,
                    ..
                } => {
                    let queued = submitted_at.pop_front().ok_or("missing queue timestamp")?;
                    queue_times.push(now.duration_since(queued).as_micros());
                }
                Trace::PacketSent { .. } => packets += 1,
                _ => {}
            }
        }
        while let Some(trace) = server.next_trace(id) {
            if matches!(trace, Trace::PacketSent { .. }) {
                packets += 1;
            }
        }
        if delivered == MESSAGES && queue_times.len() == MESSAGES {
            break;
        }
        now += STEP;
    }
    let elapsed = start.elapsed().as_nanos();
    let allocations = ALLOCATIONS.load(Ordering::Relaxed) - initial_allocations;
    if delivered != MESSAGES || packets == 0 || queue_times.len() != MESSAGES {
        return Err("baseline did not deliver every message".into());
    }
    queue_times.sort_unstable();
    let p99 = queue_times[(MESSAGES * 99).div_ceil(100) - 1];
    println!("{size},{},{allocations},{p99},{peak}", elapsed / packets);
    Ok(())
}
