//! Rolling per-connection telemetry for RTT, loss, and throughput.

use std::time::{Duration, Instant};

const BUCKETS: usize = 10;
const BUCKET_MS: u128 = 100;

/// Real-time telemetry snapshot for one connection.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ConnectionStats {
    /// Smoothed round-trip time estimate (`Duration::ZERO` before the first ACK sample).
    pub rtt: Duration,
    /// Estimated frame loss ratio over the last second (`0.0..=1.0`).
    pub packet_loss: f64,
    /// Outbound application bytes per second over the last second.
    pub bytes_sent_per_sec: f64,
    /// Inbound application bytes per second over the last second.
    pub bytes_received_per_sec: f64,
    /// Total outbound application packets committed to the transport.
    pub packets_sent: u64,
    /// Total inbound application packets ingested from the transport.
    pub packets_received: u64,
}

#[derive(Debug, Default, Clone, Copy)]
struct Bucket {
    bytes_sent: u64,
    bytes_received: u64,
    frames_sent: u64,
    frames_lost: u64,
}

pub(super) struct Metrics {
    buckets: [Bucket; BUCKETS],
    head: usize,
    bucket_start: Option<Instant>,
    packets_sent: u64,
    packets_received: u64,
}

impl Metrics {
    pub(super) fn new() -> Self {
        Self {
            buckets: [Bucket::default(); BUCKETS],
            head: 0,
            bucket_start: None,
            packets_sent: 0,
            packets_received: 0,
        }
    }

    pub(super) fn record_packet_sent(&mut self, bytes: usize, now: Instant) {
        self.advance(now);
        self.buckets[self.head].bytes_sent = self.buckets[self.head]
            .bytes_sent
            .saturating_add(bytes as u64);
        self.packets_sent = self.packets_sent.saturating_add(1);
    }

    pub(super) fn record_packet_received(&mut self, bytes: usize, now: Instant) {
        self.advance(now);
        self.buckets[self.head].bytes_received = self.buckets[self.head]
            .bytes_received
            .saturating_add(bytes as u64);
        self.packets_received = self.packets_received.saturating_add(1);
    }

    pub(super) fn record_frame_sent(&mut self, now: Instant) {
        self.advance(now);
        self.buckets[self.head].frames_sent = self.buckets[self.head].frames_sent.saturating_add(1);
    }

    pub(super) fn record_frames_lost(&mut self, count: usize, now: Instant) {
        if count == 0 {
            return;
        }
        self.advance(now);
        self.buckets[self.head].frames_lost = self.buckets[self.head]
            .frames_lost
            .saturating_add(count as u64);
    }

    pub(super) fn snapshot(&self, now: Instant, rtt: Duration) -> ConnectionStats {
        let mut bytes_sent = 0u64;
        let mut bytes_received = 0u64;
        let mut frames_sent = 0u64;
        let mut frames_lost = 0u64;

        if let Some(start) = self.bucket_start {
            let elapsed_steps =
                (now.saturating_duration_since(start).as_millis() / BUCKET_MS) as usize;
            if elapsed_steps < BUCKETS {
                for back in 0..(BUCKETS - elapsed_steps) {
                    let index = (self.head + BUCKETS - back) % BUCKETS;
                    let bucket = self.buckets[index];
                    bytes_sent = bytes_sent.saturating_add(bucket.bytes_sent);
                    bytes_received = bytes_received.saturating_add(bucket.bytes_received);
                    frames_sent = frames_sent.saturating_add(bucket.frames_sent);
                    frames_lost = frames_lost.saturating_add(bucket.frames_lost);
                }
            }
        }

        let total_frames = frames_sent.saturating_add(frames_lost);
        let packet_loss = if total_frames > 0 {
            (frames_lost as f64 / total_frames as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };

        ConnectionStats {
            rtt,
            packet_loss,
            bytes_sent_per_sec: bytes_sent as f64,
            bytes_received_per_sec: bytes_received as f64,
            packets_sent: self.packets_sent,
            packets_received: self.packets_received,
        }
    }

    fn advance(&mut self, now: Instant) {
        let Some(start) = self.bucket_start else {
            self.bucket_start = Some(now);
            return;
        };
        let steps = (now.saturating_duration_since(start).as_millis() / BUCKET_MS) as usize;
        if steps == 0 {
            return;
        }
        if steps >= BUCKETS {
            self.buckets = [Bucket::default(); BUCKETS];
            self.head = 0;
            self.bucket_start = Some(now);
            return;
        }
        for _ in 0..steps {
            self.head = (self.head + 1) % BUCKETS;
            self.buckets[self.head] = Bucket::default();
        }
        self.bucket_start =
            start.checked_add(Duration::from_millis((steps as u64) * (BUCKET_MS as u64)));
    }
}
