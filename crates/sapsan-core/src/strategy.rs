use std::time::Duration;

/// Work already queued for a particular client and channel and ready to send.
///
/// The work may be a message, part of a fragmented message, or protocol
/// feedback such as an acknowledgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadySend {
    /// Client identifier on the server. A client endpoint uses zero for its server.
    pub client: u64,
    /// Channel that owns this queued work.
    pub channel: u8,
    /// Bytes this work would take in the packet, including its application header.
    pub bytes: usize,
}

/// Orders work that is already queued and ready to go out.
///
/// The caller chooses each message's destination and channel in `send`.
/// Scheduling only gives one ready item the first space in the next packet.
/// The packet may also carry work from other channels for the same client.
pub trait Scheduler: Default {
    /// Returns an index into `ready`, or `None` to defer sending.
    fn select(&mut self, ready: &[ReadySend]) -> Option<usize>;
}

/// Rotates through clients and channels using a byte allowance for each turn.
#[derive(Debug, Default)]
pub struct DeficitRoundRobin {
    current: Option<(u64, u8)>,
    deficit: usize,
}

impl Scheduler for DeficitRoundRobin {
    fn select(&mut self, ready: &[ReadySend]) -> Option<usize> {
        const QUANTUM: usize = crate::PACKET_SIZE;
        let key = |candidate: &ReadySend| (candidate.client, candidate.channel);
        if let Some(index) = ready.iter().position(|candidate| {
            Some(key(candidate)) == self.current && candidate.bytes <= self.deficit
        }) {
            self.deficit -= ready[index].bytes;
            return Some(index);
        }

        let index = ready
            .iter()
            .position(|candidate| Some(key(candidate)) > self.current)
            .or_else(|| (!ready.is_empty()).then_some(0))?;
        self.current = Some(key(&ready[index]));
        self.deficit = QUANTUM.saturating_sub(ready[index].bytes);
        Some(index)
    }
}

/// Computes deadlines from round-trip samples and retry counts.
pub trait RetryTiming: Default {
    /// Records an unambiguous acknowledgment timing sample.
    fn sample(&mut self, rtt: Duration);
    /// Returns the delay until the next retry.
    fn delay(&self, attempt: u32) -> Duration;
}

/// Smoothed round-trip estimate with variance and exponential backoff.
#[derive(Debug, Default)]
pub struct AdaptiveRetry {
    average: Option<f64>,
    variation: f64,
}

impl RetryTiming for AdaptiveRetry {
    fn sample(&mut self, rtt: Duration) {
        let sample = rtt.as_secs_f64();
        match self.average {
            Some(average) => {
                self.variation = self.variation * 0.75 + (average - sample).abs() * 0.25;
                self.average = Some(average * 0.875 + sample * 0.125);
            }
            None => {
                self.average = Some(sample);
                self.variation = sample / 2.0;
            }
        }
    }

    fn delay(&self, attempt: u32) -> Duration {
        let base = self
            .average
            .map_or(0.3, |average| average + self.variation * 4.0);
        Duration::from_secs_f64((base.clamp(0.05, 2.0) * f64::from(1 << attempt.min(8))).min(5.0))
    }
}
