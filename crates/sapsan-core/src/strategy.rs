use std::time::Duration;

use crate::Candidate;

/// Picks an eligible connection and channel for the next frame.
pub trait Scheduler: Default {
    /// Returns an index into the supplied candidates.
    fn select(&mut self, candidates: &[Candidate]) -> Option<usize>;
}

/// Byte-based deficit round robin with one quantum per visit.
#[derive(Debug, Default)]
pub struct DeficitRoundRobin {
    current: Option<(u64, u8)>,
    deficit: usize,
}

impl Scheduler for DeficitRoundRobin {
    fn select(&mut self, candidates: &[Candidate]) -> Option<usize> {
        const QUANTUM: usize = crate::PACKET_SIZE;
        let key = |candidate: &Candidate| (candidate.client, candidate.channel);
        if let Some(index) = candidates.iter().position(|candidate| {
            Some(key(candidate)) == self.current && candidate.bytes <= self.deficit
        }) {
            self.deficit -= candidates[index].bytes;
            return Some(index);
        }

        let index = candidates
            .iter()
            .position(|candidate| Some(key(candidate)) > self.current)
            .or_else(|| (!candidates.is_empty()).then_some(0))?;
        self.current = Some(key(&candidates[index]));
        self.deficit = QUANTUM.saturating_sub(candidates[index].bytes);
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
