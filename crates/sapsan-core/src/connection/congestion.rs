//! Congestion window, RTT tracking, and best-effort flight accounting.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use crate::RetryTiming;

const INITIAL_WINDOW: usize = 16;
const MIN_WINDOW: usize = 4;
const MAX_WINDOW: usize = 256;

pub(super) struct Congestion {
    window: usize,
    inflight: usize,
    last_loss: Option<Instant>,
    rtt_sample: Duration,
    smoothed_rtt: Option<Duration>,
    best_effort: BTreeMap<(u8, u64, usize), Instant>,
}

impl Congestion {
    pub(super) fn new() -> Self {
        Self {
            window: INITIAL_WINDOW,
            inflight: 0,
            last_loss: None,
            rtt_sample: Duration::from_millis(100),
            smoothed_rtt: None,
            best_effort: BTreeMap::new(),
        }
    }

    pub(super) fn window(&self) -> usize {
        self.window
    }

    pub(super) fn inflight(&self) -> usize {
        self.inflight
    }

    pub(super) fn rtt(&self) -> Duration {
        self.smoothed_rtt.unwrap_or(Duration::ZERO)
    }

    pub(super) fn on_reliable_sent(&mut self) {
        self.inflight += 1;
    }

    pub(super) fn on_best_effort_sent(&mut self, channel: u8, id: u64, part: usize, now: Instant) {
        self.best_effort.insert((channel, id, part), now);
        self.inflight += 1;
    }

    pub(super) fn on_reliable_ack(
        &mut self,
        now: Instant,
        sent_at: Instant,
        attempt: u32,
        retry: &mut impl RetryTiming,
    ) {
        self.inflight = self.inflight.saturating_sub(1);
        if attempt == 0 {
            self.record_rtt(now.saturating_duration_since(sent_at), retry);
        }
    }

    pub(super) fn on_best_effort_ack(
        &mut self,
        channel: u8,
        id: u64,
        part: usize,
        now: Instant,
        retry: &mut impl RetryTiming,
    ) -> bool {
        let Some(sent_at) = self.best_effort.remove(&(channel, id, part)) else {
            return false;
        };
        self.inflight = self.inflight.saturating_sub(1);
        self.record_rtt(now.saturating_duration_since(sent_at), retry);
        true
    }

    pub(super) fn grow_window(&mut self) {
        self.window = (self.window + 1).min(MAX_WINDOW);
    }

    pub(super) fn on_loss(&mut self, now: Instant) {
        if self
            .last_loss
            .is_none_or(|last| now.saturating_duration_since(last) >= self.rtt_sample)
        {
            self.window = (self.window / 2).max(MIN_WINDOW);
            self.last_loss = Some(now);
        }
    }

    pub(super) fn expire_best_effort(&mut self, now: Instant, timeout: Duration) -> usize {
        let initial = self.best_effort.len();
        self.best_effort
            .retain(|_, sent| now.saturating_duration_since(*sent) < timeout);
        let lost = initial - self.best_effort.len();
        if lost != 0 {
            self.inflight = self.inflight.saturating_sub(lost);
            self.on_loss(now);
        }
        lost
    }

    fn record_rtt(&mut self, observed: Duration, retry: &mut impl RetryTiming) {
        self.rtt_sample = observed.clamp(Duration::from_millis(10), Duration::from_secs(5));
        retry.sample(self.rtt_sample);
        self.smoothed_rtt = Some(match self.smoothed_rtt {
            Some(previous) => {
                let next = previous.as_secs_f64() * 0.875 + observed.as_secs_f64() * 0.125;
                Duration::from_secs_f64(next)
            }
            None => observed,
        });
    }
}
