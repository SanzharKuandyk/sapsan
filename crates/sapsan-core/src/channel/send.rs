//! Queue admission and fragment transmission state.

use super::{Buffers, Pending, QueueStrategy, SendError, SendOutcome, Spec};
use crate::{FRAGMENT_SIZE, RetryTiming};
use std::time::{Duration, Instant};

pub(crate) fn fragments(bytes: usize) -> usize {
    bytes.div_ceil(FRAGMENT_SIZE).max(1)
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Part {
    Unsent,
    Sent { at: Instant, attempt: u32 },
    Acked,
}

pub(crate) struct Outgoing {
    key: Option<u64>,
    pub(crate) id: Option<u64>,
    pub(crate) payload: Box<[u8]>,
    pub(crate) parts: Vec<Part>,
}

pub(super) struct SendLimits {
    pub(super) bytes: usize,
    pub(super) slots: usize,
    pub(super) message: usize,
}

impl Buffers {
    pub(super) fn admit<P: QueueStrategy>(
        &mut self,
        policy: &mut P,
        key: Option<u64>,
        payload: Vec<u8>,
        limits: SendLimits,
        max: usize,
        free: usize,
    ) -> Result<SendOutcome, SendError> {
        let bytes = payload.len();
        if bytes > limits.bytes.min(limits.message).min(max) || limits.slots == 0 {
            return Err(SendError::TooLarge(payload));
        }

        let descriptors = &mut self.descriptors;
        descriptors.clear();
        if P::INSPECTS_PENDING {
            descriptors.extend(
                self.out
                    .iter()
                    .filter(|entry| entry.id.is_none())
                    .map(|entry| Pending {
                        key: entry.key,
                        bytes: entry.payload.len(),
                    }),
            );
        }
        let proposed = policy.replace(descriptors, Pending { key, bytes });
        let replace = proposed.and_then(|index| {
            self.out
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.id.is_none())
                .nth(index)
                .map(|(index, _)| index)
        });
        let released = replace.map_or(0, |index| self.out[index].payload.len());
        if bytes
            > limits
                .bytes
                .saturating_sub(self.send_bytes)
                .min(free)
                .saturating_add(released)
            || (replace.is_none() && self.out.len() >= limits.slots)
        {
            return Err(SendError::Full(payload));
        }

        let entry = Outgoing {
            key,
            id: None,
            parts: vec![Part::Unsent; fragments(bytes)],
            payload: payload.into_boxed_slice(),
        };
        self.send_bytes = self.send_bytes - released + bytes;
        if let Some(index) = replace {
            self.out[index] = entry;
            Ok(SendOutcome::Replaced)
        } else {
            self.out.push_back(entry);
            Ok(SendOutcome::Queued)
        }
    }

    pub(crate) fn remove_finished(&mut self) {
        self.out.retain(|entry| {
            let finished = entry.parts.iter().all(|part| matches!(part, Part::Acked));
            if finished {
                self.send_bytes -= entry.payload.len();
            }
            !finished
        });
    }

    pub(crate) fn candidate(
        &self,
        spec: Spec,
        now: Instant,
        retry: &impl RetryTiming,
        inflight: usize,
        window: usize,
    ) -> Option<(usize, usize)> {
        let mut fresh = None;
        for (index, entry) in self.out.iter().enumerate() {
            if entry.id.is_none()
                && spec.mode.reliable()
                && self.next_send.saturating_sub(self.remote_base) >= spec.window()
            {
                break;
            }
            for (part, status) in entry.parts.iter().enumerate() {
                match *status {
                    Part::Unsent if fresh.is_none() && inflight < window => {
                        fresh = Some((index, part));
                    }
                    Part::Sent { at, attempt }
                        if now.saturating_duration_since(at) >= retry_delay(retry, attempt) =>
                    {
                        return Some((index, part));
                    }
                    _ => {}
                }
            }
        }
        fresh
    }
}

pub(crate) fn retry_delay(retry: &impl RetryTiming, attempt: u32) -> Duration {
    retry
        .delay(attempt)
        .clamp(Duration::from_millis(10), Duration::from_secs(30))
}
