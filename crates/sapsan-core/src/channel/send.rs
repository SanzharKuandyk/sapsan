//! Queue admission and fragment transmission state.

use std::time::{Duration, Instant};

use crate::{FRAGMENT_SIZE, RetryTiming};

use super::{Buffers, Pending, SendError, SendOutcome, Spec};

pub(crate) fn fragments(bytes: usize) -> usize {
    bytes.div_ceil(FRAGMENT_SIZE).max(1)
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Part {
    Unsent,
    Sent { at: Instant, attempt: u32 },
    Acked,
}

pub(crate) enum Payload {
    Owned(Box<[u8]>),
    Shared(std::sync::Arc<[u8]>),
}

impl Payload {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::Shared(bytes) => bytes,
        }
    }
}

/// Capacity shared with other channels or peers after applying their limits.
pub(crate) struct SendBudget {
    pub(crate) maximum: usize,
    pub(crate) available: usize,
}

pub(crate) struct Outgoing {
    key: Option<u64>,
    pub(crate) id: Option<u64>,
    pub(crate) payload: Payload,
    pub(crate) parts: Vec<Part>,
}

impl Buffers {
    pub(crate) fn admit<M: AsRef<[u8]>>(
        &mut self,
        key: Option<u64>,
        payload: M,
        store: fn(M) -> Payload,
        spec: &Spec,
        budget: SendBudget,
        replace_pending: impl FnOnce(&[Pending], Pending) -> Option<usize>,
    ) -> Result<SendOutcome, SendError<M>> {
        let limits = spec.limits;
        let bytes = payload.as_ref().len();
        if bytes
            > limits
                .send_bytes
                .min(limits.max_message_bytes)
                .min(budget.maximum)
            || limits.send_slots == 0
        {
            return Err(SendError::TooLarge(payload));
        }

        let descriptors = &mut self.descriptors;
        descriptors.clear();
        if spec.inspects_pending {
            descriptors.extend(
                self.out
                    .iter()
                    .filter(|entry| entry.id.is_none())
                    .map(|entry| Pending {
                        key: entry.key,
                        bytes: entry.payload.bytes().len(),
                    }),
            );
        }
        let proposed = replace_pending(descriptors, Pending { key, bytes });
        let replace = proposed.and_then(|index| {
            self.out
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.id.is_none())
                .nth(index)
                .map(|(index, _)| index)
        });
        let released = replace.map_or(0, |index| self.out[index].payload.bytes().len());
        if bytes
            > limits
                .send_bytes
                .saturating_sub(self.send_bytes)
                .min(budget.available)
                .saturating_add(released)
            || (replace.is_none() && self.out.len() >= limits.send_slots)
        {
            return Err(SendError::Full(payload));
        }

        let entry = Outgoing {
            key,
            id: None,
            parts: vec![Part::Unsent; fragments(bytes)],
            payload: store(payload),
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

    pub(crate) fn remove_finished(&mut self) -> usize {
        let before = self.send_bytes;
        self.out.retain(|entry| {
            let finished = entry.parts.iter().all(|part| matches!(part, Part::Acked));
            if finished {
                self.send_bytes -= entry.payload.bytes().len();
            }
            !finished
        });
        before - self.send_bytes
    }

    pub(crate) fn candidate(
        &self,
        spec: &Spec,
        now: Instant,
        retry: &impl RetryTiming,
        inflight: usize,
        window: usize,
    ) -> Option<(usize, usize)> {
        let mut fresh = None;
        for (index, entry) in self.out.iter().enumerate() {
            if entry.id.is_none()
                && spec.mode.reliable()
                && self.next_send.saturating_sub(self.remote_base) >= spec.window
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
