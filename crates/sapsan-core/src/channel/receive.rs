//! Reassembly, ordering and receive credit for a channel.

use std::time::{Duration, Instant};

use crate::{FRAGMENT_SIZE, MAX_MESSAGE};

use super::{Buffers, Delivery, Spec, send::fragments};

pub(super) struct Assembly {
    bytes: Vec<u8>,
    masks: Vec<u64>,
    received_parts: usize,
    total_parts: usize,
    started: Instant,
}

impl Assembly {
    fn new(total_bytes: usize, started: Instant) -> Self {
        let total_parts = fragments(total_bytes);
        Self {
            bytes: vec![0; total_bytes],
            masks: vec![0; total_parts.div_ceil(64)],
            received_parts: 0,
            total_parts,
            started,
        }
    }

    fn complete(&self) -> bool {
        self.received_parts == self.total_parts
    }
}

impl Buffers {
    pub(crate) fn accept(
        &mut self,
        spec: &Spec,
        id: u64,
        part: usize,
        total: usize,
        data: &[u8],
        now: Instant,
    ) -> bool {
        let reliable = spec.mode.reliable();
        if id == u64::MAX
            || total > spec.limits.max_message_bytes.min(MAX_MESSAGE)
            || part >= fragments(total)
            || data.len() != (total - part * FRAGMENT_SIZE).min(FRAGMENT_SIZE)
        {
            return false;
        }
        if reliable && id < self.base {
            self.credit = true;
            return true;
        }
        if (reliable && id - self.base >= spec.window)
            || (!reliable && id < self.newest.saturating_sub(255))
        {
            return false;
        }

        let block = (part / 64) as u16;
        let bit = 1u64 << (part % 64);

        if self.delivered.contains(&id) {
            *self.acknowledgments.entry((id, block)).or_default() |= bit;
            return true;
        }

        if !self.incoming.contains_key(&id)
            && (self.incoming.len() >= spec.limits.receive_slots
                || total > spec.limits.receive_bytes.saturating_sub(self.receive_bytes))
        {
            return false;
        }
        let assembly = self.incoming.entry(id).or_insert_with(|| {
            self.receive_bytes += total;
            Assembly::new(total, now)
        });
        if assembly.bytes.len() != total {
            return false;
        }
        let word = &mut assembly.masks[usize::from(block)];
        if *word & bit == 0 {
            let offset = part * FRAGMENT_SIZE;
            assembly.bytes[offset..offset + data.len()].copy_from_slice(data);
            *word |= bit;
            assembly.received_parts += 1;
        }
        *self.acknowledgments.entry((id, block)).or_default() |= bit;
        if !reliable && id > self.newest {
            self.newest = self.newest.max(id);
            let cutoff = self.newest.saturating_sub(255);
            self.delivered = self.delivered.split_off(&cutoff);
            self.acknowledgments = self.acknowledgments.split_off(&(cutoff, 0));
        }
        true
    }

    pub(crate) fn receive(&mut self, mode: Delivery) -> Option<Vec<u8>> {
        let id = if mode == Delivery::Ordered {
            self.incoming
                .get(&self.base)
                .filter(|value| value.complete())?;
            self.base
        } else {
            *self.incoming.iter().find(|(_, value)| value.complete())?.0
        };
        let value = self.incoming.remove(&id)?;
        self.receive_bytes -= value.bytes.len();
        if mode.reliable() {
            self.delivered.insert(id);
            while self.delivered.remove(&self.base) {
                while self
                    .acknowledgments
                    .first_key_value()
                    .is_some_and(|(&(msg_id, _), _)| msg_id <= self.base)
                {
                    self.acknowledgments.pop_first();
                }
                self.base += 1;
                self.credit = true;
            }
        } else if id >= self.newest.saturating_sub(255) {
            self.delivered.insert(id);
        }
        Some(value.bytes)
    }

    pub(crate) fn expire(&mut self, now: Instant, idle: Duration) -> usize {
        let previous = self.incoming.len();
        self.incoming.retain(|_, assembly| {
            if !assembly.complete() && now.saturating_duration_since(assembly.started) >= idle {
                self.receive_bytes -= assembly.bytes.len();
                false
            } else {
                true
            }
        });
        previous - self.incoming.len()
    }
}
