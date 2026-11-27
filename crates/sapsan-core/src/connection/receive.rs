//! Apply validated application frames and update acknowledgments.

use super::{Connection, Trace};
use crate::{
    ChannelSet, PACKET_SIZE, RetryTiming,
    channel::Part,
    wire::{self, Frame},
};
use std::time::{Duration, Instant};

impl<C: ChannelSet, R: RetryTiming> Connection<C, R> {
    /// Processes plaintext from a verified transport session.
    pub fn ingest(&mut self, mut packet: &[u8], now: Instant) {
        if packet.len() > PACKET_SIZE {
            return;
        }
        while let Some((frame, remaining)) = wire::read(packet) {
            packet = remaining;
            match frame {
                Frame::Data {
                    channel,
                    id,
                    part,
                    total,
                    payload,
                } => {
                    if let Some(state) = self.channels.channel_mut(channel) {
                        let spec = state.spec();
                        if state
                            .buffers_mut()
                            .accept(spec, id, part, total, payload, now)
                        {
                            self.record(Trace::Received {
                                channel,
                                message: id,
                                part,
                            });
                        }
                    }
                }
                Frame::Ack {
                    channel,
                    id,
                    bits,
                    base,
                } => self.ack(channel, id, bits, base, now),
                Frame::Credit { channel, base } => self.ack(channel, u64::MAX, 0, base, now),
                Frame::Probe { channel } => {
                    if let Some(state) = self.channels.channel_mut(channel)
                        && state.spec().mode.reliable()
                    {
                        state.buffers_mut().credit = true;
                    }
                }
            }
        }
    }

    fn ack(&mut self, channel: u8, id: u64, bits: u64, base: u64, now: Instant) {
        let Some(state) = self.channels.channel_mut(channel) else {
            return;
        };
        if !state.spec().mode.reliable() {
            let mut acknowledged = bits;
            let mut advanced = false;
            while acknowledged != 0 {
                let index = acknowledged.trailing_zeros() as usize;
                acknowledged &= acknowledged - 1;
                if let Some(sent) = self.best_effort.remove(&(channel, id, index)) {
                    self.inflight -= 1;
                    self.sample = now
                        .saturating_duration_since(sent)
                        .clamp(Duration::from_millis(10), Duration::from_secs(5));
                    self.retry.sample(self.sample);
                    advanced = true;
                }
            }
            if advanced {
                self.window = (self.window + 1).min(64);
            }
            return;
        }
        let buffers = state.buffers_mut();
        if base > buffers.next_send {
            return;
        }
        buffers.remote_base = buffers.remote_base.max(base);
        let mut advanced = false;
        for entry in &mut buffers.out {
            let Some(entry_id) = entry.id else { break };
            for (index, part) in entry.parts.iter_mut().enumerate() {
                if entry_id >= base && !(entry_id == id && bits & (1 << index) != 0) {
                    continue;
                }
                if let Part::Sent { at, attempt } = *part {
                    self.inflight -= 1;
                    *part = Part::Acked;
                    advanced = true;
                    if attempt == 0 {
                        self.sample = now
                            .saturating_duration_since(at)
                            .clamp(Duration::from_millis(10), Duration::from_secs(5));
                        self.retry.sample(self.sample);
                    }
                }
            }
        }
        if advanced {
            buffers.remove_finished();
            self.window = (self.window + 1).min(64);
        }
    }

    pub(super) fn on_loss(&mut self, now: Instant) {
        if self
            .last_loss
            .is_none_or(|last| now.saturating_duration_since(last) >= self.sample)
        {
            self.window = (self.window / 2).max(2);
            self.last_loss = Some(now);
        }
    }
}
