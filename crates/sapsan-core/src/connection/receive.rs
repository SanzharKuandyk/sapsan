//! Apply validated application frames and update acknowledgments.

use std::time::Instant;

use crate::{
    ChannelSet, PACKET_SIZE, RetryTiming,
    channel::Part,
    wire::{self, Frame},
};

use super::{Connection, Trace};

impl<C: ChannelSet, R: RetryTiming> Connection<C, R> {
    /// Processes plaintext from a verified transport session.
    pub fn ingest(&mut self, mut packet: &[u8], now: Instant) {
        if packet.len() > PACKET_SIZE {
            return;
        }
        self.metrics.record_packet_received(packet.len(), now);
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
                    if let Some(state) = self.channels.get_mut(channel) {
                        let spec = state.spec;
                        if state.buffers.accept(spec, id, part, total, payload, now) {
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
                    block,
                    bits,
                    base,
                } => self.ack(channel, id, block, bits, base, now),
                Frame::Credit { channel, base } => self.ack(channel, u64::MAX, 0, 0, base, now),
                Frame::Probe { channel } => {
                    if let Some(state) = self.channels.get_mut(channel)
                        && state.spec.mode.reliable()
                    {
                        state.buffers.credit = true;
                    }
                }
            }
        }
    }

    fn ack(&mut self, channel: u8, id: u64, block: u16, bits: u64, base: u64, now: Instant) {
        let Some(state) = self.channels.get_mut(channel) else {
            return;
        };
        let block_start = usize::from(block) * 64;
        if !state.spec.mode.reliable() {
            let mut acknowledged = bits;
            let mut advanced = false;
            while acknowledged != 0 {
                let offset = acknowledged.trailing_zeros() as usize;
                acknowledged &= acknowledged - 1;
                if self.congestion.on_best_effort_ack(
                    channel,
                    id,
                    block_start + offset,
                    now,
                    &mut self.retry,
                ) {
                    advanced = true;
                }
            }
            if advanced {
                self.congestion.grow_window();
            }
            return;
        }
        let buffers = &mut state.buffers;
        if base > buffers.next_send {
            return;
        }
        buffers.remote_base = buffers.remote_base.max(base);
        let mut advanced = false;
        for entry in &mut buffers.out {
            let Some(entry_id) = entry.id else { break };
            for (index, part) in entry.parts.iter_mut().enumerate() {
                let in_ack_block = entry_id == id
                    && index >= block_start
                    && index < block_start + 64
                    && (bits & (1u64 << (index - block_start))) != 0;
                if entry_id >= base && !in_ack_block {
                    continue;
                }
                if let Part::Sent { at, attempt } = *part {
                    self.congestion
                        .on_reliable_ack(now, at, attempt, &mut self.retry);
                    *part = Part::Acked;
                    advanced = true;
                }
            }
        }
        if advanced {
            self.queued_bytes -= buffers.remove_finished();
            self.congestion.grow_window();
        }
    }
}
