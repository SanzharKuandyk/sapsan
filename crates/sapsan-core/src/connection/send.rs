//! Packet scheduling, preparation and socket-send accounting.

use std::time::{Duration, Instant};

use crate::{ChannelSet, FRAGMENT_SIZE, PACKET_SIZE, ReadySend, RetryTiming, channel::Part, wire};

use super::{Connection, Trace};

const PROBE_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Clone, Copy)]
enum Frame {
    Data {
        index: usize,
        part: usize,
        size: usize,
    },
    Ack {
        id: u64,
        block: u16,
        bits: u64,
    },
    Credit,
    Probe,
}

impl Frame {
    fn size(self) -> usize {
        match self {
            Self::Data { size, .. } => wire::DATA_HEADER + size,
            Self::Ack { .. } => wire::ACK_SIZE,
            Self::Credit => wire::CREDIT_SIZE,
            Self::Probe => wire::PROBE_SIZE,
        }
    }
}

pub(super) enum Commit {
    Data {
        channel: u8,
        id: u64,
        part: usize,
    },
    Ack {
        channel: u8,
        id: u64,
        block: u16,
        bits: u64,
    },
    Credit {
        channel: u8,
        base: u64,
    },
    Probe {
        channel: u8,
    },
}

impl<C: ChannelSet, R: RetryTiming> Connection<C, R> {
    /// Whether a packet is waiting for its transport send confirmation.
    pub fn has_prepared_packet(&self) -> bool {
        !self.prepared.is_empty()
    }

    /// Appends queued work that can use the next packet for this client.
    pub fn ready_sends(&self, client: u64, now: Instant, output: &mut Vec<ReadySend>) {
        if !self.prepared.is_empty() {
            return;
        }
        for &channel in C::ids() {
            if let Some(frame) = self.frame(channel, now) {
                output.push(ReadySend {
                    client,
                    channel,
                    bytes: frame.size(),
                });
            }
        }
    }

    fn frame(&self, channel: u8, now: Instant) -> Option<Frame> {
        let state = self.channels.get(channel)?;
        let spec = state.spec;
        let buffers = &state.buffers;
        if let Some((&(id, block), &bits)) = buffers.acknowledgments.first_key_value() {
            return Some(Frame::Ack { id, block, bits });
        }
        if buffers.credit {
            return Some(Frame::Credit);
        }
        if let Some((index, part)) = buffers.candidate(
            spec,
            now,
            &self.retry,
            self.congestion.inflight(),
            self.congestion.window(),
        ) {
            let size = (buffers.out[index].payload.bytes().len() - part * FRAGMENT_SIZE)
                .min(FRAGMENT_SIZE);
            return Some(Frame::Data { index, part, size });
        }
        if spec.mode.reliable()
            && buffers.out.iter().any(|entry| entry.id.is_none())
            && buffers.next_send.saturating_sub(buffers.remote_base) >= spec.window
            && buffers.next_probe.is_none_or(|deadline| now >= deadline)
        {
            return Some(Frame::Probe);
        }
        None
    }

    /// Builds one packet. Call `sent` after the transport accepts it.
    ///
    /// Keep the resulting bytes across backpressure. A prepared message is
    /// reserved for transmission and is ineligible for queue replacement.
    pub fn prepare(&mut self, first: u8, now: Instant, output: &mut Vec<u8>) -> bool {
        if !self.prepared.is_empty() {
            return false;
        }
        output.clear();
        let mut fresh = 0;
        let window = self.congestion.window();
        let inflight = self.congestion.inflight();
        for channel in
            std::iter::once(first).chain(C::ids().iter().copied().filter(|id| *id != first))
        {
            let Some(frame) = self.frame(channel, now) else {
                continue;
            };
            if frame.size() > PACKET_SIZE - output.len() {
                continue;
            }
            let Some(state) = self.channels.get_mut(channel) else {
                continue;
            };
            let buffers = &mut state.buffers;
            let commit = match frame {
                Frame::Data { index, part, size } => {
                    let entry = &mut buffers.out[index];
                    let is_fresh = matches!(entry.parts[part], Part::Unsent);
                    if is_fresh && inflight + fresh >= window {
                        continue;
                    }
                    fresh += usize::from(is_fresh);
                    let id = match entry.id {
                        Some(id) => id,
                        None => {
                            let Some(next) = buffers.next_send.checked_add(1) else {
                                continue;
                            };
                            let id = buffers.next_send;
                            buffers.next_send = next;
                            entry.id = Some(id);
                            id
                        }
                    };
                    let offset = part * FRAGMENT_SIZE;
                    wire::data(
                        output,
                        channel,
                        id,
                        part,
                        entry.payload.bytes().len(),
                        &entry.payload.bytes()[offset..offset + size],
                    );
                    Commit::Data { channel, id, part }
                }
                Frame::Ack { id, block, bits } => {
                    wire::ack(output, channel, id, block, bits, buffers.base);
                    Commit::Ack {
                        channel,
                        id,
                        block,
                        bits,
                    }
                }
                Frame::Credit => {
                    wire::credit(output, channel, buffers.base);
                    Commit::Credit {
                        channel,
                        base: buffers.base,
                    }
                }
                Frame::Probe => {
                    wire::probe(output, channel);
                    Commit::Probe { channel }
                }
            };
            self.prepared.push(commit);
        }
        self.prepared_bytes = output.len();
        !output.is_empty()
    }

    /// Commits the prepared frames and starts their timers.
    pub fn sent(&mut self, now: Instant) {
        if self.prepared.is_empty() {
            return;
        }
        self.metrics.record_packet_sent(self.prepared_bytes, now);
        self.record(Trace::PacketSent {
            bytes: self.prepared_bytes,
            frames: self.prepared.len(),
        });
        let mut prepared = std::mem::take(&mut self.prepared);
        for commit in prepared.drain(..) {
            self.commit(commit, now);
        }
        self.prepared = prepared;
    }

    fn commit(&mut self, commit: Commit, now: Instant) {
        let channel = match commit {
            Commit::Data { channel, .. }
            | Commit::Ack { channel, .. }
            | Commit::Credit { channel, .. }
            | Commit::Probe { channel } => channel,
        };
        let Some(state) = self.channels.get_mut(channel) else {
            return;
        };
        let reliable = state.spec.mode.reliable();
        let buffers = &mut state.buffers;
        match commit {
            Commit::Data { id, part, .. } => {
                let Some(entry) = buffers.out.iter_mut().find(|entry| entry.id == Some(id)) else {
                    return;
                };
                let previous = entry.parts[part];
                let retry = matches!(previous, Part::Sent { .. });
                entry.parts[part] = match previous {
                    Part::Unsent if reliable => {
                        self.congestion.on_reliable_sent();
                        self.metrics.record_frame_sent(now);
                        Part::Sent {
                            at: now,
                            attempt: 0,
                        }
                    }
                    Part::Sent { attempt, .. } => {
                        self.congestion.on_loss(now);
                        self.metrics.record_frames_lost(1, now);
                        Part::Sent {
                            at: now,
                            attempt: attempt.saturating_add(1),
                        }
                    }
                    Part::Unsent => {
                        self.congestion.on_best_effort_sent(channel, id, part, now);
                        self.metrics.record_frame_sent(now);
                        Part::Acked
                    }
                    _ => Part::Acked,
                };
                if !reliable {
                    self.queued_bytes -= buffers.remove_finished();
                }
                self.record(Trace::Sent {
                    channel,
                    message: id,
                    part,
                    retry,
                });
            }
            Commit::Ack {
                id, block, bits, ..
            } => {
                if let Some(remaining) = buffers.acknowledgments.get_mut(&(id, block)) {
                    *remaining &= !bits;
                    if *remaining == 0 {
                        buffers.acknowledgments.remove(&(id, block));
                    }
                }
            }
            Commit::Credit { base, .. } => {
                if buffers.base == base {
                    buffers.credit = false;
                }
            }
            Commit::Probe { .. } => buffers.next_probe = now.checked_add(PROBE_INTERVAL),
        }
    }
}
