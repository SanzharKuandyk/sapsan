use std::{
    collections::{BTreeMap, VecDeque},
    io,
    time::{Duration, Instant},
};

use crate::{
    AdaptiveRetry, ChannelSet, FRAGMENT_SIZE, MAX_MESSAGE, PACKET_SIZE, RetryTiming, SendError,
    SendOutcome, channel::Part,
};

const DATA: u8 = 16;
const ACK: u8 = 17;
const CREDIT: u8 = 18;
const PROBE: u8 = 19;
const DATA_HEADER: usize = 16;
const PROBE_INTERVAL: Duration = Duration::from_millis(250);

/// Connection-wide resource limits.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum queued and in-flight payload bytes.
    pub send_bytes: usize,
    /// Maximum sum of channel receive budgets.
    pub receive_bytes: usize,
    /// Lifetime of incomplete unreliable messages.
    pub assembly_timeout: Duration,
    /// Number of events retained locally. Zero disables collection.
    pub trace_events: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            send_bytes: 256 * 1024,
            receive_bytes: 1024 * 1024,
            assembly_timeout: Duration::from_millis(250),
            trace_events: 0,
        }
    }
}

/// An eligible frame supplied to the scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Connection identifier supplied by the driver.
    pub client: u64,
    /// Channel wire ID.
    pub channel: u8,
    /// Encoded frame size.
    pub bytes: usize,
}

/// A decision recorded by the message core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trace {
    /// Queue decision and resulting connection-wide payload charge.
    Queue {
        channel: u8,
        outcome: Option<SendOutcome>,
        charged: usize,
    },
    /// A frame was handed to the socket.
    Sent {
        channel: u8,
        message: u64,
        part: usize,
        retry: bool,
    },
    /// An application packet and its frames were handed to the socket.
    PacketSent { bytes: usize, frames: usize },
    /// An authenticated fragment passed the receive checks.
    Received {
        channel: u8,
        message: u64,
        part: usize,
    },
    /// An incomplete unreliable assembly expired.
    Expired { channel: u8, count: usize },
    /// A complete message was returned to the application.
    Delivered { channel: u8, bytes: usize },
}

#[derive(Clone, Copy)]
enum Frame {
    Data {
        index: usize,
        part: usize,
        size: usize,
    },
    Ack {
        id: u64,
        bits: u64,
    },
    Credit,
    Probe,
}

impl Frame {
    fn size(self) -> usize {
        match self {
            Self::Data { size, .. } => DATA_HEADER + size,
            Self::Ack { .. } => 26,
            Self::Credit => 10,
            Self::Probe => 2,
        }
    }
}

enum Commit {
    Data { channel: u8, id: u64, part: usize },
    Ack { channel: u8, id: u64, bits: u64 },
    Credit { channel: u8, base: u64 },
    Probe { channel: u8 },
}

/// Per-connection state for authenticated Sapsan application packets.
pub struct Connection<C, R = AdaptiveRetry> {
    channels: C,
    retry: R,
    limits: Limits,
    prepared: Vec<Commit>,
    next_send: Option<Instant>,
    window: usize,
    inflight: usize,
    best_effort: BTreeMap<(u8, u64, usize), Instant>,
    prepared_bytes: usize,
    trace: VecDeque<Trace>,
    last_loss: Option<Instant>,
    sample: Duration,
}

impl<C: ChannelSet, R: RetryTiming> Connection<C, R> {
    /// Checks the channel layout and constructs an empty connection.
    pub fn new(limits: Limits) -> io::Result<Self> {
        if C::ids().len() > 128 {
            return Err(invalid_layout());
        }
        let channels = C::default();
        let mut total = 0usize;
        let mut ids = C::ids().iter().copied();
        if let Some(first) = ids.next() {
            let mut previous = first;
            for id in ids {
                if id <= previous {
                    return Err(invalid_layout());
                }
                previous = id;
            }
        } else {
            return Err(invalid_layout());
        }
        for &id in C::ids() {
            let spec = channels.channel(id).ok_or_else(invalid_layout)?.spec();
            if spec.message > MAX_MESSAGE || spec.window() == 0 {
                return Err(invalid_layout());
            }
            total = total
                .checked_add(spec.receive_bytes)
                .ok_or_else(invalid_layout)?;
        }
        if total > limits.receive_bytes || limits.assembly_timeout.is_zero() {
            return Err(invalid_layout());
        }
        Ok(Self {
            channels,
            retry: R::default(),
            limits,
            prepared: Vec::new(),
            next_send: None,
            window: 8,
            inflight: 0,
            trace: VecDeque::new(),
            last_loss: None,
            sample: Duration::from_millis(100),
            best_effort: BTreeMap::new(),
            prepared_bytes: 0,
        })
    }

    /// Canonical wire settings used during admission.
    pub fn wire_settings(&self) -> Vec<u8> {
        let mut settings = vec![1];
        for &id in C::ids() {
            let Some(channel) = self.channels.channel(id) else {
                continue;
            };
            let spec = channel.spec();
            settings.extend([id, spec.mode as u8]);
            settings.extend((spec.message as u16).to_be_bytes());
            settings.extend((spec.window() as u16).to_be_bytes());
        }
        settings
    }

    /// Sends a message with an optional replacement key and the available endpoint budget.
    pub fn send(
        &mut self,
        channel: u8,
        key: Option<u64>,
        payload: Vec<u8>,
        endpoint_max: usize,
        endpoint_free: usize,
    ) -> Result<SendOutcome, SendError> {
        let queued = self.queued_bytes();
        let Some(state) = self.channels.channel_mut(channel) else {
            return Err(SendError::UnknownChannel(payload));
        };
        let result = state.admit(
            key,
            payload,
            endpoint_max.min(self.limits.send_bytes),
            endpoint_free.min(self.limits.send_bytes.saturating_sub(queued)),
        );
        self.record(Trace::Queue {
            channel,
            outcome: result.as_ref().ok().copied(),
            charged: self.queued_bytes(),
        });
        result
    }

    /// Returns the bytes still owned by outgoing queues.
    pub fn queued_bytes(&self) -> usize {
        C::ids()
            .iter()
            .filter_map(|&id| self.channels.channel(id))
            .map(|channel| channel.buffers().send_bytes)
            .sum()
    }

    /// Takes a complete message from one channel.
    pub fn receive(&mut self, channel: u8) -> Option<Vec<u8>> {
        let state = self.channels.channel_mut(channel)?;
        let mode = state.spec().mode;
        let value = state.buffers_mut().receive(mode)?;
        self.record(Trace::Delivered {
            channel,
            bytes: value.len(),
        });
        Some(value)
    }

    /// Removes expired incomplete, best-effort messages.
    pub fn expire(&mut self, now: Instant) {
        let initial = self.best_effort.len();
        let timeout = crate::channel::RetryTimingView::delay(&self.retry, 0);
        self.best_effort
            .retain(|_, sent| now.saturating_duration_since(*sent) < timeout);
        let lost = initial - self.best_effort.len();
        if lost != 0 {
            self.inflight -= lost;
            self.on_loss(now);
        }
        for &channel in C::ids() {
            let Some(state) = self.channels.channel_mut(channel) else {
                continue;
            };
            if !state.spec().mode.reliable() {
                let count = state
                    .buffers_mut()
                    .expire(now, self.limits.assembly_timeout);
                if count > 0 {
                    self.record(Trace::Expired { channel, count });
                }
            }
        }
    }

    /// Appends all currently eligible channels to the driver's scratch list.
    pub fn candidates(&self, client: u64, now: Instant, output: &mut Vec<Candidate>) {
        if !self.prepared.is_empty() || self.next_send.is_some_and(|deadline| now < deadline) {
            return;
        }
        for &channel in C::ids() {
            if let Some(frame) = self.frame(channel, now) {
                output.push(Candidate {
                    client,
                    channel,
                    bytes: frame.size(),
                });
            }
        }
    }

    fn frame(&self, channel: u8, now: Instant) -> Option<Frame> {
        let state = self.channels.channel(channel)?;
        let spec = state.spec();
        let buffers = state.buffers();
        if let Some((&id, &bits)) = buffers.acknowledgments.first_key_value() {
            return Some(Frame::Ack { id, bits });
        }
        if buffers.credit {
            return Some(Frame::Credit);
        }
        if let Some((index, part)) =
            buffers.candidate(spec, now, &self.retry, self.inflight, self.window)
        {
            let size = (buffers.out[index].payload.len() - part * FRAGMENT_SIZE).min(FRAGMENT_SIZE);
            return Some(Frame::Data { index, part, size });
        }
        if spec.mode.reliable()
            && buffers.out.iter().any(|entry| entry.id.is_none())
            && buffers.next_send.saturating_sub(buffers.remote_base) >= spec.window()
            && buffers.next_probe.is_none_or(|deadline| now >= deadline)
        {
            return Some(Frame::Probe);
        }
        None
    }

    /// Builds one packet. Call `sent` after the socket accepts it.
    ///
    /// Keep the resulting bytes across backpressure. A prepared message is
    /// reserved for transmission and is ineligible for queue replacement.
    pub fn prepare(&mut self, first: u8, now: Instant, output: &mut Vec<u8>) -> bool {
        if !self.prepared.is_empty() || self.next_send.is_some_and(|deadline| now < deadline) {
            return false;
        }
        output.clear();
        let mut fresh = 0;
        for channel in
            std::iter::once(first).chain(C::ids().iter().copied().filter(|id| *id != first))
        {
            let Some(frame) = self.frame(channel, now) else {
                continue;
            };
            if frame.size() > PACKET_SIZE - output.len() {
                continue;
            }
            let Some(state) = self.channels.channel_mut(channel) else {
                continue;
            };
            let buffers = state.buffers_mut();
            let commit = match frame {
                Frame::Data { index, part, size } => {
                    let entry = &mut buffers.out[index];
                    let is_fresh = matches!(entry.parts[part], Part::Unsent);
                    if is_fresh && self.inflight + fresh >= self.window {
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
                    output.extend([DATA, channel]);
                    output.extend(id.to_be_bytes());
                    output.extend((part as u16).to_be_bytes());
                    output.extend((entry.payload.len() as u16).to_be_bytes());
                    output.extend((size as u16).to_be_bytes());
                    let offset = part * FRAGMENT_SIZE;
                    output.extend_from_slice(&entry.payload[offset..offset + size]);
                    Commit::Data { channel, id, part }
                }
                Frame::Ack { id, bits } => {
                    output.extend([ACK, channel]);
                    output.extend(id.to_be_bytes());
                    output.extend(bits.to_be_bytes());
                    output.extend(buffers.base.to_be_bytes());
                    Commit::Ack { channel, id, bits }
                }
                Frame::Credit => {
                    output.extend([CREDIT, channel]);
                    output.extend(buffers.base.to_be_bytes());
                    Commit::Credit {
                        channel,
                        base: buffers.base,
                    }
                }
                Frame::Probe => {
                    output.extend([PROBE, channel]);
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
        self.record(Trace::PacketSent {
            bytes: self.prepared_bytes,
            frames: self.prepared.len(),
        });
        let mut prepared = std::mem::take(&mut self.prepared);
        for commit in prepared.drain(..) {
            self.commit(commit, now);
        }
        self.prepared = prepared;
        let delay = (self.sample / self.window as u32).max(Duration::from_millis(1));
        self.next_send = now.checked_add(delay);
    }

    fn commit(&mut self, commit: Commit, now: Instant) {
        let channel = match commit {
            Commit::Data { channel, .. }
            | Commit::Ack { channel, .. }
            | Commit::Credit { channel, .. }
            | Commit::Probe { channel } => channel,
        };
        let Some(state) = self.channels.channel_mut(channel) else {
            return;
        };
        let reliable = state.spec().mode.reliable();
        let buffers = state.buffers_mut();
        match commit {
            Commit::Data { id, part, .. } => {
                let Some(entry) = buffers.out.iter_mut().find(|entry| entry.id == Some(id)) else {
                    return;
                };
                let previous = entry.parts[part];
                let retry = matches!(previous, Part::Sent { .. });
                entry.parts[part] = match previous {
                    Part::Unsent if reliable => {
                        self.inflight += 1;
                        Part::Sent {
                            at: now,
                            attempt: 0,
                        }
                    }
                    Part::Sent { attempt, .. } => {
                        if self
                            .last_loss
                            .is_none_or(|last| now.saturating_duration_since(last) >= self.sample)
                        {
                            self.window = (self.window / 2).max(2);
                            self.last_loss = Some(now);
                        }
                        Part::Sent {
                            at: now,
                            attempt: attempt.saturating_add(1),
                        }
                    }
                    Part::Unsent => {
                        self.best_effort.insert((channel, id, part), now);
                        self.inflight += 1;
                        Part::Acked
                    }
                    _ => Part::Acked,
                };
                if !reliable {
                    buffers.remove_finished();
                }
                self.record(Trace::Sent {
                    channel,
                    message: id,
                    part,
                    retry,
                });
            }
            Commit::Ack { id, bits, .. } => {
                if let Some(remaining) = buffers.acknowledgments.get_mut(&id) {
                    *remaining &= !bits;
                    if *remaining == 0 {
                        buffers.acknowledgments.remove(&id);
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

    /// Processes plaintext from a verified transport session.
    pub fn ingest(&mut self, mut packet: &[u8], now: Instant) {
        if packet.len() > PACKET_SIZE {
            return;
        }
        while let Some((&[kind, channel], rest)) = packet.split_first_chunk::<2>() {
            packet = match kind {
                DATA => {
                    let Some((&header, body)) = rest.split_first_chunk::<14>() else {
                        return;
                    };
                    let id = read64(&header[..8]);
                    let part = usize::from(u16::from_be_bytes([header[8], header[9]]));
                    let total = usize::from(u16::from_be_bytes([header[10], header[11]]));
                    let len = usize::from(u16::from_be_bytes([header[12], header[13]]));
                    let Some((data, remaining)) = body.split_at_checked(len) else {
                        return;
                    };
                    if let Some(state) = self.channels.channel_mut(channel) {
                        let spec = state.spec();
                        if state.buffers_mut().accept(spec, id, part, total, data, now) {
                            self.record(Trace::Received {
                                channel,
                                message: id,
                                part,
                            });
                        }
                    }
                    remaining
                }
                ACK => {
                    let Some((header, remaining)) = rest.split_first_chunk::<24>() else {
                        return;
                    };
                    self.ack(
                        channel,
                        read64(&header[..8]),
                        read64(&header[8..16]),
                        read64(&header[16..]),
                        now,
                    );
                    remaining
                }
                CREDIT => {
                    let Some((header, remaining)) = rest.split_first_chunk::<8>() else {
                        return;
                    };
                    self.ack(channel, u64::MAX, 0, u64::from_be_bytes(*header), now);
                    remaining
                }
                PROBE => {
                    if let Some(state) = self.channels.channel_mut(channel)
                        && state.spec().mode.reliable()
                    {
                        state.buffers_mut().credit = true;
                    }
                    rest
                }
                _ => return,
            };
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

    fn on_loss(&mut self, now: Instant) {
        if self
            .last_loss
            .is_none_or(|last| now.saturating_duration_since(last) >= self.sample)
        {
            self.window = (self.window / 2).max(2);
            self.last_loss = Some(now);
        }
    }

    /// Returns the next retained trace event.
    pub fn next_trace(&mut self) -> Option<Trace> {
        self.trace.pop_front()
    }

    fn record(&mut self, event: Trace) {
        if self.limits.trace_events == 0 {
            return;
        }
        if self.trace.len() == self.limits.trace_events {
            self.trace.pop_front();
        }
        self.trace.push_back(event);
    }
}

fn invalid_layout() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid channel IDs or receive budget",
    )
}

fn read64(input: &[u8]) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(input);
    u64::from_be_bytes(bytes)
}
