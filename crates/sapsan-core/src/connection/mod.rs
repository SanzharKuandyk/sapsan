//! Message admission and state for one connection.

mod receive;
mod send;

use crate::{AdaptiveRetry, ChannelSet, MAX_MESSAGE, RetryTiming, SendError, SendOutcome};
use send::Commit;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    time::{Duration, Instant},
};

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
        if C::ids().len() > crate::layout::MAX_CHANNELS {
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
        if let Some(settings) = C::static_wire_settings() {
            return settings.to_vec();
        }
        let mut settings = vec![crate::layout::VERSION];
        for &id in C::ids() {
            let Some(channel) = self.channels.channel(id) else {
                continue;
            };
            let spec = channel.spec();
            settings.extend(spec.wire_fields(id));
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
        let timeout = crate::channel::retry_delay(&self.retry, 0);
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
