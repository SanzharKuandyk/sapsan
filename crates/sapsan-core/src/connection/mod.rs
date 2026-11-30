//! Message admission and state for one connection.

mod receive;
mod send;

use crate::{
    AdaptiveRetry, ChannelSet, RetryTiming, SendError, SendOutcome,
    channel::{Channels, Payload, SendBudget},
};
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
    policies: C,
    channels: Channels,
    queued_bytes: usize,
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
        Self::admission_settings(limits)?;
        Ok(Self {
            policies: C::default(),
            channels: Channels::new(C::LAYOUT),
            queued_bytes: 0,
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

    /// Checks runtime budgets against the compiled layout and returns its admission bytes.
    pub fn admission_settings(limits: Limits) -> io::Result<&'static [u8]> {
        if C::LAYOUT.receive_bytes() > limits.receive_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "connection receive budget is smaller than its channel budgets",
            ));
        }
        if limits.assembly_timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "assembly timeout must be positive",
            ));
        }
        Ok(C::LAYOUT.wire())
    }

    /// Canonical wire settings used during admission.
    pub fn wire_settings(&self) -> Vec<u8> {
        C::LAYOUT.wire().to_vec()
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
        self.enqueue(
            channel,
            key,
            payload,
            endpoint_max,
            endpoint_free,
            |bytes| Payload::Owned(bytes.into_boxed_slice()),
        )
    }

    /// Queues shared immutable bytes. Each recipient is charged its own full payload size.
    pub fn send_shared(
        &mut self,
        channel: u8,
        key: Option<u64>,
        payload: std::sync::Arc<[u8]>,
        endpoint_max: usize,
        endpoint_free: usize,
    ) -> Result<SendOutcome, SendError<std::sync::Arc<[u8]>>> {
        self.enqueue(
            channel,
            key,
            payload,
            endpoint_max,
            endpoint_free,
            Payload::Shared,
        )
    }

    fn enqueue<M: AsRef<[u8]>>(
        &mut self,
        channel: u8,
        key: Option<u64>,
        payload: M,
        endpoint_max: usize,
        endpoint_free: usize,
        store: fn(M) -> Payload,
    ) -> Result<SendOutcome, SendError<M>> {
        let queued = self.queued_bytes();
        let Some(state) = self.channels.get_mut(channel) else {
            return Err(SendError::UnknownChannel(payload));
        };
        let before = state.buffers.send_bytes;
        let result = state.buffers.admit(
            key,
            payload,
            store,
            state.spec,
            SendBudget {
                maximum: endpoint_max.min(self.limits.send_bytes),
                available: endpoint_free.min(self.limits.send_bytes.saturating_sub(queued)),
            },
            |pending, incoming| self.policies.replace(channel, pending, incoming),
        );
        self.queued_bytes = queued - before + state.buffers.send_bytes;
        self.record(Trace::Queue {
            channel,
            outcome: result.as_ref().ok().copied(),
            charged: self.queued_bytes(),
        });
        result
    }

    /// Returns the bytes still owned by outgoing queues.
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Takes a complete message from one channel.
    pub fn receive(&mut self, channel: u8) -> Option<Vec<u8>> {
        let state = self.channels.get_mut(channel)?;
        let mode = state.spec.mode;
        let value = state.buffers.receive(mode)?;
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
            let Some(state) = self.channels.get_mut(channel) else {
                continue;
            };
            if !state.spec.mode.reliable() {
                let count = state.buffers.expire(now, self.limits.assembly_timeout);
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
