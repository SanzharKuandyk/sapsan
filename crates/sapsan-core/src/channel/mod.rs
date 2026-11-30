//! Concrete channels and the runtime state shared by their send and receive paths.

mod delivery;
mod limits;
mod queue;
mod receive;
mod send;

use receive::Assembly;
use send::Outgoing;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Instant,
};

pub(crate) use crate::layout::Spec;
pub use delivery::{Delivery, DeliveryMode, ReliableOrdered, ReliableUnordered, Unreliable};
pub use limits::{Channel, ChannelDefinition, ChannelLimits};
pub use queue::{Pending, QueueStrategy, ReplacePending, ReturnFull, SendError, SendOutcome};
pub(crate) use send::{Part, Payload, SendBudget, retry_delay};

/// Mutable state is allocated only for channels declared in this layout.
pub(crate) struct Channels {
    layout: &'static crate::Layout,
    states: Box<[ChannelState]>,
}

pub(crate) struct ChannelState {
    pub(crate) spec: &'static Spec,
    pub(crate) buffers: Buffers,
}

impl Channels {
    pub(crate) fn new(layout: &'static crate::Layout) -> Self {
        let states = layout
            .specs()
            .iter()
            .map(|spec| ChannelState {
                spec,
                buffers: Buffers::default(),
            })
            .collect();
        Self { layout, states }
    }

    pub(crate) fn get(&self, id: u8) -> Option<&ChannelState> {
        Some(&self.states[self.layout.slot(id)?])
    }

    pub(crate) fn get_mut(&mut self, id: u8) -> Option<&mut ChannelState> {
        Some(&mut self.states[self.layout.slot(id)?])
    }
}

#[derive(Default)]
pub(crate) struct Buffers {
    pub(crate) out: VecDeque<Outgoing>,
    pub(crate) send_bytes: usize,
    descriptors: Vec<Pending>,
    incoming: BTreeMap<u64, Assembly>,
    delivered: BTreeSet<u64>,
    receive_bytes: usize,
    newest: u64,
    pub(crate) next_send: u64,
    pub(crate) remote_base: u64,
    pub(crate) base: u64,
    pub(crate) acknowledgments: BTreeMap<u64, u64>,
    pub(crate) credit: bool,
    pub(crate) next_probe: Option<Instant>,
}
