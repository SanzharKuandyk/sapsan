//! Channel delivery guarantees.

/// Delivery guarantee negotiated for a channel.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum Delivery {
    /// Retransmit and deliver complete messages in order.
    Ordered = 1,
    /// Retransmit and deliver any complete message immediately.
    Unordered = 2,
    /// Send each fragment once.
    Unreliable = 3,
}

impl Delivery {
    pub(crate) fn reliable(self) -> bool {
        self != Self::Unreliable
    }
}

/// Marks a channel's delivery guarantee.
pub trait DeliveryMode {
    /// Delivery guarantee for this type.
    const MODE: Delivery;
}

/// Reliable ordered delivery.
#[derive(Debug)]
pub struct ReliableOrdered;
/// Reliable unordered delivery.
#[derive(Debug)]
pub struct ReliableUnordered;
/// Best-effort delivery.
#[derive(Debug)]
pub struct Unreliable;

impl DeliveryMode for ReliableOrdered {
    const MODE: Delivery = Delivery::Ordered;
}
impl DeliveryMode for ReliableUnordered {
    const MODE: Delivery = Delivery::Unordered;
}
impl DeliveryMode for Unreliable {
    const MODE: Delivery = Delivery::Unreliable;
}
