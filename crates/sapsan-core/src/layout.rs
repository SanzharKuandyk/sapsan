//! The immutable part of a connection: channel settings, lookup by ID and admission bytes.

use crate::{ChannelLimits, Delivery, MAX_MESSAGE, Pending};

#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct Spec {
    pub(crate) mode: Delivery,
    pub(crate) limits: ChannelLimits,
    pub(crate) window: u64,
    pub(crate) inspects_pending: bool,
}

impl Spec {
    pub const fn for_channel<M: crate::DeliveryMode, P: crate::QueueStrategy>(
        limits: ChannelLimits,
    ) -> Self {
        let by_bytes = match limits.max_message_bytes {
            0 => limits.receive_bytes,
            size => limits.receive_bytes / size,
        };
        let slots = if by_bytes < limits.receive_slots {
            by_bytes
        } else {
            limits.receive_slots
        };
        let window = if slots > 256 { 256 } else { slots as u64 };
        Self {
            mode: M::MODE,
            limits,
            window,
            inspects_pending: P::INSPECTS_PENDING,
        }
    }
}

const PROTOCOL_VERSION: u8 = 2;
const MAX_CHANNELS: usize = 128;
/// Per-channel admission fields: id(1) + mode(1) + max_message_bytes(4) + window(2).
const WIRE_FIELDS: usize = 8;

/// A validated, shared description of all channels. Constructed by [`channels!`](crate::channels).
pub struct Layout {
    ids: &'static [u8],
    specs: &'static [Spec],
    wire: [u8; 1 + MAX_CHANNELS * WIRE_FIELDS],
    receive_bytes: usize,
    // A channel ID occupies one byte on the wire. 255 is outside the 128 valid slot indices.
    slots: [u8; 256],
}

impl Layout {
    #[doc(hidden)]
    pub const fn new(ids: &'static [u8], specs: &'static [Spec]) -> Self {
        assert!(!ids.is_empty() && ids.len() <= MAX_CHANNELS && ids.len() == specs.len());
        let mut wire = [0; 1 + MAX_CHANNELS * WIRE_FIELDS];
        wire[0] = PROTOCOL_VERSION;
        let mut slots = [u8::MAX; 256];
        let mut receive_bytes = 0usize;
        let mut i = 0;
        while i < ids.len() {
            assert!(
                i == 0 || ids[i - 1] < ids[i],
                "channel IDs must be unique and ascending"
            );
            let spec = specs[i];
            assert!(
                spec.limits.max_message_bytes <= MAX_MESSAGE,
                "message exceeds wire limit"
            );
            assert!(
                spec.window > 0,
                "channel receive budget must fit a maximum-sized message"
            );
            receive_bytes = receive_bytes
                .checked_add(spec.limits.receive_bytes)
                .expect("receive budget overflow");
            slots[ids[i] as usize] = i as u8;
            let [b0, b1, b2, b3] = (spec.limits.max_message_bytes as u32).to_be_bytes();
            let [window_hi, window_lo] = (spec.window as u16).to_be_bytes();
            let fields = [
                ids[i],
                spec.mode as u8,
                b0,
                b1,
                b2,
                b3,
                window_hi,
                window_lo,
            ];
            let offset = 1 + i * WIRE_FIELDS;
            let mut j = 0;
            while j < fields.len() {
                wire[offset + j] = fields[j];
                j += 1;
            }
            i += 1;
        }
        Self {
            ids,
            specs,
            wire,
            receive_bytes,
            slots,
        }
    }

    pub(crate) fn slot(&self, id: u8) -> Option<usize> {
        let slot = self.slots[usize::from(id)];
        (slot != u8::MAX).then_some(usize::from(slot))
    }

    pub(crate) fn specs(&self) -> &'static [Spec] {
        self.specs
    }

    pub(crate) fn wire(&self) -> &[u8] {
        &self.wire[..1 + self.ids.len() * WIRE_FIELDS]
    }

    pub(crate) fn receive_bytes(&self) -> usize {
        self.receive_bytes
    }
}

/// Implemented by channel declarations generated with [`channels!`](crate::channels).
///
/// Each connection owns an instance of this type to hold per-channel queue strategies.
pub trait ChannelSet: Default {
    /// Compile-time validated channel table and wire-layout descriptor.
    const LAYOUT: &'static Layout;

    /// Returns the ascending slice of declared channel wire IDs.
    fn ids() -> &'static [u8] {
        Self::LAYOUT.ids
    }

    #[doc(hidden)]
    fn replace(&mut self, channel: u8, pending: &[Pending], incoming: Pending) -> Option<usize>;
}

/// Declares a channel layout with stable wire IDs, delivery modes, and compile-time limits.
///
/// Give each channel a name, a wire ID, a delivery mode, and named [`ChannelLimits`] overrides.
/// An optional [`QueueStrategy`](crate::QueueStrategy) follows the delivery mode in parentheses
/// (defaulting to [`ReturnFull`](crate::ReturnFull)).
/// Channel IDs must fit in a `u8` and appear in strictly ascending order.
///
/// A receive budget too small for one maximum-sized message fails at compilation:
///
/// ```compile_fail,E0080
/// use sapsan_core::{ReliableOrdered, channels};
///
/// channels! {
///     struct Invalid {
///         DATA = 0 => ReliableOrdered { max_message_bytes: 4096, receive_bytes: 2048 },
///     }
/// }
/// ```
#[macro_export]
macro_rules! channels {
    ($(#[$meta:meta])* $vis:vis struct $name:ident {
        $($channel:ident = $id:literal => $mode:ident $(($policy:ty))? { $($setting:ident: $value:expr),* $(,)? }),+ $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Default)]
        #[allow(non_snake_case, reason = "channel names also identify their private queue policies")]
        $vis struct $name {
            $($channel: $crate::channels!(@policy $($policy)?)),+
        }

        impl $name {
            $($vis const $channel: u8 = $id;)+
        }

        const _: () = { let _ = <$name as $crate::ChannelSet>::LAYOUT; };

        impl $crate::ChannelSet for $name {
            #[allow(clippy::needless_update)]
            const LAYOUT: &'static $crate::Layout = {
                const IDS: &[u8] = &[$($id),+];
                const SPECS: &[$crate::Spec] = &[$(
                    $crate::Spec::for_channel::<$mode, $crate::channels!(@policy $($policy)?)>(
                        $crate::ChannelLimits {
                            $($setting: $value,)*
                            ..$crate::ChannelLimits::DEFAULT
                        }
                    )
                ),+];
                &$crate::Layout::new(IDS, SPECS)
            };

            fn replace(
                &mut self,
                id: u8,
                pending: &[$crate::Pending],
                incoming: $crate::Pending,
            ) -> Option<usize> {
                match id {
                    $($id => $crate::QueueStrategy::replace(&mut self.$channel, pending, incoming),)+
                    _ => None,
                }
            }
        }
    };
    (@policy) => { $crate::ReturnFull };
    (@policy $policy:ty) => { $policy };
}
