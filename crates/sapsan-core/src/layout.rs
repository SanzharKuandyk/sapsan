//! Compile-time validation and wire settings for channel declarations.

use crate::{MAX_MESSAGE, channel::Spec};

pub(crate) const MAX_CHANNELS: usize = 128;
pub(crate) const VERSION: u8 = 1;

#[doc(hidden)]
pub const fn validate_layout(ids: &[u8], specs: &[Spec]) {
    assert!(
        !ids.is_empty() && ids.len() <= MAX_CHANNELS && ids.len() == specs.len(),
        "a layout requires between 1 and 128 channels"
    );
    let mut index = 0;
    while index < ids.len() {
        assert!(
            index == 0 || ids[index - 1] < ids[index],
            "channel IDs must be unique and ascending"
        );
        assert!(
            specs[index].message <= MAX_MESSAGE,
            "channel message limit exceeds the wire format"
        );
        assert!(
            specs[index].window() > 0,
            "channel receive budget must fit a maximum-sized message"
        );
        index += 1;
    }
}

#[doc(hidden)]
pub const fn encode_layout<const SIZE: usize>(ids: &[u8], specs: &[Spec]) -> [u8; SIZE] {
    assert!(SIZE == 1 + ids.len() * 6);
    let mut wire = [0; SIZE];
    wire[0] = VERSION;
    let mut index = 0;
    while index < ids.len() {
        let offset = 1 + index * 6;
        let fields = specs[index].wire_fields(ids[index]);
        let mut byte = 0;
        while byte < fields.len() {
            wire[offset + byte] = fields[byte];
            byte += 1;
        }
        index += 1;
    }
    wire
}

/// Declares a channel layout with stable wire IDs and concrete channel types.
///
/// Each declaration supplies a field name, public constant name, ID and channel type.
/// The ID must fit in a byte, and declarations must appear in ascending ID order.
/// The compiler validates receive limits and encodes the wire layout.
///
/// A receive budget too small for one maximum-sized message fails at compilation.
///
/// ```compile_fail,E0080
/// use sapsan_core::{Channel, ReliableOrdered, ReturnFull, channels};
///
/// channels! {
///     struct Invalid {
///         data: DATA = 0 => Channel<ReliableOrdered, ReturnFull, 8, 16000, 4096, 4, 2048>,
///     }
/// }
/// ```
#[macro_export]
macro_rules! channels {
    ($vis:vis struct $name:ident {
        $($field:ident : $constant:ident = $id:literal => $channel:ty),+ $(,)?
    }) => {
        $vis struct $name { $($field: $channel),+ }

        impl Default for $name {
            fn default() -> Self {
                Self { $($field: Default::default()),+ }
            }
        }

        impl $name {
            $($vis const $constant: u8 = $id;)+
        }

        const _: () = $crate::validate_layout(
            &[$($id),+], &[$(<$channel as $crate::ChannelDefinition>::SPEC),+],
        );

        impl $crate::ChannelSet for $name {
            fn ids() -> &'static [u8] { &[$($id),+] }

            fn static_wire_settings() -> Option<&'static [u8]> {
                const IDS: &[u8] = &[$($id),+];
                const WIRE: [u8; 1 + IDS.len() * 6] = $crate::encode_layout(
                    IDS, &[$(<$channel as $crate::ChannelDefinition>::SPEC),+],
                );
                Some(&WIRE)
            }

            fn channel(&self, id: u8) -> Option<&dyn $crate::ChannelState> {
                match id {
                    $($id => Some(&self.$field),)+
                    _ => None,
                }
            }

            fn channel_mut(&mut self, id: u8) -> Option<&mut dyn $crate::ChannelState> {
                match id {
                    $($id => Some(&mut self.$field),)+
                    _ => None,
                }
            }
        }
    };
}
