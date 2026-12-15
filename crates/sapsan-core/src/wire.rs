//! Encoding and decoding of Sapsan application frames.

use crate::CONTROL_TAG_MAX;

const DATA: u8 = CONTROL_TAG_MAX + 1;
const ACK: u8 = CONTROL_TAG_MAX + 2;
const CREDIT: u8 = CONTROL_TAG_MAX + 3;
const PROBE: u8 = CONTROL_TAG_MAX + 4;

/// Header bytes for a `DATA` frame: kind(1) + channel(1) + id(8) + part(2) + total(4) + len(2).
pub(crate) const DATA_HEADER: usize = 18;
/// Wire bytes for an `ACK` frame: kind(1) + channel(1) + id(8) + block(2) + bits(8) + base(8).
pub(crate) const ACK_SIZE: usize = 28;
/// Wire bytes for a `CREDIT` frame: kind(1) + channel(1) + base(8).
pub(crate) const CREDIT_SIZE: usize = 10;
/// Wire bytes for a `PROBE` frame: kind(1) + channel(1).
pub(crate) const PROBE_SIZE: usize = 2;

pub(crate) enum Frame<'a> {
    Data {
        channel: u8,
        id: u64,
        part: usize,
        total: usize,
        payload: &'a [u8],
    },
    Ack {
        channel: u8,
        id: u64,
        block: u16,
        bits: u64,
        base: u64,
    },
    Credit {
        channel: u8,
        base: u64,
    },
    Probe {
        channel: u8,
    },
}

pub(crate) fn read(bytes: &[u8]) -> Option<(Frame<'_>, &[u8])> {
    let (&[kind, channel], rest) = bytes.split_first_chunk::<2>()?;
    match kind {
        DATA => {
            let (header, rest) = rest.split_first_chunk::<16>()?;
            let id = read64(&header[..8]);
            let part = u16::from_be_bytes([header[8], header[9]]).into();
            let total =
                u32::from_be_bytes([header[10], header[11], header[12], header[13]]) as usize;
            let len = u16::from_be_bytes([header[14], header[15]]).into();
            let (payload, remaining) = rest.split_at_checked(len)?;
            Some((
                Frame::Data {
                    channel,
                    id,
                    part,
                    total,
                    payload,
                },
                remaining,
            ))
        }
        ACK => {
            let (header, remaining) = rest.split_first_chunk::<26>()?;
            Some((
                Frame::Ack {
                    channel,
                    id: read64(&header[..8]),
                    block: u16::from_be_bytes([header[8], header[9]]),
                    bits: read64(&header[10..18]),
                    base: read64(&header[18..26]),
                },
                remaining,
            ))
        }
        CREDIT => {
            let (header, remaining) = rest.split_first_chunk::<8>()?;
            Some((
                Frame::Credit {
                    channel,
                    base: u64::from_be_bytes(*header),
                },
                remaining,
            ))
        }
        PROBE => Some((Frame::Probe { channel }, rest)),
        _ => None,
    }
}

pub(crate) fn data(
    output: &mut Vec<u8>,
    channel: u8,
    id: u64,
    part: usize,
    total: usize,
    payload: &[u8],
) {
    output.extend([DATA, channel]);
    output.extend(id.to_be_bytes());
    output.extend((part as u16).to_be_bytes());
    output.extend((total as u32).to_be_bytes());
    output.extend((payload.len() as u16).to_be_bytes());
    output.extend_from_slice(payload);
}

pub(crate) fn ack(output: &mut Vec<u8>, channel: u8, id: u64, block: u16, bits: u64, base: u64) {
    output.extend([ACK, channel]);
    output.extend(id.to_be_bytes());
    output.extend(block.to_be_bytes());
    output.extend(bits.to_be_bytes());
    output.extend(base.to_be_bytes());
}

pub(crate) fn credit(output: &mut Vec<u8>, channel: u8, base: u64) {
    output.extend([CREDIT, channel]);
    output.extend(base.to_be_bytes());
}

pub(crate) fn probe(output: &mut Vec<u8>, channel: u8) {
    output.extend([PROBE, channel]);
}

fn read64(input: &[u8]) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(input);
    u64::from_be_bytes(bytes)
}
