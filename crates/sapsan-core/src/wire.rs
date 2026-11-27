//! Encoding and decoding of Sapsan application frames.

const DATA: u8 = 16;
const ACK: u8 = 17;
const CREDIT: u8 = 18;
const PROBE: u8 = 19;
pub(crate) const DATA_HEADER: usize = 16;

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
            let (header, rest) = rest.split_first_chunk::<14>()?;
            let id = read64(&header[..8]);
            let part = u16::from_be_bytes([header[8], header[9]]).into();
            let total = u16::from_be_bytes([header[10], header[11]]).into();
            let len = u16::from_be_bytes([header[12], header[13]]).into();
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
            let (header, remaining) = rest.split_first_chunk::<24>()?;
            Some((
                Frame::Ack {
                    channel,
                    id: read64(&header[..8]),
                    bits: read64(&header[8..16]),
                    base: read64(&header[16..]),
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
    output.extend((total as u16).to_be_bytes());
    output.extend((payload.len() as u16).to_be_bytes());
    output.extend_from_slice(payload);
}

pub(crate) fn ack(output: &mut Vec<u8>, channel: u8, id: u64, bits: u64, base: u64) {
    output.extend([ACK, channel]);
    output.extend(id.to_be_bytes());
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
