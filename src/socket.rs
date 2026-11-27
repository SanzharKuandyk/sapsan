//! Shared nonblocking UDP operations.

use std::{
    io,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
};

// The extra byte distinguishes valid datagrams from a truncated read.
pub(crate) const DEFAULT_BUFFER: usize = 1151;
pub(crate) const DEFAULT_PACKET_LIMIT: usize = 128;

pub(crate) fn validate_profile<const BUFFER: usize, const PACKETS: usize>() {
    const {
        assert!(
            BUFFER >= DEFAULT_BUFFER && BUFFER <= 1473,
            "UDP buffer must be 1151..=1473 bytes"
        );
        assert!(PACKETS > 0, "packets per tick must be positive");
    }
}

pub(crate) fn bind(addr: impl ToSocketAddrs) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(addr)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub(crate) fn receive_from(
    socket: &UdpSocket,
    bytes: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr)>> {
    loop {
        match socket.recv_from(bytes) {
            Ok(value) => return Ok(Some(value)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                ) || (cfg!(windows) && error.raw_os_error() == Some(10040)) => {}
            Err(error) => return Err(error),
        }
    }
}
pub(crate) fn send_datagram(
    socket: &UdpSocket,
    address: SocketAddr,
    datagram: &[u8],
) -> io::Result<bool> {
    match socket.send_to(datagram, address) {
        Ok(bytes) if bytes == datagram.len() => Ok(true),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error),
    }
}
