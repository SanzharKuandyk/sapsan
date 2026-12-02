//! Shared nonblocking UDP operations.

use std::{
    io,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
};

/// Largest supported UDP payload plus one byte for truncation detection.
pub const SCRATCH_BYTES: usize = 1472 + 1;

/// Binds a nonblocking UDP socket.
///
/// # Errors
/// Returns an error if the address cannot bind or nonblocking mode cannot be enabled.
pub fn bind(addr: impl ToSocketAddrs) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(addr)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Receives one datagram and returns `None` when the socket would block.
///
/// # Errors
/// Returns unexpected socket errors.
pub fn receive_from(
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

/// Sends a complete datagram and returns `false` when the socket would block.
///
/// # Errors
/// Returns unexpected socket errors or an incomplete send.
pub fn send_datagram(socket: &UdpSocket, address: SocketAddr, datagram: &[u8]) -> io::Result<bool> {
    match socket.send_to(datagram, address) {
        Ok(bytes) if bytes == datagram.len() => Ok(true),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error),
    }
}
