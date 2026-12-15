use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use super::kdnet::KdNetStream;

#[cfg(windows)]
mod pipe;

#[cfg(windows)]
pub(crate) use pipe::PipeStream;
#[cfg(all(windows, test))]
pub(crate) use pipe::{create_test_server, wait_for_client};

/// The KDCOM stream: a Unix socket, or the Windows named pipe QEMU creates.
#[cfg(unix)]
pub type SerialStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
pub type SerialStream = pipe::PipeStream;
/// WASI has no socket or pipe to reach a KDCOM stream through: a stream that
/// never exists, so the KD backend builds but never connects.
#[cfg(target_os = "wasi")]
pub enum SerialStream {}

#[cfg(target_os = "wasi")]
impl SerialStream {
    pub fn connect(_path: &str) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a WASI build has no KD serial transport",
        ))
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        match *self {}
    }

    pub fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        match *self {}
    }
}

#[cfg(target_os = "wasi")]
impl Read for SerialStream {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        match *self {}
    }
}

#[cfg(target_os = "wasi")]
impl Write for SerialStream {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        match *self {}
    }

    fn flush(&mut self) -> io::Result<()> {
        match *self {}
    }
}

pub enum KdTransport {
    Serial(SerialStream),
    Network(KdNetStream),
}

impl KdTransport {
    pub fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Serial(stream) => stream.try_clone().map(Self::Serial),
            Self::Network(stream) => stream.try_clone().map(Self::Network),
        }
    }

    /// Set how long a read waits, `None` for no limit. A zero timeout, as a
    /// poll once a deadline is reached asks for, is the shortest a socket
    /// takes, as sockets refuse zero.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        let timeout = timeout.map(|timeout| timeout.max(Duration::from_millis(1)));
        match self {
            Self::Serial(stream) => stream.set_read_timeout(timeout),
            Self::Network(stream) => stream.set_read_timeout(timeout),
        }
    }

    /// KDNET session generation handle, bumped whenever the transport
    /// renegotiates with a restarted target.
    pub fn network_session_generation(&self) -> Option<Arc<AtomicU64>> {
        match self {
            Self::Network(stream) => Some(stream.session_generation()),
            Self::Serial(_) => None,
        }
    }

    pub fn network_datagrams_received(&self) -> Option<u64> {
        match self {
            Self::Network(stream) => Some(stream.received_datagrams()),
            Self::Serial(_) => None,
        }
    }
}

impl From<SerialStream> for KdTransport {
    fn from(stream: SerialStream) -> Self {
        Self::Serial(stream)
    }
}

/// Two connected ends of the serial transport, as a test target stands in
/// for the guest: a socket pair on Unix, a named-pipe pair on Windows.
#[cfg(test)]
pub(crate) fn serial_pair() -> io::Result<(SerialStream, SerialStream)> {
    #[cfg(unix)]
    {
        SerialStream::pair()
    }
    #[cfg(windows)]
    {
        pipe::pair()
    }
}

impl From<KdNetStream> for KdTransport {
    fn from(stream: KdNetStream) -> Self {
        Self::Network(stream)
    }
}

impl Read for KdTransport {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Serial(stream) => stream.read(output),
            Self::Network(stream) => stream.read(output),
        }
    }
}

impl Write for KdTransport {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Serial(stream) => stream.write(input),
            Self::Network(stream) => stream.write(input),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Serial(stream) => stream.flush(),
            Self::Network(stream) => stream.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zero read timeout, a poll once a deadline is reached, is taken: a
    /// read with nothing to read then times out, where the socket would
    /// refuse the timeout itself.
    #[test]
    fn a_zero_read_timeout_polls() {
        let (host, _kernel) = serial_pair().unwrap();
        let mut transport = KdTransport::from(host);

        transport.set_read_timeout(Some(Duration::ZERO)).unwrap();
        let read = transport.read(&mut [0u8; 1]);

        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }
}
